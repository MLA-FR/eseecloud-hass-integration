"""Direct LAN video for EseeCloud recorders (kp2p WebSocket, port 10000)."""
from __future__ import annotations

import logging
import queue
import socket
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import unquote

import websocket

from ._vendor_lib.crypto import decrypt_verify
from ._vendor_lib.kp2p import (
    ARQ_OPEN,
    IOT_MAGIC,
    IOT_OPEN_REQ,
    IOT_PING,
    Kp2pAuthError,
    Kp2pClient,
    Kp2pError,
)

_LOGGER = logging.getLogger(__name__)
PORT = 10000


def _credentials(device) -> list[tuple[str, str]]:
    """Recorder logins stored in the user's own EseeCloud account."""
    pairs = [(device.device_user, device.device_password)]
    try:
        parts = decrypt_verify(device.verify).split("&")
        pairs.append((unquote(parts[1]), unquote(parts[2])))
    except Exception:  # noqa: BLE001
        pass
    return list(dict.fromkeys(pairs))


def _identify(host: str) -> str | None:
    """Return the EseeID a recorder announces in its first ping."""
    client = Kp2pClient(host, PORT, timeout=3)
    try:
        client._ws = ws = websocket.create_connection(f"ws://{host}:{PORT}", timeout=3)
        sid = struct.pack("<I", client._session_id)
        ws.send_binary(ARQ_OPEN + sid)
        ws.recv()
        client._iot_send(IOT_OPEN_REQ, sid + bytes(4))
        for _ in range(6):
            data = client._recv()
            if len(data) > 32 and data[:4] == IOT_MAGIC and data[4] == IOT_PING:
                return data[32:].split(b"\x00")[0].decode("ascii", "replace")
    except Exception as err:  # noqa: BLE001
        _LOGGER.debug("identify %s: %s", host, err)
    finally:
        client.close()
    return None


def find_host(eseeid: str) -> str | None:
    """Look for the recorder on the local /24."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("192.0.2.1", 9))
        base = sock.getsockname()[0].rsplit(".", 1)[0]

    def _open(host: str) -> str | None:
        try:
            socket.create_connection((host, PORT), timeout=1.5).close()
            return host
        except OSError:
            return None

    with ThreadPoolExecutor(64) as pool:
        hosts = [h for h in pool.map(_open, (f"{base}.{i}" for i in range(1, 255))) if h]
    return next((h for h in hosts if _identify(h) == eseeid), None)


class LanLink:
    """Shared access to one recorder."""

    def __init__(self, device) -> None:
        self.eseeid = str(device.eseeid)
        self.host: str | None = None
        self._pairs = _credentials(device)
        self._lock = threading.Lock()
        self._scan_at = 0.0
        self._login_at = 0.0

    def locate(self) -> str | None:
        with self._lock:
            return self._locate()

    def _locate(self) -> str | None:
        if self.host is None and time.monotonic() >= self._scan_at:
            self._scan_at = time.monotonic() + 30
            self.host = find_host(self.eseeid)
            _LOGGER.info("recorder %s on LAN: %s", self.eseeid, self.host)
        return self.host

    def connect(self, channel: int, stream: int) -> Kp2pClient:
        with self._lock:
            if time.monotonic() < self._login_at:
                raise Kp2pError("login refused earlier, waiting before a new attempt")
            if not self._locate():
                raise Kp2pError("recorder not found on the local network")
            for user, password in self._pairs:
                client = Kp2pClient(self.host, PORT, user, password, channel, stream)
                try:
                    client.connect()
                except Kp2pAuthError as err:
                    # -1 means the recorder hung up (too many sessions), which
                    # says nothing about the password.
                    refused = client._auth_result != -1
                    client.close()
                    if not refused:
                        raise Kp2pError("recorder closed the connection") from err
                    continue
                except Exception as err:
                    client.close()
                    if isinstance(err, OSError):
                        self.host = None
                    raise
                self._pairs = [(user, password)]
                return client
            # Do not hammer the recorder with refused logins.
            self._login_at = time.monotonic() + 600
            raise Kp2pAuthError("recorder refused the login stored in EseeCloud")


class _Viewer:
    """One consumer: its own ffmpeg, fed from the shared session."""

    def __init__(self, conn: socket.socket) -> None:
        self.conn = conn
        self.fed = False
        self.dead = False
        self.queue: queue.Queue = queue.Queue(maxsize=600)
        threading.Thread(target=self._run, daemon=True).start()

    def put(self, frame) -> None:
        try:
            self.queue.put_nowait(frame)
        except queue.Full:
            self.dead = True

    def _run(self) -> None:
        proc = None
        try:
            while not self.dead:
                frame = self.queue.get(timeout=60)
                if frame is None:
                    break
                if proc is None:
                    # ffmpeg writes straight to the viewer's socket: when the
                    # viewer leaves, ffmpeg exits and the write below fails.
                    proc = subprocess.Popen(
                        [
                            "ffmpeg", "-hide_banner", "-loglevel", "error",
                            "-fflags", "+nobuffer+genpts", "-flags", "low_delay",
                            "-analyzeduration", "1000000", "-probesize", "1000000",
                            "-fpsprobesize", "0",
                            "-use_wallclock_as_timestamps", "1",
                            "-r", str(frame.fps or 15),
                            "-f", "h264" if frame.codec == "H264" else "hevc",
                            "-i", "pipe:0",
                            "-c:v", "copy", "-an",
                            "-flush_packets", "1", "-f", "mpegts", "pipe:1",
                        ],
                        stdin=subprocess.PIPE, stdout=self.conn,
                        stderr=subprocess.DEVNULL, bufsize=0,
                    )
                proc.stdin.write(frame.data)
        except (OSError, queue.Empty):
            pass
        finally:
            self.dead = True
            if proc is not None:
                proc.kill()
                proc.wait()
            self.conn.close()


class LanBridge:
    """One camera: a single recorder session shared by every viewer.

    The session opens on demand and closes LINGER seconds after the last use,
    so reloading a dashboard does not open new sessions on the recorder.
    """

    LINGER = 15.0

    def __init__(self, link: LanLink, channel: int, stream: int) -> None:
        self._link = link
        self._channel = channel
        self._stream = stream
        self._lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._viewers: list[_Viewer] = []
        self._gop: list = []
        self._ready = threading.Event()
        self._running = False
        self._used_at = 0.0

    def url(self) -> str:
        with self._lock:
            if self._sock is None:
                self._sock = socket.create_server(("127.0.0.1", 0))
                threading.Thread(
                    target=self._accept, args=(self._sock,), daemon=True
                ).start()
            return f"tcp://127.0.0.1:{self._sock.getsockname()[1]}"

    def keyframe(self, timeout: float = 8.0):
        """Return the latest key frame, for a still picture."""
        self._wake()
        self._ready.wait(timeout)
        with self._lock:
            return self._gop[0] if self._gop else None

    def stop(self) -> None:
        with self._lock:
            self._used_at = 0.0
            for viewer in self._viewers:
                viewer.dead = True
            if self._sock is not None:
                try:
                    self._sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self._sock.close()
                self._sock = None

    def _accept(self, sock: socket.socket) -> None:
        while True:
            try:
                conn, _ = sock.accept()
            except OSError:
                return
            self._wake(_Viewer(conn))

    def _wake(self, viewer: _Viewer | None = None) -> None:
        with self._lock:
            self._used_at = time.monotonic()
            if viewer is not None:
                self._viewers.append(viewer)
            if not self._running:
                self._running = True
                threading.Thread(target=self._pump, daemon=True).start()

    def _wanted(self) -> bool:
        """Call with the lock held."""
        self._viewers = [v for v in self._viewers if not v.dead]
        if self._viewers:
            self._used_at = time.monotonic()
        return time.monotonic() - self._used_at < self.LINGER

    def _pump(self) -> None:
        failures = 0
        while True:
            with self._lock:
                if not self._wanted() or failures >= 8:
                    if failures >= 8:
                        for viewer in self._viewers:
                            viewer.put(None)
                        self._viewers = []
                    self._running = False
                    return
            client = None
            try:
                client = self._link.connect(self._channel, self._stream)
                for frame in client.iter_frames():
                    failures = 0
                    with self._lock:
                        if not self._wanted():
                            break
                        if frame.is_keyframe:
                            self._gop = [frame]
                            self._ready.set()
                        elif self._gop:
                            self._gop.append(frame)
                        if not self._gop:
                            continue
                        for viewer in self._viewers:
                            if viewer.fed:
                                viewer.put(frame)
                            else:
                                viewer.fed = True
                                for past in self._gop:
                                    viewer.put(past)
            except Exception as err:  # noqa: BLE001
                failures += 1
                log = _LOGGER.warning if failures == 8 else _LOGGER.debug
                log("camera %d: LAN video failed: %s", self._channel + 1, err)
                time.sleep(2)
            finally:
                if client is not None:
                    client.close()
                with self._lock:
                    self._gop = []
                    self._ready.clear()
