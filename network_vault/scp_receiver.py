"""Ephemeral in-process SCP receiver for SonicWall .exp configuration exports."""
import logging
import re
import secrets
import socket
import threading
import time

import paramiko

from .util import safe_name

logger = logging.getLogger("network_vault.scp_receiver")

MAX_EXP_BYTES = 64 * 1024 * 1024  # 64 MB safety cap
_HOST_KEY = None
_HOST_KEY_LOCK = threading.Lock()
_PORT_LOCK = threading.Lock()


def _get_host_key():
    global _HOST_KEY
    with _HOST_KEY_LOCK:
        if _HOST_KEY is None:
            _HOST_KEY = paramiko.RSAKey.generate(2048)
        return _HOST_KEY


class _SCPServerInterface(paramiko.ServerInterface):
    """Paramiko ServerInterface accepting a single one-time credential for scp -t."""

    def __init__(self, username, password, on_exec):
        self.username = username
        self.password = password
        self.on_exec = on_exec
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        if secrets.compare_digest(username, self.username) and secrets.compare_digest(password, self.password):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_exec_request(self, channel, command):
        cmd = command.decode("utf-8", errors="replace") if isinstance(command, bytes) else str(command)
        self.on_exec(channel, cmd)
        self.event.set()
        return True


def _recv_line(channel, timeout=15.0):
    """Read a newline-terminated line from a Paramiko channel."""
    channel.settimeout(timeout)
    buf = bytearray()
    while True:
        b = channel.recv(1)
        if not b:
            return bytes(buf)
        if b == b"\n":
            return bytes(buf)
        buf.extend(b)
        if len(buf) > 4096:
            raise ValueError("SCP header line too long")


def _recv_exact(channel, n, timeout=30.0):
    """Read exactly n bytes from a Paramiko channel."""
    channel.settimeout(timeout)
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = channel.recv(min(remaining, 65536))
        if not chunk:
            raise EOFError(f"SCP stream ended early ({n - remaining}/{n} bytes received)")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _handle_scp_sink(channel):
    """Receive a single file using the SCP sink protocol (scp -t)."""
    channel.sendall(b"\x00")
    while True:
        line = _recv_line(channel)
        if not line:
            return None, None
        header = line.decode("utf-8", errors="replace").strip()
        if header.startswith("T"):
            # Timestamp directive (when client sends -p); acknowledge and continue
            channel.sendall(b"\x00")
            continue
        if header.startswith("C"):
            parts = header.split(" ", 2)
            if len(parts) != 3:
                raise ValueError(f"Malformed SCP C-header: {header!r}")
            size = int(parts[1])
            if size < 0 or size > MAX_EXP_BYTES:
                raise ValueError(f"SCP file size out of range: {size}")
            filename = parts[2]
            channel.sendall(b"\x00")
            data = _recv_exact(channel, size)
            trailer = _recv_exact(channel, 1)
            if trailer != b"\x00":
                raise ValueError(f"Expected SCP NUL trailer, got {trailer!r}")
            channel.sendall(b"\x00")
            return filename, data
        if header.startswith("E"):
            channel.sendall(b"\x00")
            return None, None
        raise ValueError(f"Unsupported SCP directive: {header!r}")


class EphemeralSCPServer:
    """Short-lived single-file SCP receiver bound to an ephemeral (or fixed) port."""

    def __init__(self, host="0.0.0.0", port=0):
        self.bind_host = host
        self.bind_port = int(port or 0)
        self.port = 0
        self.username = "nv" + secrets.token_hex(6)
        self.password = secrets.token_urlsafe(18)
        self.data = None
        self.filename = None
        self.error = None
        self._sock = None
        self._thread = None
        self._stop = threading.Event()
        self._done = threading.Event()

    def __enter__(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.bind_host, self.bind_port))
        self._sock.listen(4)
        self._sock.settimeout(0.5)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True, name="scp-receiver")
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._stop.set()
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _serve(self):
        while not self._stop.is_set() and not self._done.is_set():
            try:
                client, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(client,), daemon=True)
            t.start()

    def _handle_client(self, client_sock):
        transport = None
        try:
            transport = paramiko.Transport(client_sock)
            transport.add_server_key(_get_host_key())
            exec_holder = {}

            def on_exec(chan, cmd):
                exec_holder["channel"] = chan
                exec_holder["cmd"] = cmd

            iface = _SCPServerInterface(self.username, self.password, on_exec)
            transport.start_server(server=iface)
            chan = transport.accept(timeout=15)
            if chan is None:
                return
            if not iface.event.wait(timeout=15):
                return
            cmd = exec_holder.get("cmd", "")
            if "-t" not in cmd:
                chan.sendall(b"\x01Only SCP sink (-t) is supported\n")
                chan.close()
                return
            filename, data = _handle_scp_sink(chan)
            chan.close()
            if data is not None:
                self.filename = filename
                self.data = data
                self._done.set()
        except Exception as e:  # noqa: BLE001
            if not self._done.is_set():
                self.error = str(e)
        finally:
            if transport:
                try:
                    transport.close()
                except Exception:  # noqa: BLE001
                    pass

    def wait(self, timeout=30.0):
        """Wait for the SCP upload to complete and return bytes, or raise on timeout/error."""
        self._done.wait(timeout)
        if self.data is not None:
            return self.data
        if self.error:
            raise RuntimeError(f"SCP receive failed: {self.error}")
        raise TimeoutError(f"Timed out waiting {timeout:.0f}s for SonicWall SCP upload on port {self.port}")


def local_ip_for(conn, target_host=None):
    """Determine the local IP address used to reach the SonicWall."""
    try:
        sock = conn.remote_conn.transport.sock
        ip = sock.getsockname()[0]
        if ip and ip != "0.0.0.0":
            return ip
    except Exception:  # noqa: BLE001
        pass
    if target_host:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect((target_host, 22))
            return s.getsockname()[0]
        except Exception:  # noqa: BLE001
            pass
        finally:
            s.close()
    raise RuntimeError("Could not determine local IP address for SCP callback")


def collect_sonicwall_exp(conn, device, scp_host="", scp_port=22, timeout=45.0):
    """Trigger SonicOS 'export current-config exp scp ...' and return raw .exp bytes."""
    host = (scp_host or "").strip() or local_ip_for(conn, device.host)
    port = int(scp_port or 22)
    filename = f"{safe_name(device.name)}.exp"

    with _PORT_LOCK:
        with EphemeralSCPServer(port=port) as srv:
            port_part = "" if srv.port == 22 else f":{srv.port}"
            url = f"scp://{srv.username}@{host}{port_part}/{filename}"
            entered_cfg = False
            try:
                cfg_out = conn.send_command_timing("configure", read_timeout=10)
                if "(config" in cfg_out.lower() or "#" in cfg_out:
                    entered_cfg = True
                cmd = f"export current-config exp scp {url}"
                conn.write_channel(cmd + "\n")

                buf = ""
                cli_log = []
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if srv._done.is_set():
                        break
                    chunk = conn.read_channel()
                    if chunk:
                        buf += chunk
                        cli_log.append(chunk)
                        low = buf.lower()
                        if "yes/no" in low and (
                            "continue connecting" in low or "are you sure" in low or "accept the risk" in low
                        ):
                            conn.write_channel("yes\n")
                            buf = ""
                        elif "password:" in low:
                            conn.write_channel(srv.password + "\n")
                            buf = ""
                        elif re.search(r"(are you sure|overwrite).*\(y/n\)", low):
                            conn.write_channel("y\n")
                            buf = ""
                        elif re.search(
                            r"%\s*error|invalid command|unknown command|export failed|"
                            r"could not resolve|lost connection|connection refused|permission denied",
                            low,
                        ):
                            raise RuntimeError(f"SonicOS .exp export error: {buf.strip()}")
                    time.sleep(0.2)

                try:
                    data = srv.wait(timeout=max(2.0, deadline - time.monotonic()))
                except TimeoutError as te:
                    tail = "".join(cli_log).strip()[-300:]
                    raise TimeoutError(f"{te} | CLI output: {tail!r}") from te
                if not data:
                    raise RuntimeError("SonicWall uploaded an empty .exp file")
                return data
            finally:
                if entered_cfg:
                    try:
                        conn.send_command_timing("exit", read_timeout=10)
                    except Exception:  # noqa: BLE001
                        pass
