"""Ruckus ZoneDirector (ZD) wireless controllers: interactive-shell session,
identity/AP/WLAN parsers, probe and collection."""
import os
import re
import select
import shutil
import subprocess
import time

import paramiko

try:
    import fcntl
    import pty
    import termios
except ImportError:  # Windows test hosts
    fcntl = None
    pty = None
    termios = None

from netbox_sync.config import (RUCKUS_USER, RUCKUS_PASS, RUCKUS_PORT,
                                RUCKUS_HA_MAP, resolve_collector_profile, log)
from netbox_sync.utils import is_port_open
from netbox_sync.report import classify_error, record_probe_failure

# ── HA map ───────────────────────────────────────────────────────────────────

def _parse_ha_map(value):
    """Parse RUCKUS_HA_MAP: 'vip:primary,secondary;vip2:primary,secondary'
    -> {vip: {"primary": ip, "secondary": ip}}."""
    out = {}
    for pair in (value or "").split(";"):
        pair = pair.strip()
        if not pair or ":" not in pair:
            continue
        vip, units = pair.split(":", 1)
        parts = [u.strip() for u in units.split(",") if u.strip()]
        if len(parts) >= 2:
            out[vip.strip()] = {"primary": parts[0], "secondary": parts[1]}
    return out

# ── interactive shell session ────────────────────────────────────────────────

class RuckusSession:
    """Paramiko interactive shell for the ZoneDirector CLI: two-step login
    ('Please login:'/'Password:') then 'enable' for privileged mode."""

    def __init__(self, ip, timeout=20, credentials=None, *, port=None):
        self.ip = ip
        creds, resolved_port, _, _ = resolve_collector_profile(
            "ruckus", ip, (RUCKUS_USER, RUCKUS_PASS), RUCKUS_PORT)
        self.port = port or resolved_port
        self.timeout = timeout
        self.client = None
        self.chan = None
        self.proc = None
        self.master_fd = None
        self.username, self.password = credentials or creds

    def login(self):
        self.client = paramiko.SSHClient()
        self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            self.client.connect(hostname=self.ip, port=self.port,
                                username=self.username, password=self.password,
                                timeout=self.timeout, allow_agent=False,
                                look_for_keys=False)
        except paramiko.ssh_exception.IncompatiblePeer:
            # Paramiko 5.x dropped ssh-rsa, which older ZD1200 Dropbear SSH
            # servers require. Fall back to OpenSSH over a local PTY without
            # downgrading Paramiko globally or exposing the password in argv.
            self.client.close()
            self.client = None
            self._login_openssh()
            return
        self.chan = self.client.invoke_shell()
        self.chan.settimeout(self.timeout)
        self._complete_cli_login()

    def _login_openssh(self):
        if pty is None or fcntl is None or termios is None:
            raise RuntimeError("OpenSSH PTY fallback requires POSIX")
        ssh_bin = shutil.which("ssh")
        if not ssh_bin:
            raise RuntimeError("ssh binary not found for legacy Ruckus host key fallback")
        master_fd, slave_fd = pty.openpty()

        def _attach_ctty():
            os.setsid()
            fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)

        env = dict(os.environ, TERM="vt100")
        cmd = [
            ssh_bin, "-tt",
            "-o", "HostKeyAlgorithms=+ssh-rsa",
            "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "PubkeyAuthentication=no",
            "-o", f"ConnectTimeout={max(int(self.timeout), 1)}",
            "-p", str(self.port),
            f"{self.username}@{self.ip}",
        ]
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                env=env,
                close_fds=True,
                preexec_fn=_attach_ctty,
            )
            self.master_fd = master_fd
        except Exception:
            os.close(master_fd)
            raise
        finally:
            os.close(slave_fd)

        try:
            # Handle OpenSSH transport password prompt first, then ZD CLI login.
            buf = ""
            sent_transport_pw = False
            start = time.time()
            while time.time() - start < self.timeout:
                chunk = self._recv_chunk(timeout=0.2)
                if chunk:
                    buf += chunk
                    low = buf.lower()
                    if "login:" in low:
                        self._send_raw(self.username + "\n")
                        self._until("Password:")
                        self._send_raw(self.password + "\n")
                        self._read_idle()
                        self._send_raw("enable\n")
                        self._until("#")
                        return
                    if not sent_transport_pw and "password:" in low:
                        self._send_raw(self.password + "\n")
                        sent_transport_pw = True
                        buf = ""
                elif self.proc.poll() is not None:
                    raise RuntimeError(f"OpenSSH exited early (rc={self.proc.returncode})")
            raise TimeoutError("Timed out waiting for Ruckus ZoneDirector login prompt")
        except Exception:
            self.logout()
            raise

    def _complete_cli_login(self):
        self._until("login:")
        self._send_raw(self.username + "\n")
        self._until("Password:")
        self._send_raw(self.password + "\n")
        self._read_idle()
        self._send_raw("enable\n")
        self._until("#")

    def _send_raw(self, data):
        if self.chan is not None:
            self.chan.send(data)
        elif self.master_fd is not None:
            os.write(self.master_fd, data.encode("utf-8"))
        else:
            raise RuntimeError("shell not open")

    def _recv_chunk(self, timeout=0.1):
        if self.chan is not None:
            if self.chan.recv_ready():
                data = self.chan.recv(65535)
                return data.decode("utf-8", errors="ignore") if data else ""
            time.sleep(timeout)
            return ""
        if self.master_fd is not None:
            ready, _, _ = select.select([self.master_fd], [], [], timeout)
            if not ready:
                return ""
            try:
                data = os.read(self.master_fd, 65535)
            except OSError:
                return ""
            return data.decode("utf-8", errors="ignore") if data else ""
        return ""

    def _until(self, marker, total=None):
        buf = ""
        start = time.time()
        total = total or self.timeout
        while time.time() - start < total:
            chunk = self._recv_chunk(timeout=0.1)
            if chunk:
                buf += chunk
                if marker in buf:
                    return
            elif self.proc is not None and self.proc.poll() is not None:
                break

    def _read_idle(self, idle=2.0):
        buf = ""
        last = time.time()
        start = time.time()
        total = max(self.timeout * 4, idle + 5)
        while time.time() - start < total:
            chunk = self._recv_chunk(timeout=0.1)
            if chunk:
                buf += chunk
                last = time.time()
            else:
                if self.proc is not None and self.proc.poll() is not None:
                    break
                if time.time() - last > idle:
                    break
        return buf

    def run(self, command):
        if self.chan is None and self.master_fd is None:
            raise RuntimeError("shell not open")
        self._send_raw(command + "\n")
        out = self._read_idle().replace("\r", "")
        lines = []
        for ln in out.splitlines():
            s = ln.strip()
            if not s or s == command.strip() or s.startswith("ruckus"):
                continue
            lines.append(ln.rstrip())
        return "\n".join(lines)

    def logout(self):
        try:
            if self.master_fd is not None:
                try:
                    os.write(self.master_fd, b"quit\n")
                except OSError:
                    pass
                try:
                    os.close(self.master_fd)
                except OSError:
                    pass
            if self.proc is not None:
                try:
                    self.proc.wait(timeout=2)
                except Exception:
                    try:
                        self.proc.terminate()
                        self.proc.wait(timeout=2)
                    except Exception:
                        self.proc.kill()
            if self.chan:
                self.chan.close()
            if self.client:
                self.client.close()
        except Exception:
            pass
        self.chan = None
        self.client = None
        self.master_fd = None
        self.proc = None

# ── parsers ──────────────────────────────────────────────────────────────────

def _parse_sysinfo(text):
    """Parse `show sysinfo` System Overview block."""
    out = {"name": None, "ip": None, "mac": None, "model": None,
           "serial": None, "version": None}
    keys = {"name": "name", "ip address": "ip", "mac address": "mac",
            "model": "model", "serial number": "serial", "version": "version"}
    for line in text.splitlines():
        m = re.match(r'^\s*([^=]+?)\s*=\s*(.*)$', line)
        if not m:
            continue
        k = keys.get(m.group(1).strip().lower())
        if k and not out[k]:
            out[k] = m.group(2).strip()
    return out


def _parse_ap_detail(text):
    """Parse `show ap <mac>` detail block -> {serial, model, ...}. The
    ZoneDirector's AP serial only shows up here, not in `show ap all`."""
    out = {}
    for m in re.finditer(r'^\s*(Serial number|Serial Number)\s*=\s*(.+?)\s*$',
                         text, re.MULTILINE):
        out.setdefault("serial", m.group(2))
    for m in re.finditer(r'^\s*(Serial No\.?)\s*=\s*(.+?)\s*$',
                         text, re.MULTILINE):
        out.setdefault("serial", m.group(2))
    return out


def _parse_ap_all(text):
    """Parse `show ap all` ID blocks -> per-AP dicts (MAC is the identity)."""
    aps = []
    cur = None
    for line in text.splitlines():
        if re.match(r'^\s+\d+:\s*$', line):
            if cur and cur.get("mac"):
                aps.append(cur)
            cur = {}
            continue
        if cur is None:
            continue
        m = re.match(r'^\s*([^=]+?)\s*=\s*(.*)$', line)
        if not m:
            continue
        key, val = m.group(1).strip().lower(), m.group(2).strip()
        if key == "mac address":
            cur["mac"] = val
        elif key == "model":
            cur["model"] = val
        elif key == "device name":
            cur["name"] = val
        elif key == "group name":
            cur["group"] = val
        elif key == "ip address" and "ip" not in cur:
            cur["ip"] = val
        elif key == "approved":
            cur["approved"] = val.lower() == "yes"
        elif key in ("firmware version", "software version", "version") and val:
            cur["firmware"] = val
    if cur and cur.get("mac"):
        aps.append(cur)
    for ap in aps:
        ap.setdefault("name", ap["mac"])
        ap.setdefault("approved", False)
        ap.setdefault("group", "")
        ap.setdefault("model", "")
        ap.setdefault("ip", None)
    return aps


def probe_ruckus(ip, retries=2, retry_delay=3):
    _, port, _, _ = resolve_collector_profile(
        "ruckus", ip, (RUCKUS_USER, RUCKUS_PASS), RUCKUS_PORT)
    for attempt in range(1, retries + 1):
        if not is_port_open(ip, port, timeout=3, retries=1):
            if attempt < retries: time.sleep(retry_delay); continue
            record_probe_failure("Ruckus", ip, "unreachable",
                                 f"port {port} closed or timed out")
            return None
        sess = RuckusSession(ip, port=port)
        try:
            sess.login()
            info = _parse_sysinfo(sess.run("show sysinfo"))
            if not (info.get("serial") or info.get("model")):
                raise RuntimeError("sysinfo yielded no serial/model")
            return {
                "ip": ip,
                "host": f"{ip}:{RUCKUS_PORT}",
                "serial": info.get("serial"),
                "model": info.get("model"),
                "hostname": info.get("name") or f"ruckus-{ip.replace('.', '-')}",
                "reported_ip": info.get("ip"),
                "mac": info.get("mac"),
                "manufacturer": "Ruckus",
                "firmware": info.get("version"),
            }
        except Exception as exc:
            if attempt < retries: time.sleep(retry_delay); continue
            record_probe_failure("Ruckus", ip, "no data", classify_error(exc))
            return None
        finally:
            try: sess.logout()
            except Exception: pass
    return None


def _parse_wlan_all(text):
    """Parse `show wlan all` ID blocks -> WLANs (ssid/auth/encryption/vlan).
    Passphrases are deliberately never captured."""
    wlans = []
    cur = None
    for line in text.splitlines():
        if re.match(r'^\s+\d+:\s*$', line):
            if cur and (cur.get("name") or cur.get("ssid")):
                wlans.append(cur)
            cur = {}
            continue
        if cur is None:
            continue
        m = re.match(r'^\s*([^=]+?)\s*=\s*(.*)$', line)
        if not m:
            continue
        key, val = m.group(1).strip().lower(), m.group(2).strip()
        if key == "name":
            cur["name"] = val
        elif key == "ssid":
            cur["ssid"] = val
        elif key == "authentication":
            cur["auth"] = val
        elif key == "encryption":
            cur["encryption"] = val
        elif key == "vlan-id":
            try:
                cur["vlan_id"] = int(val)
            except ValueError:
                pass
    if cur and (cur.get("name") or cur.get("ssid")):
        wlans.append(cur)
    for w in wlans:
        w.setdefault("vlan_id", None)
        w.setdefault("auth", "")
        w.setdefault("encryption", "")
    return wlans


def _ruckus_role_and_cluster(ip, ha_map):
    """Classify a probed address: VIP (cluster), primary/secondary unit of a
    VIP pair, or standalone. Returns (role, vip_or_None)."""
    if ip in ha_map:
        return "vip", ip
    for vip, units in ha_map.items():
        if ip == units.get("primary"):
            return "primary", vip
        if ip == units.get("secondary"):
            return "secondary", vip
    return "standalone", None


def ruckus_collect(ip):
    """Full collection: sysinfo identity + AP list + WLAN list."""
    sess = RuckusSession(ip)
    sess.login()
    try:
        info = _parse_sysinfo(sess.run("show sysinfo"))
        aps = _parse_ap_all(sess.run("show ap all"))
        wlans = _parse_wlan_all(sess.run("show wlan all"))
        # Each AP's serial only appears in its own detail block — fetch one
        # `show ap <mac>` per AP. Slow controllers: failures stay soft (serial
        # just ends up None, MAC identity unchanged).
        for ap in aps:
            try:
                detail = _parse_ap_detail(sess.run(f"show ap {ap['mac']}"))
                ap["serial"] = detail.get("serial") or None
            except Exception as exc:
                log("WARN", f"  ruckus: AP {ap['mac']} detail failed: {exc}")
        log("INFO", f"  ruckus: {len(aps)} APs, {len(wlans)} WLANs")
        return {
            "summary": {
                "name": info.get("name"), "reported_ip": info.get("ip"),
                "mac": info.get("mac"), "model": info.get("model"),
                "serial": info.get("serial"), "version": info.get("version"),
            },
            "aps": aps,
            "wlans": wlans,
        }
    finally:
        sess.logout()
    for attempt in range(1, retries + 1):
        if not is_port_open(ip, RUCKUS_PORT, timeout=3, retries=1):
            if attempt < retries: time.sleep(retry_delay); continue
            record_probe_failure("Ruckus", ip, "unreachable",
                                 f"port {RUCKUS_PORT} closed or timed out")
            return None
        sess = RuckusSession(ip)
        try:
            sess.login()
            info = _parse_sysinfo(sess.run("show sysinfo"))
            if not (info.get("serial") or info.get("model")):
                raise RuntimeError("sysinfo yielded no serial/model")
            return {
                "ip": ip,
                "host": f"{ip}:{RUCKUS_PORT}",
                "serial": info.get("serial"),
                "model": info.get("model"),
                "hostname": info.get("name") or f"ruckus-{ip.replace('.', '-')}",
                "reported_ip": info.get("ip"),
                "mac": info.get("mac"),
                "manufacturer": "Ruckus",
                "firmware": info.get("version"),
            }
        except Exception as exc:
            if attempt < retries: time.sleep(retry_delay); continue
            record_probe_failure("Ruckus", ip, "no data", classify_error(exc))
            return None
        finally:
            try: sess.logout()
            except Exception: pass
    return None
