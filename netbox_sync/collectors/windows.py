"""Read-only Windows VM OS build and KB collector over WinRM (NTLM)."""
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress
import json
import os
import re
import socket
import struct

import requests

DEFAULT_WINRM_CIDRS = ("172.31.5.0/24",)
_WINRM_BUILD_RE = re.compile(r"^\d{5}\.\d+$")
_KB_RE = re.compile(r"^KB\d{6,8}$", re.IGNORECASE)

_PS_INVENTORY_SCRIPT = r"""
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$kbs = @(Get-HotFix -ErrorAction SilentlyContinue | Sort-Object -Property InstalledOn -Descending | Select-Object -First 30 -ExpandProperty HotFixID)
[ordered]@{
  caption = [string]$os.Caption
  product_name = [string]$cv.ProductName
  display_version = [string]$cv.DisplayVersion
  current_build = [string]$cv.CurrentBuild
  ubr = [int]$cv.UBR
  os_version = [string]$os.Version
  arch = [string]$os.OSArchitecture
  domain = [string]$cs.Domain
  part_of_domain = [bool]$cs.PartOfDomain
  hostname = [string]$cs.Name
  hotfixes = $kbs
} | ConvertTo-Json -Compress
"""


def configured_winrm_cidrs(raw=None):
    """Parse comma-separated CIDRs from argument or WINRM_SCAN_CIDRS env var."""
    text = raw if raw is not None else os.environ.get("WINRM_SCAN_CIDRS", "")
    parts = [p.strip() for p in str(text).split(",") if p.strip()]
    if not parts:
        return list(DEFAULT_WINRM_CIDRS)
    networks = []
    for part in parts:
        networks.append(str(ipaddress.ip_network(part, strict=False)))
    return networks


def _is_port_open(ip, port=5985, timeout=0.8):
    sock = socket.socket()
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def _parse_ntlm_type2_domain(tok):
    """Extract DNS_DOM / NB_DOM from an NTLM Type 2 challenge message."""
    if len(tok) < 48 or not tok.startswith(b"NTLMSSP\x00"):
        return ""
    ilen, _, ioff = struct.unpack_from("<HHI", tok, 40)
    pos, end = ioff, min(ioff + ilen, len(tok))
    dns_dom = ""
    nb_dom = ""
    while pos + 4 <= end:
        av_id, av_len = struct.unpack_from("<HH", tok, pos)
        pos += 4
        if av_id == 0 or pos + av_len > end:
            break
        val = tok[pos:pos + av_len].decode("utf-16le", errors="replace").strip()
        pos += av_len
        if av_id == 4:
            dns_dom = val
        elif av_id == 2:
            nb_dom = val
    return dns_dom or nb_dom


def detect_winrm_domain(ip, *, port=5985, timeout=4.0):
    """Return the AD DNS domain (e.g. 'Snapp.Net', 'snapp.local') or workgroup name."""
    try:
        import spnego
    except ImportError:
        return ""
    try:
        ctx = spnego.client(hostname=ip, service="HTTP", protocol="ntlm", username="probe", password="x")
        tok1 = ctx.step()
        if not tok1:
            return ""
        b64 = base64.b64encode(tok1).decode("ascii")
        resp = requests.post(
            f"http://{ip}:{port}/wsman",
            headers={"Authorization": f"Negotiate {b64}"},
            timeout=timeout,
        )
        hdr = resp.headers.get("WWW-Authenticate") or ""
        if hdr.startswith("Negotiate ") and len(hdr) > 20:
            tok2 = base64.b64decode(hdr.split(" ", 1)[1].split(",", 1)[0])
            return _parse_ntlm_type2_domain(tok2)
    except Exception:
        return ""
    return ""


def normalize_windows_payload(raw_json):
    """Validate and normalize PowerShell JSON payload into NetBox VM custom field values."""
    data = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
    if not isinstance(data, dict):
        return None
    build = str(data.get("current_build") or "").strip()
    ubr = data.get("ubr")
    if not build.isdigit() or ubr is None or not str(ubr).strip().isdigit():
        return None
    os_build = f"{build}.{int(ubr)}"
    if not _WINRM_BUILD_RE.match(os_build):
        return None
    raw_kbs = data.get("hotfixes") or []
    if isinstance(raw_kbs, str):
        raw_kbs = [raw_kbs]
    kbs = []
    seen = set()
    for kb in raw_kbs:
        norm = str(kb or "").strip().upper()
        if _KB_RE.match(norm) and norm not in seen:
            seen.add(norm)
            kbs.append(norm)
    caption = str(data.get("caption") or data.get("product_name") or "").strip()[:120]
    domain = str(data.get("domain") or "").strip().lower()[:100]
    return {
        "win_os_caption": caption,
        "win_os_build": os_build,
        "win_domain": domain,
        "win_hotfixes": ",".join(kbs[:30])[:1000],
        "win_last_verified": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _default_winrm_runner(ip, username, password, *, port=5985, timeout=20):
    import winrm
    sess = winrm.Session(
        f"http://{ip}:{port}/wsman",
        auth=(username, password),
        transport="ntlm",
        message_encryption="auto",
        read_timeout_sec=timeout,
        operation_timeout_sec=max(timeout - 5, 5),
    )
    res = sess.run_ps(_PS_INVENTORY_SCRIPT)
    if res.status_code != 0:
        err = res.std_err.decode("utf-8", errors="replace").strip()[:200]
        raise RuntimeError(f"PowerShell exit {res.status_code}: {err}")
    return res.std_out.decode("utf-8", errors="replace").strip()


def _select_credential_candidates(detected_domain, domain_creds):
    """Order matching (username, password) credentials based on detected AD domain."""
    dom_l = str(detected_domain or "").strip().lower()
    if dom_l in domain_creds:
        return [domain_creds[dom_l]]
    ordered = []
    for dom_key, pair in domain_creds.items():
        if dom_l and dom_l.endswith(dom_key):
            ordered.append(pair)
    if ordered:
        return ordered
    return list(domain_creds.values())


def is_windows_vm_candidate(vm):
    plat = str(getattr(getattr(vm, "platform", None), "name", "") or "").lower()
    return "win" in plat or "microsoft" in plat


def collect_windows_vm_inventory(
    vms,
    domain_creds,
    *,
    cidrs=None,
    port=5985,
    max_workers=10,
    domain_detector=detect_winrm_domain,
    winrm_runner=_default_winrm_runner,
    port_checker=_is_port_open,
    save_fn=None,
):
    """Probe active Windows VMs inside configured CIDRs via WinRM and record verified OS build + KBs.

    domain_creds: dict mapping lowercase domain name (e.g. 'snapp.net') -> (username, password).
    Returns summary dict; never fabricates OS versions when auth/connectivity fails.
    """
    networks = [ipaddress.ip_network(c, strict=False) for c in (cidrs or configured_winrm_cidrs())]
    known_domains = {k.strip().lower() for k in (domain_creds or {})}
    creds_norm = {k.strip().lower(): v for k, v in (domain_creds or {}).items() if v and v[0] and v[1]}

    targets = []
    for vm in vms or ():
        if getattr(vm, "status", "active") != "active":
            continue
        if not is_windows_vm_candidate(vm):
            continue
        pip = getattr(vm, "primary_ip4", None) or getattr(vm, "primary_ip", None)
        if pip is None:
            continue
        ip_str = str(getattr(pip, "address", None) or pip).split("/", 1)[0].strip()
        try:
            addr = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if any(addr in net for net in networks):
            targets.append((vm, ip_str))

    stats = {
        "cidrs": [str(n) for n in networks],
        "candidates": len(targets),
        "verified": 0,
        "unreachable": 0,
        "skipped_non_domain": 0,
        "auth_failed": 0,
        "errors": 0,
        "samples": [],
    }
    if not targets or not creds_norm:
        return stats

    def _probe_one(entry):
        vm, ip_str = entry
        name = str(getattr(vm, "name", "") or ip_str)
        if not port_checker(ip_str, port):
            return ("unreachable", vm, name, ip_str, None, f"TCP {port} closed")
        detected = domain_detector(ip_str, port=port) if domain_detector else ""
        det_l = str(detected or "").strip().lower()
        if det_l and known_domains and not any(det_l == d or det_l.endswith("." + d) for d in known_domains):
            return ("skipped_non_domain", vm, name, ip_str, None, f"workgroup/other domain: {detected}")
        candidates = _select_credential_candidates(det_l, creds_norm)
        last_err = ""
        for uname, pw in candidates:
            try:
                raw_out = winrm_runner(ip_str, uname, pw, port=port)
                parsed = normalize_windows_payload(raw_out)
                if not parsed:
                    return ("errors", vm, name, ip_str, None, "invalid build payload")
                return ("verified", vm, name, ip_str, parsed, "")
            except Exception as exc:
                msg = str(exc)
                last_err = f"{type(exc).__name__}: {msg[:120]}"
                if "credentials" in msg.lower() or "401" in msg or "unauthorized" in msg.lower():
                    continue
                return ("errors", vm, name, ip_str, None, last_err)
        return ("auth_failed", vm, name, ip_str, None, last_err or "HTTP 401")

    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(targets)))) as ex:
        results = list(ex.map(_probe_one, targets))

    for status, vm, name, ip_str, payload, reason in results:
        stats[status] += 1
        if status == "verified" and payload is not None:
            if save_fn is not None:
                save_fn(vm, payload)
            else:
                cf = dict(getattr(vm, "custom_field_data", None) or {})
                cf.update(payload)
                vm.custom_field_data = cf
                vm.save(update_fields=("custom_field_data",))
        elif len(stats["samples"]) < 10:
            stats["samples"].append(f"{name} ({ip_str}): {status} - {reason}")

    return stats
