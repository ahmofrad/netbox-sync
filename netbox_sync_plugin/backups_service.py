"""Read-only telemetry and guarded admin actions for the Oxidized Backups dashboard."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import quote
from urllib.request import Request, urlopen

OXIDIZED_BASE_URL = os.environ.get("OXIDIZED_BASE_URL", "http://127.0.0.1:8888/oxidized").rstrip("/")
OXIDIZED_REPO_PATH = os.environ.get("OXIDIZED_REPO_PATH", "/var/lib/oxidized/configs.git")
RUCKUS_BACKUPS_DIR = os.environ.get("RUCKUS_BACKUPS_DIR", "/var/lib/oxidized/ruckus-backups")
UNIFI_BACKUPS_DIR = os.environ.get("UNIFI_BACKUPS_DIR", "/var/lib/oxidized/unifi-backups")
NATIVE_BACKUP_EXTS = (".bak", ".unf")

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")

_MODEL_LABELS = {
    "IOS": "Cisco IOS / IOS-XE",
    "FortiOS": "FortiOS / FortiWeb",
    "FabricOS": "Brocade Fabric OS",
    "RuckusZD": "Ruckus ZoneDirector",
    "UniFiOS": "UniFi OS Console",
    "HpeMsa": "HPE MSA Storage",
    "CiscoFmc": "Cisco FMC / FTD",
    "HpeIlo": "HPE iLO (Redfish)",
    "HikvisionNvr": "Hikvision NVR",
    "UniviewNvr": "Uniview NVR",
    "DahuaNvr": "Dahua NVR",
}


def fetch_oxidized_nodes(base_url=OXIDIZED_BASE_URL, timeout=3.0):
    req = Request(f"{base_url.rstrip('/')}/nodes.json", headers={"Accept": "application/json"})
    with urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))
    if not isinstance(data, list):
        return []
    nodes = []
    for raw in data:
        if not isinstance(raw, dict):
            continue
        nodes.append({
            "name": str(raw.get("name") or "").strip(),
            "group": str(raw.get("group") or "Default").strip() or "Default",
            "model": str(raw.get("model") or "unknown").strip() or "unknown",
            "status": str(raw.get("status") or "never").strip() or "never",
            "time": str(raw.get("time") or "never").strip() or "never",
            "ip": str(raw.get("ip") or "").strip(),
        })
    return nodes


def _git_cmd(repo_path, *args, timeout=4.0):
    return subprocess.check_output(
        ["git", "-c", f"safe.directory={repo_path}", "-C", repo_path, *args],
        stderr=subprocess.DEVNULL,
        timeout=timeout,
    ).decode("utf-8", errors="replace").strip()


def read_git_stats(repo_path=OXIDIZED_REPO_PATH):
    if not os.path.isdir(repo_path):
        return {"available": False, "commits": 0, "tracked_files": 0, "repo_size": "-", "recent_commits": []}
    try:
        commits = int(_git_cmd(repo_path, "rev-list", "--count", "HEAD") or "0")
        tree_out = _git_cmd(repo_path, "ls-tree", "-r", "--name-only", "HEAD")
        tracked_files = len([ln for ln in tree_out.splitlines() if ln.strip()])
        log_out = _git_cmd(repo_path, "log", "--format=%h|%ar|%s", "-n", "12")
        recent = []
        for ln in log_out.splitlines():
            parts = ln.split("|", 2)
            if len(parts) == 3:
                h, rel, msg = parts
                label = msg[7:].strip() if msg.startswith("update ") else msg.strip()
                recent.append({"hash": h, "relative_time": rel, "message": msg, "label": label})
        size = "-"
        try:
            du_out = subprocess.check_output(
                ["du", "-sh", repo_path], stderr=subprocess.DEVNULL, timeout=3.0
            ).decode("utf-8", errors="replace").strip()
            if du_out:
                size = du_out.split()[0]
        except Exception:
            pass
        return {
            "available": True,
            "commits": commits,
            "tracked_files": tracked_files,
            "repo_size": size,
            "recent_commits": recent,
        }
    except Exception:
        return {"available": False, "commits": 0, "tracked_files": 0, "repo_size": "-", "recent_commits": []}


def _device_id_map():
    """Return {name_lower: pk} and {ip: pk} from NetBox without failing outside NetBox."""
    try:
        from dcim.models import Device
        by_name = {}
        by_ip = {}
        for pk, name, addr in Device.objects.values_list("pk", "name", "primary_ip4__address"):
            if name:
                by_name.setdefault(str(name).strip().lower(), pk)
            if addr:
                by_ip.setdefault(str(addr).split("/")[0].strip(), pk)
        return by_name, by_ip
    except Exception:
        return {}, {}


def build_backups_snapshot(*, base_url=OXIDIZED_BASE_URL, repo_path=OXIDIZED_REPO_PATH, include_device_ids=True):
    service_online = True
    error_message = ""
    try:
        nodes = fetch_oxidized_nodes(base_url=base_url)
    except Exception as exc:
        nodes = []
        service_online = False
        error_message = f"Oxidized API unreachable ({type(exc).__name__})."

    by_name, by_ip = _device_id_map() if (include_device_ids and nodes) else ({}, {})
    for n in nodes:
        n["device_id"] = by_ip.get(n["ip"]) or by_name.get(n["name"].lower())
        n["node_full"] = f"{n['group']}/{n['name']}"

    status_counts = Counter(n["status"] for n in nodes)
    total = len(nodes)
    success = status_counts.get("success", 0)
    no_conn = status_counts.get("no_connection", 0)
    never = status_counts.get("never", 0)
    other_fail = total - success - no_conn - never
    attention = total - success
    coverage_pct = round((success / total) * 100.0, 1) if total else 0.0

    # Platform breakdown
    plat_buckets = defaultdict(lambda: {"total": 0, "success": 0, "failing": 0, "never": 0})
    for n in nodes:
        b = plat_buckets[n["model"]]
        b["total"] += 1
        if n["status"] == "success":
            b["success"] += 1
        elif n["status"] == "never":
            b["never"] += 1
        else:
            b["failing"] += 1
    platforms = []
    for key in sorted(plat_buckets, key=lambda k: (-plat_buckets[k]["total"], k)):
        b = plat_buckets[key]
        pct = round((b["success"] / b["total"]) * 100.0, 1) if b["total"] else 0.0
        platforms.append({
            "key": key,
            "label": _MODEL_LABELS.get(key, key),
            "pct": pct,
            **b,
        })

    # Site health matrix
    site_buckets = defaultdict(lambda: {"total": 0, "success": 0, "failing": 0, "never": 0})
    for n in nodes:
        s = site_buckets[n["group"]]
        s["total"] += 1
        if n["status"] == "success":
            s["success"] += 1
        elif n["status"] == "never":
            s["never"] += 1
        else:
            s["failing"] += 1
    sites = [
        {
            "name": name,
            "state": "error" if b["failing"] else ("warn" if b["never"] else "ok"),
            **b,
        }
        for name, b in sorted(site_buckets.items(), key=lambda kv: kv[0].lower())
    ]

    # Put attention rows first, then alphabetical
    rank = {"no_connection": 0, "never": 1, "success": 3}
    nodes.sort(key=lambda n: (rank.get(n["status"], 0), n["group"].lower(), n["name"].lower()))

    git_stats = read_git_stats(repo_path=repo_path)

    return {
        "service_online": service_online,
        "error": error_message,
        "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "total": total,
        "success": success,
        "no_connection": no_conn + other_fail,
        "never": never,
        "attention": attention,
        "coverage_pct": coverage_pct,
        "platforms": platforms,
        "sites": sites,
        "nodes": nodes,
        "git": git_stats,
    }


def retry_oxidized_node(node_name, *, base_url=OXIDIZED_BASE_URL):
    """Trigger immediate backup for an existing Oxidized node name (no path injection)."""
    clean = str(node_name or "").strip()
    if not clean:
        return False, "Missing node name."
    nodes = fetch_oxidized_nodes(base_url=base_url)
    valid_names = {n["name"] for n in nodes}
    if clean not in valid_names:
        return False, f"Unknown Oxidized node: {clean}"
    url = f"{base_url.rstrip('/')}/node/next/{quote(clean, safe='')}"
    with urlopen(url, timeout=5.0) as resp:
        ok = 200 <= getattr(resp, "status", 200) < 400
    return ok, f"Queued backup retry for {clean}." if ok else f"Retry failed for {clean}."


def reload_oxidized_inventory(*, base_url=OXIDIZED_BASE_URL):
    url = f"{base_url.rstrip('/')}/reload"
    with urlopen(url, timeout=8.0) as resp:
        ok = 200 <= getattr(resp, "status", 200) < 400
    return ok, "Reloaded Oxidized inventory." if ok else "Failed to reload Oxidized inventory."


def _format_bytes(size_bytes):
    if size_bytes >= 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.2f} MB"
    if size_bytes >= 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes} B"


def _native_backup_dirs(base_dir=None):
    if base_dir is not None:
        return [Path(base_dir)]
    return [Path(RUCKUS_BACKUPS_DIR), Path(UNIFI_BACKUPS_DIR)]


def _is_native_backup_file(name):
    return any(name.endswith(ext) for ext in NATIVE_BACKUP_EXTS)


def list_native_backups(*, base_dir=None, controller_filter=None):
    """Return superuser-only metadata for native Ruckus (.bak) and UniFi (.unf) backups."""
    items = []
    for root in _native_backup_dirs(base_dir):
        if not root.is_dir():
            continue
        try:
            root_resolved = root.resolve()
            entries = sorted(root.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            continue
        for ctrl_dir in entries:
            if not ctrl_dir.is_dir() or ctrl_dir.is_symlink():
                continue
            ctrl_name = ctrl_dir.name
            if not _SAFE_SEGMENT_RE.match(ctrl_name) or ctrl_name in (".", ".."):
                continue
            if controller_filter and ctrl_name.lower() != controller_filter.lower():
                continue
            try:
                if ctrl_dir.resolve().parent != root_resolved:
                    continue
            except OSError:
                continue
            manifest = {}
            manifest_path = ctrl_dir / "manifest.json"
            if manifest_path.is_file() and not manifest_path.is_symlink():
                try:
                    raw_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    if isinstance(raw_manifest, dict):
                        manifest = raw_manifest
                except Exception:
                    manifest = {}
            file_meta = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
            snapshots = []
            try:
                candidates = [
                    p for p in ctrl_dir.iterdir()
                    if p.is_file() and not p.is_symlink() and _is_native_backup_file(p.name)
                ]
            except OSError:
                continue
            for bak in candidates:
                if not _SAFE_SEGMENT_RE.match(bak.name):
                    continue
                try:
                    st = bak.stat()
                except OSError:
                    continue
                meta = file_meta.get(bak.name) if isinstance(file_meta.get(bak.name), dict) else {}
                sha = str(meta.get("sha256") or "")
                mtime_str = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                snapshots.append({
                    "controller": ctrl_name,
                    "filename": bak.name,
                    "ext": Path(bak.name).suffix,
                    "size_bytes": st.st_size,
                    "size_label": _format_bytes(st.st_size),
                    "mtime": st.st_mtime,
                    "saved_at": mtime_str,
                    "sha256_short": sha[:12] if sha else "",
                })
            snapshots.sort(key=lambda s: (s["mtime"], s["filename"]), reverse=True)
            items.append({
                "controller": ctrl_name,
                "vendor": str(manifest.get("vendor") or ("UniFi" if root == Path(UNIFI_BACKUPS_DIR) else "Ruckus")),
                "latest": snapshots[0] if snapshots else None,
                "snapshots": snapshots[:10],
                "total_snapshots": len(snapshots),
                "last_checked": str(manifest.get("last_checked") or ""),
                "last_status": str(manifest.get("last_status") or ("ok" if snapshots else "pending")),
                "last_error": str(manifest.get("last_error") or ""),
            })
    items.sort(key=lambda x: x["controller"].lower())
    return items


def resolve_native_backup_path(controller, filename, *, base_dir=None):
    """Safely resolve a requested .bak/.unf path inside configured backup dirs, or return None."""
    ctrl = str(controller or "").strip()
    fname = str(filename or "").strip()
    if not _SAFE_SEGMENT_RE.match(ctrl) or ctrl in (".", ".."):
        return None
    if not _SAFE_SEGMENT_RE.match(fname) or not _is_native_backup_file(fname):
        return None
    for root in _native_backup_dirs(base_dir):
        if not root.is_dir():
            continue
        try:
            root_resolved = root.resolve()
            candidate = root_resolved / ctrl / fname
            if candidate.is_symlink() or candidate.parent.is_symlink():
                continue
            resolved = candidate.resolve()
            if resolved.parent != root_resolved / ctrl or resolved.parent.parent != root_resolved:
                continue
            if resolved.is_file():
                return resolved
        except OSError:
            continue
    return None


def read_git_config(group, name, *, repo_path=OXIDIZED_REPO_PATH):
    """Read a redacted config blob from HEAD in configs.git safely."""
    grp = str(group or "").strip()
    nm = str(name or "").strip()
    if not _SAFE_SEGMENT_RE.match(grp) or grp in (".", ".."):
        return None
    if not _SAFE_SEGMENT_RE.match(nm) or nm in (".", ".."):
        return None
    if not os.path.isdir(repo_path):
        return None
    try:
        return subprocess.check_output(
            ["git", "-c", f"safe.directory={repo_path}", "-C", repo_path, "show", f"HEAD:{grp}/{nm}"],
            stderr=subprocess.DEVNULL,
            timeout=6.0,
        )
    except Exception:
        return None
