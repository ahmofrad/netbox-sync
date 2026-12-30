"""Unit tests for Windows WinRM collector, verified VM fingerprinting, and MSRC FixedBuild/KB matching."""
import json
from types import SimpleNamespace
from unittest.mock import patch

from netbox_sync.collectors import windows
from netbox_sync.vuln.feeds import fetch_microsoft_msrc
from netbox_sync.vuln.fingerprint import DeviceFingerprint, fingerprint_vm
from netbox_sync.vuln.matcher import correlate_advisory


def test_normalize_windows_payload_valid_and_invalid():
    raw = json.dumps({
        "caption": "Microsoft Windows Server 2022 Standard",
        "current_build": "20348",
        "ubr": 2849,
        "domain": "Snapp.Net",
        "hotfixes": ["kb5046616", "KB5046616", "INVALID", "KB5045935"],
    })
    out = windows.normalize_windows_payload(raw)
    assert out["win_os_build"] == "20348.2849"
    assert out["win_os_caption"] == "Microsoft Windows Server 2022 Standard"
    assert out["win_domain"] == "snapp.net"
    assert out["win_hotfixes"] == "KB5046616,KB5045935"

    # Stale registry ProductName on Server 2022 is corrected via CurrentBuild
    stale = windows.normalize_windows_payload({
        "product_name": "Windows Server 2019 Datacenter",
        "installation_type": "Server",
        "edition_id": "ServerDatacenter",
        "display_version": "21H2",
        "current_build": "20348",
        "ubr": 2849,
        "domain": "Snapp.Net",
        "hotfixes": {},
    })
    assert stale["win_os_caption"] == "Microsoft Windows Server 2022 Datacenter (21H2)"
    assert stale["win_hotfixes"] == ""
    assert windows.normalize_windows_payload({"current_build": "bad", "ubr": 1}) is None


def test_collect_windows_vm_inventory_domain_routing_and_workgroup_skip():
    vms = [
        SimpleNamespace(
            id=1, name="DC0", status="active",
            platform=SimpleNamespace(name="Microsoft Windows Server 2022 (64-bit)"),
            primary_ip4=SimpleNamespace(address="172.31.5.2/24"),
            custom_field_data={},
        ),
        SimpleNamespace(
            id=2, name="Workgroup-VM", status="active",
            platform=SimpleNamespace(name="Microsoft Windows Server 2022 (64-bit)"),
            primary_ip4=SimpleNamespace(address="172.31.5.16/24"),
            custom_field_data={},
        ),
        SimpleNamespace(
            id=3, name="DC12", status="active",
            platform=SimpleNamespace(name="Microsoft Windows Server 2025 (64-bit)"),
            primary_ip4=SimpleNamespace(address="172.31.5.149/24"),
            custom_field_data={},
        ),
        SimpleNamespace(
            id=4, name="Outside-VLAN", status="active",
            platform=SimpleNamespace(name="Microsoft Windows Server 2022 (64-bit)"),
            primary_ip4=SimpleNamespace(address="172.31.6.10/24"),
            custom_field_data={},
        ),
    ]
    saved = {}
    used_users = {}

    def fake_detect(ip, port=5985):
        return {"172.31.5.2": "Snapp.Net", "172.31.5.16": "PRTG-TST", "172.31.5.149": "snapp.local"}[ip]

    def fake_runner(ip, uname, pw, port=5985):
        used_users[ip] = uname
        if ip == "172.31.5.149":
            raise RuntimeError("the specified credentials were rejected by the server")
        return json.dumps({
            "caption": "Microsoft Windows Server 2022 Standard",
            "current_build": "20348",
            "ubr": 2849,
            "domain": "snapp.net",
            "hotfixes": ["KB5046616"],
        })

    stats = windows.collect_windows_vm_inventory(
        vms,
        {"snapp.net": ("netbox@snapp.net", "pw1"), "snapp.local": ("netbox@snapp.local", "pw2")},
        cidrs=("172.31.5.0/24",),
        port_checker=lambda ip, port: True,
        domain_detector=fake_detect,
        winrm_runner=fake_runner,
        save_fn=lambda vm, payload: saved.update({vm.name: payload}),
    )
    assert stats["candidates"] == 3
    assert stats["verified"] == 1
    assert stats["skipped_non_domain"] == 1
    assert stats["auth_failed"] == 1
    assert used_users["172.31.5.2"] == "netbox@snapp.net"
    assert used_users["172.31.5.149"] == "netbox@snapp.local"
    assert "DC0" in saved and saved["DC0"]["win_os_build"] == "20348.2849"
    assert "Workgroup-VM" not in saved
    assert "Outside-VLAN" not in saved


def test_fingerprint_vm_requires_verified_win_os_build():
    unverified = SimpleNamespace(
        id=10, name="Guess-VM",
        platform=SimpleNamespace(name="Microsoft Windows Server 2022 (64-bit)"),
        primary_ip4=SimpleNamespace(address="172.31.5.2/24"),
        site=SimpleNamespace(name="HQ"),
        custom_field_data={},
    )
    assert fingerprint_vm(unverified) == []

    verified = SimpleNamespace(
        id=11, name="DC0",
        platform=SimpleNamespace(name="Microsoft Windows Server 2022 (64-bit)"),
        primary_ip4=SimpleNamespace(address="172.31.5.2/24"),
        site=SimpleNamespace(name="HQ"),
        custom_field_data={
            "win_os_build": "20348.2849",
            "win_os_caption": "Microsoft Windows Server 2022 Standard",
            "win_hotfixes": "KB5046616,KB5045935",
        },
    )
    fps = fingerprint_vm(verified)
    assert len(fps) == 1
    assert fps[0].vendor == "microsoft"
    assert fps[0].product == "windows_server_2022"
    assert fps[0].version == "20348.2849"
    assert fps[0].installed_kbs == ("KB5046616", "KB5045935")


def test_correlate_advisory_windows_fixed_build_and_kb():
    ranges = [
        {"vendor": "microsoft", "product": "windows_server_2022", "fixed_build": "20348.6019", "kb": "KB5143584"},
    ]
    unpatched = DeviceFingerprint(
        "virtual_machine", 1, "VM-Old", "172.31.5.2", "HQ",
        "windows", "microsoft", "windows_server_2022", "20348.2849",
        "cpe:2.3:o:microsoft:windows_server_2022", "Server 2022",
        installed_kbs=("KB5046616",),
    )
    patched_build = DeviceFingerprint(
        "virtual_machine", 2, "VM-New", "172.31.5.3", "HQ",
        "windows", "microsoft", "windows_server_2022", "20348.6019",
        "cpe:2.3:o:microsoft:windows_server_2022", "Server 2022",
    )
    patched_kb = DeviceFingerprint(
        "virtual_machine", 3, "VM-KB", "172.31.5.4", "HQ",
        "windows", "microsoft", "windows_server_2022", "20348.2849",
        "cpe:2.3:o:microsoft:windows_server_2022", "Server 2022",
        installed_kbs=("KB5143584",),
    )
    wrong_branch = DeviceFingerprint(
        "virtual_machine", 4, "VM-2025", "172.31.5.5", "HQ",
        "windows", "microsoft", "windows_server_2025", "26100.1000",
        "cpe:2.3:o:microsoft:windows_server_2025", "Server 2025",
    )
    assert correlate_advisory(ranges, unpatched) == (True, "version_range")
    assert correlate_advisory(ranges, patched_build) == (False, "")
    assert correlate_advisory(ranges, patched_kb) == (False, "")
    assert correlate_advisory(ranges, wrong_branch) == (False, "")


def test_fetch_microsoft_msrc_parses_fixed_build_skips_hotpatch():
    class FakeResp:
        def __init__(self, data):
            self._data = data
            self.status_code = 200
        def raise_for_status(self):
            pass
        def json(self):
            return self._data

    class FakeSess:
        def get(self, url, headers=None, timeout=45):
            if "updates" in url:
                return FakeResp({"value": [
                    {"ID": "Dec-2026", "CvrfUrl": "https://msrc/oob", "InitialReleaseDate": "2026-12-20T00:00:00Z"},
                    {"ID": "2026-Nov", "CvrfUrl": "https://msrc/2026-Nov", "InitialReleaseDate": "2026-11-10T08:00:00Z"},
                    {"ID": "2026-Dec", "CvrfUrl": "https://msrc/2026-Dec", "InitialReleaseDate": "2026-12-08T08:00:00Z"},
                ]})
            if "2026-Dec" in url:
                return FakeResp({
                    "ProductTree": {"FullProductName": [
                        {"ProductID": "11923", "Value": "Windows Server 2022"},
                        {"ProductID": "12436", "Value": "Windows Server 2025"},
                    ]},
                    "Vulnerability": [
                        {
                            "CVE": "CVE-2026-105519",
                            "Title": {"Value": "IIS RCE"},
                            "CVSSScoreSets": [{"BaseScore": 8.1, "ProductID": ["11923", "12436"]}],
                            "Threats": [{"Type": 3, "Description": {"Value": "Critical"}, "ProductID": ["11923"]}],
                            "Remediations": [
                                {"Type": 2, "SubType": "Security Update", "Description": {"Value": "5143584"}, "FixedBuild": "10.0.20348.6019", "ProductID": ["11923"]},
                                {"Type": 2, "SubType": "Security Hotpatch Update", "Description": {"Value": "5143588"}, "FixedBuild": "10.0.26100.33922", "ProductID": ["12436"]},
                                {"Type": 2, "SubType": "Security Update", "Description": {"Value": "5143580"}, "FixedBuild": "10.0.26100.34034", "ProductID": ["12436"]},
                            ],
                        },
                        {
                            "CVE": "CVE-2026-NOFIX",
                            "Title": {"Value": "Non-Windows CVE"},
                            "Remediations": [],
                        },
                    ],
                })
            return FakeResp({"ProductTree": {"FullProductName": []}, "Vulnerability": []})

    with patch("netbox_sync.vuln.feeds._session", return_value=FakeSess()):
        recs, _ = fetch_microsoft_msrc("", months=2)
    assert len(recs) == 1
    r = recs[0]
    assert r.cve_id == "CVE-2026-105519"
    assert r.cvss_score == 8.1
    assert r.severity == "critical"
    assert r.affected_ranges == [
        {"vendor": "microsoft", "product": "windows_server_2022", "fixed_build": "20348.6019", "kb": "KB5143584"},
        {"vendor": "microsoft", "product": "windows_server_2025", "fixed_build": "26100.34034", "kb": "KB5143580"},
    ]
