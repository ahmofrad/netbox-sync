"""Unit tests for scanner parallel TCP pre-sweep and Cisco SSH banner filtering."""
from netbox_sync import scanner
from netbox_sync.collectors import cisco


def test_prescan_skips_small_ranges(monkeypatch):
    calls = []
    monkeypatch.setattr(scanner, "is_port_open", lambda ip, port, **kw: calls.append(ip) or True)
    ips = [f"192.0.2.{i}" for i in range(1, 10)]
    assert scanner._prescan_open_ips(ips, "cisco", 22, "cisco_switches") == ips
    assert calls == []


def test_prescan_filters_dead_ips_and_preserves_order(monkeypatch):
    ips = [f"192.0.2.{i}" for i in range(1, 50)]
    alive = {"192.0.2.5", "192.0.2.20", "192.0.2.45"}
    monkeypatch.setattr(scanner, "resolve_collector_profile", lambda fam, ip, creds, port: (creds, 22, {}, {}))
    monkeypatch.setattr(scanner, "is_port_open", lambda ip, port, **kw: ip in alive)
    result = scanner._prescan_open_ips(ips, "cisco", 22, "cisco_switches")
    assert result == ["192.0.2.5", "192.0.2.20", "192.0.2.45"]


def test_scan_all_preserves_attempted_for_offline_sweep(monkeypatch):
    ips = [f"10.0.0.{i}" for i in range(1, 45)]
    monkeypatch.setattr(scanner, "BMC_RANGES", [])
    monkeypatch.setattr(scanner, "STORAGE_RANGES", [])
    monkeypatch.setattr(scanner, "SAN_RANGES", [])
    monkeypatch.setattr(scanner, "CISCO_RANGES", ["10.0.0.0/26"])
    monkeypatch.setattr(scanner, "FORTIGATE_RANGES", [])
    monkeypatch.setattr(scanner, "FORTIWEB_RANGES", [])
    monkeypatch.setattr(scanner, "FMC_RANGES", [])
    monkeypatch.setattr(scanner, "RUCKUS_RANGES", [])
    monkeypatch.setattr(scanner, "UNIFI_RANGES", [])
    monkeypatch.setattr(scanner, "DAHUA_RANGES", [])
    monkeypatch.setattr(scanner, "UNV_RANGES", [])
    monkeypatch.setattr(scanner, "HIKVISION_RANGES", [])
    monkeypatch.setattr(scanner, "MIKROTIK_RANGES", [])
    monkeypatch.setattr(scanner, "expand_ranges", lambda ranges: ips if ranges else [])
    monkeypatch.setattr(scanner, "resolve_collector_profile", lambda fam, ip, creds, port: (creds, 22, {}, {}))
    monkeypatch.setattr(scanner, "is_port_open", lambda ip, port, **kw: ip == "10.0.0.10")
    probed = []
    monkeypatch.setattr(scanner, "probe_cisco_switch", lambda ip: probed.append(ip) or None)

    found = scanner.scan_all()

    assert probed == ["10.0.0.10"]
    assert found.attempted["cisco_switches"] == set(ips)


def test_probe_cisco_skips_openssh_banner_without_login(monkeypatch):
    monkeypatch.setattr(cisco, "resolve_collector_profile", lambda fam, ip, creds, port: (creds, 22, {}, {}))
    monkeypatch.setattr(cisco, "is_port_open", lambda ip, port, **kw: True)
    monkeypatch.setattr(cisco, "_peek_ssh_banner", lambda ip, port, timeout=2.0: "SSH-2.0-OpenSSH_10.0")
    login_called = []
    monkeypatch.setattr(cisco, "CiscoSwitchSession", lambda ip: login_called.append(ip))

    assert cisco.probe_cisco_switch("172.31.20.10") is None
    assert login_called == []
