"""Unit tests for the Oxidized Config Backups dashboard, API, and Home widget."""
import json
from unittest.mock import MagicMock, patch

import pytest
from django.contrib.auth import get_user_model
from django.test import Client, RequestFactory
from django.urls import reverse

from netbox_sync_plugin import backups_service
from netbox_sync_plugin.widgets import OxidizedBackupsWidget
from tests.plugin.configuration_test_support import (
    db_fixture as db,
    django_user_model_fixture as django_user_model,
    session_table,
    settings_fixture as native_urlconf,
)
from tests.plugin.test_configuration import configuration_tables


pytestmark = pytest.mark.usefixtures("configuration_tables", "native_urlconf", "session_table")


SAMPLE_NODES = [
    {
        "name": "HQ-SW-01",
        "group": "HQ",
        "model": "IOS",
        "status": "success",
        "time": "2026-12-29 10:00:00 UTC",
        "ip": "10.0.0.1",
    },
    {
        "name": "HQ-FW-01",
        "group": "HQ",
        "model": "FortiOS",
        "status": "no_connection",
        "time": "2026-12-29 09:50:00 UTC",
        "ip": "10.0.0.2",
    },
    {
        "name": "Branch-SAN-01",
        "group": "Branch",
        "model": "FabricOS",
        "status": "never",
        "time": "never",
        "ip": "10.0.1.1",
    },
    {
        "name": "Branch-SW-01",
        "group": "Branch",
        "model": "IOS",
        "status": "success",
        "time": "2026-12-29 10:05:00 UTC",
        "ip": "10.0.1.2",
    },
]

SAMPLE_GIT = {
    "available": True,
    "commits": 951,
    "tracked_files": 136,
    "repo_size": "101M",
    "recent_commits": [
        {
            "hash": "abc1234",
            "relative_time": "2 hours ago",
            "message": "update HQ/HQ-SW-01",
            "label": "HQ/HQ-SW-01",
        }
    ],
}


def _make_user(username, *, is_superuser=False):
    User = get_user_model()
    user, _ = User.objects.get_or_create(
        username=username,
        defaults={"is_superuser": is_superuser, "is_staff": is_superuser},
    )
    user.is_superuser = is_superuser
    user.is_staff = is_superuser
    user.save()
    return user


def _mock_urlopen_json(payload, status=200):
    resp = MagicMock()
    resp.status = status
    resp.read.return_value = json.dumps(payload).encode("utf-8")
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = False
    return resp


def test_build_backups_snapshot_aggregates_and_sorts():
    with patch.object(backups_service, "fetch_oxidized_nodes", return_value=[dict(n) for n in SAMPLE_NODES]), \
         patch.object(backups_service, "read_git_stats", return_value=SAMPLE_GIT):
        snap = backups_service.build_backups_snapshot(include_device_ids=False)

    assert snap["service_online"] is True
    assert snap["total"] == 4
    assert snap["success"] == 2
    assert snap["no_connection"] == 1
    assert snap["never"] == 1
    assert snap["attention"] == 2
    assert snap["coverage_pct"] == 50.0
    assert snap["git"]["commits"] == 951

    # Attention rows come first: no_connection -> never -> success
    assert [n["name"] for n in snap["nodes"]] == ["HQ-FW-01", "Branch-SAN-01", "Branch-SW-01", "HQ-SW-01"]

    platforms = {p["key"]: p for p in snap["platforms"]}
    assert platforms["IOS"]["label"] == "Cisco IOS / IOS-XE"
    assert platforms["IOS"]["pct"] == 100.0
    assert platforms["FortiOS"]["failing"] == 1
    assert platforms["FabricOS"]["never"] == 1

    sites = {s["name"]: s for s in snap["sites"]}
    assert sites["HQ"]["state"] == "error"
    assert sites["Branch"]["state"] == "warn"


def test_build_backups_snapshot_handles_unreachable_api():
    with patch.object(backups_service, "fetch_oxidized_nodes", side_effect=OSError("connection refused")), \
         patch.object(backups_service, "read_git_stats", return_value={"available": False, "commits": 0, "tracked_files": 0, "repo_size": "-", "recent_commits": []}):
        snap = backups_service.build_backups_snapshot(include_device_ids=False)

    assert snap["service_online"] is False
    assert "OSError" in snap["error"]
    assert snap["total"] == 0
    assert snap["coverage_pct"] == 0.0
    assert snap["nodes"] == []


def test_retry_oxidized_node_validates_name_and_queues():
    with patch.object(backups_service, "fetch_oxidized_nodes", return_value=[dict(n) for n in SAMPLE_NODES]), \
         patch.object(backups_service, "urlopen") as mock_open:
        ok, msg = backups_service.retry_oxidized_node("../../reload")
        assert ok is False
        assert "Unknown" in msg
        mock_open.assert_not_called()

        ok_empty, msg_empty = backups_service.retry_oxidized_node("   ")
        assert ok_empty is False
        assert "Missing" in msg_empty
        mock_open.assert_not_called()

        mock_open.return_value = _mock_urlopen_json({}, status=200)
        ok_valid, msg_valid = backups_service.retry_oxidized_node("HQ-FW-01", base_url="http://127.0.0.1:8888/oxidized")
        assert ok_valid is True
        assert "HQ-FW-01" in msg_valid
        mock_open.assert_called_once_with("http://127.0.0.1:8888/oxidized/node/next/HQ-FW-01", timeout=5.0)


def _fake_snapshot():
    with patch.object(backups_service, "fetch_oxidized_nodes", return_value=[dict(n) for n in SAMPLE_NODES]), \
         patch.object(backups_service, "read_git_stats", return_value=SAMPLE_GIT):
        return backups_service.build_backups_snapshot(include_device_ids=False)


def test_backups_dashboard_and_status_auth_and_roles():
    dash_url = reverse("plugins:netbox_sync_plugin:backups")
    status_url = reverse("plugins:netbox_sync_plugin:backups_status")
    snap = _fake_snapshot()

    anon = Client()
    assert anon.get(dash_url).status_code == 302
    assert anon.get(status_url).status_code == 302

    reader = Client()
    reader.force_login(_make_user("bk_reader", is_superuser=False))
    with patch("netbox_sync_plugin.backups_views.build_backups_snapshot", return_value=snap), \
         patch("netbox_sync_plugin.vuln_access.can_view_findings", return_value=False):
        resp = reader.get(dash_url)
        assert resp.status_code == 200
        html = resp.content.decode("utf-8")
        assert 'data-is-superuser="0"' in html
        assert "Reload Inventory" not in html
        assert "Coverage by Platform" in html
        assert "Recent Config Changes" in html
        assert "Site Health Matrix" in html

        s_resp = reader.get(status_url)
        assert s_resp.status_code == 200
        data = s_resp.json()
        assert data["service_online"] is True
        assert data["total"] == 4

    admin = Client()
    admin.force_login(_make_user("bk_admin", is_superuser=True))
    with patch("netbox_sync_plugin.backups_views.build_backups_snapshot", return_value=snap), \
         patch("netbox_sync_plugin.vuln_access.can_view_findings", return_value=True):
        resp = admin.get(dash_url)
        assert resp.status_code == 200
        html = resp.content.decode("utf-8")
        assert 'data-is-superuser="1"' in html
        assert "Reload Inventory" in html


def test_backups_mutations_require_superuser_post():
    retry_url = reverse("plugins:netbox_sync_plugin:backups_retry")
    reload_url = reverse("plugins:netbox_sync_plugin:backups_reload")

    anon = Client()
    assert anon.post(retry_url, {"node_name": "HQ-FW-01"}).status_code == 302
    assert anon.post(reload_url).status_code == 302

    reader = Client()
    reader.force_login(_make_user("bk_reader2", is_superuser=False))
    assert reader.post(retry_url, {"node_name": "HQ-FW-01"}).status_code == 403
    assert reader.post(reload_url).status_code == 403

    admin = Client()
    admin.force_login(_make_user("bk_admin2", is_superuser=True))
    assert admin.get(retry_url).status_code == 405
    assert admin.get(reload_url).status_code == 405

    with patch("netbox_sync_plugin.backups_views.retry_oxidized_node", return_value=(True, "Queued backup retry for HQ-FW-01.")) as mock_retry, \
         patch("netbox_sync_plugin.backups_views.reload_oxidized_inventory", return_value=(True, "Reloaded Oxidized inventory.")) as mock_reload:
        r1 = admin.post(retry_url, {"node_name": "HQ-FW-01"})
        assert r1.status_code == 302
        mock_retry.assert_called_once_with("HQ-FW-01")

        r2 = admin.post(reload_url)
        assert r2.status_code == 302
        mock_reload.assert_called_once_with()


def test_oxidized_backups_widget_renders_online_and_offline():
    rf = RequestFactory()
    request = rf.get("/")
    widget = OxidizedBackupsWidget()

    snap = _fake_snapshot()
    with patch("netbox_sync_plugin.widgets.build_backups_snapshot", return_value=snap):
        html = widget.render(request)
    assert "50.0%" in html
    assert "2 need attention" in html
    assert "HQ-FW-01" in html
    assert "Branch-SAN-01" in html
    assert "951" in html
    assert reverse("plugins:netbox_sync_plugin:backups") in html

    offline = dict(snap, service_online=False, error="Oxidized API unreachable (OSError).")
    with patch("netbox_sync_plugin.widgets.build_backups_snapshot", return_value=offline):
        off_html = widget.render(request)
    assert "Oxidized API unreachable (OSError)." in off_html
