"""Unit tests for RuckusSession Paramiko -> OpenSSH legacy host-key fallback."""
from unittest.mock import MagicMock, patch

import paramiko

from netbox_sync.collectors import ruckus


def test_ruckus_session_falls_back_on_incompatible_peer():
    sess = ruckus.RuckusSession("172.31.2.200", credentials=("netbox", "s3cr3t"), port=22)
    fake_client = MagicMock()
    fake_client.connect.side_effect = paramiko.ssh_exception.IncompatiblePeer("no acceptable host key")
    with patch.object(ruckus.paramiko, "SSHClient", return_value=fake_client), \
         patch.object(sess, "_login_openssh") as mock_fallback:
        sess.login()
    mock_fallback.assert_called_once_with()
    fake_client.close.assert_called_once_with()
    assert sess.client is None


def test_ruckus_session_uses_paramiko_when_compatible():
    sess = ruckus.RuckusSession("172.31.2.200", credentials=("netbox", "s3cr3t"), port=22)
    fake_client = MagicMock()
    fake_chan = MagicMock()
    fake_client.invoke_shell.return_value = fake_chan
    with patch.object(ruckus.paramiko, "SSHClient", return_value=fake_client), \
         patch.object(sess, "_complete_cli_login") as mock_cli, \
         patch.object(sess, "_login_openssh") as mock_fallback:
        sess.login()
    mock_cli.assert_called_once_with()
    mock_fallback.assert_not_called()
    assert sess.chan is fake_chan


def test_ruckus_session_run_and_logout_with_openssh_fd():
    sess = ruckus.RuckusSession("172.31.2.200", credentials=("netbox", "s3cr3t"), port=22)
    sess.master_fd = 99
    sess.proc = MagicMock()
    with patch.object(ruckus.os, "write") as mock_write, \
         patch.object(ruckus.os, "close") as mock_close, \
         patch.object(sess, "_read_idle", return_value="show sysinfo\r\n  Model= ZD1200\r\nruckus# "):
        out = sess.run("show sysinfo")
        assert out == "  Model= ZD1200"
        mock_write.assert_called_once_with(99, b"show sysinfo\n")
        sess.logout()
        mock_write.assert_any_call(99, b"quit\n")
        mock_close.assert_called_once_with(99)
    assert sess.master_fd is None
    assert sess.proc is None
