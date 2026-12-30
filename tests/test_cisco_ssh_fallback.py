"""Unit tests for Cisco legacy-SSH OpenSSH fallback and error classification."""
from netbox_sync.collectors import cisco
from netbox_sync.report import classify_error


class _FakeNetmikoIncompatible(Exception):
    pass


def test_classify_error_reports_ssh_algorithm_mismatch_instead_of_timeout():
    exc = type("NetmikoTimeoutException", (Exception,), {})(
        "A paramiko SSHException occurred during connection creation:\n"
        "Incompatible ssh peer (no acceptable kex algorithm)"
    )
    assert classify_error(exc) == "SSH algorithm mismatch (legacy peer)"


def test_cisco_session_falls_back_to_openssh_on_incompatible_peer(monkeypatch):
    def _boom(**kwargs):
        raise _FakeNetmikoIncompatible(
            "Incompatible ssh peer (no acceptable kex algorithm)"
        )

    called = []
    monkeypatch.setattr(cisco, "ConnectHandler", _boom)
    sess = cisco.CiscoSwitchSession("192.0.2.10", port=22, credentials=("u", "p"))
    monkeypatch.setattr(sess, "_login_openssh", lambda: called.append("openssh"))
    sess.login()
    assert called == ["openssh"]


def test_cisco_session_does_not_fallback_on_auth_error(monkeypatch):
    def _auth_err(**kwargs):
        raise RuntimeError("Authentication to device failed.")

    called = []
    monkeypatch.setattr(cisco, "ConnectHandler", _auth_err)
    sess = cisco.CiscoSwitchSession("192.0.2.10", port=22, credentials=("u", "p"))
    monkeypatch.setattr(sess, "_login_openssh", lambda: called.append("openssh"))
    try:
        sess.login()
    except RuntimeError as exc:
        assert "Authentication" in str(exc)
    else:
        raise AssertionError("Expected RuntimeError")
    assert called == []


def test_cisco_session_run_strips_echo_and_prompt_in_openssh_mode(monkeypatch):
    sess = cisco.CiscoSwitchSession("192.0.2.10", port=22, credentials=("u", "p"))
    sess.master_fd = 99
    sess._prompt_re = cisco._IOS_PROMPT_RE
    sent = []
    monkeypatch.setattr(sess, "_recv_pty", lambda timeout=0.05: "")
    monkeypatch.setattr(sess, "_send_pty", lambda text: sent.append(text))
    monkeypatch.setattr(
        sess,
        "_read_until_prompt",
        lambda timeout=None: "show version\r\nCisco IOS Software\r\nKaraj-SW#",
    )
    out = sess.run("show version")
    assert sent == ["show version\n"]
    assert out == "Cisco IOS Software"
