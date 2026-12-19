import core.orchestrator as orchestrator_module
import core.preflight as preflight_module
from tests._helpers import make_orch, make_session


def configure_isolated_lab(monkeypatch):
    monkeypatch.setenv("SCOPE_ALLOWLIST", "127.0.0.1")
    monkeypatch.setenv("KMN_EXECUTION_BACKEND", "docker")
    monkeypatch.setenv("KMN_DOCKER_IMAGE", "kmn-lab:latest")
    monkeypatch.setenv("KMN_DOCKER_NETWORK", "authorized-lab")
    monkeypatch.setenv("KMN_DOCKER_NETWORK_POLICY_ATTESTED", "true")
    monkeypatch.setenv("KMN_DOCKER_TOOLS_ATTESTED", "true")
    monkeypatch.setattr(preflight_module.shutil, "which", lambda name: "/usr/bin/docker")


def test_full_auto_requires_attested_scoped_docker(monkeypatch):
    configure_isolated_lab(monkeypatch)
    orch = make_orch()
    session = make_session(ip="127.0.0.1", authorization_confirmed=True, full_auto=True)
    session.scope_allowlist = "127.0.0.1"
    assert orch._full_auto_block_reason(session) is None
    assert orch._full_auto_active(session)


def test_full_auto_rejects_local_or_unscoped_execution(monkeypatch):
    monkeypatch.setenv("KMN_EXECUTION_BACKEND", "local")
    orch = make_orch()
    session = make_session(ip="127.0.0.1", authorization_confirmed=True, full_auto=True)
    session.scope_allowlist = "127.0.0.1"
    assert "Docker" in orch._full_auto_block_reason(session)
    monkeypatch.setenv("KMN_EXECUTION_BACKEND", "docker")
    monkeypatch.setenv("KMN_DOCKER_IMAGE", "kmn-lab:latest")
    monkeypatch.setenv("KMN_DOCKER_NETWORK", "authorized-lab")
    monkeypatch.setenv("KMN_DOCKER_NETWORK_POLICY_ATTESTED", "true")
    monkeypatch.setenv("KMN_DOCKER_TOOLS_ATTESTED", "true")
    monkeypatch.setattr(preflight_module.shutil, "which", lambda name: "/usr/bin/docker")
    session.scope_allowlist = ""
    assert "non-empty" in orch._full_auto_block_reason(session)


def test_global_full_auto_does_not_bypass_reapproval_after_restart(monkeypatch):
    monkeypatch.setattr(orchestrator_module, "FULL_AUTO_MODE", True)
    orch = make_orch()
    session = make_session(ip="127.0.0.1", authorization_confirmed=True)
    session.scope_allowlist = "127.0.0.1"
    session._full_auto_reapproval_required = True
    configure_isolated_lab(monkeypatch)
    assert not orch._full_auto_active(session)
