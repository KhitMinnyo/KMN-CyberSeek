import pytest

from core.http_evidence import HttpEvidenceError, normalize_http_exchange


SCOPE = "example.test,*.example.test"


def exchange(**overrides):
    request = {
        "method": "GET",
        "url": "https://app.example.test/api/users/42?token=secret#fragment",
        "headers": {
            "Authorization": "Bearer secret",
            "Cookie": "session=secret",
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
        "body": "request body with secret",
    }
    response = {"status": 200, "headers": {"Set-Cookie": "session=secret", "Content-Type": "application/json"},
                "body": "response body with secret"}
    request.update(overrides.pop("request", {}))
    response.update(overrides.pop("response", {}))
    return {"request": request, "response": response}


def test_import_projection_removes_auth_query_and_raw_bodies():
    result = normalize_http_exchange(exchange(), SCOPE)
    encoded = str(result)
    assert result["request"]["url"] == "https://app.example.test/api/users/42"
    assert result["request"]["headers"] == {"accept": "application/json", "content-type": "application/json"}
    assert result["response"]["headers"] == {"content-type": "application/json"}
    assert result["request"]["body"]["bytes"] > 0
    assert "secret" not in encoded
    assert "request body" not in encoded
    assert "response body" not in encoded


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_mutating_methods_are_not_importable(method):
    with pytest.raises(HttpEvidenceError, match="Only GET"):
        normalize_http_exchange(exchange(request={"method": method}), SCOPE)


def test_out_of_scope_or_credential_bearing_urls_are_rejected():
    with pytest.raises(HttpEvidenceError, match="not an in-scope"):
        normalize_http_exchange(exchange(request={"url": "https://outside.test/path"}), SCOPE)
    with pytest.raises(HttpEvidenceError, match="not an in-scope"):
        normalize_http_exchange(exchange(request={"url": "https://user:pass@app.example.test/path"}), SCOPE)


def test_raw_http_bodies_are_bounded():
    with pytest.raises(HttpEvidenceError, match="body exceeds"):
        normalize_http_exchange(exchange(response={"body": "x" * 65537}), SCOPE)


def test_exchange_schema_rejects_extra_properties():
    with pytest.raises(HttpEvidenceError, match="exactly request"):
        normalize_http_exchange({**exchange(), "verified": True}, SCOPE)
