"""Public smoke tests for token introspection handling."""

from __future__ import annotations

from tokenintrospect import authorize, cache_ttl, parse_scope

AUD = "https://api.example.com"
CLIENT = "rs-client"


def payload(**overrides):
    value = {
        "active": True,
        "scope": "read write",
        "aud": AUD,
        "client_id": CLIENT,
        "token_type": "Bearer",
        "sub": "alice",
        "exp": 1060,
        "iat": 990,
    }
    value.update(overrides)
    return value


def request(**overrides):
    value = {"client_id": CLIENT, "scopes": ["read"]}
    value.update(overrides)
    return value


def policy(**overrides):
    value = {"now": 1000, "audience": AUD, "max_ttl": 30}
    value.update(overrides)
    return value


def test_active_member_must_be_a_boolean():
    result = authorize(payload(active="true"), request(), policy())

    assert result["ok"] is False
    assert result["reason"] == "malformed"


def test_inactive_answer_ignores_other_members():
    response = {"active": False, "exp": "not-a-number", "scope": 7}

    result = authorize(response, request(), policy())

    assert result["ok"] is False
    assert result["reason"] == "active"


def test_scope_tokens_keep_first_seen_order():
    assert parse_scope("write read write") == ["write", "read"]


def test_active_answer_without_expiry_is_malformed():
    response = payload()
    response.pop("exp")

    result = authorize(response, request(), policy())

    assert result["ok"] is False
    assert result["reason"] == "malformed"


def test_cache_ttl_is_clamped_to_the_policy_maximum():
    assert cache_ttl(payload(), now=1000, max_ttl=30) == 30