"""OAuth 2.0 token introspection response handling.

A resource server receives the JSON object described by RFC 7662 and must
decide whether the presented token is usable, which scopes it really carries
and for how long the answer may be cached.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

_MISSING = object()


def parse_scope(scope):
    """Split a space-delimited scope claim into ordered unique tokens."""
    if not isinstance(scope, str):
        raise ValueError("scope must be a string")
    tokens = []
    for item in scope.split(" "):
        if item and item not in tokens:
            tokens.append(item)
    return tokens


def _audience_list(aud):
    if isinstance(aud, str):
        return [aud]
    if isinstance(aud, (list, tuple)) and all(
        isinstance(item, str) and item for item in aud
    ):
        return list(aud)
    raise ValueError("aud must be a string or an array of non-empty strings")


def _fail(reason):
    return {"ok": False, "reason": reason, "scopes": []}


def normalize_introspection(payload):
    """Normalize an introspection response, rejecting malformed members.

    The ``active`` member must be a literal boolean.  When it is false the
    answer means the token is unusable and every other member is ignored,
    even members whose types would otherwise be malformed.
    """
    if not isinstance(payload, Mapping):
        raise ValueError("introspection response must be a mapping")
    if "active" not in payload or not isinstance(payload["active"], bool):
        raise ValueError("active must be a boolean")
    if payload["active"] is False:
        return {"active": False}

    normalized = {"active": True, "scope": []}
    if "scope" in payload:
        normalized["scope"] = parse_scope(payload["scope"])
    if "aud" in payload:
        normalized["aud"] = _audience_list(payload["aud"])
    for name in ("client_id", "sub", "username"):
        if name in payload:
            value = payload[name]
            if not isinstance(value, str) or not value:
                raise ValueError(f"{name} must be a non-empty string")
            normalized[name] = value
    for name in ("exp", "nbf", "iat"):
        if name in payload:
            value = payload[name]
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{name} must be an integer")
            normalized[name] = value
    if "token_type" in payload:
        token_type = payload["token_type"]
        if not isinstance(token_type, str):
            raise ValueError("token_type must be a string")
        normalized["token_type"] = token_type.lower()
    return normalized


def token_is_active(introspection, now, leeway=0):
    """Return whether an active introspection answer is inside its window."""
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("now must be an integer")
    if isinstance(leeway, bool) or not isinstance(leeway, int) or leeway < 0:
        raise ValueError("leeway must be a non-negative integer")
    normalized = normalize_introspection(introspection)
    if not normalized["active"]:
        return False
    expiry = normalized.get("exp")
    if expiry is None:
        raise ValueError("an active introspection answer must carry an expiry")
    if now >= expiry + leeway:
        return False
    not_before = normalized.get("nbf")
    if not_before is not None and now + leeway < not_before:
        return False
    return True


def authorize(introspection, request, policy):
    """Authorize a resource request from an introspection response."""
    if not isinstance(request, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("request and policy must be mappings")
    now = policy.get("now", _MISSING)
    if now is _MISSING or isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy must carry an integer now")
    leeway = policy.get("leeway", 0)
    if isinstance(leeway, bool) or not isinstance(leeway, int) or leeway < 0:
        raise ValueError("leeway must be a non-negative integer")
    audience = policy.get("audience")
    if not isinstance(audience, str) or not audience:
        raise ValueError("policy must carry an audience")
    request_client = request.get("client_id")
    if not isinstance(request_client, str) or not request_client:
        raise ValueError("request must carry a client_id")
    required = request.get("scopes", ())
    if not isinstance(required, Sequence) or isinstance(required, (str, bytes)):
        raise ValueError("request scopes must be a sequence")

    try:
        normalized = normalize_introspection(introspection)
    except ValueError:
        return _fail("malformed")
    if not normalized["active"]:
        return _fail("active")
    if "exp" not in normalized:
        return _fail("malformed")
    if not token_is_active(introspection, now, leeway):
        return _fail("inactive")
    token_type = normalized.get("token_type")
    if token_type is not None and token_type != "bearer":
        return _fail("token_type")
    audiences = normalized.get("aud")
    if not audiences or audience not in audiences:
        return _fail("aud")
    if normalized.get("client_id") != request_client:
        return _fail("client")
    granted = normalized["scope"]
    if any(item not in granted for item in required):
        return _fail("scope")
    return {"ok": True, "reason": None, "scopes": granted}


def cache_ttl(introspection, now, max_ttl):
    """Return how many seconds an introspection answer may be cached."""
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("now must be an integer")
    if isinstance(max_ttl, bool) or not isinstance(max_ttl, int) or max_ttl < 0:
        raise ValueError("max_ttl must be a non-negative integer")
    normalized = normalize_introspection(introspection)
    if not normalized["active"]:
        return 0
    expiry = normalized.get("exp")
    if expiry is None:
        return 0
    return min(max_ttl, max(0, expiry - now))
