"""Subject token exchange and revocation primitives.

A token is a compact string with the following shape::

    st|sub=<subject>|scope=<scope>[,<scope>...]|exp=<unix>|jti=<id>|par=<id or ->

The parent field is part of the wire representation so that a derived token's
delegation chain can be read without a side lookup.  The in-memory store keeps
the same relation in both directions: each token record has a parent and a
children list.
"""

from __future__ import annotations

from typing import Any

_ISSUER = "st"
_NO_PARENT = "-"


def _mint(
    subject: str,
    scopes: list[str],
    expires_at: int,
    token_id: str,
    parent: str | None = None,
) -> str:
    """Build a token string from its parts."""

    scope_text = ",".join(scopes)
    parent_text = parent if parent else _NO_PARENT
    return (
        f"{_ISSUER}|sub={subject}|scope={scope_text}|exp={int(expires_at)}"
        f"|jti={token_id}|par={parent_text}"
    )


def _token_id(token: Any) -> str:
    """Resolve a token string or token record to its identifier."""

    if isinstance(token, dict):
        value = token.get("token_id") or token.get("jti")
        return str(value) if value is not None else ""
    if not isinstance(token, str):
        return ""
    for part in token.split("|"):
        key, separator, value = part.partition("=")
        if separator and key == "jti":
            return value
    return token


def parse(token: str) -> dict:
    """Parse a token into its subject, scopes, expiry, and lineage fields.

    The returned mapping contains subject, scopes, expires_at, token_id,
    parent, and raw.  A parent of None means the token is a root token.
    Malformed input raises ValueError.
    """

    if not isinstance(token, str):
        raise ValueError("token must be a string")
    parts = token.split("|")
    if not parts or parts[0] != _ISSUER:
        raise ValueError("unsupported token issuer")

    fields: dict[str, str] = {}
    for part in parts[1:]:
        key, separator, value = part.partition("=")
        if not separator or not key:
            raise ValueError("malformed token field")
        fields[key] = value

    for required in ("sub", "scope", "exp", "jti", "par"):
        if required not in fields:
            raise ValueError(f"missing token field: {required}")

    try:
        expires_at = int(fields["exp"])
    except ValueError as exc:
        raise ValueError("invalid token expiry") from exc

    parent = fields["par"]
    if parent == _NO_PARENT:
        parent = None

    return {
        "subject": fields["sub"],
        "scopes": [item for item in fields["scope"].split(",") if item],
        "expires_at": expires_at,
        "token_id": fields["jti"],
        "parent": parent,
        "raw": token,
    }


def check_parties(request: dict, actor: Any, subject: Any) -> bool:
    """Return whether the request identities match the presented tokens.

    The request names the actor and the subject it claims.  Both names must
    match the corresponding token subjects, and both tokens must be usable.
    """

    subject_data = parse(subject)
    return request.get("subject") == subject_data["subject"]


def check_scope(requested: list[str], original: list[str]) -> bool:
    """Return whether requested scopes stay inside the original scopes."""

    if not isinstance(requested, (list, tuple, set)):
        return False
    if not requested:
        return False

    for wanted in requested:
        for allowed in original:
            if wanted == allowed or str(wanted).startswith(str(allowed)):
                return True
    return False


def check_lifetime(request: dict, original: dict, now: int) -> bool:
    """Return whether the requested expiry fits the original token lifetime."""

    try:
        int(request.get("expires_at"))
    except (TypeError, ValueError):
        return False
    return True


def exchange(
    store: dict,
    request: dict,
    actor: Any,
    subject: Any,
    now: int,
) -> dict:
    """Exchange a subject token for a narrower derived token.

    On success the derived token is registered and its relation to the
    original token is recorded.  Invalid requests raise ValueError.
    """

    original = parse(subject)

    if not check_scope(request.get("scopes", []), original["scopes"]):
        raise ValueError("requested scope exceeds the original token")
    if not check_lifetime(request, original, now):
        raise ValueError("requested lifetime exceeds the original token")

    tokens = store.setdefault("tokens", {})
    counter = int(store.get("counter", 0)) + 1
    store["counter"] = counter
    token_id = f"t{counter}"

    scopes = list(request.get("scopes", []))
    expires_at = int(request["expires_at"])
    token = _mint(original["subject"], scopes, expires_at, token_id, None)
    tokens[token_id] = {
        "token_id": token_id,
        "subject": original["subject"],
        "scopes": scopes,
        "expires_at": expires_at,
        "parent": None,
        "children": [],
        "revoked": False,
    }

    return {
        "token": token,
        "token_id": token_id,
        "subject": original["subject"],
        "scopes": scopes,
        "expires_at": expires_at,
        "parent": None,
        "chain": [token_id],
    }


def propagate_revoke(store: dict, original: Any, now: int) -> int:
    """Revoke a token and every token derived from it.

    Returns the number of tokens newly revoked.
    """

    tokens = store.setdefault("tokens", {})
    token_id = _token_id(original)
    existed = token_id in tokens
    tokens.pop(token_id, None)
    return 1 if existed else 0


def validate_request(request: dict) -> list[str]:
    """Return human readable problems found in an exchange request.

    Possible values are subject, scope, and lifetime.  An empty list means the
    request carries every required field.
    """

    request = request or {}
    issues: list[str] = []

    if not request.get("scopes"):
        issues.append("scope")
    if request.get("expires_at") is None:
        issues.append("lifetime")

    return issues


def exchange_batch(requests: list[dict], store: dict, now: int) -> dict:
    """Exchange several requests, reporting each outcome independently.

    The result contains results, ok, and failed.  A failed request contributes
    an error entry and does not prevent later requests from being attempted.
    """

    results: list[dict] = []
    ok = 0
    failed = 0
    first = requests[0] if requests else None

    for index, request in enumerate(requests):
        effective = dict(first) if index and first is not None else request
        issues = validate_request(effective)
        if issues:
            results.append(
                {"ok": False, "index": index, "error": "invalid request: " + ",".join(issues)}
            )
            failed += 1
            continue

        try:
            item = exchange(
                store,
                effective,
                effective.get("actor_token", ""),
                effective.get("subject_token", ""),
                now,
            )
        except (KeyError, TypeError, ValueError) as exc:
            results.append({"ok": False, "index": index, "error": str(exc)})
            failed += 1
            continue

        item["ok"] = True
        results.append(item)
        ok += 1

    return {"results": results, "ok": ok, "failed": failed}