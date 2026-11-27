"""Subject token exchange and revocation primitives.

A token is a compact string with the following shape::

    st|sub=<subject>|scope=<scope>[,<scope>...]|exp=<unix>|jti=<id>|par=<id or ->

The parent field is part of the wire representation so that a derived token's
delegation chain can be read without a side lookup.  The in-memory store keeps
the same relation in both directions: each token record has a parent and a
children list.

Security contract:

* A derived token is bound to the original token's lifetime: its expiry can
  never exceed the original token's expiry.
* Revoking a token revokes the whole subtree of tokens derived from it.
* Derived scopes are always a strict subset of the original scopes.
* Every derived token records its parent, and the parent records the child,
  so the full delegation chain is traceable.
* An exchange authenticates both parties: the actor token and the subject
  token must match the identities named in the request and both must be
  usable.
* Batch exchanges evaluate every request independently; one failure never
  affects the others.
"""

from __future__ import annotations

from typing import Any

_ISSUER = "st"
_NO_PARENT = "-"
_EXCHANGE_SCOPE = "exchange"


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
    match the corresponding token subjects.  Malformed tokens never match.
    """

    request = request or {}
    try:
        actor_data = parse(actor)
        subject_data = parse(subject)
    except (TypeError, ValueError):
        return False

    return (
        request.get("actor") == actor_data["subject"]
        and request.get("subject") == subject_data["subject"]
    )


def check_scope(requested: list[str], original: list[str]) -> bool:
    """Return whether requested scopes stay inside the original scopes.

    Matching is exact: every requested scope must appear verbatim in the
    original scopes.  Prefix matching is intentionally rejected so that a
    scope such as ``files`` cannot smuggle in ``files:admin``.
    """

    if not isinstance(requested, (list, tuple, set)):
        return False
    if not requested:
        return False

    allowed = set(original or [])
    for wanted in requested:
        if not isinstance(wanted, str) or wanted not in allowed:
            return False
    return True


def check_lifetime(request: dict, original: dict, now: int) -> bool:
    """Return whether the requested expiry fits the original token lifetime.

    The derived token must expire in the future (relative to ``now``) and no
    later than the original token, so it can never outlive its parent.
    """

    requested = request.get("expires_at")
    if isinstance(requested, bool) or not isinstance(requested, int):
        return False
    if requested <= now:
        return False
    return requested <= int(original["expires_at"])


def _record(store: dict, token_id: str) -> dict | None:
    """Look up a token record in the store."""

    return store.get("tokens", {}).get(token_id)


def _is_usable(token_data: dict, store: dict, now: int) -> bool:
    """Return whether a parsed token is unexpired and not revoked."""

    if token_data["expires_at"] <= now:
        return False
    record = _record(store, token_data["token_id"])
    if record is not None and record.get("revoked"):
        return False
    return True


def _ancestry(store: dict, token_id: str) -> list[str]:
    """Return the delegation chain from the root token down to ``token_id``."""

    tokens = store.get("tokens", {})
    chain: list[str] = []
    seen: set[str] = set()
    current: str | None = token_id

    while current and current not in seen:
        seen.add(current)
        chain.append(current)
        record = tokens.get(current)
        if record is None:
            break
        current = record.get("parent")

    chain.reverse()
    return chain


def exchange(
    store: dict,
    request: dict,
    actor: Any,
    subject: Any,
    now: int,
) -> dict:
    """Exchange a subject token for a narrower derived token.

    On success the derived token is registered and its relation to the
    original token is recorded on both sides.  Invalid requests raise
    ValueError and leave the store untouched.
    """

    request = request or {}

    # Both parties must present parseable tokens whose subjects match the
    # identities named in the request.
    try:
        actor_data = parse(actor)
        original = parse(subject)
    except TypeError as exc:
        raise ValueError("malformed presented token") from exc

    if not check_parties(request, actor, subject):
        raise ValueError("actor and subject identities do not match the request")
    if _EXCHANGE_SCOPE not in actor_data["scopes"]:
        raise ValueError("actor token is not authorized to exchange tokens")

    # The subject token must be registered: revocation can only propagate
    # along a chain the store actually tracks.
    parent_record = _record(store, original["token_id"])
    if parent_record is None:
        raise ValueError("subject token is not registered")

    # Both tokens must be unexpired and unrevoked at exchange time.
    if not _is_usable(original, store, now):
        raise ValueError("subject token is expired or revoked")
    if not _is_usable(actor_data, store, now):
        raise ValueError("actor token is expired or revoked")

    if not check_scope(request.get("scopes", []), original["scopes"]):
        raise ValueError("requested scope exceeds the original token")
    if not check_lifetime(request, original, now):
        raise ValueError("requested lifetime exceeds the original token")

    # All validation passed; only now mutate the store so a rejected request
    # has no side effects (important for batch independence).
    tokens = store.setdefault("tokens", {})
    counter = int(store.get("counter", 0)) + 1
    store["counter"] = counter
    token_id = f"t{counter}"

    scopes = list(request["scopes"])
    expires_at = int(request["expires_at"])
    parent_id = original["token_id"]
    token = _mint(original["subject"], scopes, expires_at, token_id, parent_id)

    tokens[token_id] = {
        "token_id": token_id,
        "subject": original["subject"],
        "scopes": scopes,
        "expires_at": expires_at,
        "parent": parent_id,
        "children": [],
        "revoked": False,
    }
    parent_record.setdefault("children", []).append(token_id)

    return {
        "token": token,
        "token_id": token_id,
        "subject": original["subject"],
        "scopes": scopes,
        "expires_at": expires_at,
        "parent": parent_id,
        "chain": _ancestry(store, token_id),
    }


def propagate_revoke(store: dict, original: Any, now: int) -> int:
    """Revoke a token and every token derived from it.

    Records are kept (with ``revoked`` set) so that later validation and
    exchange attempts can see the revocation instead of silently treating
    the token as unknown.  Returns the number of tokens newly revoked.
    """

    tokens = store.setdefault("tokens", {})
    root_id = _token_id(original)
    root_record = tokens.get(root_id)
    if root_record is None:
        return 0

    revoked_count = 0
    pending = [root_id]
    while pending:
        token_id = pending.pop()
        record = tokens.get(token_id)
        if record is None:
            continue
        if not record.get("revoked"):
            record["revoked"] = True
            revoked_count += 1
        pending.extend(record.get("children", []))

    return revoked_count


def validate_request(request: dict) -> list[str]:
    """Return human readable problems found in an exchange request.

    Possible values are subject, scope, and lifetime.  An empty list means the
    request carries every required field.
    """

    request = request or {}
    issues: list[str] = []

    if not request.get("subject"):
        issues.append("subject")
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

    for index, request in enumerate(requests or []):
        issues = validate_request(request)
        if issues:
            results.append(
                {"ok": False, "index": index, "error": "invalid request: " + ",".join(issues)}
            )
            failed += 1
            continue

        try:
            item = exchange(
                store,
                request,
                request.get("actor_token", ""),
                request.get("subject_token", ""),
                now,
            )
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            results.append({"ok": False, "index": index, "error": str(exc)})
            failed += 1
            continue

        item["ok"] = True
        results.append(item)
        ok += 1

    return {"results": results, "ok": ok, "failed": failed}
