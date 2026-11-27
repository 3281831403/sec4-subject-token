"""Public tests for the subject token engine."""

from __future__ import annotations

from engine.subtok.exchange import (
    check_parties,
    check_scope,
    exchange,
    exchange_batch,
    parse,
)


def _token(
    subject: str,
    scopes: list[str],
    expires_at: int,
    token_id: str,
    parent: str | None = None,
) -> str:
    parent_text = parent if parent else "-"
    return (
        f"st|sub={subject}|scope={','.join(scopes)}|exp={expires_at}"
        f"|jti={token_id}|par={parent_text}"
    )


def _seed(
    store: dict,
    token_id: str,
    subject: str,
    scopes: list[str],
    expires_at: int,
    parent: str | None = None,
) -> str:
    token = _token(subject, scopes, expires_at, token_id, parent)
    store.setdefault("tokens", {})[token_id] = {
        "token_id": token_id,
        "subject": subject,
        "scopes": list(scopes),
        "expires_at": expires_at,
        "parent": parent,
        "children": [],
        "revoked": False,
    }
    return token


def test_parse_token() -> None:
    store: dict = {"tokens": {}, "counter": 0}
    original = _seed(store, "orig", "alice", ["files:read", "files:write"], 2000)
    actor = _token("svc", ["exchange"], 3000, "actor")
    request = {
        "actor": "svc",
        "subject": "alice",
        "scopes": ["files:read"],
        "expires_at": 1500,
    }

    result = exchange(store, request, actor, original, now=1000)
    parsed = parse(result["token"])

    assert parsed["subject"] == "alice"
    assert parsed["scopes"] == ["files:read"]
    assert parsed["expires_at"] == 1500
    assert parsed["parent"] == "orig"


def test_check_parties() -> None:
    actor = _token("svc", ["exchange"], 3000, "actor")
    subject = _token("alice", ["files:read"], 2000, "orig")

    assert check_parties({"actor": "svc", "subject": "alice"}, actor, subject) is True
    assert check_parties({"actor": "other", "subject": "alice"}, actor, subject) is False
    assert check_parties({"actor": "svc", "subject": "bob"}, actor, subject) is False


def test_check_scope_narrowing() -> None:
    assert check_scope(["files:read"], ["files:read", "files:write"]) is True
    assert check_scope(["files:read", "files:admin"], ["files:read"]) is False


def test_exchange() -> None:
    store: dict = {"tokens": {}, "counter": 0}
    original = _seed(store, "orig", "alice", ["files:read", "files:write"], 2000)
    actor = _token("svc", ["exchange"], 3000, "actor")
    request = {
        "actor": "svc",
        "subject": "alice",
        "scopes": ["files:read"],
        "expires_at": 1500,
    }

    result = exchange(store, request, actor, original, now=1000)

    assert result["subject"] == "alice"
    assert result["expires_at"] == 1500
    assert result["parent"] == "orig"
    assert result["token_id"] in store["tokens"]["orig"]["children"]
    assert store["tokens"][result["token_id"]]["parent"] == "orig"


def test_exchange_batch_independent() -> None:
    store: dict = {"tokens": {}, "counter": 0}
    alice = _seed(store, "orig-a", "alice", ["alice:read"], 2000)
    bob = _seed(store, "orig-b", "bob", ["bob:read"], 2500)

    requests = [
        {
            "actor": "svc-a",
            "subject": "alice",
            "actor_token": _token("svc-a", ["exchange"], 3000, "actor-a"),
            "subject_token": alice,
            "scopes": ["alice:read"],
            "expires_at": 1500,
        },
        {
            "actor": "svc-b",
            "subject": "bob",
            "actor_token": _token("svc-b", ["exchange"], 3000, "actor-b"),
            "subject_token": bob,
            "scopes": ["bob:read"],
            "expires_at": 1800,
        },
    ]

    outcome = exchange_batch(requests, store, now=1000)

    assert outcome["ok"] == 2
    assert outcome["failed"] == 0
    assert outcome["results"][0]["subject"] == "alice"
    assert outcome["results"][1]["subject"] == "bob"
    assert outcome["results"][1]["scopes"] == ["bob:read"]