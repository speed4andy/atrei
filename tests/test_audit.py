"""Audit hash-chain, password hashing and throttle unit tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any

import pytest
from sqlalchemy import delete, select

from atrei.audit import GENESIS_HASH, AuditService, compute_entry_hash, verify_chain
from atrei.db.models import AuditLog
from atrei.security import LoginThrottle, hash_password, hash_token, verify_password


@pytest.fixture
def audit_service(app: Any):
    service: AuditService = app.state.audit
    with app.state.session_factory() as session:
        yield service, session


def test_hash_chain_links_entries(audit_service: Any) -> None:
    service, session = audit_service
    first = service.record("alice", "test.one", subject="s1", details={"n": 1})
    second = service.record("bob", "test.two", details={"nested": {"ünïcode": True}})
    third = service.record("system", "test.three")

    assert first.prev_hash == GENESIS_HASH
    assert second.prev_hash == first.entry_hash
    assert third.prev_hash == second.entry_hash
    assert len({first.entry_hash, second.entry_hash, third.entry_hash}) == 3

    result = verify_chain(session)
    assert result.valid is True
    assert result.entries == 3


def test_compute_entry_hash_is_sensitive_to_every_field() -> None:
    base: dict[str, Any] = {
        "prev_hash": GENESIS_HASH,
        "ts": datetime(2026, 1, 1, 12, 0, 0),
        "actor": "alice",
        "event": "test",
        "subject": "subject",
        "details": {"a": 1, "b": [1, 2]},
    }
    baseline = compute_entry_hash(**base)
    assert len(baseline) == 64
    assert baseline == compute_entry_hash(**base)
    for key, value in [
        ("prev_hash", "f" * 64),
        ("ts", datetime(2026, 1, 1, 12, 0, 1)),
        ("actor", "mallory"),
        ("event", "other"),
        ("subject", "other"),
        ("details", {"a": 2, "b": [1, 2]}),
    ]:
        changed = {**base, key: value}
        assert compute_entry_hash(**changed) != baseline, key


def test_tampered_details_detected(audit_service: Any) -> None:
    service, session = audit_service
    service.record("alice", "test.one", details={"value": "original"})
    second = service.record("alice", "test.two")
    row = session.scalars(select(AuditLog).order_by(AuditLog.id.asc()).limit(1)).one()
    row.details = {"value": "changed"}
    session.commit()
    result = verify_chain(session)
    assert result.valid is False
    assert result.first_invalid_id == row.id
    assert second.id != row.id


def test_tampered_prev_hash_detected(audit_service: Any) -> None:
    service, session = audit_service
    service.record("alice", "test.one")
    second = service.record("alice", "test.two")
    row = session.get(AuditLog, second.id)
    assert row is not None
    row.prev_hash = GENESIS_HASH
    session.commit()
    result = verify_chain(session)
    assert result.valid is False
    assert result.first_invalid_id == second.id
    assert "prev_hash" in result.message


def test_deleted_middle_entry_breaks_chain(audit_service: Any) -> None:
    service, session = audit_service
    first = service.record("alice", "test.one")
    middle = service.record("alice", "test.two")
    third = service.record("alice", "test.three")
    session.execute(delete(AuditLog).where(AuditLog.id == middle.id))
    session.commit()
    result = verify_chain(session)
    assert result.valid is False
    assert result.first_invalid_id == third.id
    assert first.prev_hash == GENESIS_HASH


def test_concurrent_appends_produce_a_single_valid_chain(audit_service: Any) -> None:
    service, session = audit_service

    def worker(index: int) -> None:
        service.record("worker", f"test.event.{index}", details={"index": index})

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(worker, range(40)))
    result = verify_chain(session)
    assert result.valid is True
    assert result.entries == 40
    rows = session.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
    assert len({row.prev_hash for row in rows}) == 40


def test_password_hashing() -> None:
    password = "correct-horse-battery-staple"
    first = hash_password(password)
    second = hash_password(password)
    assert first != second  # random salt per hash
    assert first.startswith("scrypt$")
    assert verify_password(password, first)
    assert verify_password(password, second)
    assert not verify_password("wrong-password-123", first)
    assert not verify_password(password, "not-a-valid-hash")
    assert not verify_password(password, "bcrypt$1$2$3$4$5$6")
    assert verify_password(password, first.replace("$16384$8$1$", "$16384$8$1$"))


def test_hash_token_is_deterministic() -> None:
    assert hash_token("abc") == hash_token("abc")
    assert hash_token("abc") != hash_token("abd")
    assert len(hash_token("abc")) == 64


def test_login_throttle_locks_and_resets() -> None:
    throttle = LoginThrottle(max_failures=3, lockout_seconds=60)
    assert throttle.retry_after("k") == 0
    throttle.record_failure("k")
    throttle.record_failure("k")
    assert throttle.retry_after("k") == 0
    throttle.record_failure("k")
    retry = throttle.retry_after("k")
    assert 1 <= retry <= 61
    assert throttle.retry_after("other") == 0
    throttle.reset("k")
    assert throttle.retry_after("k") == 0
    # After reset a single failure is not enough to lock again.
    throttle.record_failure("k")
    assert throttle.retry_after("k") == 0
