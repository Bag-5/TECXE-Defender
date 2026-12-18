"""Phases 34-36: metrics endpoint, database job queue, shared rate limiter."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tecxe_api.core.rate_limit import DatabaseLimiter
from tecxe_api.models.ops import Job
from tecxe_api.services import jobs


def test_metrics_disabled_without_token(client: TestClient) -> None:
    assert client.get("/metrics").status_code == 404


def test_metrics_requires_bearer_token(app, client: TestClient) -> None:
    from pydantic import SecretStr

    app.state.settings.metrics_token = SecretStr("scrape-token-123")
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"Authorization": "Bearer nope"}).status_code == 401
    client.get("/health/live")
    resp = client.get("/metrics", headers={"Authorization": "Bearer scrape-token-123"})
    assert resp.status_code == 200
    assert "tecxe_http_requests_total" in resp.text
    assert 'route="/health/live"' in resp.text
    assert 'tecxe_jobs{status="queued"}' in resp.text


_calls: list[dict] = []


@jobs.register("test.ok")
def _ok(db, payload):  # type: ignore[no-untyped-def]
    _calls.append(payload)


@jobs.register("test.boom")
def _boom(db, payload):  # type: ignore[no-untyped-def]
    raise RuntimeError("boom")


def test_job_runs_and_succeeds(app) -> None:
    factory = app.state.session_factory
    _calls.clear()
    with factory() as db:
        jobs.enqueue(db, "test.ok", {"n": 1})
        db.commit()
    assert jobs.run_once(factory) is True
    assert _calls == [{"n": 1}]
    with factory() as db:
        job = db.query(Job).one()
        assert job.status == "succeeded"
    assert jobs.run_once(factory) is False


def test_job_retries_then_dead_letters(app) -> None:
    factory = app.state.session_factory
    with factory() as db:
        job = jobs.enqueue(db, "test.boom", max_attempts=2)
        db.commit()
        job_id = job.id
    assert jobs.run_once(factory) is True
    with factory() as db:
        job = db.get(Job, job_id)
        assert job.status == "queued" and job.attempts == 1 and "boom" in job.last_error
        job.run_after = job.created_at  # make it due now
        db.commit()
    assert jobs.run_once(factory) is True
    with factory() as db:
        assert db.get(Job, job_id).status == "dead"


def test_enqueue_rejects_unknown_kind(app) -> None:
    import pytest

    with app.state.session_factory() as db, pytest.raises(ValueError):
        jobs.enqueue(db, "does.not.exist")


def test_database_limiter_is_shared(app) -> None:
    factory = app.state.session_factory
    a = DatabaseLimiter(factory, "t", max_events=3, window_seconds=60)
    b = DatabaseLimiter(factory, "t", max_events=3, window_seconds=60)
    results = [a.allow("k"), b.allow("k"), a.allow("k"), b.allow("k")]
    assert results == [True, True, True, False]
    assert a.allow("other") is True
