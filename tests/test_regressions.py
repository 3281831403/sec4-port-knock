"""Regression tests for the single-use, source-bound, expiring knock credential."""

import pytest

from knock.seq import (
    check_binding,
    consume,
    knock_batch,
    record_hit,
)

POLICY = {"sequence": [7000, 8000, 9000], "window": 60, "single_use": True}


def _complete(state, src="10.0.0.1", start=0.0):
    for index, port in enumerate(POLICY["sequence"]):
        record_hit(state, src, port, start + index, POLICY)


def test_completed_sequence_can_only_be_consumed_once():
    state = {}
    _complete(state)
    assert consume(state, "10.0.0.1", 2.0, POLICY)["accepted"] is True
    assert consume(state, "10.0.0.1", 2.0, POLICY)["accepted"] is False


def test_expired_attempt_is_rejected_even_when_complete():
    state = {}
    _complete(state)
    result = consume(state, "10.0.0.1", 1000.0, POLICY)
    assert result["accepted"] is False
    assert result["reason"] == "window"


def test_window_endpoint_is_inclusive():
    state = {}
    _complete(state)  # hits at ts 0, 1, 2
    assert consume(state, "10.0.0.1", 60.0, POLICY)["accepted"] is True


def test_attempt_is_bound_to_first_source():
    state = {}
    record_hit(state, "10.0.0.1", 7000, 0.0, POLICY)
    assert check_binding(state, "10.0.0.1") is True
    assert check_binding(state, "10.0.0.2") is False


def test_other_source_cannot_advance_a_bound_attempt():
    state = {}
    record_hit(state, "10.0.0.1", 7000, 0.0, POLICY)
    with pytest.raises(ValueError):
        record_hit(state, "10.0.0.2", 8000, 1.0, POLICY)


def test_wrong_port_wipes_progress():
    state = {}
    record_hit(state, "10.0.0.1", 7000, 0.0, POLICY)
    result = record_hit(state, "10.0.0.1", 1234, 1.0, POLICY)
    assert result["progress"] == 0
    assert result["reset"] is True


def test_batch_tracks_consumption_per_sequence_not_per_source():
    events = [
        {"src": "10.0.0.1", "port": 7000, "now": 0.0},
        {"src": "10.0.0.1", "port": 8000, "now": 1.0},
        {"src": "10.0.0.1", "port": 9000, "now": 2.0},
        {"src": "10.0.0.2", "port": 7000, "now": 3.0},
        {"src": "10.0.0.2", "port": 8000, "now": 4.0},
        {"src": "10.0.0.2", "port": 9000, "now": 5.0},
    ]
    result = knock_batch(events, POLICY)
    assert result["accepted"] == ["10.0.0.1"]
    assert result["results"]["10.0.0.2"]["reason"] == "replay"


def test_batch_keeps_incomplete_attempts_independent():
    events = [
        {"src": "10.0.0.1", "port": 7000, "now": 0.0},
        {"src": "10.0.0.2", "port": 7000, "now": 0.0},
        {"src": "10.0.0.2", "port": 8000, "now": 1.0},
        {"src": "10.0.0.1", "port": 8000, "now": 2.0},
        {"src": "10.0.0.1", "port": 9000, "now": 3.0},
    ]
    result = knock_batch(events, POLICY)
    assert result["results"]["10.0.0.1"]["accepted"] is True
    assert result["results"]["10.0.0.2"]["accepted"] is False
