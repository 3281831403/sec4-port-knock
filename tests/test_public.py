"""Public tests for the port-knocking exercise."""

import pytest

from knock.seq import (
    check_order,
    check_window,
    knock_batch,
    parse_sequence,
    record_hit,
)

POLICY = {"sequence": [7000, 8000, 9000], "window": 60, "single_use": True}


def test_parse_sequence_rejects_short_and_parses_valid():
    assert parse_sequence("7000, 8000, 9000") == [7000, 8000, 9000]
    with pytest.raises(ValueError):
        parse_sequence("7000,8000")


def test_record_hit_does_not_double_count_repeated_port():
    state = {}
    first = record_hit(state, "10.0.0.1", 7000, 0.0, POLICY)
    repeat = record_hit(state, "10.0.0.1", 7000, 0.5, POLICY)
    assert first["progress"] == 1
    assert repeat["progress"] == 1


def test_check_order_requires_exact_order():
    state = {
        "hits": [
            {"port": 9000, "ts": 0.0},
            {"port": 7000, "ts": 1.0},
            {"port": 8000, "ts": 2.0},
        ]
    }
    assert check_order(state, [7000, 8000, 9000]) is False


def test_check_window_enforces_seconds_at_boundary():
    state = {"hits": [{"port": 7000, "ts": 100.0}]}
    assert check_window(state, 160.0, POLICY) is True
    assert check_window(state, 160.001, POLICY) is False


def test_knock_batch_keeps_sources_independent():
    events = [
        {"src": "10.0.0.1", "port": 7000, "now": 0.0},
        {"src": "10.0.0.1", "port": 8000, "now": 1.0},
        {"src": "10.0.0.1", "port": 9000, "now": 2.0},
        {"src": "10.0.0.2", "port": 7000, "now": 3.0},
    ]
    result = knock_batch(events, POLICY)
    assert result["results"]["10.0.0.1"]["accepted"] is True
    assert result["results"]["10.0.0.2"]["accepted"] is False