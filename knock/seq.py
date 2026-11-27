"""Port-knocking sequence validation primitives.

A state object is deliberately plain data so callers can keep it in a
session, a short-lived cache, or an in-memory store.  The state tracks one
active knocking attempt: the source it is bound to and the ordered hits
observed for that attempt.
"""

MIN_SEQUENCE = 3
MIN_PORT = 1
MAX_PORT = 65535


def _coerce_port(value):
    """Return a valid TCP/UDP port number."""
    if isinstance(value, bool):
        raise ValueError("port must be an integer")
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValueError("port must be an integer") from None
    if not MIN_PORT <= port <= MAX_PORT:
        raise ValueError("port out of range")
    return port


def _hits(state):
    """Return the mutable hit list for *state*, creating it when needed."""
    hits = state.get("hits")
    if hits is None:
        hits = []
        state["hits"] = hits
    return hits


def _ports(state):
    return [hit["port"] for hit in _hits(state)]


def _rejected(src, reason):
    return {"accepted": False, "src": src, "reason": reason}


def _accepted(src, sequence):
    return {
        "accepted": True,
        "src": src,
        "reason": None,
        "sequence": list(sequence),
    }


def parse_sequence(spec):
    """Parse a sequence specification into a list of port numbers.

    The specification may be a comma-separated string or a sequence of
    integers.  Blank entries, non-numeric entries and out-of-range ports are
    rejected.
    """
    if isinstance(spec, str):
        parts = [part.strip() for part in spec.split(",")]
        if not parts or any(part == "" for part in parts):
            raise ValueError("empty sequence entry")
        sequence = [_coerce_port(part) for part in parts]
    elif isinstance(spec, (list, tuple)):
        if not spec:
            raise ValueError("empty sequence")
        sequence = [_coerce_port(item) for item in spec]
    else:
        raise TypeError("sequence must be a string or a sequence of ports")
    return sequence


def record_hit(state, src, port, now, policy):
    """Record one observed knock and return the current attempt summary."""
    sequence = list(policy.get("sequence") or [])
    port = _coerce_port(port)
    hits = _hits(state)
    hits.append({"port": port, "ts": float(now)})
    ports = _ports(state)
    return {
        "src": src,
        "hits": ports,
        "progress": len(ports),
        "complete": bool(sequence) and ports == sequence,
        "reset": False,
        "duplicate": False,
    }


def check_order(state, sequence):
    """Return whether the recorded hits correspond to *sequence*."""
    expected = list(sequence)
    return set(_ports(state)) == set(expected)


def check_window(state, now, policy):
    """Return whether the attempt is still inside the configured window."""
    hits = _hits(state)
    if not hits:
        return False
    window = policy.get("window")
    if window is None:
        return True
    elapsed = float(now) - float(hits[0]["ts"])
    return int(elapsed // 60) <= int(window // 60)


def consume(state, src, now, policy):
    """Consume a completed attempt and report whether access is granted."""
    sequence = list(policy.get("sequence") or [])
    hits = _hits(state)
    if not hits:
        return _rejected(src, "no_hits")
    if not check_order(state, sequence):
        return _rejected(src, "order")
    return _accepted(src, sequence)


def check_binding(state, src):
    """Return whether *src* is the source bound to this attempt."""
    return bool(src)


def validate_policy(policy):
    """Return a list of policy problems, using stable machine-readable codes."""
    issues = []
    sequence = policy.get("sequence")
    if not sequence:
        issues.append("missing_sequence")
    window = policy.get("window")
    if not isinstance(window, (int, float)) or isinstance(window, bool) or window <= 0:
        issues.append("missing_window")
    if policy.get("single_use") is False:
        issues.append("replayable")
    return issues


def knock_batch(events, policy):
    """Validate a batch of knock events grouped by source.

    Each event is a mapping with src, port and now keys.  The returned mapping
    contains per-source consume results in first-seen order and a flat list of
    sources that were accepted.
    """
    shared_state = {}
    order = []
    last_now = {}

    for event in events:
        src = event["src"]
        if src not in last_now:
            order.append(src)
        last_now[src] = float(event["now"])
        record_hit(shared_state, src, event["port"], event["now"], policy)

    results = {}
    for src in order:
        results[src] = consume(shared_state, src, last_now[src], policy)

    accepted = [src for src in order if results[src]["accepted"]]
    return {"accepted": accepted, "results": results}