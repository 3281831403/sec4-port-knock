"""Port-knocking sequence validation primitives.

A state object is deliberately plain data so callers can keep it in a
session, a short-lived cache, or an in-memory store.  The state tracks one
active knocking attempt: the source it is bound to, the ordered hits
observed for that attempt, and the sequences that have already been spent.

The module turns a knock sequence into a short-lived, source-bound,
single-use credential: a port only advances the attempt when it is the next
expected port, a hit outside the window or from another source cannot
complete it, and a sequence that was already consumed cannot be replayed.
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


def _coerce_sequence(sequence):
    """Return *sequence* as a list of valid port numbers."""
    return [_coerce_port(item) for item in sequence]


def _valid_window(window):
    return (
        isinstance(window, (int, float))
        and not isinstance(window, bool)
        and window > 0
    )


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
    integers.  Blank entries, non-numeric entries, out-of-range ports and
    sequences shorter than ``MIN_SEQUENCE`` are rejected.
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
    if len(sequence) < MIN_SEQUENCE:
        raise ValueError("sequence too short")
    return sequence


def record_hit(state, src, port, now, policy):
    """Record one observed knock and return the current attempt summary.

    The attempt advances one port at a time.  A repeated last port is
    ignored, any port that is not the next expected one resets the attempt
    (restarting at progress one when it happens to be the first port), and a
    hit from a different source than the one the attempt is bound to is
    refused outright.
    """
    sequence = _coerce_sequence(policy.get("sequence") or [])
    if not sequence:
        raise ValueError("policy has no sequence")
    port = _coerce_port(port)
    hits = _hits(state)

    bound = state.get("bound")
    if bound is None:
        state["bound"] = src
    elif bound != src:
        raise ValueError("attempt is bound to another source")

    # A repeat of the most recent hit is noise, not progress.
    if hits and hits[-1]["port"] == port:
        ports = _ports(state)
        return {
            "src": src,
            "hits": ports,
            "progress": len(ports),
            "complete": ports == sequence,
            "reset": False,
            "duplicate": True,
        }

    reset = False
    next_index = len(hits)
    if next_index >= len(sequence):
        # The previous attempt is already complete; this hit starts anew.
        hits.clear()
        next_index = 0
        reset = True

    if port != sequence[next_index]:
        # A wrong port wipes the attempt instead of contributing to it.
        hits.clear()
        reset = True
        if port == sequence[0]:
            hits.append({"port": port, "ts": float(now)})
    else:
        hits.append({"port": port, "ts": float(now)})

    ports = _ports(state)
    return {
        "src": src,
        "hits": ports,
        "progress": len(ports),
        "complete": ports == sequence,
        "reset": reset,
        "duplicate": False,
    }


def check_order(state, sequence):
    """Return whether the recorded hits correspond exactly to *sequence*."""
    expected = _coerce_sequence(sequence)
    hits = _ports(state)
    if len(hits) != len(expected):
        return False
    return hits == expected


def check_window(state, now, policy):
    """Return whether the attempt is still inside the configured window.

    ``window`` is measured in seconds from the first recorded hit, with the
    endpoints included.
    """
    hits = _hits(state)
    if not hits:
        return False
    window = policy.get("window")
    if not _valid_window(window):
        return False
    elapsed = float(now) - float(hits[0]["ts"])
    return elapsed <= float(window)


def consume(state, src, now, policy):
    """Consume a completed attempt and report whether access is granted."""
    sequence = _coerce_sequence(policy.get("sequence") or [])
    if not sequence:
        return _rejected(src, "sequence")
    hits = _hits(state)
    signature = tuple(sequence)
    used = state.setdefault("used", set())
    if signature in used:
        return _rejected(src, "replay")
    if state.get("bound") != src:
        return _rejected(src, "binding")
    if len(hits) != len(sequence):
        return _rejected(src, "order")
    if not check_order(state, sequence):
        return _rejected(src, "order")
    if not check_window(state, now, policy):
        return _rejected(src, "window")
    # Mark the credential spent before returning it, so the same sequence
    # can never open the door twice.
    used.add(signature)
    return _accepted(src, sequence)


def check_binding(state, src):
    """Return whether *src* is the source bound to this attempt."""
    bound = state.get("bound")
    return bound is not None and bound == src


def validate_policy(policy):
    """Return a list of policy problems, using stable machine-readable codes.

    A usable policy needs a sequence of at least ``min_len`` ports (never
    fewer than ``MIN_SEQUENCE``), a positive window, and single-use enabled.
    """
    issues = []
    sequence = policy.get("sequence")
    min_required = MIN_SEQUENCE
    configured = policy.get("min_len", MIN_SEQUENCE)
    if (
        isinstance(configured, int)
        and not isinstance(configured, bool)
        and configured > min_required
    ):
        min_required = configured
    if not isinstance(sequence, (list, tuple)) or len(sequence) < min_required:
        issues.append("sequence_too_short")

    window = policy.get("window")
    if not _valid_window(window):
        issues.append("missing_window")

    if policy.get("single_use") is not True:
        issues.append("replayable")
    return issues


def knock_batch(events, policy):
    """Validate a batch of knock events grouped by source.

    Each event is a mapping with src, port and now keys.  Every source gets
    its own attempt state, so progress never leaks from one source to
    another.  Consumption, however, is tracked per sequence across the whole
    batch: a sequence that opened the door once cannot be replayed by
    another source later in the same batch.  The returned mapping contains
    per-source consume results in first-seen order and a flat list of
    sources that were accepted.
    """
    states = {}
    order = []
    last_now = {}
    used = set()

    for event in events:
        src = event["src"]
        if src not in last_now:
            order.append(src)
        last_now[src] = float(event["now"])
        state = states.setdefault(src, {"used": used})
        record_hit(state, src, event["port"], event["now"], policy)

    results = {}
    for src in order:
        results[src] = consume(states[src], src, last_now[src], policy)

    accepted = [src for src in order if results[src]["accepted"]]
    return {"accepted": accepted, "results": results}
