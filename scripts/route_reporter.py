"""Application-owned, offline adapters for krino-routes v2.

Only an already-authorized test harness supplies callables. This module has
no executable entry point, target input, HTTP client or discovery logic.
"""
import hashlib
import json
import re


def _fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate challenge member")
    return obj


def _status(value):
    if type(value) is not int or not 200 <= value <= 599:
        raise ValueError("missing final HTTP status")
    return value


def wsgi(result):
    """Record a completed WSGI test response, such as a Flask test result."""
    return _status(result.status_code)


def asgi(events):
    """Read the ASGI send events captured by an existing in-process test."""
    status = None
    ended = False
    for i, event in enumerate(events):
        if i >= 256 or ended:
            raise ValueError("response limit exceeded")
        if status is None and event["type"] == "http.response.start":
            status = _status(event["status"])
            if event.get("trailers", False) is not False:
                raise ValueError("trailers are unsupported")
        elif status is not None and event["type"] == "http.response.body":
            more = event.get("more_body", False)
            if type(more) is not bool:
                raise ValueError("invalid body marker")
            ended = not more
        else:
            raise ValueError("invalid response sequence")
    if not ended:
        raise ValueError("incomplete response")
    return status


class Session:
    """One bounded set of approved owner tests per private pipe session."""

    def __init__(self, cases):
        self._tests = {}
        self._pins = {}
        self._seen = set()
        if not 1 <= len(cases) <= 256:
            raise ValueError("invalid case count")
        for name, (implementation, test) in cases.items():
            if (not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", name)
                    or type(implementation) is not bytes or not implementation
                    or not callable(test)):
                raise ValueError("invalid local test")
            self._pins[name] = hashlib.sha256(implementation).hexdigest()
            self._tests[name] = test

    def inventory(self):
        return self._pins.copy()

    def reply(self, line):
        """Return a single LF-terminated response or reject the challenge."""
        if (not isinstance(line, bytes) or len(line) > 256 or
                not line.endswith(b"\n") or line.count(b"\n") != 1):
            raise ValueError("invalid challenge frame")
        obj = json.loads(line.decode("ascii"), object_pairs_hook=_fields)
        if not isinstance(obj, dict) or set(obj) != {"id", "nonce"}:
            raise ValueError("invalid challenge")
        name, nonce = obj["id"], obj["nonce"]
        if (type(name) is not str or name not in self._tests
                or type(nonce) is not str or not re.fullmatch("[a-f0-9]{64}", nonce)
                or nonce in self._seen):
            raise ValueError("unknown or repeated challenge")
        self._seen.add(nonce)
        test = self._tests.pop(name)
        obj["implementation_sha256"] = self._pins[name]
        try:
            status, audited = test()
            if audited is not None and type(audited) is not bool:
                raise ValueError("invalid audit marker")
            obj["status"] = _status(status)
            if audited is not None:
                obj["audited"] = audited
        except Exception:
            obj["failure"] = "error"
        return json.dumps(obj, separators=(",", ":")).encode("ascii") + b"\n"
