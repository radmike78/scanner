import json
import unittest
from types import SimpleNamespace

import route_reporter as reporter


class RouteReporting(unittest.TestCase):
    def test_scope_minimization(self):
        events = [{"type": "http.response.start", "status": 204},
                  {"type": "http.response.body", "body": b"private"}]
        app = SimpleNamespace(status_code=401, data="private")
        s = reporter.Session({
            "one": (b"wsgi", lambda: (reporter.wsgi(app), False)),
            "two": (b"asgi", lambda: (reporter.asgi(events), None)),
            "bad": (b"bad", lambda: (reporter.asgi(events[:1]), True)),
        })

        def frame(name, digit):
            return json.dumps({"id": name, "nonce": digit * 64}).encode() + b"\n"

        for bad in (frame("other", "a"), frame("one", "X"),
                    b'{"id":"one",' + frame("one", "a")[1:],
                    b'{"command":"unknown",' + frame("one", "a")[1:]):
            with self.assertRaises(ValueError):
                s.reply(bad)
        first = json.loads(s.reply(frame("one", "a")))
        self.assertEqual(first, {"id": "one", "nonce": "a" * 64, "status": 401,
                                 "audited": False, "implementation_sha256": s.inventory()["one"]})
        for replay in (frame("one", "b"), frame("two", "a")):
            with self.assertRaises(ValueError):
                s.reply(replay)
        other = s.reply(frame("two", "b"))
        self.assertNotIn(b"private", other)
        self.assertNotIn(b"audited", other)
        self.assertEqual(json.loads(other)["status"], 204)
        self.assertEqual(json.loads(s.reply(frame("bad", "c")))["failure"], "error")

    def test_bad_sequences(self):
        start = {"type": "http.response.start", "status": 403}
        end = {"type": "http.response.body"}
        for events in ([], [end], [start, start], [start, end, end], [start],
                       [start, dict(end, more_body=True)], [dict(start, status=100), end]):
            with self.assertRaises(ValueError):
                reporter.asgi(events)
