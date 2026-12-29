import base64
import importlib.util
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

SERVER_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "c2", "server.py")
)


def _load_server_module():
    spec = importlib.util.spec_from_file_location("artexpot_c2_server", SERVER_PATH)
    mod = importlib.util.module_from_spec(spec)
    with mock.patch.object(sys, "argv", ["server.py"]):
        spec.loader.exec_module(mod)
    return mod


class TestSessionTaskDelivery(unittest.TestCase):
    def setUp(self):
        self.srv = _load_server_module()
        self.tmp = tempfile.TemporaryDirectory()
        self.v2 = os.path.join(self.tmp.name, "v2")
        os.makedirs(self.v2, exist_ok=True)
        self.srv.V2 = self.v2
        self.srv.SESS.clear()

        self.sid = bytes.fromhex("0123456789abcdef0123456789abcdef")
        self.sidhex = self.sid.hex()
        self.canary = "selftest-unit-1"
        self.kc = b"\x11" * 32
        self.ks = b"\x22" * 32
        self.srv.SESS[self.sid] = {
            "canary": self.canary,
            "kc": self.kc,
            "ks": self.ks,
            "q": 0,
            "end": time.time() + 600,
            "polls": 0,
        }

    def tearDown(self):
        self.tmp.cleanup()

    def _enqueue(self, tid, payload_text="task-body"):
        qdir = os.path.join(self.v2, "queue", self.sidhex)
        os.makedirs(qdir, exist_ok=True)
        blob = {
            "id": tid,
            "p": base64.b64encode(payload_text.encode()).decode(),
            "s": base64.b64encode(b"sig-" + tid.encode()).decode(),
        }
        path = os.path.join(qdir, tid + ".json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(blob, f)
        return path, blob

    def _send(self, msg):
        raw = b"\x02" + self.sid + self.srv.W(
            self.kc, b"c2s" + self.sid, json.dumps(msg).encode()
        )
        reply = self.srv.session(raw, "127.0.0.1", "unittest")
        self.assertIsNotNone(reply)
        return json.loads(self.srv.O(self.ks, b"s2c" + self.sid, reply))

    def _timeline_events(self):
        tl = os.path.join(self.v2, "timeline.jsonl")
        if not os.path.exists(tl):
            return []
        with open(tl, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    def test_hi_does_not_dequeue_queued_tasks(self):
        qpath, blob = self._enqueue("t-hi")

        resp_hi = self._send({"m": "hi", "q": 1, "pid": 123})
        self.assertEqual(resp_hi["t"], [])
        self.assertTrue(os.path.exists(qpath))
        self.assertFalse(
            os.path.exists(os.path.join(self.v2, "delivered", self.sidhex, "t-hi.json"))
        )
        self.assertEqual(
            [e for e in self._timeline_events() if e["ev"] == "delivered"], []
        )

        resp_poll = self._send({"m": "p", "q": 2})
        self.assertEqual(resp_poll["t"], [{"p": blob["p"], "s": blob["s"]}])
        self.assertFalse(os.path.exists(qpath))
        self.assertTrue(
            os.path.exists(os.path.join(self.v2, "delivered", self.sidhex, "t-hi.json"))
        )
        self.assertEqual(
            len([e for e in self._timeline_events() if e["ev"] == "delivered"]), 1
        )

    def test_result_and_rejection_do_not_dequeue_queued_tasks(self):
        qpath, blob = self._enqueue("t-next")

        resp_r = self._send({"m": "r", "q": 1, "id": "t-prev", "rc": 0, "o": "ok"})
        self.assertEqual(resp_r["t"], [])
        self.assertTrue(os.path.exists(qpath))

        resp_x = self._send({"m": "x", "q": 2, "id": "t-bad", "why": "expired"})
        self.assertEqual(resp_x["t"], [])
        self.assertTrue(os.path.exists(qpath))

        resp_poll = self._send({"m": "p", "q": 3})
        self.assertEqual(resp_poll["t"], [{"p": blob["p"], "s": blob["s"]}])
        self.assertFalse(os.path.exists(qpath))

    def test_bye_and_unknown_message_do_not_dequeue_queued_tasks(self):
        qpath, _ = self._enqueue("t-bye")

        resp_other = self._send({"m": "other", "q": 1})
        self.assertEqual(resp_other["t"], [])
        self.assertTrue(os.path.exists(qpath))

        resp_bye = self._send({"m": "bye", "q": 2})
        self.assertEqual(resp_bye["t"], [])
        self.assertTrue(os.path.exists(qpath))

    def test_concurrent_deliver_does_not_race_or_duplicate(self):
        expected = set()
        for i in range(6):
            _, blob = self._enqueue(f"t-{i:02d}", payload_text=f"body-{i}")
            expected.add(blob["p"])

        barrier = threading.Barrier(4)
        delivered = []
        errors = []
        out_lock = threading.Lock()

        def worker():
            try:
                barrier.wait(timeout=5)
                items = self.srv._deliver(self.sidhex, self.canary)
                with out_lock:
                    delivered.extend(items)
            except BaseException as exc:
                with out_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=5)

        self.assertEqual(errors, [])
        payloads = [item["p"] for item in delivered]
        self.assertEqual(len(payloads), len(expected))
        self.assertEqual(set(payloads), expected)


if __name__ == "__main__":
    unittest.main()
