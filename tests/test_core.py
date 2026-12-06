import os, unittest
from cbom_roadmap.core import load_cbom, classify, work_items, schedule
EX = os.path.join(os.path.dirname(__file__), "..", "examples", "cbom.json")


def alg(name, **ap):
    return {"type": "cryptographic-asset", "name": name, "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": ap}}


class T(unittest.TestCase):
    def setUp(self):
        self.cb = load_cbom(EX)

    def test_classify(self):
        self.assertEqual(classify(alg("RSA-2048"))["status"], "quantum-vulnerable")
        self.assertEqual(classify(alg("ML-KEM-768"))["status"], "pq-safe")
        self.assertEqual(classify(alg("X25519MLKEM768"))["status"], "hybrid")
        self.assertEqual(classify(alg("SHA-1"))["status"], "classically-weak")
        self.assertEqual(classify(alg("AES-256", primitive="ae"))["status"], "ok")
        self.assertEqual(classify(alg("ECDSA", primitive="signature"))["kind"], "signature")
        self.assertEqual(classify(alg("custom", primitive="pke", nistQuantumSecurityLevel=0))["status"], "quantum-vulnerable")

    def test_items(self):
        it = work_items(self.cb, hour_rate=100)
        self.assertNotIn("app-new", it)
        self.assertIn("lib-crypto", it)
        self.assertEqual(it["app-payments"]["blocked_by"], ["lib-crypto"])
        self.assertGreater(it["app-records"]["score"], it["app-build"]["score"])
        self.assertEqual(it["app-build"]["cost"], it["app-build"]["hours"] * 100)

    def test_schedule_respects_deps(self):
        it = work_items(self.cb)
        waves = schedule(it, capacity_hours=100)
        where = {r: w["wave"] for w in waves for r in w["items"]}
        self.assertLess(where["lib-crypto"], where["app-payments"])
        self.assertLess(where["lib-crypto"], where["app-records"])
        self.assertEqual(set(where), set(it))

    def test_cycle(self):
        items = {"a": {"blocked_by": ["b"], "score": 1, "hours": 1, "cost": 0},
                 "b": {"blocked_by": ["a"], "score": 1, "hours": 1, "cost": 0}}
        with self.assertRaises(ValueError):
            schedule(items)

    def test_oversized_item_still_scheduled(self):
        items = {"a": {"blocked_by": [], "score": 1, "hours": 999, "cost": 0}}
        self.assertEqual(schedule(items, 10)[0]["items"], ["a"])


if __name__ == "__main__":
    unittest.main()
