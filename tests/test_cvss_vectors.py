import importlib.util
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("cvss", Path(__file__).resolve().parents[1] / "app" / "cvss.py")
cvss = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cvss)

BASE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


class VectorTests(unittest.TestCase):
    def test_known_scores(self):
        self.assertEqual(cvss.score_desde_vector(BASE), 9.8)
        self.assertEqual(cvss.score_desde_vector(BASE.replace("C:H/I:H/A:H", "C:N/I:N/A:N")), 0.0)

    def test_any_order_and_optional_metrics(self):
        prefix, *metrics = BASE.split("/")
        self.assertEqual(cvss.score_desde_vector("/".join([prefix] + list(reversed(metrics)) + ["E:F", "RL:X"])), 9.8)

    def test_malformed(self):
        for vector in (BASE + "/AV:L", BASE + "/E:F/E:X", BASE + "/Z:X", BASE + "/",
                       BASE.replace("S:U", "S:Z"), BASE.replace("CVSS:3.1/", ""),
                       BASE.replace("/A:H", ""), BASE + "/RL:Z", BASE + "/garbage"):
            with self.subTest(vector=vector):
                self.assertIsNone(cvss.score_desde_vector(vector))


if __name__ == "__main__":
    unittest.main()
