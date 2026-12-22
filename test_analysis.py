"""Tests for the analysis: the rule, the inventory, the dates, and the sizes.

    python3 -m unittest -v          (the OpenSSL test is skipped without OpenSSL 3.5 or later)
"""

import re
import shutil
import subprocess
import tempfile
import unittest
from datetime import date
from pathlib import Path

import analysis as a

BASE = {"classical_bits": "128", "broken_by_shor": "yes", "protects": "authenticity",
        "lifetime_years": "", "locked_in": "no", "curve_256": "no"}


def use(**changes):
    return {**BASE, **changes}


class Rule(unittest.TestCase):
    H = 9.0

    def test_each_question_decides(self):
        cases = [
            (use(classical_bits="80"), a.RETIRE),
            (use(classical_bits="112"), a.UPDATE),  # 112 bits is still accepted
            (use(broken_by_shor="no"), a.KEEP),
            (use(protects="secrecy", lifetime_years="20"), a.MIGRATE),
            (use(protects="secrecy", lifetime_years="1"), a.UPDATE),
            (use(locked_in="yes"), a.DECIDE),
            (use(), a.UPDATE),
        ]
        for u, expected in cases:
            with self.subTest(u):
                self.assertEqual(a.decide(u, self.H), expected)

    def test_order_matters(self):
        # A weak primitive is retired even if Shor does not break it or it is locked into the chip.
        self.assertEqual(a.decide(use(classical_bits="80", broken_by_shor="no", locked_in="yes"), self.H), a.RETIRE)
        # What Shor does not break is kept even if it is locked into the chip.
        self.assertEqual(a.decide(use(broken_by_shor="no", locked_in="yes"), self.H), a.KEEP)

    def test_a_secret_that_expires_on_the_target_is_not_urgent(self):
        self.assertEqual(a.decide(use(protects="secrecy", lifetime_years="9"), 9.0), a.UPDATE)

    def test_a_closer_target_never_relaxes_a_decision(self):
        for years in range(1, 30):
            u = use(protects="secrecy", lifetime_years=str(years))
            urgent = [a.decide(u, h) == a.MIGRATE for h in range(30, 0, -1)]
            self.assertEqual(urgent, sorted(urgent))

    def test_weakened_256_bit_curves(self):
        before, after = a.analyze(128)["uses"], a.analyze(80)["uses"]
        changed = {u["id"] for u, v in zip(before, after) if u["decision"] != v["decision"]}
        self.assertEqual(changed, {u["id"] for u in before if u["curve_256"] == "yes"})
        self.assertTrue(all(v["decision"] == a.RETIRE for v in after if v["curve_256"] == "yes"))


class Inventory(unittest.TestCase):
    rows = a.read("boot")

    def test_complete_rows(self):
        self.assertEqual([r["id"] for r in self.rows], [f"F{i}" for i in range(1, len(self.rows) + 1)])
        for r in self.rows:
            with self.subTest(r["id"]):
                self.assertIn(r["class"], {"classical", "hybrid", "symmetric", "announced"})
                self.assertIn(r["only_256"], {"yes", "no", "na"})
                # `only_256` is answered for classical rows, and only for them.
                self.assertEqual(r["only_256"] == "na", r["class"] != "classical")
                self.assertRegex(r["url"], r"^https://")
                self.assertTrue(r["quote"] and r["document"] and r["location"])

    def test_only_256_agrees_with_the_algorithms(self):
        others = re.compile(r"RSA|P-384|P-521")
        for r in self.rows:
            if r["class"] == "classical":
                with self.subTest(r["id"]):
                    self.assertEqual(r["only_256"] == "yes", not others.search(r["algorithms"]))

    def test_figures_in_the_article(self):
        c = a.count(self.rows)
        self.assertEqual((c["groups"], c["classical"], c["hybrid"], c["symmetric"], c["announced"]), (25, 19, 2, 2, 2))
        self.assertEqual(c["only_256"], 8)
        self.assertEqual((c["manufacturers"], c["manufacturers_with_classical"], c["manufacturers_only_classical"]), (10, 9, 5))
        self.assertEqual(len(c["manufacturers_with_only_256"]), 7)
        self.assertEqual(c["manufacturers_resistant"], ["NXP", "Renesas", "TI"])
        self.assertEqual(c["manufacturers_announced"], ["Infineon", "Microchip"])

    def test_without_silicon_labs(self):
        s = a.analyze()["count_without_silicon_labs"]
        self.assertEqual((s["groups"], s["classical"], s["only_256"], len(s["manufacturers_with_only_256"])), (24, 18, 7, 6))


class Dates(unittest.TestCase):
    def test_last_sale(self):
        self.assertEqual(a.last_sale(a.TARGETS["2035"], 10), date(2025, 12, 31))
        self.assertEqual(a.last_sale(a.TARGETS["2030"], 5), date(2025, 12, 31))

    def test_sold_that_day_it_just_makes_it(self):
        for target in a.TARGETS.values():
            for years in range(1, 26):
                sale = a.last_sale(target, years)
                self.assertEqual(sale.replace(year=sale.year + years), target)

    def test_longer_service_means_an_earlier_date(self):
        dates = [a.last_sale(a.TARGETS["2035"], y) for y in range(1, 26)]
        self.assertEqual(dates, sorted(dates, reverse=True))

    def test_minimum_support_under_the_cra(self):
        # Sold the day the Cyber Resilience Act applies, with its minimum of five years of support.
        end = date(2027 + 5, 12, 11)
        self.assertTrue(a.TARGETS["2030"] < end < a.TARGETS["2035"])


class Sizes(unittest.TestCase):
    by_id = {s["id"]: s for s in a.read("sizes")}

    def test_lms(self):
        self.assertEqual(int(self.by_id["lms_h10"]["signature"]), a.lms_signature(24, 8, 10))
        self.assertEqual(int(self.by_id["lms_h10"]["public_key"]), 4 + 4 + 16 + 24)
        # The signature in the first test case of RFC 9858 (SHA-256/192, W8, H5) is 780 bytes long.
        self.assertEqual(a.lms_signature(24, 8, 5), 780)

    def test_messages(self):
        self.assertEqual([a.messages(n, 51) for n in (0, 1, 51, 52, 102, 103)], [0, 1, 1, 2, 2, 3])

    def test_openssl(self):
        """The sizes in the table are the ones OpenSSL really produces."""
        ssl = shutil.which("openssl")
        listed = subprocess.run([ssl, "list", "-signature-algorithms"], capture_output=True, text=True).stdout if ssl else ""
        if "ML-DSA-44" not in listed:
            self.skipTest("needs OpenSSL 3.5 or later")
        names = {"ml_dsa_44": "ML-DSA-44", "ml_dsa_65": "ML-DSA-65", "ml_dsa_87": "ML-DSA-87",
                 "slh_dsa_128s": "SLH-DSA-SHA2-128s"}
        for i, name in names.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                key, message, signature = (Path(d) / n for n in ("k.pem", "m", "s"))
                message.write_bytes(b"test")
                subprocess.run([ssl, "genpkey", "-algorithm", name, "-out", key], check=True, capture_output=True)
                subprocess.run([ssl, "pkeyutl", "-sign", "-inkey", key, "-rawin", "-in", message, "-out", signature],
                               check=True, capture_output=True)
                text = subprocess.run([ssl, "pkey", "-in", key, "-noout", "-text_pub"],
                                      check=True, capture_output=True, text=True).stdout
                public = len(re.findall(r"\b[0-9a-f]{2}\b", text.split("pub:")[1]))
                self.assertEqual(signature.stat().st_size, int(self.by_id[i]["signature"]))
                self.assertEqual(public, int(self.by_id[i]["public_key"]))


if __name__ == "__main__":
    unittest.main()
