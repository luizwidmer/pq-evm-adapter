# SPDX-License-Identifier: MIT
"""Offline receipt accounting checks. No RPC, Geth or Anvil required."""

import json
from pathlib import Path
from runpy import run_path
import unittest

ROOT = Path(__file__).resolve().parents[1]
action_costs = run_path(str(ROOT / "scripts/geth-44.py"))["action_costs"]


def reports(name="parallel-optimized"):
    return json.loads((ROOT / f"docs/mldsa44-{name}.json").read_text(encoding="utf-8"))


class TestActionCosts(unittest.TestCase):
    def test_historical_receipts(self):
        for profile, count in [("osaka", 5), ("parallel", 4), ("parallel-optimized", 3)]:
            runs = reports(profile)
            self.assertEqual(len(runs), count)
            for report in runs:
                costs = action_costs(report["receipts"])
                self.assertEqual(len(costs), 8)
                for name, cost in costs.items():
                    self.assertNotIn("feeWei", cost)
                    self.assertEqual(cost["actions"], 8 if name.endswith("-batch8") else 1)
                    self.assertEqual(cost["gasPerAction"] * cost["actions"], cost["gasUsed"])
                    self.assertEqual(cost["headroomBytes"] + cost["signedBytes"], 128 * 1024)
                self.assertEqual(sum(c["gasUsed"] for c in costs.values()),
                                 sum(r["gasUsed"] for r in report["receipts"][6:]))

    def test_exact_fee_and_pool_boundary(self):
        receipts = reports()[0]["receipts"]
        r = receipts[6]
        price = 10**12 + 1
        fee = str(r["gasUsed"] * price)
        r.update(signedBytes=127*1024, effectiveGasPriceWei=str(price), feeWei=fee)
        cost = action_costs(receipts)[r["name"]]
        self.assertEqual(cost["feeWei"], fee)
        self.assertEqual(cost["headroomBytes"], 1024)

    def test_inconsistent_receipts(self):
        receipts = reports()[0]["receipts"]
        with self.assertRaises(AssertionError):
            action_costs(receipts[:-1])
        for change in (dict(transactionHash=receipts[0]["transactionHash"]), dict(signedBytes=127*1024 + 1),
                       dict(eventMatched=False), dict(status=0), dict(admitted=False), dict(headroomBytes=0),
                       dict(nonce=0), dict(value=0), dict(name="unknown"), dict(feeWei="0"),
                       dict(feeWei="1", effectiveGasPriceWei="1")):
            with self.subTest(change=change), self.assertRaises(AssertionError):
                action_costs(receipts[:-1] + [{**receipts[-1], **change}])


if __name__ == "__main__":
    unittest.main()
