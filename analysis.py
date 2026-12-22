"""What to do with each use of cryptography in an embedded device.

Reads the tables in `data/`, applies the decision rule, counts the secure-boot inventory, and
computes the dates and sizes quoted in the article. Standard library only.

    python3 analysis.py                 print the tables
    python3 analysis.py --curves256 80  assume that 256-bit curves give only 80 bits of security
    python3 analysis.py --json PATH     also write the results as JSON
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from datetime import date
from pathlib import Path

DATA = Path(__file__).resolve().parent / "data"

DATA_DATE = date(2026, 12, 22)  # the day data collection closed
TARGETS = {"2030": date(2030, 12, 31), "2035": date(2035, 12, 31)}
SERVICE_YEARS = (5, 10, 15, 20)
CLASSICAL_MINIMUM = 112  # bits: NIST does not accept less

RETIRE = "Retire now"
KEEP = "Keep"
MIGRATE = "Migrate now"
DECIDE = "Decide before production"
UPDATE = "Migrate by update"

LORAWAN = (51, 242)  # payload bytes per message in Europe: the slowest mode and the fast ones
IMAGE = 100_000  # bytes in the example update


def read(name: str) -> list[dict[str, str]]:
    with (DATA / f"{name}.csv").open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def years_until(target: date, start: date = DATA_DATE) -> float:
    return (target - start).days / 365.25


def decide(use: dict[str, str], horizon: float, curves256: int = 128) -> str:
    """The rule: four questions in order; the first one that gives an answer decides."""
    bits = int(use["classical_bits"])
    if use["curve_256"] == "yes":
        bits = min(bits, curves256)
    if bits < CLASSICAL_MINIMUM:
        return RETIRE
    if use["broken_by_shor"] == "no":
        return KEEP
    if use["protects"] == "secrecy" and float(use["lifetime_years"]) > horizon:
        return MIGRATE
    if use["locked_in"] == "yes":
        return DECIDE
    return UPDATE


def last_sale(target: date, years: int) -> date:
    """The last day to sell a product that serves for `years` and must be retired by `target`."""
    return target.replace(year=target.year - years)


def messages(size: int, payload: int) -> int:
    return -(-size // payload)


def lms_signature(n: int, w: int, h: int) -> int:
    """Bytes in an LMS signature (RFC 8554, section 5.4): q, OTS type, C, y[p], LMS type, and path."""
    p = {(32, 8): 34, (32, 4): 67, (24, 8): 26, (24, 4): 51}[(n, w)]
    return 4 + (4 + n + p * n) + 4 + h * n


def count(boot: list[dict[str, str]]) -> dict:
    """How many groups there are of each class, and how many manufacturers have at least one."""
    classes = Counter(row["class"] for row in boot)
    makers: dict[str, set[str]] = {}
    for row in boot:
        makers.setdefault(row["manufacturer"], set()).add(row["class"])
    makers.pop("OpenTitan", None)  # an open design, not a manufacturer
    resistant = {m for m, c in makers.items() if c & {"hybrid", "symmetric"}}
    announced = {m for m, c in makers.items() if "announced" in c} - resistant
    only_256 = [row for row in boot if row["only_256"] == "yes"]
    return {
        "groups": len(boot),
        "classical": classes["classical"],
        "hybrid": classes["hybrid"],
        "symmetric": classes["symmetric"],
        "announced": classes["announced"],
        "only_256": len(only_256),
        "manufacturers": len(makers),
        "manufacturers_with_classical": sum("classical" in c for c in makers.values()),
        "manufacturers_only_classical": len(makers) - len(resistant) - len(announced),
        "manufacturers_resistant": sorted(resistant),
        "manufacturers_announced": sorted(announced),
        "manufacturers_with_only_256": sorted({row["manufacturer"] for row in only_256}),
    }


def analyze(curves256: int = 128) -> dict:
    horizon = years_until(TARGETS["2035"])
    uses = [{**u, "decision": decide(u, horizon, curves256)} for u in read("primitives")]
    by_id = {u["id"]: u for u in uses}
    boot = read("boot")
    return {
        "date": DATA_DATE.isoformat(),
        "horizon": {k: round(years_until(t), 2) for k, t in TARGETS.items()},
        "uses": uses,
        "boot": boot,
        "count": count(boot),
        # In Silicon Labs chips, the ROM verifies a stage from the chipmaker, and that stage verifies the customer's.
        "count_without_silicon_labs": count([r for r in boot if r["manufacturer"] != "Silicon Labs"]),
        "last_sale": [
            {"years": y, **{k: last_sale(t, y).isoformat() for k, t in TARGETS.items()}} for y in SERVICE_YEARS
        ],
        "sizes": [
            {
                **s,
                "public_key": int(s["public_key"]),
                "signature": int(s["signature"]),
                "messages": [messages(int(s["signature"]), p) for p in LORAWAN],
                "overhead_percent": round(100 * int(s["signature"]) / IMAGE, 2),
            }
            for s in read("sizes")
        ],
        "image_messages": messages(IMAGE, LORAWAN[0]),
        "devices": [
            {**d, "service_years": int(d["service_years"]), "uses": [
                {"id": i, "use": by_id[i]["use"], "decision": by_id[i]["decision"]} for i in d["uses"].split("|")
            ]}
            for d in read("devices")
        ],
    }


def show(r: dict) -> None:
    print(f"Data as of {r['date']}. Years left until the end of 2030: {r['horizon']['2030']}; of 2035: {r['horizon']['2035']}.\n")
    print("Decision for each use")
    for u in r["uses"]:
        print(f"  {u['decision']:<26} {u['use']}  ({u['examples']})")
    c = r["count"]
    print(f"\nInventory: {c['groups']} groups; {c['classical']} classical only, {c['hybrid']} hybrid, "
          f"{c['symmetric']} symmetric, {c['announced']} announced")
    print(f"  only curves of 256 bits or fewer: {c['only_256']} groups, from {len(c['manufacturers_with_only_256'])} "
          f"manufacturers ({', '.join(c['manufacturers_with_only_256'])})")
    print(f"  manufacturers: {c['manufacturers']}; with at least one classical-only group, {c['manufacturers_with_classical']}; "
          f"with nothing else, {c['manufacturers_only_classical']}; resistant, {', '.join(c['manufacturers_resistant'])}; "
          f"announced, {', '.join(c['manufacturers_announced'])}")
    s = r["count_without_silicon_labs"]
    print(f"  without Silicon Labs: {s['classical']} of {s['groups']} classical only; {s['only_256']}, only curves of 256 bits or fewer")
    print("\nLast sale date, by years in service")
    for p in r["last_sale"]:
        print(f"  {p['years']:>2} years: {p['2030']} (target 2030)   {p['2035']} (target 2035)")
    print(f"\nSizes in bytes; LoRaWAN messages for the signature alone; overhead on a {IMAGE // 1000} kB image "
          f"({r['image_messages']} messages of {LORAWAN[0]} bytes)")
    for s in r["sizes"]:
        print(f"  {s['algorithm']:<28} key {s['public_key']:>5}  signature {s['signature']:>5}  "
              f"messages {s['messages'][0]:>3} / {s['messages'][1]:>2}  {s['overhead_percent']:>5}%")
    print("\nExample devices")
    for d in r["devices"]:
        print(f"  {d['name']} ({d['service_years']} years)")
        for u in d["uses"]:
            print(f"    {u['decision']:<26} {u['use']}")


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--curves256", type=int, default=128, metavar="BITS",
                   help="classical security assumed for 256-bit curves (default: 128)")
    p.add_argument("--json", type=Path, metavar="PATH", help="also write the results as JSON")
    a = p.parse_args()
    r = analyze(a.curves256)
    show(r)
    if a.curves256 != 128:
        before = {u["id"]: u["decision"] for u in analyze()["uses"]}
        changed = [u for u in r["uses"] if u["decision"] != before[u["id"]]]
        print(f"\nWith 256-bit curves at {a.curves256} bits, {len(changed)} uses change:")
        for u in changed:
            print(f"  {before[u['id']]} → {u['decision']}: {u['use']}")
    if a.json:
        a.json.write_text(json.dumps(r, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote {a.json}")


if __name__ == "__main__":
    main()
