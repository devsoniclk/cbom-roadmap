"""cbom-roadmap: CycloneDX CBOM in, costed post-quantum migration roadmap out."""
import argparse, json, sys
from .core import load_cbom, work_items, schedule, inventory_summary


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cbom-roadmap", description=__doc__)
    ap.add_argument("cbom", help="CycloneDX 1.6 JSON with cryptographic-asset components and dependencies")
    ap.add_argument("--capacity", type=float, default=320, help="engineer hours per wave")
    ap.add_argument("--rate", type=float, default=0.0, help="cost per engineer hour")
    ap.add_argument("--wave-weeks", type=int, default=4)
    ap.add_argument("--effort", help="JSON overriding default hours per asset type")
    ap.add_argument("--format", choices=["text", "markdown", "json"], default="text")
    a = ap.parse_args(argv)
    try:
        cb = load_cbom(a.cbom)
        eff = json.load(open(a.effort)) if a.effort else None
        items = work_items(cb, a.rate, eff)
        waves = schedule(items, a.capacity)
    except (OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr); return 2
    inv = inventory_summary(cb)
    total_h = sum(i["hours"] for i in items.values())
    if a.format == "json":
        print(json.dumps({"inventory": inv, "items": items, "waves": waves}, indent=2)); return 0
    md = a.format == "markdown"
    print(("# Post-quantum migration roadmap\n" if md else "") +
          f"inventory: " + ", ".join(f"{k} {v}" for k, v in sorted(inv.items())))
    print(f"{len(items)} systems to migrate, {total_h:,.0f} engineer hours" + (f", {total_h * a.rate:,.0f} total" if a.rate else "")
          + f", {len(waves)} waves (~{len(waves) * a.wave_weeks} weeks at {a.capacity:.0f} h per wave)")
    for w in waves:
        print(("\n## " if md else "\n") + f"Wave {w['wave']} (weeks {(w['wave'] - 1) * a.wave_weeks + 1}-{w['wave'] * a.wave_weeks}): "
              f"{w['hours']:.0f} h" + (f", {w['cost']:,.0f}" if a.rate else ""))
        for r in w["items"]:
            it = items[r]
            f = "; ".join(f"{x['asset']} ({x['status']}, {x['kind']})" for x in it["findings"])
            print(f"{'- ' if md else '  '}{it['name']} [score {it['score']}, {it['hours']} h]: {f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
