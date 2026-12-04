import argparse
import json
import sys
from pathlib import Path

from .pipeline import run
from .tools import ApprovalQueue


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m triage", description="Agentic IDS alert triage")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="triage alert files (Suricata eve.json and/or Snort fast-alert)")
    r.add_argument("inputs", nargs="+")
    r.add_argument("--offline", action="store_true", help="rule-based agent, mock intel, no network")
    r.add_argument("--model", default=None, help="Claude model ID (default claude-opus-5-5 or $TRIAGE_MODEL)")
    r.add_argument("--out", default="out")
    r.add_argument("--data", default="data", help="folder with asset_inventory.json and ip_reputation_mock.json")

    q = sub.add_parser("approvals", help="list the containment approval queue")
    q.add_argument("--out", default="out")

    a = sub.add_parser("approve", help="record a human approval (does not apply any firewall change)")
    a.add_argument("approval_id")
    a.add_argument("--analyst", required=True)
    a.add_argument("--out", default="out")

    args = p.parse_args(argv)
    if sys.stdout.encoding and sys.stdout.encoding.lower() != "utf-8":
        sys.stdout.reconfigure(errors="replace")

    if args.cmd == "run":
        run(args.inputs, out_dir=args.out, data_dir=args.data, offline=args.offline, model=args.model)
    elif args.cmd == "approvals":
        print(json.dumps(ApprovalQueue(Path(args.out) / "approval_queue.json").items, indent=2))
    else:
        item = ApprovalQueue(Path(args.out) / "approval_queue.json").approve(args.approval_id, args.analyst)
        print(f"{item['id']} approved by {item['approved_by']}. Apply through your change process:")
        for name, rule in item["proposed_rules"].items():
            print(f"  [{name}] {rule}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
