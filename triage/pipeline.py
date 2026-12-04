"""Ingest -> group -> triage each group -> write tickets -> summary."""
from __future__ import annotations

import json
import os
from pathlib import Path

from .agent import RuleAgent
from .ingest import AlertGroup, group_alerts, load_alerts
from .tools import ApprovalQueue, Toolbox

# Assumptions behind the "analyst minutes saved" estimate. They are illustrative, not measured.
MANUAL_MIN_PER_ALERT = 5          # open alert, look up IP, check asset, decide
REVIEW_MIN = {"close": 1, "escalate": 3, "contain": 5}  # analyst still reviews every agent ticket


def write_ticket(group: AlertGroup, result: dict, out_dir: Path) -> dict:
    d = group.decision
    s = group.summary()
    ticket = {
        "ticket_id": f"TRI-{group.id}",
        "group": s,
        "alert_ids": [a.id for a in group.alerts],
        "decision": d,
        "decided_by": result["decided_by"],
        "model": result.get("model"),
        "fallback_reason": result.get("fallback_reason"),
        "evidence": result["trace"],
        "agent_notes": result.get("agent_notes", ""),
    }
    tdir = out_dir / "tickets"
    tdir.mkdir(parents=True, exist_ok=True)
    (tdir / f"{ticket['ticket_id']}.json").write_text(json.dumps(ticket, indent=2, default=str))

    lines = [
        f"# {ticket['ticket_id']}: {s['signature']}",
        "",
        "| Field | Value |", "|---|---|",
        f"| Verdict | **{d['verdict']}** |",
        f"| Severity | **{d['severity']}** |",
        f"| Recommended action | **{d['action']}** |",
        f"| MITRE ATT&CK | {d['mitre_technique_id'] if d['mitre_technique_id'] == 'N/A' else d['mitre_technique_id'] + ' ' + d['mitre_technique_name']} |",
        f"| Alerts | {s['alert_count']} ({', '.join(ticket['alert_ids'])}) |",
        f"| Source -> destination | {s['src_ip']} -> {', '.join(s['dest_ips'])} ports {s['dest_ports']} |",
        f"| Window | {s['first_seen']} to {s['last_seen']} |",
        f"| Decided by | {ticket['decided_by']}{' (' + ticket['model'] + ')' if ticket['model'] else ''} |",
        "",
        "## Reasoning", "", d["reasoning"], "",
    ]
    if ticket["fallback_reason"]:
        lines += [f"> LLM fallback: {ticket['fallback_reason']}", ""]
    if d["gate_notes"]:
        lines += ["## Approval gate", ""] + [f"- {n}" for n in d["gate_notes"]] + [""]
    if d.get("proposed_rules"):
        lines += ["Proposed firewall rules (not applied):", "", "```"] + list(d["proposed_rules"].values()) + ["```", ""]
    lines += ["## Evidence gathered", ""]
    for i, step in enumerate(ticket["evidence"], 1):
        if step["tool"] == "recommend_action":
            continue
        lines.append(f"{i}. `{step['tool']}({json.dumps(step['input'])})`")
        lines.append(f"   -> `{json.dumps(step['output'], default=str)[:400]}`")
    (tdir / f"{ticket['ticket_id']}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return ticket


def make_agent(offline: bool, model: str | None):
    if offline or not os.environ.get("ANTHROPIC_API_KEY"):
        return RuleAgent()
    try:
        from .agent import ClaudeAgent
        return ClaudeAgent(model=model) if model else ClaudeAgent()
    except ImportError:
        return RuleAgent()


def run(inputs: list[str], out_dir: str | Path = "out", data_dir: str | Path = "data",
        offline: bool = False, model: str | None = None, log=print) -> dict:
    out_dir, data_dir = Path(out_dir), Path(data_dir)
    alerts = [a for p in inputs for a in load_alerts(p)]
    groups = group_alerts(alerts)
    agent = make_agent(offline, model)
    # each run triages a fresh batch: clear the previous run's tickets and queue
    for old in (out_dir / "tickets").glob("TRI-*.*"):
        old.unlink()
    (out_dir / "approval_queue.json").unlink(missing_ok=True)
    queue = ApprovalQueue(out_dir / "approval_queue.json")
    toolbox = Toolbox(alerts, data_dir, queue, offline=agent.name == "rules")
    log(f"Loaded {len(alerts)} alerts from {len(inputs)} file(s) -> {len(groups)} groups. Agent: {agent.name}")

    tickets = []
    for g in groups:
        result = agent.triage(g, toolbox)
        t = write_ticket(g, result, out_dir)
        tickets.append(t)
        d = g.decision
        log(f"  {t['ticket_id']}  {d['action']:<8} {d['severity']:<8} {d['mitre_technique_id']:<9} "
            f"{g.summary()['signature'][:60]}  [{result['decided_by']}]")

    counts = {a: sum(1 for t in tickets if t["decision"]["action"] == a) for a in ("close", "escalate", "contain")}
    manual = len(alerts) * MANUAL_MIN_PER_ALERT
    review = sum(REVIEW_MIN[t["decision"]["action"]] for t in tickets)
    summary = {
        "alerts_in": len(alerts), "groups": len(groups),
        "closed": counts["close"], "escalated": counts["escalate"], "contain_proposed": counts["contain"],
        "pending_approvals": [i for i in queue.items if i["status"] == "pending_approval"],
        "est_analyst_minutes_saved": manual - review,
        "estimate_assumptions": f"{MANUAL_MIN_PER_ALERT} min manual triage per alert vs. review time per ticket "
                                f"{REVIEW_MIN}; illustrative, not measured",
        "agent": agent.name,
    }
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2))

    log("\n=== Triage summary ===")
    log(f"Alerts in: {summary['alerts_in']}   Groups (tickets): {summary['groups']}")
    log(f"Closed: {summary['closed']}   Escalated: {summary['escalated']}   Contain proposed: {summary['contain_proposed']}")
    for item in summary["pending_approvals"]:
        log(f"  PENDING APPROVAL {item['id']}: block {item['ip']} (groups {', '.join(item['group_ids'])})")
        log(f"    proposed rule: {item['proposed_rules']['iptables']}")
    log(f"Est. analyst minutes saved: ~{summary['est_analyst_minutes_saved']} ({summary['estimate_assumptions']})")
    log(f"Tickets written to {out_dir / 'tickets'}; approval queue at {queue.path}")
    log("No containment was executed. Approve with: python -m triage approve <APR-id> --analyst <name>")
    return summary
