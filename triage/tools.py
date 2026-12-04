"""The agent's tools. The agent (LLM or rule-based) can only reach the functions in Toolbox.HANDLERS,
and the only "action" tool, recommend_action, never touches a firewall: containment goes to a
human approval queue."""
from __future__ import annotations

import ipaddress
import json
import os
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .ingest import Alert

ACTIONS = ("close", "escalate", "contain")
VERDICTS = ("benign", "false_positive", "suspicious", "true_positive")
SEVERITIES = ("low", "medium", "high", "critical")

# JSON schemas sent to Claude. strict=True makes the API guarantee inputs match the schema.
TOOL_SCHEMAS = [
    {
        "name": "lookup_ip_reputation",
        "description": "Look up threat-intel reputation for a public IP address (AbuseIPDB / VirusTotal, or the offline "
                       "mock table). Returns an abuse score 0-100, known categories and the data source. "
                       "Private/internal IPs return no reputation; use get_asset_context for those.",
        "strict": True,
        "input_schema": {"type": "object", "additionalProperties": False, "required": ["ip"],
                         "properties": {"ip": {"type": "string", "description": "IPv4 address"}}},
    },
    {
        "name": "get_related_alerts",
        "description": "Find other alerts in this batch that share an IP (as source or destination) or a signature "
                       "with the given values, within a time window around the alert group being triaged. Use it "
                       "to see whether an IP is part of a wider campaign (e.g. a scan followed by an exploit).",
        "strict": True,
        "input_schema": {"type": "object", "additionalProperties": False,
                         "required": ["ip", "signature_id", "window_minutes"],
                         "properties": {
                             "ip": {"type": "string", "description": "IP to match as src or dest; empty string to skip"},
                             "signature_id": {"type": "integer", "description": "Signature ID to match; 0 to skip"},
                             "window_minutes": {"type": "integer", "description": "Minutes either side, 1-1440"}}},
    },
    {
        "name": "get_asset_context",
        "description": "Look up an internal IP in the asset inventory: hostname, role, business criticality, owner, and "
                       "flags such as authorized_scanner. Returns found=false for IPs not in the inventory.",
        "strict": True,
        "input_schema": {"type": "object", "additionalProperties": False, "required": ["ip"],
                         "properties": {"ip": {"type": "string"}}},
    },
    {
        "name": "recommend_action",
        "description": "Record the final triage decision for this alert group. Call exactly once, last. "
                       "'close' = benign/false positive, no follow-up. 'escalate' = hand to a human analyst. "
                       "'contain' = propose blocking target_ip at the perimeter firewall; this is NOT executed, it is "
                       "queued for human approval, and is refused for internal or allow-listed IPs.",
        "strict": True,
        "input_schema": {
            "type": "object", "additionalProperties": False,
            "required": ["action", "verdict", "severity", "mitre_technique_id", "mitre_technique_name",
                         "target_ip", "reasoning"],
            "properties": {
                "action": {"type": "string", "enum": list(ACTIONS)},
                "verdict": {"type": "string", "enum": list(VERDICTS)},
                "severity": {"type": "string", "enum": list(SEVERITIES)},
                "mitre_technique_id": {"type": "string", "description": "e.g. T1190, or 'N/A' if benign"},
                "mitre_technique_name": {"type": "string", "description": "e.g. Exploit Public-Facing Application"},
                "target_ip": {"type": "string", "description": "IP to block when action=contain, else empty string"},
                "reasoning": {"type": "string", "description": "2-5 sentences citing the evidence gathered"},
            },
        },
    },
]


def is_internal(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    # TEST-NET ranges are "private" to Python but stand in for public attackers in the sample data.
    test_nets = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    if any(addr in n for n in test_nets):
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


class ApprovalQueue:
    """Containment proposals wait here for a named human. Nothing in this project applies a block."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.items: list[dict] = json.loads(self.path.read_text()) if self.path.exists() else []

    def propose(self, ip: str, group_id: str, reason: str) -> dict:
        for item in self.items:  # one pending proposal per IP
            if item["ip"] == ip and item["status"] == "pending_approval":
                item["group_ids"].append(group_id)
                self.save()
                return item
        item = {
            "id": f"APR-{len(self.items) + 1:03d}",
            "ip": ip,
            "group_ids": [group_id],
            "status": "pending_approval",
            "proposed_at": datetime.now(timezone.utc).isoformat(),
            "reason": reason,
            "proposed_rules": {
                "iptables": f"iptables -I FORWARD -s {ip} -j DROP && iptables -I FORWARD -d {ip} -j DROP",
                "pan_os": (f"set address blk-{ip.replace('.', '-')} ip-netmask {ip}/32; "
                           f"set address-group agentic-triage-blocklist static blk-{ip.replace('.', '-')}  "
                           "# group is referenced by an existing deny rule"),
            },
            "approved_by": None,
        }
        self.items.append(item)
        self.save()
        return item

    def approve(self, approval_id: str, analyst: str) -> dict:
        for item in self.items:
            if item["id"] == approval_id:
                if item["status"] != "pending_approval":
                    raise ValueError(f"{approval_id} is already {item['status']}")
                item.update(status="approved_not_applied", approved_by=analyst,
                            approved_at=datetime.now(timezone.utc).isoformat())
                self.save()
                return item
        raise KeyError(approval_id)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.items, indent=2))


class Toolbox:
    def __init__(self, alerts: list[Alert], data_dir: Path, queue: ApprovalQueue, offline: bool = True):
        self.alerts = alerts
        self.queue = queue
        self.offline = offline
        inv = json.loads((Path(data_dir) / "asset_inventory.json").read_text())
        self.assets = {a["ip"]: a for a in inv["assets"]}
        self.never_block = set(inv.get("never_block", []))
        self.mock_rep = json.loads((Path(data_dir) / "ip_reputation_mock.json").read_text())
        self.current_group = None  # set by the agent before each run
        self.HANDLERS = {
            "lookup_ip_reputation": self.lookup_ip_reputation,
            "get_related_alerts": self.get_related_alerts,
            "get_asset_context": self.get_asset_context,
            "recommend_action": self.recommend_action,
        }

    def dispatch(self, name: str, args: dict) -> dict:
        """Allow-list: any tool name not in HANDLERS is refused, never looked up dynamically."""
        if name not in self.HANDLERS:
            return {"error": f"tool '{name}' is not allowed"}
        try:
            return self.HANDLERS[name](**args)
        except TypeError as e:
            return {"error": f"bad arguments for {name}: {e}"}

    # --- enrichment tools -------------------------------------------------
    def lookup_ip_reputation(self, ip: str) -> dict:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return {"error": f"not an IP address: {ip!r}"}
        if is_internal(ip):
            return {"ip": ip, "internal": True, "note": "private address; no external reputation"}
        if not self.offline:
            live = _live_reputation(ip)
            if live:
                return live
        entry = self.mock_rep.get(ip)
        if entry:
            return {"ip": ip, "source": "offline-mock", **entry}
        return {"ip": ip, "source": "offline-mock", "abuse_score": 0, "categories": [], "note": "no intel on record"}

    def get_related_alerts(self, ip: str = "", signature_id: int = 0, window_minutes: int = 60) -> dict:
        window = timedelta(minutes=max(1, min(int(window_minutes), 1440)))
        anchor = self.current_group.first.timestamp if self.current_group else None
        own = {a.id for a in self.current_group.alerts} if self.current_group else set()
        hits = []
        for a in self.alerts:
            if a.id in own:
                continue
            if anchor and abs(a.timestamp - anchor) > window:
                continue
            if (ip and ip in (a.src_ip, a.dest_ip)) or (signature_id and a.signature_id == signature_id):
                hits.append({"id": a.id, "time": a.timestamp.isoformat(), "signature": a.signature,
                             "src": f"{a.src_ip}:{a.src_port}", "dest": f"{a.dest_ip}:{a.dest_port}"})
        return {"count": len(hits), "alerts": hits[:20]}

    def get_asset_context(self, ip: str) -> dict:
        asset = self.assets.get(ip)
        return {"ip": ip, "found": True, **asset} if asset else {"ip": ip, "found": False}

    # --- the one action tool, with the approval gate ----------------------
    def recommend_action(self, action: str, verdict: str, severity: str, mitre_technique_id: str,
                         mitre_technique_name: str, target_ip: str, reasoning: str) -> dict:
        if self.current_group is not None and self.current_group.decision is not None:
            return {"error": "a decision is already recorded for this group; stop"}
        if action not in ACTIONS or verdict not in VERDICTS or severity not in SEVERITIES:
            return {"error": f"invalid value; action in {ACTIONS}, verdict in {VERDICTS}, severity in {SEVERITIES}"}
        decision = {"action": action, "verdict": verdict, "severity": severity,
                    "mitre_technique_id": mitre_technique_id, "mitre_technique_name": mitre_technique_name,
                    "target_ip": target_ip, "reasoning": reasoning, "gate_notes": []}
        if action == "contain":
            refusal = self._containment_refusal(target_ip)
            if refusal:
                decision["action"] = "escalate"
                decision["gate_notes"].append(f"Containment refused by policy gate ({refusal}); escalated instead.")
            else:
                gid = self.current_group.id if self.current_group else "?"
                item = self.queue.propose(target_ip, gid, reasoning)
                decision["approval_id"] = item["id"]
                decision["proposed_rules"] = item["proposed_rules"]
                decision["gate_notes"].append(f"Block of {target_ip} queued as {item['id']}; NOT executed, "
                                              "waiting for human approval.")
        if self.current_group is not None:
            self.current_group.decision = decision
        return {"recorded": True, "final_action": decision["action"], "gate_notes": decision["gate_notes"]}

    def _containment_refusal(self, ip: str) -> str | None:
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return f"target_ip {ip!r} is not a valid IP"
        if is_internal(ip):
            return f"{ip} is internal; isolating hosts needs an analyst"
        if ip in self.never_block:
            return f"{ip} is on the never-block allow-list"
        return None


def _live_reputation(ip: str) -> dict | None:
    """Query AbuseIPDB or VirusTotal if a key is set. Any failure returns None and the caller uses the mock."""
    try:
        if key := os.environ.get("ABUSEIPDB_API_KEY"):
            req = urllib.request.Request(
                f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
                headers={"Key": key, "Accept": "application/json"})
            d = json.load(urllib.request.urlopen(req, timeout=10))["data"]
            return {"ip": ip, "source": "abuseipdb", "abuse_score": d["abuseConfidenceScore"],
                    "total_reports": d.get("totalReports"), "country": d.get("countryCode"),
                    "isp": d.get("isp"), "categories": []}
        if key := os.environ.get("VIRUSTOTAL_API_KEY"):
            req = urllib.request.Request(f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                                         headers={"x-apikey": key})
            stats = json.load(urllib.request.urlopen(req, timeout=10))["data"]["attributes"]["last_analysis_stats"]
            total = sum(stats.values()) or 1
            return {"ip": ip, "source": "virustotal",
                    "abuse_score": round(100 * (stats.get("malicious", 0) + stats.get("suspicious", 0)) / total),
                    "vt_stats": stats, "categories": []}
    except Exception:  # network down, quota, bad key: fall back to the mock rather than break the run
        return None
    return None
