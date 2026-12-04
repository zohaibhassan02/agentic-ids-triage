"""Load IDS alerts (Suricata eve.json, Snort fast-alert) into one normalized shape and group them."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path


@dataclass
class Alert:
    id: str
    timestamp: datetime
    src_ip: str
    src_port: int | None
    dest_ip: str
    dest_port: int | None
    proto: str
    signature: str
    signature_id: int
    category: str
    severity: int  # Suricata/Snort priority: 1 = highest
    source: str  # "suricata" or "snort"
    extra: dict = field(default_factory=dict)  # e.g. http.url, http.http_user_agent

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["timestamp"] = self.timestamp.isoformat()
        return d


def _parse_ts(value: str) -> datetime:
    # Suricata writes e.g. 2026-12-01T14:02:11.123456+0000
    value = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", value.strip())
    return datetime.fromisoformat(value)


def parse_eve(text: str) -> list[Alert]:
    """Accept eve.json as JSON lines (Suricata's native format) or a JSON array. Non-alert events are skipped."""
    text = text.strip()
    events = json.loads(text) if text.startswith("[") else [json.loads(l) for l in text.splitlines() if l.strip()]
    alerts = []
    for i, ev in enumerate(events):
        if ev.get("event_type") != "alert":
            continue
        a = ev["alert"]
        extra = {}
        if "http" in ev:
            extra["http"] = ev["http"]
        if "dns" in ev:
            extra["dns"] = ev["dns"]
        alerts.append(Alert(
            id=f"eve-{i + 1:03d}",
            timestamp=_parse_ts(ev["timestamp"]),
            src_ip=ev["src_ip"], src_port=ev.get("src_port"),
            dest_ip=ev["dest_ip"], dest_port=ev.get("dest_port"),
            proto=ev.get("proto", ""),
            signature=a["signature"], signature_id=int(a.get("signature_id", 0)),
            category=a.get("category", ""), severity=int(a.get("severity", 3)),
            source="suricata", extra=extra,
        ))
    return alerts


# 12/01-14:03:00.000000  [**] [1:2001219:20] ET SCAN Potential SSH Scan [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 192.0.2.10:51234 -> 10.10.1.30:22
_FAST = re.compile(
    r"^(?P<ts>\S+)\s+\[\*\*\]\s+\[\d+:(?P<sid>\d+):\d+\]\s+(?P<sig>.+?)\s+\[\*\*\]\s+"
    r"(?:\[Classification:\s*(?P<cls>[^\]]*)\]\s+)?\[Priority:\s*(?P<prio>\d+)\]\s+"
    r"\{(?P<proto>\w+)\}\s+(?P<src>[\d.]+)(?::(?P<sport>\d+))?\s+->\s+(?P<dst>[\d.]+)(?::(?P<dport>\d+))?"
)


def parse_snort_fast(text: str, year: int) -> list[Alert]:
    """Snort fast-alert lines carry no year or zone, so the caller supplies the year and UTC is assumed."""
    alerts = []
    for i, line in enumerate(l for l in text.splitlines() if l.strip()):
        m = _FAST.match(line.strip())
        if not m:
            raise ValueError(f"Unrecognized Snort fast-alert line: {line!r}")
        ts = datetime.strptime(f"{year}/{m['ts']}", "%Y/%m/%d-%H:%M:%S.%f").replace(tzinfo=timezone.utc)
        alerts.append(Alert(
            id=f"snort-{i + 1:03d}", timestamp=ts,
            src_ip=m["src"], src_port=int(m["sport"]) if m["sport"] else None,
            dest_ip=m["dst"], dest_port=int(m["dport"]) if m["dport"] else None,
            proto=m["proto"], signature=m["sig"], signature_id=int(m["sid"]),
            category=m["cls"] or "", severity=int(m["prio"]), source="snort",
        ))
    return alerts


def load_alerts(path: str | Path, snort_year: int = 2026) -> list[Alert]:
    path = Path(path)
    text = path.read_text(encoding="utf-8")
    if path.suffix in (".json", ".jsonl"):
        return parse_eve(text)
    return parse_snort_fast(text, snort_year)


@dataclass
class AlertGroup:
    id: str
    alerts: list[Alert]
    decision: dict | None = None  # filled in by recommend_action

    @property
    def first(self) -> Alert:
        return self.alerts[0]

    def summary(self) -> dict:
        a = self.first
        return {
            "group_id": self.id,
            "alert_count": len(self.alerts),
            "signature": a.signature,
            "signature_id": a.signature_id,
            "category": a.category,
            "ids_severity": min(x.severity for x in self.alerts),
            "src_ip": a.src_ip,
            "dest_ips": sorted({x.dest_ip for x in self.alerts}),
            "dest_ports": sorted({x.dest_port for x in self.alerts if x.dest_port is not None}),
            "first_seen": a.timestamp.isoformat(),
            "last_seen": self.alerts[-1].timestamp.isoformat(),
            "sensor": a.source,
            "sample_payload_fields": a.extra,
        }


def group_alerts(alerts: list[Alert], window: timedelta = timedelta(minutes=30)) -> list[AlertGroup]:
    """Collapse repeats of the same signature from the same source within `window` into one group,
    so one port scan or one beacon becomes one ticket instead of dozens."""
    groups: list[AlertGroup] = []
    open_groups: dict[tuple, AlertGroup] = {}
    for a in sorted(alerts, key=lambda x: x.timestamp):
        key = (a.src_ip, a.signature_id)
        g = open_groups.get(key)
        if g and a.timestamp - g.alerts[-1].timestamp <= window:
            g.alerts.append(a)
        else:
            g = AlertGroup(id=f"G{len(groups) + 1:03d}", alerts=[a])
            groups.append(g)
            open_groups[key] = g
    return groups
