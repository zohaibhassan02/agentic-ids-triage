# Agentic IDS Alert Triage

A small Python project that does first-pass triage of IDS/IPS alerts the way a Tier-1 SOC analyst would, using
an LLM agent with tools and a **human approval gate for any containment**.

It reads Suricata `eve.json` and Snort fast-alert files, groups repeated alerts, and for each group an agent:

1. **enriches**: IP reputation (AbuseIPDB / VirusTotal, or an offline mock), asset inventory lookup, related alerts;
2. **decides**: verdict, severity, MITRE ATT&CK technique and one action: close, escalate or contain;
3. **documents**: a Markdown + JSON ticket with the evidence it gathered and its reasoning.

**Live demo (offline mode, no API key):** https://agentic-ids-triage.streamlit.app/

"Contain" never touches a firewall. It puts a proposed block rule (iptables and PAN-OS style) in an approval
queue that a named analyst has to approve.

## Why

SOC teams spend much of the day on repetitive triage: look up the IP, check what the host is, see if anything else
fired, close or escalate. That loop is a good fit for an agent with tools, as long as the agent can only *read and
recommend*, and anything that changes the network stays behind a human. This project is a working, end-to-end
example of that pattern ("agentic SOC" with a human in the loop) that you can run on a laptop.

## Architecture

```mermaid
flowchart LR
    A[Suricata eve.json<br/>Snort fast-alert] --> B[ingest.py<br/>normalize]
    B --> C[group_alerts<br/>same src + signature<br/>within 30 min]
    C --> D{Agent}
    D -->|ANTHROPIC_API_KEY set| E[ClaudeAgent<br/>tool-use loop]
    D -->|--offline / no key / API error| F[RuleAgent<br/>deterministic stand-in]
    E & F --> G[Toolbox.dispatch<br/>allow-listed tools only]
    G --> T1[lookup_ip_reputation<br/>AbuseIPDB / VirusTotal / mock]
    G --> T2[get_related_alerts]
    G --> T3[get_asset_context<br/>asset_inventory.json]
    G --> T4[recommend_action]
    T4 -->|close / escalate| H[Tickets<br/>out/tickets/*.md + .json]
    T4 -->|contain| P{Policy gate<br/>external IP?<br/>not allow-listed?}
    P -->|no| X[downgrade to escalate]
    P -->|yes| Q[Approval queue<br/>out/approval_queue.json<br/>status: pending_approval]
    Q -->|python -m triage approve| R[Analyst approval recorded<br/>rule printed, NOT applied]
    X --> H
    Q --> H
    H --> S[Summary: alerts, groups,<br/>closed / escalated / contain-proposed,<br/>est. minutes saved]
```

| File | What it does |
|---|---|
| `triage/ingest.py` | Parses eve.json (JSON lines or array) and Snort fast-alert lines into one `Alert` shape; groups repeats. |
| `triage/tools.py` | The four tools, their JSON schemas (`strict: true`), the allow-list dispatcher, the containment policy gate and the approval queue. |
| `triage/agent.py` | `ClaudeAgent` (manual tool-use loop on the Anthropic Messages API) and `RuleAgent` (offline stand-in). Both call tools through the same dispatcher. |
| `triage/pipeline.py` | Runs the batch, writes tickets, prints the summary. |
| `triage/__main__.py` | CLI: `run`, `approvals`, `approve`. |

## Run it

Python 3.10+.

```bash
pip install -r requirements.txt

# Offline: no API key, no network. Rule-based agent + mock threat intel. Always works.
python -m triage run data/sample_alerts.json data/sample_snort_fast.log --offline

# With Claude as the agent (default model claude-opus-5-5; override with --model or TRIAGE_MODEL)
export ANTHROPIC_API_KEY=sk-ant-...           # PowerShell: $env:ANTHROPIC_API_KEY="sk-ant-..."
python -m triage run data/sample_alerts.json data/sample_snort_fast.log

# Optional live threat intel (otherwise the offline mock table is used)
export ABUSEIPDB_API_KEY=...    # or VIRUSTOTAL_API_KEY=...

# Review and approve containment proposals (records the approval; does not apply anything)
python -m triage approvals
python -m triage approve APR-001 --analyst jdoe

# Tests
python -m pytest -q
```

### Web demo (offline mode)

`demo/streamlit_app.py` is a small web page over the same pipeline: run the bundled alerts (or upload a small
eve.json / fast-alert file), read each ticket, and approve a containment proposal by name. It always runs in
offline mode (rule-based agent, mock intel), so it needs no API key and makes no network calls.

```bash
pip install -r demo/requirements.txt
streamlit run demo/streamlit_app.py
```

If no key is set, the run falls back to the rule-based agent automatically. If the key is set but the API is
unreachable or rejects it, the remaining groups fall back to rules and each ticket records why
(`fallback_reason`). If Claude declines a request or ends without a decision, that one group falls back too.

## Sample output (offline mode, the bundled data)

```text
Loaded 26 alerts from 2 file(s) -> 9 groups. Agent: rules
  TRI-G001  escalate high     T1595     ICMP PING NMAP  [rules]
  TRI-G002  escalate high     T1595     ET SCAN NMAP -sS window 1024  [rules]
  TRI-G003  close    low      N/A       ET SCAN Nessus User Agent  [rules]
  TRI-G004  contain  critical T1190     ET EXPLOIT Apache log4j RCE Attempt (CVE-2021-44228)  [rules]
  TRI-G005  contain  critical T1071.001 ET MALWARE Cobalt Strike Beacon Observed  [rules]
  TRI-G006  close    low      N/A       ET INFO Observed DNS Query to .cloud TLD  [rules]
  TRI-G007  close    low      N/A       SURICATA STREAM 3way handshake wrong seq wrong ack  [rules]
  TRI-G008  contain  high     T1110     ET SCAN LibSSH Based Frequent SSH Connections Likely BruteFo  [rules]
  TRI-G009  close    low      N/A       ET POLICY curl User-Agent Outbound  [rules]

=== Triage summary ===
Alerts in: 26   Groups (tickets): 9
Closed: 4   Escalated: 2   Contain proposed: 3
  PENDING APPROVAL APR-001: block 203.0.113.77 (groups G004)
    proposed rule: iptables -I FORWARD -s 203.0.113.77 -j DROP && iptables -I FORWARD -d 203.0.113.77 -j DROP
  PENDING APPROVAL APR-002: block 198.51.100.23 (groups G005)
    proposed rule: iptables -I FORWARD -s 198.51.100.23 -j DROP && iptables -I FORWARD -d 198.51.100.23 -j DROP
  PENDING APPROVAL APR-003: block 192.0.2.10 (groups G008)
    proposed rule: iptables -I FORWARD -s 192.0.2.10 -j DROP && iptables -I FORWARD -d 192.0.2.10 -j DROP
Est. analyst minutes saved: ~105 (5 min manual triage per alert vs. review time per ticket {'close': 1, 'escalate': 3, 'contain': 5}; illustrative, not measured)
Tickets written to out\tickets; approval queue at out\approval_queue.json
No containment was executed. Approve with: python -m triage approve <APR-id> --analyst <name>
```

One ticket as written (`out/tickets/TRI-G005.md`; long tool outputs and the PAN-OS rule shortened with `...`):

```markdown
# TRI-G005: ET MALWARE Cobalt Strike Beacon Observed

| Field | Value |
|---|---|
| Verdict | **true_positive** |
| Severity | **critical** |
| Recommended action | **contain** |
| MITRE ATT&CK | T1071.001 Application Layer Protocol: Web Protocols |
| Alerts | 5 (eve-012, eve-013, eve-014, eve-015, eve-016) |
| Source -> destination | 10.10.5.37 -> 198.51.100.23 ports [443] |
| Window | 2026-12-01T14:10:00+00:00 to 2026-12-01T14:14:00+00:00 |
| Decided by | rules |

## Reasoning

5 alert(s) of 'ET MALWARE Cobalt Strike Beacon Observed'. External IP 198.51.100.23 abuse score 92 (C2 server, malware distribution). Internal assets: fin-ws-37 (high). 0 related alert(s) within 60 min. Known-malicious IP plus c2 behaviour involving a high-criticality asset; proposing a perimeter block of 198.51.100.23. An internal host is beaconing out, so it is likely compromised: the host itself needs an analyst for isolation and forensics.

## Approval gate

- Block of 198.51.100.23 queued as APR-002; NOT executed, waiting for human approval.

Proposed firewall rules (not applied):

    iptables -I FORWARD -s 198.51.100.23 -j DROP && iptables -I FORWARD -d 198.51.100.23 -j DROP
    set address blk-198-51-100-23 ip-netmask 198.51.100.23/32; ...

## Evidence gathered

1. `lookup_ip_reputation({"ip": "198.51.100.23"})`
   -> `{"ip": "198.51.100.23", "source": "offline-mock", "abuse_score": 92, ...}`
2. `get_asset_context({"ip": "10.10.5.37"})`
   -> `{"ip": "10.10.5.37", "found": true, "hostname": "fin-ws-37", "criticality": "high", ...}`
3. `get_related_alerts({"ip": "198.51.100.23", "signature_id": 0, "window_minutes": 60})`
   -> `{"count": 0, "alerts": []}`
```

The "minutes saved" figure is an illustrative estimate from the constants at the top of `triage/pipeline.py`,
not a measurement.

## Sample data

All data in `data/` is **synthetic**, written for this demo; no real traffic, pcaps or binaries are included.
Attacker addresses come from the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`) so no real host is labelled malicious; the code treats those ranges as public. Hostnames and
owners in `asset_inventory.json` are fictional. Signature names follow Emerging Threats naming, but the events are
invented. The set mixes:

- true positives: an Nmap SYN scan and ping sweep from one IP, a Log4Shell (CVE-2021-44228) exploit attempt
  against the web server, a Cobalt Strike-style C2 beacon from a finance workstation, SSH brute force on the bastion;
- benign noise: the authorized internal Nessus scanner, an INFO DNS rule, a TCP stream anomaly between two internal
  servers, a curl policy alert.

## Safety design

- **Allow-listed tools.** The agent can only call the four functions in `Toolbox.HANDLERS`; any other name is
  refused. There is no shell, file-write or HTTP tool. Tool schemas use `strict: true`, so the API guarantees
  inputs match the schema, and the handlers validate enums again.
- **Read and recommend only.** Three tools are read-only lookups. The only "action" tool, `recommend_action`,
  writes a ticket and, for containment, a queue entry. Nothing in the code calls a firewall API or runs a command.
- **Policy gate on containment.** A `contain` recommendation is downgraded to `escalate` if the target is an
  internal/private IP (isolating a host is an analyst decision), on the `never_block` allow-list (e.g. public DNS
  resolvers), or not a valid IP. The model can't argue past this: it is plain code after the tool call.
- **Human approval.** Accepted proposals are stored as `pending_approval`. `python -m triage approve` records who
  approved and prints the rule; it still does not apply it (status `approved_not_applied`).
- **One decision per group.** A second `recommend_action` call for the same group is refused.
- **Untrusted alert content.** Payload fields (URLs, user agents, DNS names) can carry attacker-controlled text,
  e.g. the `${jndi:...}` string in the sample. The system prompt tells Claude to treat them as data, and since the
  tools can only read and recommend, a successful prompt injection could at worst produce a wrong recommendation
  that the gate and a human still review.
- **Fallbacks.** Requests opt into server-side refusal fallbacks; any refusal, API error or missing decision
  falls back to the rule-based agent and is recorded on the ticket.

## Limitations

- The bundled dataset is small and synthetic; verdict accuracy has not been measured on real traffic.
- The offline `RuleAgent` is a keyword-and-threshold stand-in, not a detection engine. It exists so the
  pipeline always runs; its decisions are only as good as its few rules.
- The Claude path is exercised in the tests with a scripted fake client (loop wiring, parallel tool results,
  gate, refusal fallback). It needs a real API key to run against the live model, and LLM output can vary
  between runs.
- Grouping is by source IP + signature within 30 minutes; there is no cross-signature campaign clustering
  (the agent can find related alerts with `get_related_alerts`, but tickets stay per group).
- The approval queue is a JSON file, reset at the start of each run; there is no auth, multi-user locking or
  audit store.
- Live AbuseIPDB / VirusTotal lookups are implemented but fall back silently to the mock on any error.
- Snort fast-alert lines have no year or timezone; the parser assumes 2026 and UTC.

## Next steps

- **SIEM ingestion:** pull alerts from Splunk (REST search API / saved search) instead of files, and write tickets
  back as notable events or to the case-management tool.
- **Apply approved blocks:** a separate, audited worker that pushes `approved_not_applied` items to a Palo Alto
  NGFW via the PAN-OS XML/REST API (address object into a blocklist group), with expiry and rollback.
- **Evaluation set:** a labelled set of alert groups with expected verdict/action/technique, a script that scores
  ClaudeAgent and RuleAgent against it, and tracking of false-close rate as the key safety metric.
- Host-level containment proposals (EDR isolation) behind the same approval gate.
- Prompt caching for the system prompt and tool schemas, and batching groups for lower cost.
