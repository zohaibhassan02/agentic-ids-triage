import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from triage.agent import ClaudeAgent, RuleAgent
from triage.ingest import group_alerts, load_alerts
from triage.pipeline import run
from triage.tools import ApprovalQueue, Toolbox

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
EVE = DATA / "sample_alerts.json"
SNORT = DATA / "sample_snort_fast.log"


@pytest.fixture
def setup(tmp_path):
    alerts = load_alerts(EVE) + load_alerts(SNORT)
    groups = group_alerts(alerts)
    queue = ApprovalQueue(tmp_path / "queue.json")
    tb = Toolbox(alerts, DATA, queue, offline=True)
    return alerts, groups, queue, tb


def group_by_sig(groups, text):
    return next(g for g in groups if text in g.first.signature)


# --- ingestion -------------------------------------------------------------
def test_ingest_and_grouping(setup):
    alerts, groups, _, _ = setup
    assert len(alerts) == 26
    assert sum(a.source == "snort" for a in alerts) == 5
    assert len(groups) == 9
    scan = group_by_sig(groups, "NMAP -sS")
    assert len(scan.alerts) == 6 and scan.summary()["dest_ports"] == [22, 23, 80, 443, 445, 3389]


# --- enrichment tools ------------------------------------------------------
def test_reputation_mock_and_internal(setup):
    *_, tb = setup
    assert tb.lookup_ip_reputation("203.0.113.77")["abuse_score"] == 97
    assert tb.lookup_ip_reputation("10.10.5.37")["internal"] is True
    assert tb.lookup_ip_reputation("9.9.9.9")["abuse_score"] == 0
    assert "error" in tb.lookup_ip_reputation("not-an-ip")


def test_related_alerts_links_scan_and_ping_sweep(setup):
    _, groups, _, tb = setup
    tb.current_group = group_by_sig(groups, "NMAP -sS")
    rel = tb.get_related_alerts(ip="203.0.113.45", signature_id=0, window_minutes=30)
    assert rel["count"] == 1 and "ICMP PING" in rel["alerts"][0]["signature"]


def test_asset_context(setup):
    *_, tb = setup
    assert tb.get_asset_context("10.10.9.5")["authorized_scanner"] is True
    assert tb.get_asset_context("10.99.99.99") == {"ip": "10.99.99.99", "found": False}


def test_dispatch_allow_list(setup):
    *_, tb = setup
    assert "not allowed" in tb.dispatch("run_shell", {"cmd": "rm -rf /"})["error"]
    assert "not allowed" in tb.dispatch("__init__", {})["error"]
    assert "bad arguments" in tb.dispatch("get_asset_context", {"host": "x"})["error"]


# --- approval gate ---------------------------------------------------------
def _contain(tb, ip):
    return tb.recommend_action(action="contain", verdict="true_positive", severity="high",
                               mitre_technique_id="T1190", mitre_technique_name="x", target_ip=ip, reasoning="r")


def test_contain_external_ip_is_queued_not_executed(setup):
    _, groups, queue, tb = setup
    g = tb.current_group = group_by_sig(groups, "log4j")
    out = _contain(tb, "203.0.113.77")
    assert out["final_action"] == "contain"
    assert queue.items[0]["status"] == "pending_approval" and queue.items[0]["approved_by"] is None
    assert g.decision["approval_id"] == "APR-001"
    assert json.loads(queue.path.read_text())[0]["ip"] == "203.0.113.77"


@pytest.mark.parametrize("ip,why", [("10.10.5.37", "internal"), ("8.8.8.8", "never-block"), ("bogus", "not a valid IP")])
def test_gate_refuses_unsafe_containment(setup, ip, why):
    _, groups, queue, tb = setup
    g = tb.current_group = group_by_sig(groups, "Cobalt Strike")
    out = _contain(tb, ip)
    assert out["final_action"] == "escalate"
    assert why in g.decision["gate_notes"][0]
    assert queue.items == []


def test_only_one_decision_per_group(setup):
    _, groups, queue, tb = setup
    tb.current_group = group_by_sig(groups, "log4j")
    _contain(tb, "203.0.113.77")
    assert "already recorded" in _contain(tb, "203.0.113.77")["error"]
    assert len(queue.items) == 1


def test_approve_records_human_and_does_not_reapprove(setup):
    _, groups, queue, tb = setup
    tb.current_group = group_by_sig(groups, "log4j")
    _contain(tb, "203.0.113.77")
    item = queue.approve("APR-001", "jdoe")
    assert item["status"] == "approved_not_applied" and item["approved_by"] == "jdoe"
    with pytest.raises(ValueError):
        queue.approve("APR-001", "jdoe")


# --- offline end-to-end ----------------------------------------------------
def test_offline_end_to_end(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    summary = run([str(EVE), str(SNORT)], out_dir=tmp_path, data_dir=DATA, offline=False, log=lambda *a: None)
    assert summary["agent"] == "rules"  # no key -> automatic offline fallback
    assert (summary["alerts_in"], summary["groups"]) == (26, 9)
    assert (summary["closed"], summary["escalated"], summary["contain_proposed"]) == (4, 2, 3)
    assert {i["ip"] for i in summary["pending_approvals"]} == {"203.0.113.77", "198.51.100.23", "192.0.2.10"}
    tickets = sorted((tmp_path / "tickets").glob("*.json"))
    assert len(tickets) == 9 and len(list((tmp_path / "tickets").glob("*.md"))) == 9
    by_sig = {json.loads(t.read_text())["group"]["signature"]: json.loads(t.read_text()) for t in tickets}
    nessus = by_sig["ET SCAN Nessus User Agent"]
    assert nessus["decision"]["action"] == "close" and "authorized" in nessus["decision"]["reasoning"]
    log4j = by_sig["ET EXPLOIT Apache log4j RCE Attempt (CVE-2021-44228)"]
    assert log4j["decision"]["mitre_technique_id"] == "T1190" and len(log4j["evidence"]) >= 3


# --- Claude agent loop, with a scripted fake client (no network) -----------
def _msg(stop, *blocks):
    return SimpleNamespace(stop_reason=stop, model="fake-model", content=list(blocks))


def _tool(i, name, inp):
    return SimpleNamespace(type="tool_use", id=f"tu{i}", name=name, input=inp)


class FakeClient:
    def __init__(self, responses):
        self.responses, self.requests = list(responses), []
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        self.requests.append(kw)
        return self.responses.pop(0)


def _claude_agent(client):
    import anthropic
    agent = object.__new__(ClaudeAgent)
    agent.anthropic, agent.client, agent.model, agent.effort = anthropic, client, "fake-model", "medium"
    agent.fallback, agent.disabled_reason = RuleAgent(), None
    return agent


def test_claude_agent_tool_loop_and_gate(setup):
    _, groups, queue, tb = setup
    g = group_by_sig(groups, "Cobalt Strike")
    client = FakeClient([
        _msg("tool_use", _tool(1, "lookup_ip_reputation", {"ip": "198.51.100.23"}),
             _tool(2, "get_asset_context", {"ip": "10.10.5.37"})),
        # the model tries to contain the internal workstation: the gate must downgrade it
        _msg("tool_use", _tool(3, "recommend_action", dict(
            action="contain", verdict="true_positive", severity="critical", mitre_technique_id="T1071.001",
            mitre_technique_name="Web Protocols", target_ip="10.10.5.37", reasoning="beaconing"))),
    ])
    out = _claude_agent(client).triage(g, tb)
    assert out["decided_by"] == "claude"
    assert [s["tool"] for s in out["trace"]] == ["lookup_ip_reputation", "get_asset_context", "recommend_action"]
    assert g.decision["action"] == "escalate" and queue.items == []
    # both parallel tool results went back in one user message
    second = client.requests[1]["messages"][2]  # [user alert, assistant tool_use, user tool_results, ...]
    assert second["role"] == "user" and len(second["content"]) == 2
    assert client.requests[0]["tools"][-1]["name"] == "recommend_action"


def test_claude_agent_refusal_falls_back_to_rules(setup):
    _, groups, _, tb = setup
    g = group_by_sig(groups, "log4j")
    out = _claude_agent(FakeClient([_msg("refusal")])).triage(g, tb)
    assert out["decided_by"] == "rules (fallback)" and g.decision["action"] == "contain"
