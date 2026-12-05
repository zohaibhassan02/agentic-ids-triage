"""Public web demo of the triage pipeline, offline mode only.

It always calls run(..., offline=True): the rule-based stand-in agent and the mock threat-intel table.
No LLM is called, no API key is read, and no network lookup is made, whatever the host's settings.

Local:  pip install -r demo/requirements.txt && streamlit run demo/streamlit_app.py
"""
import json
import sys
import tempfile
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from triage.pipeline import run  # noqa: E402
from triage.tools import ApprovalQueue  # noqa: E402

DATA = ROOT / "data"
SAMPLES = [DATA / "sample_alerts.json", DATA / "sample_snort_fast.log"]

st.set_page_config(page_title="Agentic IDS Alert Triage", layout="wide")
st.title("Agentic IDS alert triage")
st.caption("Suricata / Snort alerts -> grouped -> enriched -> close / escalate / contain, "
           "with containment held for human approval.")
st.info("**Offline demo.** Decisions here come from the rule-based stand-in agent and a mock threat-intel table. "
        "No LLM is called, no API key is used, and nothing touches a firewall. The bundled alerts are synthetic "
        "(attacker IPs are from RFC 5737 documentation ranges). The Claude tool-use agent runs from the CLI with "
        "your own API key; see the README.")

if "work" not in st.session_state:
    st.session_state.work = tempfile.mkdtemp(prefix="triage-")
work = Path(st.session_state.work)

with st.sidebar:
    st.header("Input")
    use_samples = st.checkbox("Bundled sample alerts (26 alerts, 2 files)", value=True)
    uploads = st.file_uploader("Or add your own: Suricata eve.json (.json/.jsonl) or Snort fast-alert (.log/.txt)",
                               type=["json", "jsonl", "log", "txt"], accept_multiple_files=True)
    go = st.button("Run triage", type="primary")
    st.markdown("[Source on GitHub](https://github.com/zohaibhassan02/agentic-ids-triage)")

if go:
    inputs = [str(p) for p in SAMPLES] if use_samples else []
    for i, f in enumerate(uploads or []):  # size capped at 2 MB in .streamlit/config.toml
        dest = work / "uploads" / f"{i}{Path(f.name).suffix.lower()}"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(f.getvalue())
        inputs.append(str(dest))
    if not inputs:
        st.warning("Pick the sample alerts or upload a file.")
        st.stop()
    log: list[str] = []
    try:
        summary = run(inputs, out_dir=work / "out", data_dir=DATA, offline=True, log=log.append)
    except Exception as e:  # uploaded files can be anything; show the error instead of a stack trace
        st.error(f"Could not parse the input ({type(e).__name__}): {e}")
        st.stop()
    st.session_state.result = {"summary": summary, "log": "\n".join(log)}

res = st.session_state.get("result")
if not res:
    st.write("Press **Run triage** in the sidebar.")
    st.stop()

s = res["summary"]
c = st.columns(5)
c[0].metric("Alerts in", s["alerts_in"])
c[1].metric("Groups / tickets", s["groups"])
c[2].metric("Closed", s["closed"])
c[3].metric("Escalated", s["escalated"])
c[4].metric("Contain proposed", s["contain_proposed"])

tickets = [json.loads(p.read_text()) for p in sorted((work / "out" / "tickets").glob("TRI-*.json"))]
st.subheader("Tickets")
st.dataframe([{"ticket": t["ticket_id"], "action": t["decision"]["action"], "severity": t["decision"]["severity"],
               "verdict": t["decision"]["verdict"], "MITRE": t["decision"]["mitre_technique_id"],
               "alerts": t["group"]["alert_count"], "signature": t["group"]["signature"],
               "src": t["group"]["src_ip"]} for t in tickets], width="stretch", hide_index=True)

for t in tickets:
    d = t["decision"]
    with st.expander(f"{t['ticket_id']}  {d['action'].upper()}  {t['group']['signature']}"):
        st.markdown((work / "out" / "tickets" / f"{t['ticket_id']}.md").read_text(encoding="utf-8"))

st.subheader("Human approval gate")
queue = ApprovalQueue(work / "out" / "approval_queue.json")
if not queue.items:
    st.write("No containment proposals in this run.")
for item in queue.items:
    with st.container(border=True):
        st.markdown(f"**{item['id']}**: block `{item['ip']}` (groups {', '.join(item['group_ids'])}) "
                    f"status **{item['status']}**")
        st.code("\n".join(item["proposed_rules"].values()), language="bash")
        if item["status"] == "pending_approval":
            name = st.text_input("Analyst name", key=f"who-{item['id']}", max_chars=40)
            if st.button(f"Approve {item['id']}", key=f"ok-{item['id']}", disabled=not name.strip()):
                queue.approve(item["id"], name.strip())
                st.rerun()
        else:
            st.success(f"Approved by {item['approved_by']}. Recorded only: the rule is NOT applied "
                       "(status approved_not_applied).")

with st.expander("Raw CLI log"):
    st.code(res["log"])
st.caption(f"Est. analyst minutes saved: ~{s['est_analyst_minutes_saved']} ({s['estimate_assumptions']}).")
