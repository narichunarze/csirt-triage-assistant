"""CSIRT Triage Assistant – Streamlit UI.

Run:  python -m streamlit run app.py
"""

import json
from html import escape
from pathlib import Path

import streamlit as st

from triage import classify, extract_iocs
from triage.advisory import DEFANG_FIELDS, build_advisory, defang
from triage.audit import log_decision, read_log
from triage.cvss_scorer import CVSSResult, propose_cvss, score_vector
from triage.taxonomy import PRIORITIES, RSIT
from ui_style import CLASS_ICON, CSS, card_header, icon, pill

SAMPLES = Path(__file__).parent / "data/sample_reports/reports.jsonl"
PROVIDERS = {
    "ollama": "Local AI model · data stays on this machine",
    "mock": "Keyword rules · no AI (demo)",
}

st.set_page_config(page_title="CSIRT Triage Assistant", layout="wide")
st.markdown(CSS, unsafe_allow_html=True)

samples = [json.loads(l) for l in SAMPLES.read_text(encoding="utf-8").splitlines() if l.strip()]
sample_labels = [f"{s['id']} · {s['expected_type']}" for s in samples]
log = read_log()

# ---------------- sidebar ----------------
with st.sidebar:
    st.markdown(f'<div class="brand"><span class="brand-badge">{icon("shield-check")}</span>CSIRT Triage</div>', unsafe_allow_html=True)
    st.markdown(
        f'<div class="workspace ws-row"><div class="icon i-blue">{icon("building")}</div>'
        f'<div>Workspace<br><b>National CSIRT · demo</b><br>'
        f'<span class="muted">{len(log)} decisions logged</span></div></div>',
        unsafe_allow_html=True,
    )

    st.markdown('<div class="nav-label">Model</div>', unsafe_allow_html=True)
    provider = st.radio("Model provider", list(PROVIDERS), format_func=lambda p: f"{p} — {PROVIDERS[p]}",
                        label_visibility="collapsed")

    st.markdown('<div class="nav-label">Analyst</div>', unsafe_allow_html=True)
    analyst = st.text_input("Analyst name", value="analyst", label_visibility="collapsed")
    tlp = st.selectbox("TLP label", ["TLP:AMBER", "TLP:AMBER+STRICT", "TLP:GREEN", "TLP:CLEAR", "TLP:RED"])

    st.markdown('<div class="nav-label">Sample reports</div>', unsafe_allow_html=True)
    choice = st.selectbox("Sample", sample_labels, label_visibility="collapsed")
    if st.button("Load sample", use_container_width=True):
        st.session_state["report"] = samples[sample_labels.index(choice)]["text"]
        st.session_state.pop("result", None)

# ---------------- hero ----------------
st.markdown(
    f"""
<div class="hero">
  <div>
    <h1>Triage incident reports in minutes,<br>with AI and a human in control</h1>
    <p>Classify with the ENISA taxonomy, extract indicators, score with CVSS v4.0 and draft bilingual advisories.</p>
  </div>
  <div class="hero-art"><div class="shield">{icon("shield-lock")}</div><div class="scan">Triaging…</div></div>
</div>
""",
    unsafe_allow_html=True,
)

left, right = st.columns([1.65, 1], gap="large")

# ---------------- left: report + results ----------------
with left:
    with st.container(border=True):
        st.markdown(card_header("inbox", "Incident report", "Paste an email, a log excerpt or a description. Sample data is fictional."),
                    unsafe_allow_html=True)
        report = st.text_area("Incident report", key="report", height=150, label_visibility="collapsed",
                              placeholder="e.g. Several staff received an email asking them to verify their account at hxxp://…")
        c1, c2 = st.columns([2, 1])
        ref = c1.text_input("Reference", value="CSIRT-2026-0001")
        c2.markdown("<div style='height:1.75rem'></div>", unsafe_allow_html=True)
        run = c2.button("Run triage", type="primary", use_container_width=True, disabled=not report.strip())

    if run:
        with st.spinner(f"Triaging with {provider}…"):
            try:
                st.session_state["result"] = {
                    "classification": classify(report, provider=provider),
                    "iocs": extract_iocs(report),
                    "cvss": propose_cvss(report, provider=provider),
                    "provider": provider,
                }
            except RuntimeError as e:
                st.error(str(e))

    res = st.session_state.get("result")

    if res:
        c, iocs, cvss = res["classification"], res["iocs"], res["cvss"]

        with st.container(border=True):
            st.markdown(card_header("tags", "Suggested classification", f"Provider: {escape(res['provider'])}"),
                        unsafe_allow_html=True)
            st.markdown(
                f"""<div class="stats">
  <div class="stat"><div class="k">RSIT class</div><div class="v">{escape(c.rsit_class)}</div></div>
  <div class="stat"><div class="k">RSIT type</div><div class="v">{escape(c.rsit_type)}</div></div>
  <div class="stat"><div class="k">Priority</div><div class="v">{pill(c.priority.upper(), c.priority)}</div></div>
  <div class="stat"><div class="k">Confidence</div><div class="v">{c.confidence:.0%}</div></div>
</div>""",
                unsafe_allow_html=True,
            )
            st.markdown(f"<div class='card-sub'><b>Rationale:</b> {escape(c.rationale)}</div>", unsafe_allow_html=True)
            if c.needs_human_review:
                st.markdown("".join(pill(escape(r), "review", "exclamation-triangle") for r in c.review_reasons), unsafe_allow_html=True)

        with st.container(border=True):
            st.markdown(card_header("fingerprint", "Indicators of compromise", "Extracted with deterministic rules, no AI. Shown defanged so they are not clickable."),
                        unsafe_allow_html=True)
            chips = [
                f'<code class="ioc"><span class="ioc-k">{k.upper()}</span>{escape(defang(v) if k in DEFANG_FIELDS else v)}</code>'
                for k, vals in iocs.model_dump(exclude_defaults=True).items() for v in vals
            ]
            st.markdown("".join(chips) or "<span class='muted'>No indicators found.</span>", unsafe_allow_html=True)

        with st.container(border=True):
            st.markdown(card_header("speedometer2", "CVSS v4.0", "Score computed with FIRST's formula. Edit the vector if needed."),
                        unsafe_allow_html=True)
            if cvss.applicable:
                v1, v2 = st.columns([3, 1])
                vector = v1.text_input("CVSS v4.0 vector", value=cvss.vector or "CVSS:4.0/")
                cvss = score_vector(vector) if vector.strip() != "CVSS:4.0/" else CVSSResult(applicable=True)
                if cvss.error:
                    st.error(cvss.error)
                elif cvss.score is not None:
                    sev = cvss.severity.lower() if cvss.severity.lower() in PRIORITIES else "neutral"
                    v2.markdown(f"<div class='stat'><div class='k'>Base score</div><div class='v'>{cvss.score} "
                                f"{pill(cvss.severity, sev)}</div></div>", unsafe_allow_html=True)
            else:
                st.markdown("<span class='muted'>Not applicable: the report does not describe a specific vulnerability.</span>",
                            unsafe_allow_html=True)

# ---------------- right: decision panel + recent ----------------
with right:
    if res:
        with st.container(border=True):
            st.markdown(card_header("person-check", "Analyst decision", "The assistant suggests. You decide."), unsafe_allow_html=True)
            mode = st.radio("Decision", ["Approve suggestion", "Correct classification"], label_visibility="collapsed")
            final_class, final_type, final_priority = c.rsit_class, c.rsit_type, c.priority
            if mode == "Correct classification":
                classes = list(RSIT)
                final_class = st.selectbox("Class", classes, index=classes.index(c.rsit_class))
                types = RSIT[final_class]
                final_type = st.selectbox("Type", types, index=types.index(c.rsit_type) if c.rsit_type in types else 0)
                final_priority = st.selectbox("Priority", PRIORITIES, index=PRIORITIES.index(c.priority))
            summary = st.text_area("Summary for the advisory", height=90,
                                   value=f"The CSIRT received a report classified as {final_type.replace('-', ' ')}.")
            changed = (final_class, final_type, final_priority) != (c.rsit_class, c.rsit_type, c.priority)
            if st.button("Save correction" if changed else "Approve and log", type="primary", use_container_width=True):
                log_decision(
                    report_text=report,
                    suggested={"class": c.rsit_class, "type": c.rsit_type, "priority": c.priority},
                    final={"class": final_class, "type": final_type, "priority": final_priority,
                           "cvss": cvss.vector if cvss.score is not None else None},
                    decision="corrected" if changed else "approved",
                    analyst=analyst,
                    provider=res["provider"],
                )
                st.success("Decision saved to the audit log.")
                log = read_log()
    else:
        with st.container(border=True):
            st.markdown(card_header("info-circle", "How it works"), unsafe_allow_html=True)
            steps = [("diagram-3", "i-blue", "Classify with ENISA RSIT"), ("search", "i-purple", "Extract IOCs"),
                     ("speedometer2", "i-orange", "Score with CVSS v4.0"), ("check2-circle", "i-green", "Approve and send advisory")]
            st.markdown("".join(
                f'<div class="row"><div class="left"><div class="icon {cls}">{icon(ic)}</div>{t}</div></div>'
                for ic, cls, t in steps), unsafe_allow_html=True)

    with st.container(border=True):
        approved = sum(e["decision"] == "approved" for e in log)
        st.markdown(card_header("clock-history", "Recent triage",
                                f"{len(log)} decisions · {approved} approved as suggested" if log else "No decisions yet."),
                    unsafe_allow_html=True)
        rows = []
        for e in reversed(log[-6:]):
            f = e["final"]
            ic, cls = CLASS_ICON.get(f["class"], ("question-circle", "i-blue"))
            tag = pill("approved", "low") if e["decision"] == "approved" else pill("corrected", "high")
            rows.append(
                f'<div class="row"><div class="left"><div class="icon {cls}">{icon(ic)}</div>'
                f'<div>{escape(f["type"])}<br><span class="muted">{escape(e["analyst"])} · {e["timestamp"][5:16].replace("T", " ")}</span></div></div>'
                f'<div>{pill(f["priority"], f["priority"])}{tag}</div></div>'
            )
        if rows:
            st.markdown("".join(rows), unsafe_allow_html=True)

# ---------------- advisories (full width) ----------------
if res:
    final = c.model_copy(update={"rsit_class": final_class, "rsit_type": final_type, "priority": final_priority})
    with st.container(border=True):
        st.markdown(card_header("megaphone", "Advisory drafts", f"{tlp} · defanged indicators · pending analyst approval"),
                    unsafe_allow_html=True)
        tab_es, tab_en = st.tabs(["Español", "English"])
        adv_es = build_advisory("es", ref, final, iocs, summary, cvss, tlp)
        adv_en = build_advisory("en", ref, final, iocs, summary, cvss, tlp)
        with tab_es:
            st.markdown(adv_es)
            st.download_button("Download (ES)", adv_es, file_name=f"{ref}_es.md")
        with tab_en:
            st.markdown(adv_en)
            st.download_button("Download (EN)", adv_en, file_name=f"{ref}_en.md")
