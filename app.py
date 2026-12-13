from __future__ import annotations

import streamlit as st

from ai_analyzer import evaluate_threat
from samples import DEMO_SCENARIOS


st.set_page_config(
    page_title="PhishGuard AI — Threat & Phishing Analyzer",
    page_icon="🛡️",
    layout="wide",
)


def _init_state() -> None:
    if "message_input" not in st.session_state:
        st.session_state.message_input = DEMO_SCENARIOS[0].message_text
    if "url_input" not in st.session_state:
        st.session_state.url_input = DEMO_SCENARIOS[0].direct_url
    if "last_report" not in st.session_state:
        st.session_state.last_report = None
    if "selected_scenario_title" not in st.session_state:
        st.session_state.selected_scenario_title = DEMO_SCENARIOS[0].title


def _apply_scenario(scenario_title: str) -> None:
    for sc in DEMO_SCENARIOS:
        if sc.title == scenario_title:
            st.session_state.message_input = sc.message_text
            st.session_state.url_input = sc.direct_url
            st.session_state.selected_scenario_title = sc.title
            st.session_state.last_report = evaluate_threat(
                sc.message_text,
                direct_url=sc.direct_url or None,
            )
            break


def _render_verdict_banner(report: dict) -> None:
    score = int(report["overall_risk_score"])
    level = report["risk_level"]
    mode = report["ai_analysis"].get("analysis_mode", "unknown")

    if score >= 70:
        banner_fn = st.error
    elif score >= 35:
        banner_fn = st.warning
    else:
        banner_fn = st.success

    banner_fn(
        f"**Verdict: {level}** — Overall Threat Score: **{score} / 100** "
        f"*(Engine Mode: `{mode}`)*"
    )

    col1, col2, col3 = st.columns(3)
    with col1:
        st.metric("Overall Risk Score", f"{score} / 100")
    with col2:
        st.metric(
            "URL Forensics Score",
            f"{report['url_forensics']['technical_risk_score']} / 50",
        )
    with col3:
        st.metric(
            "AI Semantic Score",
            f"{report['ai_analysis']['semantic_risk_score']} / 50",
        )

    st.progress(min(100, max(0, score)) / 100.0)


def _render_breakdown(report: dict) -> None:
    ai = report["ai_analysis"]
    url_data = report["url_forensics"]

    left_col, right_col = st.columns(2)

    with left_col:
        st.subheader("🔍 Technical URL & Domain Forensics")
        st.caption(f"URLs scanned: {url_data['urls_scanned']}")
        tech_flags = url_data.get("technical_flags", [])
        if tech_flags:
            for flag in tech_flags:
                st.write(f"- {flag}")
        else:
            st.info("No suspicious URL or domain anomalies detected.")

        if url_data.get("findings"):
            with st.expander("Inspect Per-URL Details", expanded=False):
                for item in url_data["findings"]:
                    st.markdown(
                        f"**`{item['domain']}`** — Risk: `{item['risk_score']}/50` "
                        f"| Spoofed Brand: `{item.get('impersonated_brand') or 'None'}`"
                    )
                    st.caption(item["url"])

    with right_col:
        st.subheader("🧠 AI Social-Engineering Analysis")
        st.markdown(f"**Intent Category:** `{ai.get('intent_category', 'Unknown')}`")
        st.write(ai.get("verdict_summary", ""))

        tactics = ai.get("manipulation_tactics", [])
        if tactics:
            st.markdown("**Manipulation Tactics Detected:**")
            for tactic in tactics:
                st.write(f"- {tactic}")

        red_flags = ai.get("highlighted_red_flags", [])
        if red_flags:
            st.markdown("**Highlighted Red-Flag Phrases:**")
            for phrase in red_flags:
                st.code(phrase, language=None)

        st.markdown("**Recommended Action:**")
        st.write(ai.get("recommended_action", ""))


def main() -> None:
    _init_state()

    st.title("🛡️ PhishGuard AI")
    st.caption(
        "Hybrid Phishing & Social-Engineering Analyzer — Deterministic URL Forensics + "
        "Structured AI Threat Scoring with Offline Fallback"
    )

    with st.sidebar:
        st.header("Quick Demo Scenarios")
        st.caption("Select a preset case for instant live testing:")
        chosen = st.selectbox(
            "Sample Scenario",
            options=[s.title for s in DEMO_SCENARIOS],
            index=[s.title for s in DEMO_SCENARIOS].index(
                st.session_state.selected_scenario_title
            ),
        )
        if st.button("Load & Scan Scenario", use_container_width=True):
            _apply_scenario(chosen)
            st.rerun()

        st.divider()
        st.markdown("**Scoring Scale**")
        st.write("- `0–34`: Safe / Low Risk")
        st.write("- `35–69`: Suspicious")
        st.write("- `70–100`: Critical Phishing")

    st.subheader("Input Email, SMS, or Suspicious Link")
    message_text = st.text_area(
        "Message / Email / SMS Content",
        key="message_input",
        height=140,
        placeholder="Paste suspicious email text, SMS, chat message, or notes...",
    )
    direct_url = st.text_input(
        "Optional Direct URL to Inspect",
        key="url_input",
        placeholder="e.g., http://suspicious-login-portal.xyz/auth",
    )

    analyze_clicked = st.button("Analyze Threat", type="primary")
    if analyze_clicked:
        st.session_state.last_report = evaluate_threat(
            message_text,
            direct_url=direct_url.strip() or None,
        )

    if st.session_state.last_report is not None:
        st.divider()
        _render_verdict_banner(st.session_state.last_report)
        st.divider()
        _render_breakdown(st.session_state.last_report)


if __name__ == "__main__":
    main()
