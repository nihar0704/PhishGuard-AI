from __future__ import annotations

import streamlit as st

from ai_analyzer import evaluate_threat
from samples import DEMO_SCENARIOS


st.set_page_config(
    page_title="PhishGuard AI — Threat & Phishing Analyzer",
    page_icon="🛡️",
    layout="wide",
)


def _inject_custom_styles() -> None:
    st.markdown(
        """
        <style>
        .stApp {
            background: radial-gradient(circle at top left, #132238 0%, #0b1120 48%, #070b14 100%);
            color: #f1f5f9;
        }
        [data-testid="stSidebar"] {
            background-color: #0f172a;
            border-right: 1px solid rgba(148, 163, 184, 0.18);
        }
        .hero-box {
            background: rgba(15, 23, 42, 0.85);
            border: 1px solid rgba(56, 189, 248, 0.28);
            border-radius: 14px;
            padding: 18px 22px;
            margin-bottom: 14px;
        }
        .hero-title {
            font-size: 1.75rem;
            font-weight: 700;
            color: #f8fafc;
            margin: 0 0 4px 0;
        }
        .hero-sub {
            color: #cbd5e1;
            font-size: 0.96rem;
            margin: 0 0 12px 0;
        }
        .step-pill {
            display: inline-block;
            background: rgba(30, 41, 59, 0.95);
            border: 1px solid rgba(148, 163, 184, 0.25);
            color: #e2e8f0;
            border-radius: 999px;
            padding: 4px 12px;
            font-size: 0.82rem;
            margin-right: 8px;
            margin-top: 4px;
        }
        .panel-card {
            background: rgba(15, 23, 42, 0.88);
            border: 1px solid rgba(148, 163, 184, 0.2);
            border-radius: 12px;
            padding: 16px 18px;
            margin-bottom: 12px;
        }
        .flag-item {
            background: rgba(30, 41, 59, 0.8);
            border-left: 3px solid #f59e0b;
            padding: 8px 12px;
            border-radius: 6px;
            margin-bottom: 8px;
            color: #f8fafc;
            font-size: 0.92rem;
        }
        .safe-item {
            background: rgba(20, 83, 45, 0.35);
            border-left: 3px solid #22c55e;
            padding: 8px 12px;
            border-radius: 6px;
            margin-bottom: 8px;
            color: #dcfce7;
            font-size: 0.92rem;
        }
        </style>
        """,
        unsafe_allow_html=True,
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


def _clear_inputs() -> None:
    st.session_state.message_input = ""
    st.session_state.url_input = ""
    st.session_state.last_report = None


def _render_verdict_banner(report: dict) -> None:
    score = int(report["overall_risk_score"])
    level = report["risk_level"]
    mode = report["ai_analysis"].get("analysis_mode", "unknown")
    mode_label = (
        "Gemini Structured AI" if mode == "gemini_structured" else "Offline Rule Fallback"
    )

    if score >= 70:
        st.error(
            f"**CRITICAL PHISHING ({score}/100)** — High likelihood of credential theft, "
            f"impersonation, or financial scam. *Engine: {mode_label}*"
        )
    elif score >= 35:
        st.warning(
            f"**SUSPICIOUS ({score}/100)** — Contains warning signs that merit caution. "
            f"*Engine: {mode_label}*"
        )
    else:
        st.success(
            f"**SAFE / LOW RISK ({score}/100)** — No strong phishing or manipulation "
            f"indicators detected. *Engine: {mode_label}*"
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
    is_safe = int(report["overall_risk_score"]) < 35

    left_col, right_col = st.columns(2)

    with left_col:
        st.markdown('<div class="panel-card">', unsafe_allow_html=True)
        st.subheader("🔍 Technical URL & Domain Forensics")
        st.caption(f"URLs inspected: {url_data['urls_scanned']}")

        tech_flags = url_data.get("technical_flags", [])
        if tech_flags:
            for flag in tech_flags:
                st.markdown(f'<div class="flag-item">{flag}</div>', unsafe_allow_html=True)
        else:
            st.markdown(
                '<div class="safe-item">No suspicious domain structure, lookalike brand, '
                "or risky link pattern detected.</div>",
                unsafe_allow_html=True,
            )

        if url_data.get("findings"):
            with st.expander("See Link-by-Link Breakdown", expanded=False):
                for item in url_data["findings"]:
                    st.markdown(
                        f"**`{item['domain']}`** — Risk: `{item['risk_score']}/50` "
                        f"| Lookalike Brand: `{item.get('impersonated_brand') or 'None'}`"
                    )
                    st.caption(item["url"])
        st.markdown("</div>", unsafe_allow_html=True)

    with right_col:
        st.markdown('<div class="panel-card">', unsafe_allow_html=True)
        st.subheader("🧠 Social-Engineering & Intent Breakdown")
        st.markdown(f"**Detected Intent:** `{ai.get('intent_category', 'Unknown')}`")
        st.write(ai.get("verdict_summary", ""))

        tactics = ai.get("manipulation_tactics", [])
        if tactics:
            st.markdown("**Psychological / Manipulation Cues:**")
            for tactic in tactics:
                st.markdown(f"- {tactic}")
        elif is_safe:
            st.caption("No urgency, fear, or credential-bait tactics found.")

        red_flags = ai.get("highlighted_red_flags", [])
        if red_flags:
            st.markdown("**Flagged Phrases in Message:**")
            for phrase in red_flags:
                st.code(phrase, language=None)

        st.markdown("**What You Should Do Next:**")
        st.info(ai.get("recommended_action", ""))
        st.markdown("</div>", unsafe_allow_html=True)


def main() -> None:
    _inject_custom_styles()
    _init_state()

    st.markdown(
        """
        <div class="hero-box">
            <div class="hero-title">🛡️ PhishGuard AI</div>
            <p class="hero-sub">
                Spot phishing messages and deceptive links fast using URL/domain checks
                and AI intent analysis—with automatic offline fallback.
            </p>
            <div>
                <span class="step-pill">1. Pick a sample or paste text/URL</span>
                <span class="step-pill">2. Click Analyze Threat</span>
                <span class="step-pill">3. Review score &amp; red flags</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.sidebar:
        st.header("Demo Scenarios")
        st.caption("Load a preset message or URL in one click:")
        chosen = st.selectbox(
            "Choose a sample case",
            options=[s.title for s in DEMO_SCENARIOS],
            index=[s.title for s in DEMO_SCENARIOS].index(
                st.session_state.selected_scenario_title
            ),
        )
        if st.button("Load & Scan Scenario", use_container_width=True, type="primary"):
            _apply_scenario(chosen)
            st.rerun()

        st.divider()
        st.markdown("**Risk Score Guide**")
        st.write("- **0–34:** Safe / Low Risk")
        st.write("- **35–69:** Suspicious")
        st.write("- **70–100:** Critical Phishing")

    st.markdown('<div class="panel-card">', unsafe_allow_html=True)
    st.subheader("Check a Message or Link")
    message_text = st.text_area(
        "Email, SMS, or Chat Message",
        key="message_input",
        height=130,
        placeholder="Paste suspicious email text, SMS, WhatsApp/chat message, or notes...",
    )
    direct_url = st.text_input(
        "Link / URL to Check (Optional)",
        key="url_input",
        placeholder="e.g., http://sbi-kyc-update.xyz/login",
    )

    btn_col1, btn_col2, _ = st.columns([1.4, 1.1, 3.5])
    with btn_col1:
        if st.button("Analyze Threat", type="primary", use_container_width=True):
            st.session_state.last_report = evaluate_threat(
                message_text,
                direct_url=direct_url.strip() or None,
            )
    with btn_col2:
        if st.button("Clear", use_container_width=True):
            _clear_inputs()
            st.rerun()
    st.markdown("</div>", unsafe_allow_html=True)

    if st.session_state.last_report is not None:
        _render_verdict_banner(st.session_state.last_report)
        _render_breakdown(st.session_state.last_report)


if __name__ == "__main__":
    main()
