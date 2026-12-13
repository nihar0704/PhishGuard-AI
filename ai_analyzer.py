from __future__ import annotations

import os
import re
from typing import Any, Literal

from dotenv import load_dotenv
from google import genai
from google.genai import types
from pydantic import BaseModel, Field

from url_scanner import analyze_urls_in_text

load_dotenv()


class ThreatAnalysisResult(BaseModel):
    intent_category: Literal[
        "Credential Harvesting",
        "Financial / KYC Fraud",
        "Fake Job / Offer Scam",
        "Urgent Impersonation",
        "Benign / Low Risk",
    ] = Field(description="Primary social-engineering or message intent.")
    semantic_risk_score: int = Field(
        ge=0,
        le=50,
        description="Risk score from 0 to 50 based on persuasion and manipulation tactics.",
    )
    manipulation_tactics: list[str] = Field(
        default_factory=list,
        description="Psychological triggers detected, e.g. Artificial Urgency, Fear of Loss.",
    )
    highlighted_red_flags: list[str] = Field(
        default_factory=list,
        description="Exact phrases or snippets from the content that look suspicious.",
    )
    verdict_summary: str = Field(
        description="Concise 1-2 sentence explanation of why the content is risky or safe."
    )
    recommended_action: str = Field(
        description="Clear next step for the user or security analyst."
    )


URGENCY_PATTERNS = [
    (r"\b(?:urgent|immediately|within\s+\d+\s*(?:hours?|mins?|minutes?)|last\s+warning|act\s+now)\b", "Artificial Urgency", 10),
    (r"\b(?:account\s+(?:suspended|blocked|locked|deactivated)|kyc\s+(?:expired|pending|suspended))\b", "Fear / Account Threat", 14),
    (r"\b(?:otp|one[-\s]?time\s+password|pin|cvv|password|bank\s+details|upi)\b", "Sensitive Credential / Payment Request", 14),
    (r"\b(?:lottery|prize|cashback|reward|selected\s+for\s+offer|unpaid\s+stipend|registration\s+fee)\b", "Too-Good-To-Be-True / Bait", 10),
    (r"\b(?:hr\s+team|security\s+desk|tax\s+department|customs|support\s+team|ceo)\b", "Authority Impersonation", 8),
]


def _offline_semantic_fallback(content: str, url_summary: dict[str, Any]) -> dict[str, Any]:
    """Deterministic fallback when Gemini API is unreachable or no key is configured."""
    score = 0
    tactics: list[str] = []
    red_flags: list[str] = []

    for pattern, tactic_name, points in URGENCY_PATTERNS:
        matches = re.findall(pattern, content, flags=re.IGNORECASE)
        if matches:
            score += points
            if tactic_name not in tactics:
                tactics.append(tactic_name)
            for m in matches[:2]:
                snippet = m.strip()
                if snippet and snippet not in red_flags:
                    red_flags.append(snippet)

    # Add modest boost if URL forensics already found suspicious links
    if url_summary.get("technical_risk_score", 0) >= 20:
        score += 10
        if "Deceptive Link / Domain" not in tactics:
            tactics.append("Deceptive Link / Domain")

    score = min(50, score)

    if score >= 30:
        intent: str = "Financial / KYC Fraud" if "Fear / Account Threat" in tactics else "Urgent Impersonation"
        verdict = (
            "High-risk social-engineering indicators detected (offline heuristic mode), "
            "including urgency or credential/account pressure."
        )
        action = "Do not click links or share OTPs/credentials; verify independently via official channels."
    elif score >= 15:
        intent = "Urgent Impersonation"
        verdict = (
            "Moderate persuasion or verification signals detected (offline heuristic mode). "
            "Inspect sender identity and destination URLs carefully."
        )
        action = "Confirm the sender out-of-band before taking action or entering login details."
    else:
        intent = "Benign / Low Risk"
        verdict = (
            "No strong social-engineering manipulation phrases detected by offline rules. "
            "Still verify unexpected links before sharing sensitive data."
        )
        action = "Proceed with normal caution and verify the sender if unexpected."

    return {
        "intent_category": intent,
        "semantic_risk_score": score,
        "manipulation_tactics": tactics,
        "highlighted_red_flags": red_flags,
        "verdict_summary": verdict,
        "recommended_action": action,
        "analysis_mode": "offline_fallback",
    }


def analyze_message_with_ai(
    content: str,
    url_summary: dict[str, Any] | None = None,
    model: str = "gemini-2.5-flash",
) -> dict[str, Any]:
    """Analyze email/SMS/message text using Gemini structured output with offline fallback."""
    text = (content or "").strip()
    if not text:
        return {
            "intent_category": "Benign / Low Risk",
            "semantic_risk_score": 0,
            "manipulation_tactics": [],
            "highlighted_red_flags": [],
            "verdict_summary": "No message content provided.",
            "recommended_action": "Paste an email, SMS, or suspicious message to analyze.",
            "analysis_mode": "empty_input",
        }

    if url_summary is None:
        url_summary = analyze_urls_in_text(text)

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        return _offline_semantic_fallback(text, url_summary)

    prompt = (
        "You are PhishGuard AI, a cybersecurity analyst specializing in phishing and "
        "social-engineering detection.\n"
        "Analyze the following message and its URL forensic context.\n"
        "Score semantic_risk_score from 0 (benign) to 50 (severe social engineering).\n"
        "Extract exact red-flag phrases from the message when suspicious.\n\n"
        f"URL Forensic Context: {url_summary}\n\n"
        f"Message Content:\n\"\"\"{text}\"\"\""
    )

    try:
        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=model,
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=ThreatAnalysisResult,
                temperature=0.1,
            ),
        )
        parsed = ThreatAnalysisResult.model_validate_json(response.text or "{}")
        result = parsed.model_dump()
        result["analysis_mode"] = "gemini_structured"
        return result
    except Exception:
        return _offline_semantic_fallback(text, url_summary)


def evaluate_threat(content: str, direct_url: str | None = None) -> dict[str, Any]:
    """Combined PhishGuard AI pipeline returning a 0-100 overall threat score."""
    url_data = analyze_urls_in_text(content, direct_url=direct_url)
    ai_data = analyze_message_with_ai(content, url_summary=url_data)

    total_score = min(
        100,
        int(url_data["technical_risk_score"]) + int(ai_data["semantic_risk_score"]),
    )

    if total_score >= 70:
        risk_level = "Critical Phishing"
    elif total_score >= 35:
        risk_level = "Suspicious"
    else:
        risk_level = "Safe / Low Risk"

    return {
        "overall_risk_score": total_score,
        "risk_level": risk_level,
        "url_forensics": url_data,
        "ai_analysis": ai_data,
    }


if __name__ == "__main__":
    sample_email = (
        "Dear Student/Employee, your portal account will be suspended in 2 hours "
        "due to pending KYC. Confirm immediately at http://tcs-verify-login.xyz/auth "
        "and enter your OTP."
    )
    report = evaluate_threat(sample_email)
    print(f"Overall Score: {report['overall_risk_score']}/100 ({report['risk_level']})")
    print(f"Mode: {report['ai_analysis']['analysis_mode']}")
    print("URL Flags:", report["url_forensics"]["technical_flags"])
    print("AI Tactics:", report["ai_analysis"]["manipulation_tactics"])
