from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DemoScenario:
    key: str
    title: str
    channel: str
    expected_tier: str
    message_text: str
    direct_url: str = ""


DEMO_SCENARIOS: list[DemoScenario] = [
    DemoScenario(
        key="bank_kyc_sms",
        title="1. Fake Bank KYC Suspension Alert",
        channel="SMS",
        expected_tier="Critical Phishing",
        message_text=(
            "URGENT ALERT: Your SBI / NetBanking KYC is expired and your account "
            "will be blocked within 2 hours. Complete verification immediately at "
            "http://sbi-kyc-update.xyz/login and enter your OTP to avoid suspension."
        ),
        direct_url="",
    ),
    DemoScenario(
        key="fake_campus_offer",
        title="2. Spoofed Placement / Offer Letter Email",
        channel="Email",
        expected_tier="Critical Phishing",
        message_text=(
            "Dear Student, congratulations! You have been shortlisted by HR Team "
            "for an urgent onboarding slot. Confirm your acceptance and pay the "
            "refundable security/registration deposit within 4 hours at "
            "http://tcs-careers-portal.top/verify before your offer expires."
        ),
        direct_url="",
    ),
    DemoScenario(
        key="typosquat_url_only",
        title="3. Lookalike Login URL Scan",
        channel="URL",
        expected_tier="Suspicious / Critical Phishing",
        message_text=(
            "Please sign in to review your shared security notice and confirm "
            "your session credentials."
        ),
        direct_url="http://micr0soft-security-check.click/signin?redirect=auth",
    ),
    DemoScenario(
        key="upi_refund_bait",
        title="4. Fake Cashback / UPI Mandate Bait",
        channel="WhatsApp / Chat",
        expected_tier="Suspicious / Critical Phishing",
        message_text=(
            "Last warning: Your Rs. 4,500 cashback reward is expiring tonight. "
            "Claim now via http://bit.ly/3xClaimBonus and approve the UPI PIN "
            "request to receive instant credit."
        ),
        direct_url="",
    ),
    DemoScenario(
        key="legitimate_notice",
        title="5. Safe Academic / Routine Update",
        channel="Email",
        expected_tier="Safe / Low Risk",
        message_text=(
            "Hi team, the lab session on Operating Systems semaphores starts at "
            "11:00 AM in Block B, Room 204. Please bring your laptop and notes."
        ),
        direct_url="",
    ),
]


def get_scenario_map() -> dict[str, DemoScenario]:
    return {item.key: item for item in DEMO_SCENARIOS}
