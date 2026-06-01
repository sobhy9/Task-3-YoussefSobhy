# ============================================================
#   DecodeLabs | Cyber Security – Project 3
#   Phishing Awareness Analysis
#   Batch: 2026 | Author: Intern
# ============================================================

import re

# ── DETECTION RULES ──────────────────────────────────────────
# Each rule is a dict with:
#   pattern  – regex to search for in the message
#   flag     – short label shown to the user
#   reason   – explanation of why this is dangerous
#   severity – "HIGH" | "MEDIUM" | "LOW"

RULES = [
    # ── Urgency / Pressure language ──────────────────────────
    {
        "pattern": r"\b(urgent|immediately|act now|right away|limited time|expires? (today|soon)|last chance|final notice)\b",
        "flag": "Urgency Language",
        "reason": "Phishing messages create panic to force quick decisions without thinking.",
        "severity": "HIGH",
    },
    {
        "pattern": r"\b(your account (will be|has been) (suspended|locked|disabled|terminated)|verify (your )?account (now|immediately))\b",
        "flag": "Account Threat",
        "reason": "Fake account suspension threats push victims to click malicious links.",
        "severity": "HIGH",
    },

    # ── Credential / Data harvesting ─────────────────────────
    {
        "pattern": r"\b(confirm (your )?(password|login|credentials|banking details|card (number|details)))\b",
        "flag": "Credential Request",
        "reason": "Legitimate services NEVER ask for passwords or card details over email.",
        "severity": "HIGH",
    },
    {
        "pattern": r"\b(enter (your )?(otp|pin|cvv|social security|ssn|date of birth|mother'?s? maiden name))\b",
        "flag": "Sensitive Data Request",
        "reason": "Requesting OTPs, PINs, or SSNs is a classic identity-theft tactic.",
        "severity": "HIGH",
    },

    # ── Suspicious links / URLs ───────────────────────────────
    {
        "pattern": r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",
        "flag": "IP Address URL",
        "reason": "Legitimate companies use domain names, not raw IP addresses in links.",
        "severity": "HIGH",
    },
    {
        "pattern": r"https?://[^\s]*?(bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|is\.gd|buff\.ly|rb\.gy|cutt\.ly)[^\s]*",
        "flag": "URL Shortener Detected",
        "reason": "Shortened URLs hide the real destination, a common phishing trick.",
        "severity": "HIGH",
    },
    {
        "pattern": r"https?://[^\s]*?(login|signin|secure|verify|update|account|banking|paypal|amazon|google|microsoft|apple|netflix)[^\s]*\.(xyz|top|tk|ml|ga|cf|gq|click|download|info)[^\s]*",
        "flag": "Suspicious Domain Extension",
        "reason": "Phishers register lookalike domains with cheap/free TLDs (.xyz, .tk, etc.).",
        "severity": "HIGH",
    },
    {
        "pattern": r"https?://[^\s]*?[a-z0-9-]+\.[a-z]{2,}\.[a-z]{2,}/",
        "flag": "Subdomain Spoofing",
        "reason": "e.g. paypal.evil.com – the real domain is evil.com, not paypal.",
        "severity": "MEDIUM",
    },
    {
        "pattern": r"\bclick (here|this link|below)\b",
        "flag": "Vague 'Click Here' Link",
        "reason": "Hiding the real URL behind vague anchor text is a phishing hallmark.",
        "severity": "MEDIUM",
    },

    # ── Prizes / Rewards ─────────────────────────────────────
    {
        "pattern": r"\b(you (have )?(won|been selected|are a winner)|congratulations.*prize|claim (your )?(reward|gift|prize|winnings))\b",
        "flag": "Prize / Lottery Scam",
        "reason": "Fake prize notifications lure victims into providing personal data.",
        "severity": "HIGH",
    },
    {
        "pattern": r"\bfree (gift|iphone|laptop|voucher|coupon|money|cash)\b",
        "flag": "Too-Good-To-Be-True Offer",
        "reason": "Unrealistic free offers are bait to steal credentials or install malware.",
        "severity": "MEDIUM",
    },

    # ── Financial bait ───────────────────────────────────────
    {
        "pattern": r"\b(wire transfer|send (money|funds)|bitcoin|crypto wallet|western union|money gram)\b",
        "flag": "Financial Transfer Request",
        "reason": "Requests for wire transfers or crypto are untraceable – a major red flag.",
        "severity": "HIGH",
    },
    {
        "pattern": r"\b(refund|tax (return|refund)|unclaimed (funds|money)|inheritance)\b",
        "flag": "Fake Refund / Inheritance",
        "reason": "Promises of unexpected money are used to extract banking details.",
        "severity": "MEDIUM",
    },

    # ── Attachments ──────────────────────────────────────────
    {
        "pattern": r"\b(open (the )?(attached|attachment)|see attached (file|document|invoice)|download (the )?(attached|invoice|receipt))\b",
        "flag": "Suspicious Attachment",
        "reason": "Malicious attachments are a primary malware delivery method.",
        "severity": "HIGH",
    },

    # ── Impersonation ────────────────────────────────────────
    {
        "pattern": r"\b(dear (customer|user|valued member|account holder)|hello (user|member))\b",
        "flag": "Generic Greeting",
        "reason": "Phishers don't know your name; legitimate senders use your real name.",
        "severity": "LOW",
    },
    {
        "pattern": r"\b(it (department|support|helpdesk)|system administrator|tech support)\b.*\b(password|credentials|login)\b",
        "flag": "IT Impersonation",
        "reason": "Real IT teams never ask for your password; this is a social engineering attempt.",
        "severity": "HIGH",
    },

    # ── Grammar / Formatting ─────────────────────────────────
    {
        "pattern": r"(!{2,}|\?{2,})",
        "flag": "Excessive Punctuation",
        "reason": "Multiple exclamation or question marks signal unprofessional / manipulative content.",
        "severity": "LOW",
    },
]

# ── SAMPLE PHISHING MESSAGES (built-in demo) ─────────────────

SAMPLE_MESSAGES = {
    "1": {
        "label": "Fake Bank Alert",
        "text": (
            "Dear Customer,\n"
            "Your account has been suspended due to suspicious activity. "
            "You must verify your account immediately by clicking here: "
            "http://192.168.1.200/login-secure or your access will be terminated. "
            "Confirm your password and CVV to restore access. Act now!!!"
        ),
    },
    "2": {
        "label": "Prize Scam Email",
        "text": (
            "Hello User,\n"
            "Congratulations!! You have won a FREE iPhone 15 Pro. "
            "Claim your reward now before it expires today: https://bit.ly/win-prize99 "
            "Limited time offer – Last chance!!!"
        ),
    },
    "3": {
        "label": "IT Department Credential Phish",
        "text": (
            "From: IT Department\n"
            "Our system detected unusual login attempts on your account. "
            "Please enter your OTP and confirm your password immediately. "
            "Download the attached security form and submit it urgently. "
            "Failure to comply will result in account termination."
        ),
    },
    "4": {
        "label": "Safe Message (No Phishing)",
        "text": (
            "Hi John,\n"
            "Just a reminder that your subscription renews on June 1st. "
            "You can manage your plan at https://www.netflix.com/account. "
            "Have a great day!"
        ),
    },
}

# ── CORE ANALYSER ────────────────────────────────────────────

def analyze(message: str) -> dict:
    """
    Scan a message against all rules.
    Returns a result dict with findings categorised by severity.
    """
    findings = []
    lower_msg = message.lower()

    for rule in RULES:
        match = re.search(rule["pattern"], lower_msg, re.IGNORECASE)
        if match:
            findings.append({
                "flag":     rule["flag"],
                "reason":   rule["reason"],
                "severity": rule["severity"],
                "matched":  match.group(0),
            })

    high   = [f for f in findings if f["severity"] == "HIGH"]
    medium = [f for f in findings if f["severity"] == "MEDIUM"]
    low    = [f for f in findings if f["severity"] == "LOW"]

    # Risk score: HIGH=3, MEDIUM=2, LOW=1  (capped at 10)
    score = min(10, len(high) * 3 + len(medium) * 2 + len(low) * 1)

    if score >= 6:
        verdict = "🔴  LIKELY PHISHING"
    elif score >= 3:
        verdict = "🟡  SUSPICIOUS – Proceed With Caution"
    elif score >= 1:
        verdict = "🟠  MINOR RED FLAGS – Stay Alert"
    else:
        verdict = "🟢  LOOKS SAFE – No Red Flags Detected"

    return {
        "findings": findings,
        "high":     high,
        "medium":   medium,
        "low":      low,
        "score":    score,
        "verdict":  verdict,
    }

# ── REPORT PRINTER ───────────────────────────────────────────

def print_report(message: str, result: dict) -> None:
    divider("═")
    print("  PHISHING ANALYSIS REPORT  |  DecodeLabs – Project 3")
    divider("═")

    print("\n  📩  MESSAGE PREVIEW")
    divider()
    for line in message.strip().splitlines():
        print(f"  {line}")
    divider()

    if not result["findings"]:
        print("\n  ✅  No red flags detected in this message.\n")
    else:
        print(f"\n  🚨  RED FLAGS FOUND: {len(result['findings'])}\n")

        for sev, label in [("high", "HIGH SEVERITY"), ("medium", "MEDIUM SEVERITY"), ("low", "LOW SEVERITY")]:
            group = result[sev]
            if not group:
                continue
            print(f"  ── {label} ─────────────────────────────────")
            for i, f in enumerate(group, 1):
                print(f"  {i}. ⚠  {f['flag']}")
                print(f"       Matched : \"{f['matched']}\"")
                print(f"       Why     : {f['reason']}")
            print()

    divider()
    print(f"  RISK SCORE : {result['score']} / 10")
    print(f"  VERDICT    : {result['verdict']}")
    divider("═")
    print()

# ── HELPERS ──────────────────────────────────────────────────

def divider(char: str = "─", width: int = 55) -> None:
    print(char * width)

# ── MAIN MENU ────────────────────────────────────────────────

def main():
    print()
    divider("═")
    print("  DecodeLabs | Cyber Security – Project 3")
    print("  Phishing Awareness Analyser  |  Batch 2026")
    divider("═")
    print("\nWhat would you like to do?")
    print("  [1] Analyse a sample phishing message (demo)")
    print("  [2] Type / paste your own message to analyse")
    print("  [0] Exit")
    divider()

    choice = input("Enter your choice: ").strip()

    if choice == "1":
        demo_mode()
    elif choice == "2":
        custom_mode()
    elif choice == "0":
        print("\n  Goodbye! Stay vigilant. 🛡\n")
    else:
        print("\n  Invalid choice. Please restart and try again.\n")


def demo_mode():
    divider("═")
    print("  SELECT A SAMPLE MESSAGE")
    divider("═")
    for key, val in SAMPLE_MESSAGES.items():
        print(f"  [{key}] {val['label']}")
    divider()

    pick = input("Enter number: ").strip()
    if pick not in SAMPLE_MESSAGES:
        print("  Invalid selection.\n")
        return

    msg = SAMPLE_MESSAGES[pick]["text"]
    result = analyze(msg)
    print_report(msg, result)


def custom_mode():
    divider("═")
    print("  PASTE YOUR MESSAGE BELOW")
    print("  (Type each line and press Enter. When done, type END on a new line.)")
    divider("═")

    lines = []
    while True:
        line = input()
        if line.strip().upper() == "END":
            break
        lines.append(line)

    if not lines:
        print("  No message entered.\n")
        return

    msg = "\n".join(lines)
    result = analyze(msg)
    print_report(msg, result)


# ── ENTRY POINT ──────────────────────────────────────────────

if __name__ == "__main__":
    main()
