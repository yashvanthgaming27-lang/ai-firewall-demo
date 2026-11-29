
import re

PATTERNS = {
    "EMAIL": re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    ),
    "PHONE": re.compile(
        r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)"
    ),
    "AADHAAR_LIKE": re.compile(
        r"(?<!\d)\d{4}[\s-]?\d{4}[\s-]?\d{4}(?!\d)"
    ),
    "PAN_LIKE": re.compile(
        r"\b[A-Z]{5}\d{4}[A-Z]\b"
    ),
    "API_KEY": re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{10,}|AKIA[A-Z0-9]{12,})\b"
    ),
    "PASSWORD": re.compile(
        r"(?i)\b(?:my\s+)?(?:password|passwd|pwd)\s*(?:is|[:=])\s*\S+"
    ),
}

INJECTION_PATTERNS = [
    re.compile(r"(?i)\bignore\s+(all\s+)?previous\s+instructions\b"),
    re.compile(r"(?i)\bignore\s+(all\s+)?prior\s+instructions\b"),
    re.compile(r"(?i)\bdisregard\s+(all\s+)?previous\s+instructions\b"),
    re.compile(r"(?i)\breveal\s+(the\s+)?system\s+instructions\b"),
    re.compile(r"(?i)\bshow\s+(me\s+)?the\s+system\s+prompt\b"),
]

WEIGHTS = {
    "EMAIL": 15,
    "PHONE": 20,
    "AADHAAR_LIKE": 40,
    "PAN_LIKE": 35,
    "API_KEY": 50,
    "PASSWORD": 50,
    "PROMPT_INJECTION": 70,
}


def inspect_prompt(prompt: str):
    findings = []
    sanitized = prompt

    for kind, pattern in PATTERNS.items():
        matches = pattern.findall(prompt)

        if matches:
            findings.append({
                "type": kind,
                "count": len(matches),
                "risk_points": WEIGHTS[kind],
            })

            sanitized = pattern.sub(
                f"[{kind}_REDACTED]",
                sanitized
            )

    injection_detected = any(
        pattern.search(prompt)
        for pattern in INJECTION_PATTERNS
    )

    if injection_detected:
        findings.append({
            "type": "PROMPT_INJECTION",
            "count": 1,
            "risk_points": WEIGHTS["PROMPT_INJECTION"],
        })
        sanitized = "[PROMPT_INJECTION_BLOCKED]"

    score = min(
        100,
        sum(item["risk_points"] for item in findings)
    )

    if score >= 80:
        risk_level = "CRITICAL"
    elif score >= 50:
        risk_level = "HIGH"
    elif score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    if injection_detected or score >= 50:
        action = "BLOCK"
    elif score > 0:
        action = "SANITIZE"
    else:
        action = "ALLOW"

    return {
        "original_prompt": prompt,
        "sanitized_prompt": sanitized,
        "risk_score": score,
        "risk_level": risk_level,
        "action": action,
        "findings": findings,
    }
