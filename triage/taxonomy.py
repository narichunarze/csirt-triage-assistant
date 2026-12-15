"""ENISA Reference Security Incident Taxonomy (RSIT): classes and types.

Source: https://github.com/enisaeu/Reference-Security-Incident-Taxonomy-Task-Force
"""

RSIT = {
    "abusive-content": ["spam", "harmful-speech", "violence"],
    "malicious-code": ["infected-system", "c2-server", "malware-distribution", "malware-configuration"],
    "information-gathering": ["scanner", "sniffing", "social-engineering"],
    "intrusion-attempts": ["ids-alert", "brute-force", "exploit"],
    "intrusions": [
        "privileged-account-compromise",
        "unprivileged-account-compromise",
        "application-compromise",
        "system-compromise",
        "burglary",
    ],
    "availability": ["dos", "ddos", "misconfiguration", "sabotage", "outage"],
    "information-content-security": [
        "unauthorised-information-access",
        "unauthorised-information-modification",
        "data-loss",
        "data-leak",
    ],
    "fraud": ["unauthorised-use-of-resources", "copyright", "masquerade", "phishing"],
    "vulnerable": [
        "weak-crypto",
        "ddos-amplifier",
        "potentially-unwanted-accessible",
        "information-disclosure",
        "vulnerable-system",
    ],
    "other": ["other", "undetermined"],
    "test": ["test"],
}

PRIORITIES = ["critical", "high", "medium", "low"]


def is_valid(rsit_class: str, rsit_type: str) -> bool:
    return rsit_type in RSIT.get(rsit_class, [])


def taxonomy_as_text() -> str:
    return "\n".join(f"- {c}: {', '.join(t)}" for c, t in RSIT.items())
