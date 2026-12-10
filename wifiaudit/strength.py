"""Passphrase crackability estimator.

This module answers the real question behind "could someone crack my WiFi?":
given a WPA2/WPA3 passphrase, roughly how long would an offline attacker need?

It does NOT touch any network. It evaluates a string you type in and reports:
  * estimated entropy (bits)
  * which weaknesses a real cracker would exploit first
  * estimated time to crack under realistic hardware assumptions

The threat model is an *offline* attack on a captured WPA handshake / PMKID,
which is how WiFi passwords actually fall. WPA2 uses PBKDF2-HMAC-SHA1 with
4096 iterations (hashcat mode 22000), which is deliberately slow -- that
slowness is the only thing protecting a weak password, so hardware numbers
below reflect WPA2 specifically, not fast hashes like MD5.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

# Realistic WPA2 (PBKDF2-HMAC-SHA1, 4096 iters) guess rates, hashes/second.
# These are deliberately rounded order-of-magnitude figures from published
# hashcat benchmarks; they move with hardware but the exponents are stable.
WPA2_GUESS_RATES = {
    "laptop_cpu": 5_000,          # a few thousand/sec on a normal CPU
    "single_gpu": 1_000_000,      # ~1M/s on one modern consumer GPU
    "gpu_rig_8x": 8_000_000,      # a dedicated 8-GPU cracking rig
    "cloud_cluster": 100_000_000,  # rented cloud GPU fleet
}

# Character-class sizes used for the entropy estimate.
CLASS_SIZES = {
    "lower": 26,
    "upper": 26,
    "digit": 10,
    "symbol": 33,  # printable ASCII punctuation/space
}

# A small built-in set of the most-tried passwords/base words. A real
# attacker starts with lists of millions (rockyou.txt etc.); hitting any of
# these means the password falls in seconds regardless of its length.
COMMON_PASSWORDS = {
    "password", "12345678", "123456789", "1234567890", "qwerty123",
    "password1", "password123", "admin123", "letmein", "welcome",
    "iloveyou", "qwertyuiop", "1q2w3e4r", "123123123", "abc123456",
    "internet", "wireless", "changeme", "default", "guest1234",
}

# Words an attacker guesses are relevant to a home network.
WIFI_CONTEXT_WORDS = {
    "wifi", "wlan", "router", "linksys", "netgear", "dlink", "tplink",
    "home", "house", "family", "guest", "network", "admin", "internet",
}


@dataclass
class Finding:
    severity: str  # "critical" | "warning" | "info"
    message: str


@dataclass
class AuditResult:
    length: int
    charset_size: int
    entropy_bits: float
    keyspace: float
    crack_times: dict  # scenario -> seconds
    findings: list = field(default_factory=list)
    grade: str = ""

    @property
    def worst_case_seconds(self) -> float:
        """Time for the fastest attacker in our scenarios."""
        return min(self.crack_times.values())


def _char_classes(passphrase: str) -> dict:
    return {
        "lower": bool(re.search(r"[a-z]", passphrase)),
        "upper": bool(re.search(r"[A-Z]", passphrase)),
        "digit": bool(re.search(r"[0-9]", passphrase)),
        "symbol": bool(re.search(r"[^A-Za-z0-9]", passphrase)),
    }


def _charset_size(classes: dict) -> int:
    size = 0
    for name, present in classes.items():
        if present:
            size += CLASS_SIZES[name]
    return size or 1


def _looks_like_date(s: str) -> bool:
    # 4+ consecutive digits that could be a year or ddmmyyyy etc.
    for m in re.finditer(r"\d{4,8}", s):
        chunk = m.group()
        if re.search(r"(19|20)\d{2}", chunk):
            return True
    return False


def _looks_like_phone(s: str) -> bool:
    digits = re.sub(r"\D", "", s)
    return len(digits) >= 10


def _detect_patterns(passphrase: str) -> list:
    findings = []
    low = passphrase.lower()

    if low in COMMON_PASSWORDS:
        findings.append(Finding("critical",
            "This is one of the most-guessed passwords in existence. "
            "An attacker's first wordlist contains it; it falls in seconds."))

    # substring match against common passwords / context words
    for word in COMMON_PASSWORDS | WIFI_CONTEXT_WORDS:
        if len(word) >= 4 and word in low:
            findings.append(Finding("warning",
                f"Contains the common/guessable word '{word}'. Attackers "
                "mutate dictionary words (adding digits, symbols, years) first."))
            break

    if re.fullmatch(r"\d+", passphrase):
        findings.append(Finding("critical",
            "All digits. A pure-numeric passphrase has a tiny keyspace and is "
            "brute-forced directly -- an 8-digit number is ~100M guesses, "
            "minutes on a GPU."))

    if re.fullmatch(r"[a-z]+", passphrase):
        findings.append(Finding("warning",
            "All lowercase letters. Dictionary and mask attacks target this "
            "first; mix in upper/digits/symbols."))

    if _looks_like_date(passphrase):
        findings.append(Finding("warning",
            "Looks like it contains a date/year. Birthdays and anniversaries "
            "are in every attacker's targeted wordlist."))

    if _looks_like_phone(passphrase):
        findings.append(Finding("warning",
            "Looks like it contains a phone number. Phone numbers tied to the "
            "household are prime targeted guesses."))

    # keyboard walks / repeats
    if re.search(r"(qwert|asdf|zxcv|12345|09876)", low):
        findings.append(Finding("warning",
            "Contains a keyboard walk (e.g. 'qwerty', '12345'). These are in "
            "every wordlist's mutation rules."))

    if re.search(r"(.)\1{3,}", passphrase):
        findings.append(Finding("warning",
            "Contains a character repeated 4+ times -- reduces real entropy."))

    return findings


def _seconds_human(seconds: float) -> str:
    if seconds < 1:
        return "under a second"
    units = [
        ("year", 365 * 24 * 3600),
        ("day", 24 * 3600),
        ("hour", 3600),
        ("minute", 60),
        ("second", 1),
    ]
    # For huge numbers, express in years with scientific notation.
    years = seconds / (365 * 24 * 3600)
    if years >= 1000:
        if years >= 1e6:
            return f"{years:.1e} years (effectively uncrackable)"
        return f"{years:,.0f} years"
    for name, size in units:
        if seconds >= size:
            value = seconds / size
            return f"{value:.1f} {name}{'s' if value >= 2 else ''}"
    return "under a second"


def audit_passphrase(passphrase: str) -> AuditResult:
    """Analyse a single WPA passphrase and estimate its crackability."""
    length = len(passphrase)
    classes = _char_classes(passphrase)
    charset = _charset_size(classes)

    # Entropy for a *random* string of this length and charset. This is an
    # upper bound; the pattern findings below are where real passwords lose
    # most of it.
    entropy_bits = length * math.log2(charset) if length else 0.0
    keyspace = float(charset) ** length if length else 0.0

    findings = []

    # WPA2 requires 8..63 chars.
    if length < 8:
        findings.append(Finding("critical",
            f"Only {length} characters. WPA2 requires 8+; short passphrases "
            "are brute-forced in full. Use 12+ (ideally a passphrase of words)."))
    elif length < 12:
        findings.append(Finding("warning",
            f"{length} characters is on the short side. 12+ dramatically "
            "widens the keyspace an attacker must search."))

    findings.extend(_detect_patterns(passphrase))

    # If we found a dictionary/pattern weakness, real crack time is governed
    # by wordlist size (~1e10 candidates), not raw keyspace. Reflect that by
    # capping the effective keyspace used for timing.
    has_dict_weakness = any(
        f.severity in ("critical", "warning") for f in findings
    )
    effective_keyspace = keyspace
    if has_dict_weakness:
        # A mutated-wordlist run is ~10^10 candidates at most.
        effective_keyspace = min(keyspace, 1e10)

    # On average the key is found after searching half the space.
    avg_guesses = effective_keyspace / 2

    crack_times = {
        scenario: avg_guesses / rate
        for scenario, rate in WPA2_GUESS_RATES.items()
    }

    result = AuditResult(
        length=length,
        charset_size=charset,
        entropy_bits=entropy_bits,
        keyspace=keyspace,
        crack_times=crack_times,
        findings=findings,
    )
    result.grade = _grade(result)
    return result


def _grade(result: AuditResult) -> str:
    if any(f.severity == "critical" for f in result.findings):
        return "F (critical weakness)"
    worst = result.worst_case_seconds  # fastest attacker
    year = 365 * 24 * 3600
    if worst < 3600:
        return "D (crackable within an hour)"
    if worst < year:
        return "C (crackable within a year by a serious attacker)"
    if worst < 1000 * year:
        return "B (strong)"
    return "A (very strong)"


def format_report(passphrase: str, result: AuditResult, show_secret: bool = False) -> str:
    masked = passphrase if show_secret else (
        passphrase[0] + "*" * (len(passphrase) - 2) + passphrase[-1]
        if len(passphrase) > 2 else "*" * len(passphrase)
    )
    lines = []
    lines.append("=" * 64)
    lines.append("  WiFi passphrase audit")
    lines.append("=" * 64)
    lines.append(f"  Passphrase : {masked}")
    lines.append(f"  Length     : {result.length} characters")
    lines.append(f"  Charset    : {result.charset_size} possible symbols/char")
    lines.append(f"  Entropy    : {result.entropy_bits:.1f} bits (if random)")
    lines.append(f"  Grade      : {result.grade}")
    lines.append("")
    lines.append("  Estimated offline crack time (WPA2 handshake):")
    labels = {
        "laptop_cpu": "A laptop CPU",
        "single_gpu": "One gaming GPU",
        "gpu_rig_8x": "An 8-GPU rig",
        "cloud_cluster": "A cloud GPU fleet",
    }
    for scenario, secs in result.crack_times.items():
        lines.append(f"    - {labels[scenario]:<18}: {_seconds_human(secs)}")
    lines.append("")
    if result.findings:
        lines.append("  What an attacker would exploit:")
        icon = {"critical": "[!!]", "warning": "[! ]", "info": "[  ]"}
        for f in result.findings:
            lines.append(f"    {icon.get(f.severity, '[  ]')} {f.message}")
    else:
        lines.append("  No obvious weaknesses found. The limiting factor is raw")
        lines.append("  brute force, which the estimate above already covers.")
    lines.append("=" * 64)
    return "\n".join(lines)
