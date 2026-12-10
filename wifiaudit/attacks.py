"""Attack-plan analysis.

A real attacker doesn't try one thing -- they run a fixed pipeline of attacks,
cheapest first, and stop at the one that works. This module models that
pipeline for a given passphrase and reports which stage would crack it. It
touches no network; it reasons about the string.

Pipeline (the order attackers actually use):
  1. Known-password wordlist   (rockyou.txt etc. -- instant if you're in it)
  2. Mutated wordlist          (word + digits/symbols/leet -- very fast)
  3. Targeted wordlist         (facts about you: name, street, year, ISP)
  4. Mask / brute force        (by length and charset -- slow, last resort)

WPS and default-credential attacks bypass the password entirely; those are
flagged separately because no password strength defends against them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .strength import (
    COMMON_PASSWORDS,
    WIFI_CONTEXT_WORDS,
    WPA2_GUESS_RATES,
    audit_passphrase,
)


@dataclass
class AttackStage:
    name: str
    succeeds: bool
    rationale: str
    est_candidates: float  # how many guesses this stage would try at most


def _mutated_wordlist_hit(low: str) -> bool:
    """Would a base word + common mutation produce this passphrase?"""
    # strip trailing digits/symbols and leading 'the'/'my' and leet-undo
    stripped = re.sub(r"[0-9!@#$._-]+$", "", low)
    stripped = re.sub(r"^(the|my)", "", stripped)
    dele = (stripped
            .replace("@", "a").replace("4", "a")
            .replace("3", "e").replace("1", "i").replace("!", "i")
            .replace("0", "o").replace("$", "s").replace("5", "s")
            .replace("7", "t"))
    for word in COMMON_PASSWORDS | WIFI_CONTEXT_WORDS:
        if len(word) >= 4 and (word in stripped or word in dele):
            return True
    return False


def build_attack_plan(passphrase: str, seeds=None) -> list:
    """Return the ordered attack pipeline with the success verdict per stage."""
    low = passphrase.lower()
    seeds = [s.strip().lower() for s in (seeds or []) if s and s.strip()]
    result = audit_passphrase(passphrase)
    stages = []

    # 1. known-password wordlist (~14M for rockyou)
    in_known = low in COMMON_PASSWORDS
    stages.append(AttackStage(
        "Known-password wordlist (rockyou etc.)",
        in_known,
        "In a public leaked-password list -- cracked instantly." if in_known
        else "Not in our sample of top leaked passwords (a full list is larger).",
        1.4e7,
    ))

    # 2. mutated wordlist
    mutated = _mutated_wordlist_hit(low)
    stages.append(AttackStage(
        "Mutated wordlist (word + digits/symbols/leet)",
        mutated,
        "Looks like a dictionary word with common mutations -- fast to crack."
        if mutated else "No obvious base-word-plus-mutation structure.",
        1e10,
    ))

    # 3. targeted wordlist from seeds
    targeted = False
    if seeds:
        for s in seeds:
            if s and s in low:
                targeted = True
                break
    stages.append(AttackStage(
        "Targeted wordlist (your personal facts)",
        targeted,
        "Contains one of the personal facts you supplied -- a targeted list "
        "would include it." if targeted else
        ("None of your supplied facts appear in it." if seeds else
         "No personal facts supplied (pass --seed to test this stage)."),
        1e8,
    ))

    # 4. mask / brute force -- always 'succeeds' eventually; question is time.
    stages.append(AttackStage(
        "Mask / brute force (by length & charset)",
        True,
        f"Eventually yes, but the keyspace is ~{result.charset_size}^"
        f"{result.length}; see the time estimate.",
        result.keyspace,
    ))

    return stages


def summarize_plan(passphrase: str, seeds=None) -> str:
    stages = build_attack_plan(passphrase, seeds)
    result = audit_passphrase(passphrase)
    lines = ["  Attack pipeline (an attacker stops at the first that works):"]
    first_hit = None
    for i, st in enumerate(stages, 1):
        mark = "CRACKS IT" if st.succeeds else "no"
        if st.succeeds and first_hit is None:
            first_hit = (i, st)
        lines.append(f"    {i}. [{mark:^9}] {st.name}")
        lines.append(f"                 {st.rationale}")

    lines.append("")
    if first_hit and first_hit[0] <= 3:
        # A wordlist/targeted stage hits -- fast regardless of length.
        gpu = WPA2_GUESS_RATES["single_gpu"]
        secs = first_hit[1].est_candidates / gpu
        lines.append(f"  VERDICT: falls at stage {first_hit[0]} "
                     f"(~{_quick_time(secs)} on one GPU). Length doesn't save it.")
    else:
        lines.append("  VERDICT: survives the wordlist stages; only brute force")
        lines.append("           remains -- see the crack-time estimate above.")
    return "\n".join(lines)


def _quick_time(seconds: float) -> str:
    if seconds < 1:
        return "under a second"
    if seconds < 60:
        return f"{seconds:.0f} seconds"
    if seconds < 3600:
        return f"{seconds/60:.0f} minutes"
    if seconds < 86400:
        return f"{seconds/3600:.1f} hours"
    return f"{seconds/86400:.1f} days"
