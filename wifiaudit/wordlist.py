"""Targeted wordlist generator.

The single most effective real-world WiFi attack is not pure brute force --
it is a *targeted* dictionary built from facts about the owner: names, the
street, pets, birth years, the ISP, the router brand. This module builds
exactly that kind of list from seed words you provide, so you can test
whether YOUR passphrase would survive it.

Run it against your own captured handshake with `crack.py`. If your password
shows up in a list generated from your own public-ish facts, change it.
"""

from __future__ import annotations

import itertools

# Common "leet" substitutions crackers apply as mutation rules.
LEET = {
    "a": ["a", "@", "4"],
    "e": ["e", "3"],
    "i": ["i", "1", "!"],
    "o": ["o", "0"],
    "s": ["s", "$", "5"],
    "t": ["t", "7"],
}

# Suffixes people append to feel "secure" -- attackers append them too.
COMMON_SUFFIXES = [
    "", "1", "12", "123", "1234", "12345", "!", "@", "#", "007",
    "01", "99", "2020", "2021", "2022", "2023", "2024", "2025",
    "!1", "123!", "@123",
]

COMMON_PREFIXES = ["", "the", "my"]


def _capitalizations(word: str):
    seen = set()
    for variant in (word.lower(), word.upper(), word.capitalize()):
        if variant not in seen:
            seen.add(variant)
            yield variant


def _leet_variants(word: str, max_variants: int = 8):
    """Yield a bounded number of leet-substituted variants of a word."""
    lower = word.lower()
    option_lists = [LEET.get(ch, [ch]) for ch in lower]
    count = 0
    for combo in itertools.product(*option_lists):
        yield "".join(combo)
        count += 1
        if count >= max_variants:
            return


def generate(
    seeds,
    *,
    min_len: int = 8,
    max_len: int = 63,
    use_leet: bool = True,
    use_years: bool = True,
):
    """Generate candidate passphrases from seed words.

    `seeds` is any iterable of personal facts: first names, surname, street,
    pet, city, birth year, phone digits, ISP/router brand, favourite team...

    Returns a sorted, de-duplicated list respecting WPA2's 8..63 length rule.
    """
    seeds = [s.strip() for s in seeds if s and s.strip()]
    candidates = set()

    base_words = set()
    for seed in seeds:
        for cap in _capitalizations(seed):
            base_words.add(cap)
            if use_leet:
                for v in _leet_variants(cap):
                    base_words.add(v)

    suffixes = list(COMMON_SUFFIXES)
    if not use_years:
        suffixes = [s for s in suffixes if not any(c.isdigit() for c in s) or len(s) < 3]

    # single words + affixes
    for word in base_words:
        for prefix in COMMON_PREFIXES:
            for suffix in suffixes:
                candidates.add(f"{prefix}{word}{suffix}")

    # pairwise combinations of two distinct seeds (name + year, etc.)
    originals = list({s.lower() for s in seeds})
    for a, b in itertools.permutations(originals, 2):
        for suffix in suffixes:
            candidates.add(f"{a}{b}{suffix}")
            candidates.add(f"{a.capitalize()}{b.capitalize()}{suffix}")

    # length filter
    result = {
        c for c in candidates
        if min_len <= len(c) <= max_len
    }
    return sorted(result)


def write_wordlist(path: str, candidates) -> int:
    with open(path, "w", encoding="utf-8") as fh:
        for c in candidates:
            fh.write(c + "\n")
    return len(candidates)
