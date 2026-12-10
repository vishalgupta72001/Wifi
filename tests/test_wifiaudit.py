import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from wifiaudit.strength import audit_passphrase
from wifiaudit import wordlist


def test_weak_common_password_is_critical():
    r = audit_passphrase("password123")
    assert any(f.severity == "critical" for f in r.findings)
    assert r.grade.startswith("F")


def test_short_password_flagged():
    r = audit_passphrase("abc12")
    assert any("characters" in f.message for f in r.findings)
    assert r.grade.startswith("F")


def test_all_digits_flagged_critical():
    r = audit_passphrase("12345678")
    assert any(f.severity == "critical" for f in r.findings)


def test_strong_random_passphrase_grades_well():
    r = audit_passphrase("7xQ!tv9Lm#2Zr8wK")
    assert r.entropy_bits > 90
    assert r.grade[0] in ("A", "B")
    # fastest attacker should still need a very long time
    assert r.worst_case_seconds > 365 * 24 * 3600


def test_date_pattern_detected():
    r = audit_passphrase("summer1998vibes")
    assert any("date" in f.message.lower() for f in r.findings)


def test_entropy_increases_with_length():
    short = audit_passphrase("Ab3$xY9!")
    long = audit_passphrase("Ab3$xY9!Ab3$xY9!")
    assert long.entropy_bits > short.entropy_bits


def test_wordlist_respects_length_bounds():
    cands = wordlist.generate(["Alice", "Fluffy", "1998"], min_len=8, max_len=20)
    assert all(8 <= len(c) <= 20 for c in cands)
    assert len(cands) > 0


def test_wordlist_includes_mutations():
    cands = wordlist.generate(["linksys"], use_leet=True)
    # should include a suffix mutation
    assert any(c.startswith("linksys") and c != "linksys" for c in cands)


def test_wordlist_dedupes_and_sorts():
    cands = wordlist.generate(["Home", "home", "HOME"])
    assert cands == sorted(cands)
    assert len(cands) == len(set(cands))
