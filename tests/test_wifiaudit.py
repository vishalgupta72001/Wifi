import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from wifiaudit.strength import audit_passphrase
from wifiaudit import wordlist
from wifiaudit import validate
from wifiaudit.validate import ValidationError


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


# --- input validation / hardening ---

def test_bssid_accepts_valid_and_uppercases():
    assert validate.validate_bssid("aa:bb:cc:dd:ee:ff") == "AA:BB:CC:DD:EE:FF"


@pytest.mark.parametrize("bad", [
    "", "not-a-mac", "AA:BB:CC:DD:EE",
    "AA:BB:CC:DD:EE:FF:00", "GG:BB:CC:DD:EE:FF",
    "AA:BB:CC:DD:EE:FF; rm -rf /",
])
def test_bssid_rejects_bad(bad):
    with pytest.raises(ValidationError):
        validate.validate_bssid(bad)


def test_channel_valid_and_range():
    assert validate.validate_channel("6") == "6"
    with pytest.raises(ValidationError):
        validate.validate_channel("0")
    with pytest.raises(ValidationError):
        validate.validate_channel("abc")
    with pytest.raises(ValidationError):
        validate.validate_channel("999")


def test_interface_rejects_injection_chars():
    assert validate.validate_interface("wlan0mon") == "wlan0mon"
    for bad in ["wlan0; reboot", "a b", "", "x" * 20, "$(id)"]:
        with pytest.raises(ValidationError):
            validate.validate_interface(bad)


def test_output_prefix_blocks_path_traversal():
    assert validate.validate_output_prefix("handshake") == "handshake"
    for bad in ["../etc/passwd", "/abs/path", "a/b", "-rf", "..", ""]:
        with pytest.raises(ValidationError):
            validate.validate_output_prefix(bad)


def test_existing_file_checks_presence(tmp_path):
    f = tmp_path / "cap.cap"
    f.write_text("x")
    assert validate.validate_existing_file(str(f)) == str(f)
    with pytest.raises(ValidationError):
        validate.validate_existing_file(str(tmp_path / "nope.cap"))


# --- attack plan + new crack modes ---

from wifiaudit import attacks
from wifiaudit import crack as crackmod


def test_attack_plan_common_password_hits_stage1():
    stages = attacks.build_attack_plan("password")
    assert stages[0].succeeds  # known-password wordlist


def test_attack_plan_mutated_word_hits_stage2():
    stages = attacks.build_attack_plan("Password123!")
    assert stages[1].succeeds  # mutated wordlist


def test_attack_plan_targeted_seed_hits_stage3():
    stages = attacks.build_attack_plan("fluffy_oak_7781", seeds=["fluffy"])
    assert stages[2].succeeds


def test_attack_plan_strong_only_bruteforce():
    stages = attacks.build_attack_plan("7xQ!tv9Lm#2Zr8wK")
    assert not any(st.succeeds for st in stages[:3])
    assert stages[3].succeeds  # brute force always eventually "succeeds"


def test_summary_mentions_verdict():
    out = attacks.summarize_plan("password")
    assert "VERDICT" in out and "stage 1" in out


def test_mask_validation():
    assert crackmod.validate_mask("?d?d?d?d?d?d?d?d")
    assert crackmod.validate_mask("?l?l?l?u?d?d")
    assert not crackmod.validate_mask("")
    assert not crackmod.validate_mask("?d; rm -rf /")


def test_hashcat_mask_command_shape():
    cmd = crackmod.build_hashcat_mask_command("h.hc22000", "?d?d?d?d?d?d?d?d")
    assert cmd[:4] == ["hashcat", "-m", "22000", "-a"]
    assert cmd[4] == "3"
