"""Offline crack helper.

Once you have a capture (.cap with a handshake, or a .pcapng / hc22000 for
hashcat), this runs the standard offline attack against YOUR OWN capture
using a wordlist -- exactly what an attacker does. If your password is found,
it was weak; change it.

Supports two back ends:
  * aircrack-ng : simplest, CPU, straight dictionary against a .cap
  * hashcat     : GPU, mode 22000 (WPA-PBKDF2-PMKID+EAPOL), far faster and
                  supports rule-based mutation

Neither back end runs in this cloud container (no GPU / wireless stack
expected); run on your own machine.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def build_aircrack_command(cap_file: str, wordlist: str, bssid: str = "") -> list:
    cmd = ["aircrack-ng", "-w", wordlist]
    if bssid:
        cmd += ["-b", bssid]
    cmd += [cap_file]
    return cmd


def build_hashcat_command(hc22000_file: str, wordlist: str, rules: str = "") -> list:
    # Mode 22000 is the current WPA-PBKDF2/PMKID+EAPOL mode. -a 0 = dictionary.
    cmd = ["hashcat", "-m", "22000", "-a", "0", hc22000_file, wordlist]
    if rules:
        cmd += ["-r", rules]
    return cmd


def build_hashcat_mask_command(hc22000_file: str, mask: str) -> list:
    """Brute-force (mask) attack, hashcat -a 3.

    A mask describes a charset per position, e.g. '?d?d?d?d?d?d?d?d' is all
    8-digit numbers, '?l?l?l?l?l?l?l?l' is 8 lowercase letters. This is the
    last-resort attack when wordlists fail; use it to prove a short/simple
    password falls to pure brute force.
    """
    return ["hashcat", "-m", "22000", "-a", "3", hc22000_file, mask]


def build_conversion_command(cap_file: str, out_file: str) -> list:
    """Convert a .cap/.pcapng to hashcat's 22000 format via hcxpcapngtool."""
    return ["hcxpcapngtool", "-o", out_file, cap_file]


def run(cmd: list) -> int:
    print(f"  $ {' '.join(cmd)}")
    try:
        return subprocess.call(cmd)
    except FileNotFoundError:
        print(f"  ! {cmd[0]} not found on PATH.", file=sys.stderr)
        return 127


_MASK_RE = __import__("re").compile(r"^[?lusdahb12345678A-Za-z0-9]+$")


def validate_mask(mask: str) -> bool:
    """A hashcat mask is tokens like ?l ?d ?s plus literal chars."""
    return bool(mask) and bool(_MASK_RE.match(mask.replace("?", "?")))


def crack(backend: str, capture: str, wordlist: str, *, bssid: str = "",
          rules: str = "", mask: str = "") -> int:
    if not os.path.exists(capture):
        print(f"  ! capture file not found: {capture}", file=sys.stderr)
        return 2

    # Mask (brute-force) mode: hashcat only, no wordlist needed.
    if mask:
        if backend != "hashcat":
            print("  ! --mask requires --backend hashcat.", file=sys.stderr)
            return 2
        if not have("hashcat"):
            print("  ! hashcat not installed.", file=sys.stderr)
            return 127
        target = capture
        if capture.endswith((".cap", ".pcap", ".pcapng")):
            if not have("hcxpcapngtool"):
                print("  ! need hcxpcapngtool to convert .cap for hashcat.",
                      file=sys.stderr)
                return 127
            target = capture.rsplit(".", 1)[0] + ".hc22000"
            rc = run(build_conversion_command(capture, target))
            if rc != 0:
                return rc
        return run(build_hashcat_mask_command(target, mask))

    if not os.path.exists(wordlist):
        print(f"  ! wordlist not found: {wordlist}", file=sys.stderr)
        return 2

    if backend == "aircrack":
        if not have("aircrack-ng"):
            print("  ! aircrack-ng not installed.", file=sys.stderr)
            return 127
        return run(build_aircrack_command(capture, wordlist, bssid))

    if backend == "hashcat":
        if not have("hashcat"):
            print("  ! hashcat not installed.", file=sys.stderr)
            return 127
        target = capture
        if capture.endswith((".cap", ".pcap", ".pcapng")):
            if not have("hcxpcapngtool"):
                print("  ! need hcxpcapngtool to convert .cap for hashcat.",
                      file=sys.stderr)
                return 127
            target = capture.rsplit(".", 1)[0] + ".hc22000"
            rc = run(build_conversion_command(capture, target))
            if rc != 0:
                return rc
        return run(build_hashcat_command(target, wordlist, rules))

    print(f"  ! unknown backend: {backend}", file=sys.stderr)
    return 2
