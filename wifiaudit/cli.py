"""wifiaudit -- test how resistant YOUR OWN WiFi password is.

Subcommands:
  explain    Print how an attacker actually tries to crack WiFi.
  audit      Estimate how crackable a passphrase is (no hardware needed).
  wordlist   Build a targeted wordlist from personal facts about you.
  capture    Capture a WPA handshake from your own AP (needs hardware).
  crack      Run an offline dictionary attack on your own capture.

This tool is for auditing networks you own or are explicitly authorised to
test. Do not point it at anyone else's network.
"""

from __future__ import annotations

import argparse
import getpass
import sys

from . import attacks as attacks_mod
from . import capture as capture_mod
from . import crack as crack_mod
from . import validate
from . import wordlist as wordlist_mod
from .strength import audit_passphrase, format_report

EXPLAIN_TEXT = """\
================================================================
  How someone would try to crack your WiFi (WPA2/WPA3)
================================================================

Modern WiFi (WPA2/WPA3-Personal) is NOT cracked by guessing against the
router live -- the router rate-limits that. The real attack is OFFLINE:

  1. GET WITHIN RADIO RANGE
     The attacker just needs to be near your house with a laptop and a
     cheap USB WiFi adapter that supports "monitor mode".

  2. CAPTURE THE HANDSHAKE (or PMKID)
     When any of your devices connects, the router and device exchange a
     4-way handshake. It contains a value derived from your password.
     The attacker sniffs this out of the air -- passively, or by sending
     one "deauth" packet to bump a device into reconnecting. Newer attacks
     grab a "PMKID" straight from the router with no client needed.
     At this point they have an encrypted proof-of-password, offline.

  3. CRACK IT OFFLINE, AT FULL SPEED
     Now they guess passwords on their own hardware, as fast as it allows:
       - First a wordlist of known-leaked passwords (rockyou.txt: 14M+).
       - Then those words MUTATED: Password -> P@ssw0rd!, +year, +123.
       - Then a TARGETED list built from facts about you: your name,
         street, kids/pets, phone, birth year, ISP, router brand.
       - Only if all that fails, raw brute force by length/charset.
     WPA2's hashing is slow on purpose (~1M guesses/sec per GPU), so a
     strong password wins and a weak one still falls in minutes.

  WHAT ACTUALLY DECIDES IF YOU'RE SAFE:
     - Length. Each extra random character multiplies the work ~70x.
     - Unpredictability. If it's in a wordlist or built from your facts,
       length barely matters -- it falls early in step 3.
     - WPA3 helps (it resists offline cracking), but most homes run WPA2.

  HOW TO TEST YOURSELF WITH THIS TOOL:
     - `audit`    : type your passphrase, get an estimated crack time.
     - `wordlist` : build the targeted list an attacker would, from your
                    own facts, then `crack` your own handshake with it.
     - `capture`/`crack` : reproduce the full offline attack on YOUR AP.

  HOW TO ACTUALLY BE SAFE:
     - Use a 4-5 random-word passphrase or 15+ random characters.
     - Don't base it on anything public about you.
     - Turn on WPA3 if your router supports it; disable WPS.
     - Change the password if it ever appears in a crack run below.
================================================================
"""


def cmd_explain(args) -> int:
    print(EXPLAIN_TEXT)
    return 0


def cmd_audit(args) -> int:
    # Prefer the hidden prompt: passing a secret as a CLI argument leaks it
    # into shell history and the process list (visible to other users via ps).
    passphrase = args.passphrase
    if passphrase:
        print("  note: passing the passphrase as an argument exposes it in\n"
              "  shell history and 'ps'. Prefer running 'audit' with no\n"
              "  argument to be prompted securely.", file=sys.stderr)
    else:
        passphrase = getpass.getpass("Enter passphrase to audit (hidden): ")
    if not passphrase:
        print("No passphrase provided.", file=sys.stderr)
        return 2
    try:
        result = audit_passphrase(passphrase)
        print(format_report(passphrase, result, show_secret=args.show))
        if not args.no_plan:
            print()
            print(attacks_mod.summarize_plan(passphrase, seeds=args.seed))
    finally:
        # Best-effort scrub of the local reference. Python strings are
        # immutable so this can't wipe the backing memory, but it drops our
        # handle promptly and keeps the secret out of any later frame.
        del passphrase
    return 0


def cmd_wordlist(args) -> int:
    seeds = list(args.seed or [])
    if args.seeds_file:
        with open(args.seeds_file, encoding="utf-8") as fh:
            seeds += [line.strip() for line in fh if line.strip()]
    if not seeds:
        print("Provide at least one --seed or a --seeds-file.", file=sys.stderr)
        return 2
    candidates = wordlist_mod.generate(
        seeds,
        min_len=args.min_len,
        max_len=args.max_len,
        use_leet=not args.no_leet,
        use_years=not args.no_years,
    )
    if args.out:
        n = wordlist_mod.write_wordlist(args.out, candidates)
        print(f"Wrote {n} candidate passphrases to {args.out}")
    else:
        for c in candidates:
            print(c)
        print(f"\n# {len(candidates)} candidates (use --out to save)",
              file=sys.stderr)
    return 0


def cmd_capture(args) -> int:
    try:
        interface = validate.validate_interface(args.interface)
        bssid = validate.validate_bssid(args.bssid)
        channel = validate.validate_channel(args.channel)
        out_prefix = validate.validate_output_prefix(args.out_prefix)
    except validate.ValidationError as e:
        print(f"Input error: {e}", file=sys.stderr)
        return 2

    missing = capture_mod.check_tools()
    if missing:
        print("Missing required tools: " + ", ".join(missing), file=sys.stderr)
        print("Install the aircrack-ng suite on a machine with a WiFi adapter.",
              file=sys.stderr)
        return 127
    if not capture_mod.confirm_ownership(bssid, args.essid, args.yes):
        print("Ownership not confirmed. Aborting.", file=sys.stderr)
        return 1
    cmd = capture_mod.build_capture_command(interface, bssid, channel, out_prefix)
    return capture_mod.run(cmd)


def cmd_crack(args) -> int:
    try:
        capture_file = validate.validate_existing_file(args.capture, "capture")
        bssid = validate.validate_bssid(args.bssid) if args.bssid else ""
        rules = validate.validate_existing_file(args.rules, "rules") if args.rules else ""
        if args.mask:
            if not crack_mod.validate_mask(args.mask):
                print(f"Input error: invalid hashcat mask {args.mask!r}",
                      file=sys.stderr)
                return 2
            wordlist_file = ""
        else:
            wordlist_file = validate.validate_existing_file(args.wordlist, "wordlist")
    except validate.ValidationError as e:
        print(f"Input error: {e}", file=sys.stderr)
        return 2
    return crack_mod.crack(
        args.backend, capture_file, wordlist_file,
        bssid=bssid, rules=rules, mask=args.mask,
    )


def cmd_scan(args) -> int:
    try:
        interface = validate.validate_interface(args.interface)
    except validate.ValidationError as e:
        print(f"Input error: {e}", file=sys.stderr)
        return 2
    tool = "wash" if args.wps else "airodump-ng"
    missing = capture_mod.check_tools([tool])
    if missing:
        print(f"Missing required tool: {tool}", file=sys.stderr)
        print("Install aircrack-ng (airodump-ng) / reaver (wash) on a machine "
              "with a WiFi adapter.", file=sys.stderr)
        return 127
    cmd = (capture_mod.build_scan_wps_command(interface) if args.wps
           else capture_mod.build_scan_command(interface))
    return capture_mod.run(cmd)


def cmd_wps(args) -> int:
    try:
        interface = validate.validate_interface(args.interface)
        bssid = validate.validate_bssid(args.bssid)
        channel = validate.validate_channel(args.channel)
    except validate.ValidationError as e:
        print(f"Input error: {e}", file=sys.stderr)
        return 2
    missing = capture_mod.check_tools(["reaver"])
    if missing:
        print("Missing required tool: reaver", file=sys.stderr)
        return 127
    if not capture_mod.confirm_ownership(bssid, args.essid, args.yes):
        print("Ownership not confirmed. Aborting.", file=sys.stderr)
        return 1
    cmd = capture_mod.build_wps_attack_command(
        interface, bssid, channel, pixie=not args.no_pixie)
    return capture_mod.run(cmd)


def cmd_pmkid(args) -> int:
    try:
        interface = validate.validate_interface(args.interface)
        out_file = validate.validate_output_prefix(args.out) + ".pcapng"
    except validate.ValidationError as e:
        print(f"Input error: {e}", file=sys.stderr)
        return 2
    missing = capture_mod.check_tools(["hcxdumptool"])
    if missing:
        print("Missing required tool: hcxdumptool", file=sys.stderr)
        return 127
    if not capture_mod.confirm_ownership("", args.essid, args.yes):
        print("Ownership not confirmed. Aborting.", file=sys.stderr)
        return 1
    cmd = capture_mod.build_pmkid_capture_command(interface, out_file)
    return capture_mod.run(cmd)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wifiaudit",
        description="Audit how crackable YOUR OWN WiFi password is.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("explain", help="How WiFi cracking actually works.")
    sp.set_defaults(func=cmd_explain)

    sp = sub.add_parser("audit", help="Estimate a passphrase's crack time.")
    sp.add_argument("passphrase", nargs="?",
                    help="Passphrase (omit to be prompted securely).")
    sp.add_argument("--show", action="store_true",
                    help="Show the passphrase in the report instead of masking.")
    sp.add_argument("--seed", action="append",
                    help="A personal fact, to test the targeted-wordlist stage. Repeatable.")
    sp.add_argument("--no-plan", action="store_true",
                    help="Skip the attack-pipeline analysis.")
    sp.set_defaults(func=cmd_audit)

    sp = sub.add_parser("wordlist", help="Build a targeted wordlist from facts.")
    sp.add_argument("--seed", action="append",
                    help="A personal fact (name, street, pet, year...). Repeatable.")
    sp.add_argument("--seeds-file", help="File of seed words, one per line.")
    sp.add_argument("--out", help="Write candidates here (else print to stdout).")
    sp.add_argument("--min-len", type=int, default=8)
    sp.add_argument("--max-len", type=int, default=63)
    sp.add_argument("--no-leet", action="store_true",
                    help="Disable l33t substitutions.")
    sp.add_argument("--no-years", action="store_true",
                    help="Disable year suffixes.")
    sp.set_defaults(func=cmd_wordlist)

    sp = sub.add_parser("capture", help="Capture a handshake from your own AP.")
    sp.add_argument("--interface", required=True, help="Monitor-mode interface.")
    sp.add_argument("--bssid", required=True, help="Your AP's BSSID (MAC).")
    sp.add_argument("--channel", required=True, help="Your AP's channel.")
    sp.add_argument("--essid", default="", help="Your network name (for the prompt).")
    sp.add_argument("--out-prefix", default="handshake",
                    help="Output file prefix.")
    sp.add_argument("--yes", action="store_true",
                    help="Skip the interactive ownership prompt (you still assert it).")
    sp.set_defaults(func=cmd_capture)

    sp = sub.add_parser("crack", help="Offline dictionary attack on your capture.")
    sp.add_argument("--backend", choices=["aircrack", "hashcat"],
                    default="aircrack")
    sp.add_argument("--capture", required=True,
                    help="Your .cap/.pcapng (or .hc22000 for hashcat).")
    sp.add_argument("--wordlist", default="",
                    help="Wordlist file (required unless --mask is used).")
    sp.add_argument("--bssid", default="", help="Target BSSID (aircrack).")
    sp.add_argument("--rules", default="", help="hashcat rules file (optional).")
    sp.add_argument("--mask", default="",
                    help="hashcat brute-force mask, e.g. ?d?d?d?d?d?d?d?d "
                         "(8 digits). Implies hashcat; no wordlist needed.")
    sp.set_defaults(func=cmd_crack)

    sp = sub.add_parser("scan", help="List nearby networks (encryption / WPS).")
    sp.add_argument("--interface", required=True, help="Monitor-mode interface.")
    sp.add_argument("--wps", action="store_true",
                    help="Use 'wash' to show which APs have WPS enabled.")
    sp.set_defaults(func=cmd_scan)

    sp = sub.add_parser("wps", help="Test your router's WPS (reaver/Pixie-Dust).")
    sp.add_argument("--interface", required=True, help="Monitor-mode interface.")
    sp.add_argument("--bssid", required=True, help="Your AP's BSSID.")
    sp.add_argument("--channel", required=True, help="Your AP's channel.")
    sp.add_argument("--essid", default="", help="Your network name (for the prompt).")
    sp.add_argument("--no-pixie", action="store_true",
                    help="Disable Pixie-Dust; do a full PIN brute force instead.")
    sp.add_argument("--yes", action="store_true", help="Skip the ownership prompt.")
    sp.set_defaults(func=cmd_wps)

    sp = sub.add_parser("pmkid", help="Clientless PMKID capture (hcxdumptool).")
    sp.add_argument("--interface", required=True, help="Monitor-mode interface.")
    sp.add_argument("--out", default="pmkid", help="Output filename prefix.")
    sp.add_argument("--essid", default="", help="Your network name (for the prompt).")
    sp.add_argument("--yes", action="store_true", help="Skip the ownership prompt.")
    sp.set_defaults(func=cmd_pmkid)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
