# wifiaudit

A toolkit to test how resistant **your own** WiFi password is to a real-world
attack — and to understand, step by step, how an outsider would try to crack it.

> ⚠️ **Use only on networks you own or are explicitly authorised to test.**
> Capturing handshakes from, or cracking, networks you don't own is illegal in
> most jurisdictions. The `capture`/`crack` steps make you assert ownership.

## Why this exists

WPA2/WPA3 WiFi isn't broken by guessing against the router live — the router
rate-limits that. Real attacks are **offline**: an attacker captures the
4-way handshake off the air, then guesses passwords at full speed on their own
hardware. Whether you're safe comes down to one thing — is your password
guessable? This tool lets you find out before someone else does.

Run `wifiaudit explain` for the full attacker walkthrough.

## Install

Pure standard-library Python 3.8+ for the analysis parts — nothing to install:

```bash
python3 -m wifiaudit explain
```

The `capture` and `crack` commands shell out to the standard wireless suite,
which you install on your own Linux machine with a compatible WiFi adapter:

```bash
sudo apt install aircrack-ng hashcat hcxtools   # Debian/Ubuntu
```

## Commands

### `explain` — how WiFi cracking actually works
```bash
python3 -m wifiaudit explain
```

### `audit` — estimate how crackable a passphrase is *(no hardware needed)*
Type your password; it reports entropy, the weaknesses an attacker exploits
first, and estimated crack time across four hardware tiers (laptop CPU → cloud
GPU fleet). It prompts securely if you don't pass the password on the CLI:
```bash
python3 -m wifiaudit audit
python3 -m wifiaudit audit "mypassword" --show
```

### `wordlist` — build the *targeted* list an attacker would build about you
The most effective attack isn't brute force — it's a dictionary built from
*your* facts. Feed in names, street, pets, birth years, ISP, router brand, and
it produces the mutated candidates (`Fluffy` → `Fluffy1998`, `Fluffy!`, etc.):
```bash
python3 -m wifiaudit wordlist --seed Alice --seed Fluffy --seed 1998 \
    --seed oakstreet --out mylist.txt
```
Then crack your own handshake with it (below). If your password shows up — change it.

The `audit` report now also prints the **attack pipeline** — the ordered list
of attacks a real cracker runs (known-password → mutated → targeted → brute
force) and which stage would crack your password. Pass `--seed` facts to test
the targeted stage:
```bash
python3 -m wifiaudit audit --seed Alice --seed 1998
```

### `scan` — list nearby networks: encryption type + WPS status *(needs hardware)*
```bash
sudo python3 -m wifiaudit scan --interface wlan0mon        # airodump-ng view
sudo python3 -m wifiaudit scan --interface wlan0mon --wps  # which APs have WPS on
```

### `wps` — test your router's WPS (a password-independent weakness) *(needs hardware)*
WPS lets a router hand over the WiFi key via an 8-digit PIN that's often
brute-forceable in hours — or seconds with Pixie-Dust — *no matter how strong
your password is*. If this cracks your AP, disable WPS.
```bash
sudo python3 -m wifiaudit wps --interface wlan0mon \
    --bssid AA:BB:CC:DD:EE:FF --channel 6 --essid MyHomeWiFi
```

### `pmkid` — clientless capture (no device need be connected) *(needs hardware)*
```bash
sudo python3 -m wifiaudit pmkid --interface wlan0mon --out mypmkid
# then: python3 -m wifiaudit crack --backend hashcat --capture mypmkid.pcapng --wordlist rockyou.txt
```

### `capture` — grab a handshake from your own AP *(needs hardware + root)*
```bash
sudo python3 -m wifiaudit capture --interface wlan0mon \
    --bssid AA:BB:CC:DD:EE:FF --channel 6 --essid MyHomeWiFi
```

### `crack` — run the offline attack on your own capture
```bash
# CPU, straight dictionary
python3 -m wifiaudit crack --backend aircrack \
    --capture handshake-01.cap --wordlist mylist.txt

# GPU, with mutation rules (auto-converts .cap → hashcat mode 22000)
python3 -m wifiaudit crack --backend hashcat \
    --capture handshake-01.cap --wordlist rockyou.txt --rules best64.rule

# Brute force (mask) — e.g. prove an all-8-digit password falls fast
python3 -m wifiaudit crack --backend hashcat \
    --capture handshake-01.cap --mask "?d?d?d?d?d?d?d?d"
```

## The end-to-end self-test

1. `wifiaudit explain` — understand the attack.
2. `wifiaudit audit` — get a quick verdict on your current password.
3. `wifiaudit wordlist ...` — build a targeted list from your own facts.
4. `sudo wifiaudit capture ...` — capture your own handshake.
5. `wifiaudit crack ...` — try your wordlist (and `rockyou.txt`) against it.
6. If anything cracks it, pick a 4–5 random-word passphrase, enable WPA3, disable WPS.

## How to actually be safe

- **Length wins.** Each extra random character multiplies the attacker's work ~70×.
- **Unpredictability wins more.** If it's in a wordlist or built from your public
  facts, length barely helps — it falls early.
- Prefer a 4–5 *random* word passphrase or 15+ random characters.
- Turn on **WPA3** if your router supports it (it resists offline cracking); disable **WPS**.

## Security of the tool itself

This is a local, dependency-free CLI with no server or network listener, so it
has a deliberately tiny attack surface. All inputs are allowlist-validated,
subprocess calls use argument lists (no shell — injection-proof), and your
passphrase is read via a hidden prompt and never written to disk. See
[SECURITY.md](SECURITY.md) for the full threat model — including the honest
caveat that *no* software is "unhackable," and that your WiFi's safety depends
on your password, which is exactly what `audit` measures.

## Running the tests

```bash
python3 -m pytest tests/ -q
```

## Notes on the estimates

Crack-time figures assume an offline attack on a WPA2 handshake
(PBKDF2-HMAC-SHA1, 4096 iterations — hashcat mode 22000). The per-tier guess
rates are rounded order-of-magnitude figures from published hashcat benchmarks;
absolute numbers drift with hardware, but the relative verdict (weak vs. strong)
is robust. WPA3 is stronger still.

This tool contains no exploits and no secret techniques — it orchestrates
well-known open-source tools (`aircrack-ng`, `hashcat`) the way their own
documentation describes, for the legitimate purpose of auditing your own network.
