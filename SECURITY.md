# Security of this tool

## The honest headline

**No software is "unhackable," and anyone who promises that is wrong.**
What a tool *can* do is have a small, well-understood attack surface and
follow sound practices so there's no easy way in. That's the bar this project
holds itself to, and this document states exactly what is and isn't protected.

This is a **local command-line tool**. It has no server, no network listener,
no login, and no stored accounts — so the usual ways apps get "hacked"
(exposed endpoints, SQL injection, stolen sessions, leaked cloud keys) don't
apply: there's nothing listening to attack. The realistic risks are narrower,
and we address each below.

## Threat model

| Risk | Status | How it's handled |
|---|---|---|
| **Command injection** via inputs passed to `aircrack-ng`/`hashcat` | Mitigated | All subprocess calls use argument **lists**, never `shell=True`, so shell metacharacters are inert. On top of that, `validate.py` allowlist-checks every value (BSSID, channel, interface, filenames) and fails closed. |
| **Your passphrase leaking** | Mitigated | `audit` reads the secret via a hidden prompt (`getpass`), masks it in output by default, never writes it to disk, and warns you if you pass it as a CLI argument (which would expose it in shell history and `ps`). |
| **Path traversal / overwriting system files** | Mitigated | Capture output names are validated to a bare filename (no `/`, no `..`, no leading `-`). |
| **Supply-chain risk from dependencies** | Minimized | The analysis commands (`explain`, `audit`, `wordlist`) use **only the Python standard library** — zero third-party packages to be compromised. |
| **Someone reading your generated wordlist / captures** | Your responsibility | These are local files. `.gitignore` keeps them out of git; protect them with normal file permissions and delete them when done. |
| **Misuse against networks you don't own** | Gated, not prevented | `capture` requires you to assert ownership. This is a legal/ethical guard, not a technical lock — the tool trusts you, as any local tool must. |

## What this tool deliberately does NOT claim

- It does not claim your *WiFi* can't be hacked — that depends on your
  **password strength and router settings**, which is the whole point of
  running `audit`. A weak password is the vulnerability; this tool finds it.
- It does not run the cracking engine itself; it orchestrates the standard
  open-source suite. Those tools' own security is out of scope here.

## Reducing the attack surface further, if you want

- Run it inside a virtualenv or container so it can't touch the rest of your
  system.
- Keep captures and wordlists on an encrypted volume; shred them after use
  (`shred -u handshake-01.cap mylist.txt`).
- Review the source — it's small and dependency-free on purpose, so you can.

## Reporting an issue

If you find a security weakness in this tool's own code, open an issue
describing it (don't include anyone's real captured handshake or password).
