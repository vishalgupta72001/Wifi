"""Strict input validation.

Every value that reaches a subprocess (capture/crack) or the filesystem is
validated here first. We fail closed: anything that doesn't match a tight
allowlist pattern is rejected, rather than passed through and hoped for.

Note: all subprocess calls in this project use argument *lists* (never
shell=True), so classic shell injection is already impossible. These checks
are defence-in-depth -- they stop malformed values from ever reaching an
external tool, and give clear errors instead of cryptic downstream failures.
"""

from __future__ import annotations

import os
import re

_MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
# Linux network interface names: letters, digits, and a few separators.
_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")


class ValidationError(ValueError):
    """Raised when an input fails validation."""


def validate_bssid(value: str) -> str:
    value = (value or "").strip()
    if not _MAC_RE.match(value):
        raise ValidationError(
            f"invalid BSSID {value!r}: expected a MAC like AA:BB:CC:DD:EE:FF"
        )
    return value.upper()


def validate_channel(value) -> str:
    s = str(value).strip()
    if not s.isdigit():
        raise ValidationError(f"invalid channel {value!r}: must be a number")
    n = int(s)
    # 2.4GHz (1-14) + 5GHz/6GHz go well above; cap generously but finitely.
    if not (1 <= n <= 196):
        raise ValidationError(f"invalid channel {n}: out of range 1-196")
    return str(n)


def validate_interface(value: str) -> str:
    value = (value or "").strip()
    if not _IFACE_RE.match(value):
        raise ValidationError(
            f"invalid interface {value!r}: use a name like wlan0 or wlan0mon"
        )
    return value


def validate_output_prefix(value: str) -> str:
    """Capture output prefix: a bare filename, no path components, no traversal."""
    value = (value or "").strip()
    if not value:
        raise ValidationError("output prefix must not be empty")
    if os.path.sep in value or (os.path.altsep and os.path.altsep in value):
        raise ValidationError("output prefix must be a filename, not a path")
    if value in (".", "..") or value.startswith("-"):
        raise ValidationError(f"invalid output prefix {value!r}")
    if not re.match(r"^[A-Za-z0-9_.-]{1,64}$", value):
        raise ValidationError(
            f"invalid output prefix {value!r}: use letters, digits, _ . -"
        )
    return value


def validate_existing_file(path: str, kind: str = "file") -> str:
    path = (path or "").strip()
    if not path:
        raise ValidationError(f"{kind} path must not be empty")
    if not os.path.isfile(path):
        raise ValidationError(f"{kind} not found: {path}")
    return path
