"""One-shot offline verification via the bundled LicenseSeat C++ helper."""

import json
import os
from pathlib import Path
import subprocess


def verify_machine_file(
    *,
    certificate: str,
    product_slug: str,
    fingerprint: str,
    license_key: str,
    signing_public_key: str,
    max_offline_days: int,
) -> bool:
    """Return True only for a verified, current grant for this installation."""
    if type(max_offline_days) is not int or not 1 <= max_offline_days <= 36500:
        return False
    if not isinstance(certificate, str) or not 0 < len(certificate) <= 256 * 1024:
        return False
    expected = (product_slug, fingerprint, license_key, signing_public_key)
    if any(not isinstance(s, str) or not 0 < len(s) <= 512 for s in expected):
        return False

    try:
        # Keep the executable in a trusted, app-owned directory. Never search
        # PATH or accept its location from the license file.
        name = "licenseseat_verify_machine_file" + (".exe" if os.name == "nt" else "")
        verifier = Path(__file__).resolve().with_name(name)
        request = json.dumps({
            "certificate": certificate,
            "product_slug": product_slug,
            "fingerprint": fingerprint,
            "license_key": license_key,
            "signing_public_key": signing_public_key,
            "max_offline_days": max_offline_days,
        }).encode("ascii")
        if len(request) > 1024 * 1024:
            return False
        completed = subprocess.run(
            [str(verifier)],
            input=request,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
        )
        return completed.returncode == 0
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        return False
