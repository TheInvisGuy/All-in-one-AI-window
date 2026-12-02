"""
update_manager.py — runtime update/takedown checker used by the app itself.

This is read-only with respect to the manifest: it fetches version.json,
checks its signature against PUBLIC_KEY_B64 below (so a compromised GitHub
account or a tampered mirror can't push a fake update), and tells the
caller what to do. It never downloads or installs anything by itself —
that's the caller's job, using the url/sha256 this module hands back.

See sign_manifest.py for how version.json actually gets built and signed.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

try:
    import requests
except ImportError:  # pragma: no cover - the app's own setup installs this
    requests = None

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

# This is the PUBLIC half of the signing keypair — safe to ship in the app.
# The private half never leaves the developer's machine and is never
# committed to the repo (see updates/sign_manifest.py).
PUBLIC_KEY_B64 = "OMlx8xSAzTd/JjZh+8A3pqYqUtE5P+SBQw7HS/3zpQY="

MANIFEST_URL = "https://raw.githubusercontent.com/TheInvisGuy/All-in-one-AI-window/main/version.json"

# How long a cached manifest is trusted for when there's no internet.
# After this, the app still runs (never locks anyone out just because
# they're offline) but update/takedown checks are skipped until it can
# reach the manifest again.
OFFLINE_CACHE_MAX_AGE_DAYS = 14


class ManifestError(Exception):
    """The manifest couldn't be fetched, parsed, or verified."""


@dataclass
class UpdateSettings:
    # "notify": tell the caller when an update exists, let them decide.
    # "silent": caller may update without asking.
    # "never": don't check for ordinary updates at all (takedowns still apply).
    # "pinned": stay on pinned_version; only rebuild-available checks apply.
    mode: str = "notify"
    pinned_version: Optional[str] = None
    skipped_version: Optional[str] = None


@dataclass
class UpdateDecision:
    status: str  # "up_to_date" | "update_available" | "rebuild_available" | "blocked" | "offline" | "error"
    message: str = ""
    target_version: Optional[str] = None
    download_url: Optional[str] = None
    download_sha256: Optional[str] = None
    notes: str = ""
    manifest: dict = field(default_factory=dict, repr=False)


def _canonical_bytes(manifest: dict) -> bytes:
    """Must exactly match sign_manifest.py's canonical_bytes(). This is
    what actually got signed: every field except 'signature' itself,
    sorted keys, no extra whitespace."""
    unsigned = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")


def verify_manifest(manifest: dict) -> bool:
    """True only if the manifest is signed by the private key matching
    PUBLIC_KEY_B64. A manifest that fails this check must never be acted
    on — treat it the same as not having one."""
    sig_b64 = manifest.get("signature")
    if not sig_b64:
        return False
    try:
        signature = base64.b64decode(sig_b64)
        public_key = Ed25519PublicKey.from_public_bytes(base64.b64decode(PUBLIC_KEY_B64))
        public_key.verify(signature, _canonical_bytes(manifest))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def sha256_of_file(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def _cache_path(config_dir: Path) -> Path:
    return config_dir / "version_manifest_cache.json"


def _load_cache(config_dir: Path) -> Optional[dict]:
    path = _cache_path(config_dir)
    if not path.exists():
        return None
    try:
        cached = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return None
    fetched_at = cached.get("_fetched_at", 0)
    age_days = (time.time() - fetched_at) / 86400
    if age_days > OFFLINE_CACHE_MAX_AGE_DAYS:
        return None
    manifest = cached.get("manifest")
    if not manifest or not verify_manifest(manifest):
        return None
    return manifest


def _save_cache(config_dir: Path, manifest: dict) -> None:
    path = _cache_path(config_dir)
    try:
        path.write_text(json.dumps({"_fetched_at": time.time(), "manifest": manifest}))
    except OSError:
        pass  # caching is a convenience, never fatal


def fetch_manifest(config_dir: Path, timeout: float = 6.0) -> dict:
    """Fetch and verify the live manifest, falling back to a recent cached
    copy if the network is unreachable. Raises ManifestError only when
    neither is available/valid — callers should treat that as "couldn't
    check right now", not as "something is wrong"."""
    if requests is not None:
        try:
            resp = requests.get(MANIFEST_URL, timeout=timeout)
            resp.raise_for_status()
            manifest = resp.json()
            if verify_manifest(manifest):
                _save_cache(config_dir, manifest)
                return manifest
            # A manifest that doesn't verify is treated as an attack or a
            # corrupted transfer, never as "no update" — fall through to
            # the cache rather than trusting it.
        except Exception:
            pass  # network error, bad JSON, etc. — fall through to cache

    cached = _load_cache(config_dir)
    if cached is not None:
        return cached

    raise ManifestError("no reachable or valid manifest, and no usable offline cache")


def decide(
    manifest: dict,
    current_version: str,
    current_file: Path,
    settings: UpdateSettings,
) -> UpdateDecision:
    """The actual decision logic. Pure function of its inputs so it's easy
    to unit-test without the network — see the __main__ block below."""
    versions = manifest.get("versions", {})
    blocked = manifest.get("blocked", {})
    latest = manifest.get("latest", manifest.get("version"))
    current_sha = sha256_of_file(current_file) if current_file.exists() else None

    # Takedown ALWAYS applies, regardless of the user's update-check
    # setting — "never check for updates" means "don't bug me about new
    # features", not "let me keep running a version you've pulled".
    if current_version in blocked:
        entry = blocked[current_version]
        target = entry.get("use", latest)
        target_entry = versions.get(target, {})
        return UpdateDecision(
            status="blocked",
            message=entry.get("message", "This version has been taken down."),
            target_version=target,
            download_url=target_entry.get("url"),
            download_sha256=target_entry.get("sha256"),
            notes=target_entry.get("notes", ""),
            manifest=manifest,
        )

    if settings.mode == "never":
        return UpdateDecision(status="up_to_date", manifest=manifest)

    if settings.mode == "pinned" and settings.pinned_version:
        pinned_entry = versions.get(settings.pinned_version)
        if pinned_entry and current_sha and pinned_entry["sha256"] != current_sha:
            return UpdateDecision(
                status="rebuild_available",
                message=f"A fixed build of {settings.pinned_version} is available.",
                target_version=settings.pinned_version,
                download_url=pinned_entry["url"],
                download_sha256=pinned_entry["sha256"],
                notes=pinned_entry.get("notes", ""),
                manifest=manifest,
            )
        return UpdateDecision(status="up_to_date", manifest=manifest)

    # notify / silent
    if latest == current_version:
        latest_entry = versions.get(latest, {})
        if current_sha and latest_entry.get("sha256") and latest_entry["sha256"] != current_sha:
            return UpdateDecision(
                status="rebuild_available",
                message=f"A fixed build of {current_version} is available.",
                target_version=latest,
                download_url=latest_entry.get("url"),
                download_sha256=latest_entry.get("sha256"),
                notes=latest_entry.get("notes", ""),
                manifest=manifest,
            )
        return UpdateDecision(status="up_to_date", manifest=manifest)

    if latest == settings.skipped_version:
        return UpdateDecision(status="up_to_date", manifest=manifest)

    latest_entry = versions.get(latest, {})
    return UpdateDecision(
        status="update_available",
        message=f"{latest} is available (you have {current_version}).",
        target_version=latest,
        download_url=latest_entry.get("url"),
        download_sha256=latest_entry.get("sha256"),
        notes=latest_entry.get("notes", ""),
        manifest=manifest,
    )


def check_for_updates(
    config_dir: Path,
    current_version: str,
    current_file: Path,
    settings: UpdateSettings,
) -> UpdateDecision:
    """What the app actually calls. Wraps fetch_manifest() + decide() and
    turns a network/verification failure into status="offline" instead of
    raising, so a flaky connection never crashes the app or blocks it from
    starting."""
    try:
        manifest = fetch_manifest(config_dir)
    except ManifestError as exc:
        return UpdateDecision(status="offline", message=str(exc))
    return decide(manifest, current_version, current_file, settings)


def changelog_entries(manifest: dict) -> list[dict]:
    """All versions with their notes, newest first — what the persistent
    'View changelog' screen renders, as opposed to the one-time
    what's-new toast for a single version."""
    versions = manifest.get("versions", {})

    def sort_key(item):
        return item[1].get("released", "")

    ordered = sorted(versions.items(), key=sort_key, reverse=True)
    return [
        {"version": v, "released": e.get("released", ""), "notes": e.get("notes", "")}
        for v, e in ordered
    ]


if __name__ == "__main__":
    # Smoke test: verify PUBLIC_KEY_B64 actually matches a manifest signed
    # by sign_manifest.py, using whatever version.json is checked out.
    manifest_path = Path(__file__).resolve().parent.parent / "version.json"
    data = json.loads(manifest_path.read_text())
    ok = verify_manifest(data)
    print(f"{manifest_path}: signature {'OK' if ok else 'INVALID / UNSIGNED'}")
    if ok:
        result = decide(
            data,
            current_version=data.get("version", ""),
            current_file=Path(__file__).resolve().parent.parent / "ai_window.py",
            settings=UpdateSettings(mode="notify"),
        )
        print(result)
