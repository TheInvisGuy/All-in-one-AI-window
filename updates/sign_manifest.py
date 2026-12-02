#!/usr/bin/env python3
"""
sign_manifest.py — developer-only tool. Run this on YOUR computer, never on a
user's machine. It builds and signs version.json, the manifest the app reads
to check for updates, pin a version, or take down a broken one.

It needs the private signing key, which must NOT be committed to the repo.
Keep manifest_signing_private_key.txt somewhere safe (outside the repo, or
in a .gitignored folder) and pass its path with --key.

Usage examples
--------------
Release a new version (adds it to the versions list and makes it "latest"):

    python3 sign_manifest.py --key ../keys/manifest_signing_private_key.txt \
        --add-version AI_W_3.1 \
        --file ../ai_window.py \
        --notes "Fixed Shift+B typing raw markdown; custom screenshot picker"

Reinstall the same version after a bugfix (same version number, new checksum
— the app treats this as "a fixed build is available" rather than ignoring it):

    python3 sign_manifest.py --key ../keys/manifest_signing_private_key.txt \
        --add-version AI_W_3.1 \
        --file ../ai_window.py \
        --notes "Fixed a crash on startup" \
        --force

Take a buggy version down and tell the app which version to switch users to:

    python3 sign_manifest.py --key ../keys/manifest_signing_private_key.txt \
        --block AI_W_3.1 "Serious bug: wipes saved settings" --use AI_W_3.0

Un-block a version:

    python3 sign_manifest.py --key ../keys/manifest_signing_private_key.txt \
        --unblock AI_W_3.1

Every run re-signs and rewrites version.json in place (default: ../version.json).
Commit and push version.json after running this — that's what publishes the
change; this script only edits the local file.
"""
import argparse
import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

SCHEMA_VERSION = 2
RAW_URL_TEMPLATE = (
    "https://raw.githubusercontent.com/TheInvisGuy/All-in-one-AI-window/main/ai_window.py"
)


def load_private_key(path: Path) -> Ed25519PrivateKey:
    b64 = path.read_text().strip()
    raw = base64.b64decode(b64)
    return Ed25519PrivateKey.from_private_bytes(raw)


def canonical_bytes(manifest: dict) -> bytes:
    """The exact bytes that get signed: the manifest, minus its own
    'signature' field, with sorted keys and no extra whitespace. The app
    must reproduce this exact encoding to verify, so never change this
    function without also updating update_manager.py's copy of it."""
    unsigned = {k: v for k, v in manifest.items() if k != "signature"}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def load_manifest(path: Path) -> dict:
    if path.exists():
        data = json.loads(path.read_text())
    else:
        data = {}
    # Make sure every field the new schema expects exists, without
    # clobbering anything already there.
    data.setdefault("schema", SCHEMA_VERSION)
    data.setdefault("versions", {})
    data.setdefault("blocked", {})
    data.setdefault("latest", data.get("version", ""))
    return data


def sync_legacy_top_level(data: dict) -> None:
    """Old (2.7.2 and earlier) installs only ever read the top-level
    'version'/'url'/'sha256'/'notes' fields — they don't know about
    'versions' or 'blocked' at all. Keep those four in sync with whatever
    is 'latest', so old installs keep working exactly as before, getting
    pointed at the newest release, while never seeing the takedown/pin
    machinery they can't use anyway."""
    latest = data.get("latest")
    entry = data.get("versions", {}).get(latest)
    if not entry:
        return
    data["version"] = latest
    data["url"] = entry["url"]
    data["sha256"] = entry["sha256"]
    data["notes"] = entry.get("notes", "")


def cmd_add_version(data: dict, args: argparse.Namespace) -> None:
    versions = data["versions"]
    if args.add_version in versions and not args.force:
        print(
            f"error: {args.add_version} is already in version.json. "
            f"Use --force if this is a fixed rebuild of the same version "
            f"(same number, new file/checksum).",
            file=sys.stderr,
        )
        sys.exit(1)

    file_path = Path(args.file)
    if not file_path.exists():
        print(f"error: --file {file_path} does not exist", file=sys.stderr)
        sys.exit(1)

    checksum = sha256_of(file_path)
    existing = versions.get(args.add_version)
    if existing and existing.get("sha256") == checksum:
        print(
            f"note: {args.add_version}'s checksum is unchanged — nothing "
            f"was actually fixed in this file. Rewriting anyway.",
        )

    versions[args.add_version] = {
        "url": args.url or RAW_URL_TEMPLATE,
        "sha256": checksum,
        "notes": args.notes or "",
        "released": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    }
    if not args.no_latest:
        data["latest"] = args.add_version
    print(f"added/updated {args.add_version} (sha256 {checksum[:12]}...)")


def cmd_block(data: dict, args: argparse.Namespace) -> None:
    version, message = args.block
    data["blocked"][version] = {
        "message": message,
        "use": args.use or data.get("latest", ""),
    }
    print(f"blocked {version}: \"{message}\" -> use {data['blocked'][version]['use']}")


def cmd_unblock(data: dict, args: argparse.Namespace) -> None:
    if args.unblock in data["blocked"]:
        del data["blocked"][args.unblock]
        print(f"unblocked {args.unblock}")
    else:
        print(f"{args.unblock} was not blocked", file=sys.stderr)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--key", required=True, help="path to manifest_signing_private_key.txt")
    p.add_argument("--manifest", default="../version.json", help="path to version.json (default: ../version.json)")

    p.add_argument("--add-version", metavar="VERSION", help='e.g. "AI_W_3.1"')
    p.add_argument("--file", help="path to the ai_window.py being released (required with --add-version)")
    p.add_argument("--url", help="override the download URL (default: the raw GitHub URL on main)")
    p.add_argument("--notes", default="", help="what's-new text for this version")
    p.add_argument("--force", action="store_true", help="allow re-adding a version that already exists (same-version rebuild)")
    p.add_argument("--no-latest", action="store_true", help="add this version without making it 'latest' (e.g. publishing an older patch)")

    p.add_argument("--block", nargs=2, metavar=("VERSION", "MESSAGE"), help="mark a version as taken down, with a message shown to users on that version")
    p.add_argument("--use", help="with --block: which version the blocked one should be replaced with (default: current 'latest')")
    p.add_argument("--unblock", metavar="VERSION", help="remove a version from the blocked list")

    args = p.parse_args()

    if not args.add_version and not args.block and not args.unblock:
        p.error("nothing to do — pass --add-version, --block, or --unblock")
    if args.add_version and not args.file:
        p.error("--add-version requires --file")

    key_path = Path(args.key)
    manifest_path = Path(args.manifest)

    private_key = load_private_key(key_path)
    data = load_manifest(manifest_path)

    if args.add_version:
        cmd_add_version(data, args)
    if args.block:
        cmd_block(data, args)
    if args.unblock:
        cmd_unblock(data, args)

    sync_legacy_top_level(data)

    data["signature"] = ""  # placeholder so canonical_bytes() excludes it cleanly
    signature = private_key.sign(canonical_bytes(data))
    data["signature"] = base64.b64encode(signature).decode()

    manifest_path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    print(f"wrote and signed {manifest_path}")
    print("Now commit and push version.json to publish this.")


if __name__ == "__main__":
    main()
