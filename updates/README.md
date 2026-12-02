# Update & takedown system

How `version.json` gets built, signed, and used. This is the Stage 1
piece of the rebuild — see the project plan for where it fits.

## The pieces

- **`update_manager.py`** — runs *inside the app*, on everyone's machine.
  Fetches `version.json`, checks its signature, and decides what to do:
  nothing, offer an update, offer a same-version rebuild, or show a
  takedown screen. Never writes to the manifest.
- **`sign_manifest.py`** — runs *on your machine only*, never shipped to
  users. Builds and signs `version.json`. Needs the private signing key.

## Why it's signed

`version.json` is fetched over plain HTTPS from a public GitHub URL.
Signing it means the app only trusts a manifest that was actually signed
with your private key — so a compromised GitHub account, a bad mirror, or
a MITM can change the *file on GitHub* but can't get the app to act on
it, since they don't have the key to sign a new one.

**The private key must never be committed to this repo.** Keep
`manifest_signing_private_key.txt` somewhere safe outside the repo. If it
is ever lost, every copy of the app stops trusting new manifests — you'd
have to ship a new build with a new public key baked in, which defeats
the point of remote updates. Back it up somewhere durable.

## Releasing a new version

```bash
cd updates
python3 sign_manifest.py \
  --key /path/to/manifest_signing_private_key.txt \
  --add-version AI_W_3.1 \
  --file ../ai_window.py \
  --notes "Fixed Shift+B typing raw markdown; custom screenshot picker"
```

This hashes `ai_window.py`, adds it to `version.json`'s `versions` list,
makes it `latest`, and re-signs the whole file. Then:

```bash
git add ../version.json
git commit -m "release AI_W_3.1"
git push
```

That push *is* the release — the moment it's on `main`, every running
copy of the app that checks for updates sees it.

## Fixing a bug without bumping the version number

If you find a bug right after shipping and don't want to call it a new
version yet, rebuild the same version number with `--force`. The app
detects this by checksum (same version, different file) and offers it as
"a fixed build of X is available", not as a new version:

```bash
python3 sign_manifest.py --key ... --add-version AI_W_3.1 --file ../ai_window.py --force
```

## Taking a broken version down

```bash
python3 sign_manifest.py --key ... \
  --block AI_W_3.1 "Wipes saved settings on first launch" \
  --use AI_W_3.0
```

Anyone still running `AI_W_3.1` sees a takedown screen with your message,
and is offered `AI_W_3.0` to switch to. This check happens regardless of
a user's update-check setting (notify/silent/never/pinned) — turning off
update notifications doesn't exempt a version that's been pulled.

To undo it: `python3 sign_manifest.py --key ... --unblock AI_W_3.1`.

## Old installs (2.7.2 and earlier)

Those only ever read the manifest's top-level `version`/`url`/`sha256`/
`notes` fields — they don't know `versions`, `blocked`, or `signature`
exist. `sign_manifest.py` keeps those four fields pointed at whatever is
currently `latest`, so old installs keep getting ordinary update
notifications as before. They can't be taken down remotely (no code in
2.7.2 checks `blocked`) and they don't verify the signature — that
protection only applies from this rebuild onward.
