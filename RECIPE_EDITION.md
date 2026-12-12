# CrossPoint Recipe edition

A small fork of [CrossPoint Reader](https://github.com/crosspoint-reader/crosspoint-reader)
for following recipes from [Open Source Cooking](https://opensourcecooking.com) on the XTEINK X4.
Everything else works like CrossPoint.

## What is different

- First boot adds the Open Source Cooking recipe catalog (`https://opensourcecooking.com/opds`).
  If you delete it, it stays deleted.
- The home screen entry for catalogs reads "Recipes". Downloads go to `/Recipes`.
- Defaults for new devices: 16 pt text, 30 minute auto-sleep, and a sleep screen that shows
  the open recipe's cover (or the logo). Saved settings are kept.
- Boot and sleep screens show the Open Source Cooking logo.
- "Check for Updates" installs releases from this fork, not from upstream CrossPoint, and only
  if the release is signed with the Recipe edition key (see below).

Each change is marked with a `Recipe edition:` comment so upstream merges stay easy.

## Release rules (the updater depends on these)

The device builds the asset name from the release tag and compares versions as `X.Y.Z`:

1. Set `[crosspoint] version` in `platformio.ini` to the new version, higher than the last release.
2. Tag it with the plain version, no `v` (for example `2.1.1`).
3. Publish it as a normal release (not a draft or pre-release), so GitHub marks it Latest.
4. Attach the X4 build as `crosspoint-<version>-x3-x4.bin` (build env `gh_release`).
5. Sign it and attach the signature next to it. The signature covers the version and the file,
   so an old build can't be passed off as a newer one:
   `op read "op://<vault>/<item>/<file>" | python scripts/sign_release.py --key - <version> crosspoint-<version>-x3-x4.bin`
   This writes `crosspoint-<version>-x3-x4.bin.sig`. A release without a valid `.sig` is refused,
   and a refused download is wiped so it can never boot.

## Signing key

The updater only installs firmware signed by the Recipe edition private key (P-256). The public
key is built into `src/network/OtaUpdater.cpp`; the script refuses any other key. The private key
lives in 1Password, never in this repository or as a loose file.

If the key is lost, devices can still be updated over USB with a build that carries a new public key.

## What is not signature-checked

Installs that need someone holding the device: USB flashing, and firmware picked from the SD card
in Settings (it needs on-screen confirmation). Only pick firmware files you trust there.
