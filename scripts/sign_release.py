#!/usr/bin/env python3
"""Recipe edition: sign a firmware release for the on-device updater.

Writes <firmware>.sig: a raw 64-byte P-256 ECDSA signature (r || s) over
SHA-256("crosspoint-recipes|<version>|<hex SHA-256 of the .bin>"), the message
OtaUpdater checks. <version> is the release tag. Upload the .sig next to the .bin.

    op read "op://<vault>/<item>/<file>" | python scripts/sign_release.py --key - 2.1.2 crosspoint-2.1.2-x3-x4.bin

--key takes a PEM file, or - to read it from stdin so the key never sits on disk.
Encrypted keys prompt for their passphrase.
"""

import argparse
import getpass
import hashlib
import re
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

UPDATER = Path(__file__).resolve().parent.parent / "src" / "network" / "OtaUpdater.cpp"


def firmware_public_key() -> bytes:
    """The public key compiled into the updater, so a wrong key fails here."""
    block = UPDATER.read_text(encoding="utf-8").split("kReleasePublicKey[65] = {", 1)[1].split("}", 1)[0]
    return bytes(int(h, 16) for h in re.findall(r"0x([0-9a-fA-F]{2})", block))


def load_key(source: str) -> ec.EllipticCurvePrivateKey:
    pem = sys.stdin.buffer.read() if source == "-" else Path(source).read_bytes()
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except TypeError:  # encrypted PEM
        key = serialization.load_pem_private_key(pem, password=getpass.getpass("Key passphrase: ").encode())
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise SystemExit("key must be a P-256 (secp256r1) private key")
    return key


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--key", required=True, help="P-256 private key PEM file, or - for stdin")
    parser.add_argument("version", help="release tag, plain X.Y.Z (no v)")
    parser.add_argument("firmware", type=Path, help="firmware .bin to sign")
    args = parser.parse_args()

    if not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        raise SystemExit("version must be plain X.Y.Z, matching the release tag")
    if f"-{args.version}-" not in args.firmware.name:
        raise SystemExit(f"{args.firmware.name} does not carry version {args.version}")

    key = load_key(args.key)
    point = key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    if point != firmware_public_key():
        raise SystemExit("this key does not match kReleasePublicKey in OtaUpdater.cpp")

    image_hash = hashlib.sha256(args.firmware.read_bytes()).hexdigest()
    message = f"crosspoint-recipes|{args.version}|{image_hash}".encode()
    r, s = decode_dss_signature(key.sign(message, ec.ECDSA(hashes.SHA256())))
    key.public_key().verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))

    out = args.firmware.with_name(args.firmware.name + ".sig")
    out.write_bytes(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    print(f"{out.name}: signed {args.version}, firmware SHA-256 {image_hash}")


if __name__ == "__main__":
    main()
