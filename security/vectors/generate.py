#!/usr/bin/env python3
"""Writes hkdf-v1.json, the known-answer vectors of the root keyring.

Standard library only. HKDF-SHA256 is written out from RFC 5869 with `hmac`
and `hashlib`: a third implementation next to the Rust and TypeScript ones.
The RFC 5869 cases are checked against the values copied from the RFC before
anything is written.

    python security/vectors/generate.py          # rewrite hkdf-v1.json
    python security/vectors/generate.py --check  # exit 1 when it differs

A vector never changes once published: a purpose whose meaning changes gets
a new label instead.
"""

import argparse
import hashlib
import hmac
import json
import pathlib
import sys

SALT = b"sdk-auth/root/v1"
INFO_PREFIX = b"sdk-auth/v1/"
SUBKEY_LENGTH = 32

# The frozen labels, in the order of `Purpose::ALL`. A lookup purpose keys a
# value that is looked up again later, so it follows the lookup generation;
# every other purpose follows the active one.
PURPOSES = [
    ("vault", False),
    ("bff-record/xchacha", False),
    ("bff-record/aes-gcm", False),
    ("bff-index", True),
    ("network-hash", True),
    ("redis-privacy", True),
    ("email-otp", True),
    ("password-seal", False),
    ("row-tag", False),
    ("recovery-code", False),
    ("key-check", False),
    ("device-cookie", True),
    ("email-index", True),
    ("ratelimit-subject", True),
    ("bff-reset-code", True),
]

# The published test roots, refused everywhere but the test constructors.
ROOTS = {
    "r1": bytes(range(32)),
    "r2": b"\xff" * 32,
}

# RFC 5869, appendix A, test cases 1 to 3 (SHA-256).
RFC5869 = [
    {
        "case": "A.1",
        "ikm": b"\x0b" * 22,
        "salt": bytes(range(0x00, 0x0D)),
        "info": bytes(range(0xF0, 0xFA)),
        "length": 42,
        "prk": "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        "okm": "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865",
    },
    {
        "case": "A.2",
        "ikm": bytes(range(0x00, 0x50)),
        "salt": bytes(range(0x60, 0xB0)),
        "info": bytes(range(0xB0, 0x100)),
        "length": 82,
        "prk": "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        "okm": "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87",
    },
    {
        "case": "A.3",
        "ikm": b"\x0b" * 22,
        "salt": b"",
        "info": b"",
        "length": 42,
        "prk": "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
        "okm": "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        "9d201395faa4b61a96c8",
    },
]

# Which generation seals and which one keys the lookups, for a keyring file
# with these generations and pointers (`active: 0` keeps the legacy keys
# active and every root on standby; no `lookup` means the active one).
SELECTION = [
    {"generations": [1], "active": 1, "lookup": None},
    {"generations": [1], "active": 0, "lookup": None},
    {"generations": [1, 2], "active": 0, "lookup": None},
    {"generations": [1, 2, 3], "active": 2, "lookup": None},
    {"generations": [1, 2, 3], "active": 2, "lookup": 1},
    {"generations": [1, 2], "active": 2, "lookup": 2},
    {"generations": [3, 1, 2], "active": 3, "lookup": 1},
]


def extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def expand(prk: bytes, info: bytes, length: int) -> bytes:
    output, block, counter = b"", b"", 1
    while len(output) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


def subkey(root: bytes, label: str) -> bytes:
    return expand(extract(SALT, root), INFO_PREFIX + label.encode("ascii"), SUBKEY_LENGTH)


def state(generation: int, active: int) -> str:
    if active == 0 or generation > active:
        return "standby"
    return "active" if generation == active else "retired"


def vectors() -> dict:
    rfc = []
    for case in RFC5869:
        prk = extract(case["salt"], case["ikm"])
        okm = expand(prk, case["info"], case["length"])
        if prk.hex() != case["prk"] or okm.hex() != case["okm"]:
            raise SystemExit(f"RFC 5869 {case['case']} does not match the RFC")
        rfc.append(
            {
                "case": case["case"],
                "ikm": case["ikm"].hex(),
                "salt": case["salt"].hex(),
                "info": case["info"].hex(),
                "length": case["length"],
                "prk": prk.hex(),
                "okm": okm.hex(),
            }
        )
    selection = []
    for case in SELECTION:
        active, lookup = case["active"], case["lookup"]
        selection.append(
            {
                "generations": case["generations"],
                "active": active,
                "lookup": lookup,
                "states": [
                    {"generation": generation, "state": state(generation, active)}
                    for generation in sorted(case["generations"])
                ],
                "sealing_generation": active or None,
                "lookup_generation": (lookup or active) or None,
            }
        )
    return {
        "format": 1,
        "description": "HKDF-SHA256 vectors of the root keyring: RFC 5869 cases, "
        "the subkey of every frozen purpose for the two published test roots, and "
        "which generation each kind of purpose uses. Regenerate with generate.py; "
        "a published vector never changes.",
        "hkdf": {
            "hash": "SHA-256",
            "salt": SALT.decode("ascii"),
            "info_prefix": INFO_PREFIX.decode("ascii"),
            "length": SUBKEY_LENGTH,
        },
        "rfc5869": rfc,
        "roots": {name: root.hex() for name, root in ROOTS.items()},
        "prk": {name: extract(SALT, root).hex() for name, root in ROOTS.items()},
        "purposes": [
            {
                "label": label,
                "follows_lookup": follows_lookup,
                **{name: subkey(root, label).hex() for name, root in ROOTS.items()},
            }
            for label, follows_lookup in PURPOSES
        ],
        "selection": selection,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="compare instead of writing")
    arguments = parser.parse_args()
    target = pathlib.Path(__file__).with_name("hkdf-v1.json")
    text = json.dumps(vectors(), indent=2) + "\n"
    if arguments.check:
        current = target.read_text(encoding="utf-8").replace("\r\n", "\n")
        if current != text:
            print(f"{target.name} is out of date; run {pathlib.Path(__file__).name}", file=sys.stderr)
            return 1
        return 0
    target.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
