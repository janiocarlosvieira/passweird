# Golden derivation vectors (v2, frozen)

`derivation-v1.json` pins the v2 derivation of [ADR-0008](../../docs/adr/0008-kotlin-multiplatform-port.md).
The v3 vectors, the contract of every current implementation, are in [`v3/`](v3/README.md).

## Status: kept for the Kotlin core only

ADR-0014 §1 retired the v2 engine from Python. Its generator (`tools/generate_vectors.py`) and its
Python test (`tests/test_vectors.py`) left with it, so this file is **no longer generated nor
checked by Python**: it is frozen as committed.

It stays because the Android app still runs on the v2 core: `kotlin/passweird-core`
(`Derivation.kt`) and `DerivationVectorsTest.kt` read it, and the CI's Kotlin job runs that test.
It leaves, with that code, in phase A0 of [ADR-0011](../../docs/adr/0011-android-application-for-v3.md), when
the Kotlin core moves to v3.

Until then, do not edit it. A Kotlin failure against it means the Kotlin code changed, never the
file: there is no longer a reference implementation to regenerate it from.

Each case carries its **intermediate** values (`master_hash`, `app_hash`, `raw_hkdf_hex`,
`compliance_nonce`), so a failing port localizes to a stage instead of only learning that the
final password differs.

## Structure

| Group | What it pins |
|---|---|
| `modified_hash` | The entry point of every derivation, including UTF-8 multi-byte input |
| `blend_secondary_factor` | Keyfile / FIDO2 blending |
| `hkdf_expand` | Lengths of 1, 64, 65 and 200 bytes — the block-boundary counter loop |
| `password` | 16 cases: lengths, every character-class toggle, temporal salt, Unicode, compliance loop |
| `totp` | Base32 secrets, unpadded |
| `summaries` | Truncated log fingerprints used by `--audit` |

## What a port must get right

These are the failure modes the vectors were built to catch. They are not hypothetical — each was
measured against this implementation.

**Unsigned bytes.** Password indexing is `charset[byte % charset.length]` with bytes read as
**0..255**. On the JVM `Byte` is `-128..127` and `%` preserves the sign, so a direct translation
yields negative indices. About 54% of the bytes in these vectors exceed 127. The wrong output is
still a plausible-looking password, which is exactly what makes it dangerous — use
`b.toInt() and 0xFF`.

**Charset order.** Built by concatenation: lowercase, then uppercase, then digits, then
`!@#$%^&*()_+-=.`. Any reordering changes every password ever generated.

**The compliance loop is live.** When the generated password lacks an enabled character class, the
nonce increments and the derivation is retried. It is not a rare branch — at length 8 one of these
vectors reaches nonce 7. `compliance_nonce` records where each case settled.

**UTF-8 everywhere.** Master passwords, contexts and temporal secrets are encoded as UTF-8 before
hashing. A platform defaulting to UTF-16 or a system charset diverges only for non-ASCII users,
which is the worst possible way to find out.

**HKDF-Expand only.** RFC 5869 *without* the Extract step, HMAC-SHA512, and the PRK is the
64-character hex **string** encoded as ASCII — not the 32 raw bytes it represents.

**Base32 without padding.** TOTP secrets are RFC 4648 with `=` stripped.
