"""
The prime search of passweird.crypto, which artifacts.rsa_private_key feeds
with the v3 purposes (ADR-0009 §4). The v2 tests that once filled this file
left with the v2 engine (ADR-0014 §1); the RSA keys themselves are tested in
test_v3_artifacts.py.
"""
import hashlib

import pytest

from passweird import crypto


# --- Primality helper --------------------------------------------------------

@pytest.mark.parametrize("value", [2, 3, 5, 7, 97, 65537, 104729, 2 ** 61 - 1])
def test_is_probable_prime_accepts_primes(value):
    assert crypto._is_probable_prime(value)


@pytest.mark.parametrize(
    "value",
    [
        -7, 0, 1, 4, 9, 100, 65536,
        561, 1105, 1729, 2465, 2821, 6601,   # Carmichael numbers
        3215031751,                           # strong pseudoprime to bases 2,3,5,7
        2 ** 61 - 3,
    ],
)
def test_is_probable_prime_rejects_composites(value):
    assert not crypto._is_probable_prime(value)


def test_miller_rabin_bases_are_deterministic_and_in_range():
    n = 2 ** 127 - 1
    first = crypto._miller_rabin_bases(n, 8)
    assert first == crypto._miller_rabin_bases(n, 8)
    assert len(first) == 8
    assert all(2 <= base <= n - 2 for base in first)
    assert crypto._miller_rabin_bases(n - 2, 8) != first


def _candidates(label, bits):
    """A deterministic candidate source of bits // 8 bytes per counter, standing in
    for the HKDF stream of the v3 purposes (artifacts.rsa_private_key)."""
    return lambda counter: hashlib.sha512(label + counter.to_bytes(4, "big")).digest()[: bits // 8]


def test_derive_prime_from_candidates_is_deterministic_and_sized():
    first = crypto.derive_prime_from_candidates(_candidates(b"label", 256), 256)
    assert first == crypto.derive_prime_from_candidates(_candidates(b"label", 256), 256)
    assert first.bit_length() == 256
    assert crypto._is_probable_prime(first)
    assert crypto.derive_prime_from_candidates(_candidates(b"other-label", 256), 256) != first


def test_derive_prime_from_candidates_honours_avoid_distance():
    p = crypto.derive_prime_from_candidates(_candidates(b"label", 256), 256)
    # Asking for a prime that must stay far from p, from the same source: the
    # rejection loop has to walk past the candidate it would otherwise return.
    q = crypto.derive_prime_from_candidates(_candidates(b"label", 256), 256, avoid=p)
    assert q != p
    assert abs(q - p) >= 2 ** (256 - 100)
