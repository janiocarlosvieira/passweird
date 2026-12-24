# crypto.py
# Passweird - format builders for the key material of the v3 engine
# Licensed under the GNU General Public License v3.0
"""
Pure formatting and prime search for the SSH, TLS and RSA material of
passweird.v3.artifacts. Nothing here derives anything: every seed, checkint,
serial and prime candidate comes from the v3 purposes (ADR-0009 §4).

The v2 engine that once lived here was retired by ADR-0014 §1, and the
OpenPGP builders with --pgp. The pgp-* purposes stay reserved, pinned by
tests/vectors/v3 (ADR-0014).
"""

import hashlib
import math
import datetime
import base64
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.x509.oid import NameOID

def _ssh_string(data):
    """SSH wire-format 'string': 4-byte big-endian length + raw bytes."""
    return len(data).to_bytes(4, "big") + data

def openssh_keypair_from_seed(seed, checkint):
    """
    Assembles the OpenSSH key pair for a 32-byte Ed25519 seed and a 4-byte
    checkint. Pure formatting; both inputs are derived by the caller.

    The container is built by hand rather than with cryptography's
    private_bytes(..., format=OpenSSH, ...) because that serializer embeds two
    random 32-bit "checkint" values on every call. They only have to match each
    other, but their randomness would silently break determinism. Verified
    importable via `ssh-keygen`/`ssh-add`.
    """
    private_key = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    public_key = private_key.public_key()
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )

    pubkey_blob = _ssh_string(b"ssh-ed25519") + _ssh_string(pub_bytes)
    privkey_blob = (
        checkint + checkint
        + _ssh_string(b"ssh-ed25519")
        + _ssh_string(pub_bytes)
        + _ssh_string(seed + pub_bytes)
        + _ssh_string(b"")  # comment
    )
    pad_len = (-len(privkey_blob)) % 8
    privkey_blob += bytes(range(1, pad_len + 1))

    container = (
        b"openssh-key-v1\x00"
        + _ssh_string(b"none")   # cipher
        + _ssh_string(b"none")   # kdf
        + _ssh_string(b"")       # kdf options
        + (1).to_bytes(4, "big")  # number of keys
        + _ssh_string(pubkey_blob)
        + _ssh_string(privkey_blob)
    )

    b64 = base64.b64encode(container).decode()
    wrapped = "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70))
    private_openssh = f"-----BEGIN OPENSSH PRIVATE KEY-----\n{wrapped}\n-----END OPENSSH PRIVATE KEY-----\n"

    public_openssh = f"ssh-ed25519 {base64.b64encode(pubkey_blob).decode()}\n"

    return private_openssh, public_openssh

RSA_PUBLIC_EXPONENT = 65537

def _sieve_small_primes(limit):
    """Classic sieve of Eratosthenes, used to build the trial-division table."""
    flags = bytearray([1]) * limit
    flags[0] = flags[1] = 0
    for i in range(2, int(limit ** 0.5) + 1):
        if flags[i]:
            flags[i * i::i] = bytearray(len(range(i * i, limit, i)))
    return [i for i, is_prime in enumerate(flags) if is_prime]

# Computed once at import (~10ms). Trial division against every prime below 65536
# rejects roughly 84% of odd candidates before a single modular exponentiation is
# performed, and that is what keeps deterministic RSA generation in the
# sub-second range for 2048-bit keys.
_SMALL_PRIMES = _sieve_small_primes(65536)

# Fixed bases first: they are a very strong filter and cost nothing to hardcode.
_MR_FIXED_BASES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)

def _miller_rabin_bases(n, count):
    """
    Derives Miller-Rabin bases deterministically from n itself. Using secrets/random
    here would silently destroy reproducibility — the whole point of this module — so
    the bases have to be a pure function of the candidate.

    Deriving them from n (rather than fixing them) matters because the candidate is
    ultimately steered by a user-supplied context string: with a published fixed base
    set, someone could grind contexts until they hit a strong pseudoprime that passes
    all of them. Making the bases unpredictable-until-n-is-known forces that search to
    be redone per candidate.
    """
    digest = hashlib.sha512(n.to_bytes((n.bit_length() + 7) // 8, "big")).digest()
    return [
        2 + int.from_bytes(hashlib.sha512(digest + bytes([i])).digest(), "big") % (n - 4)
        for i in range(count)
    ]

def _is_probable_prime(n, extra_rounds=12):
    """
    Trial division followed by Miller-Rabin with 12 fixed + 12 derived bases.
    24 rounds puts the false-positive probability around 2^-48; the only party
    harmed by a composite slipping through would be the user whose key it is.
    """
    if n < 2:
        return False
    for small in _SMALL_PRIMES:
        if n == small:
            return True
        if n % small == 0:
            return False

    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    def is_witness(a):
        """True when a proves n composite."""
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            return False
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                return False
        return True

    # Base 2 runs first on purpose: nearly every candidate that survives trial
    # division dies here, so the remaining bases are rarely reached.
    for base in _MR_FIXED_BASES:
        if is_witness(base):
            return False
    for base in _miller_rabin_bases(n, extra_rounds):
        if is_witness(base):
            return False
    return True

def derive_prime_from_candidates(candidate_bytes, bits, avoid=None):
    """
    Derives a prime of exactly `bits` bits by rejection sampling:
    candidate_bytes(counter) returns bits // 8 fresh bytes, and every rejected
    candidate bumps the counter, producing a fresh independent candidate.

    Rejection rather than "walk upwards to the next prime": incremental search
    picks a prime with probability proportional to the gap preceding it, which
    over-samples primes that follow large gaps. FIPS 186-5 B.3.3 forbids it, and
    measurements showed no speed advantage anyway.
    """
    counter = 0
    min_distance = 1 << (bits - 100)
    while True:
        raw = candidate_bytes(counter)
        counter += 1
        candidate = int.from_bytes(raw, "big")
        # Top two bits: guarantee p*q lands on the full requested bit length.
        # Bottom bit: odd. Note there is deliberately no modular reduction into a
        # range here — 'mod' over a span that is not a power of two would bias the
        # low end of that span.
        candidate |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1

        # gcd(e, p-1) must be 1 or the private exponent does not exist.
        if (candidate - 1) % RSA_PUBLIC_EXPONENT == 0:
            continue
        # FIPS 186-5 minimum distance between the two primes; a small |p-q| makes
        # the modulus trivially factorable by Fermat's method.
        if avoid is not None and abs(candidate - avoid) < min_distance:
            continue
        if _is_probable_prime(candidate):
            return candidate

def rsa_key_from_primes(p, q, rsa_bits):
    """Assembles and self-checks an RSA private key from two derived primes."""
    if p < q:
        p, q = q, p

    n = p * q
    if n.bit_length() != rsa_bits:
        raise ValueError(f"Derived modulus has {n.bit_length()} bits, expected {rsa_bits}.")

    lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
    d = pow(RSA_PUBLIC_EXPONENT, -1, lam)

    return rsa.RSAPrivateNumbers(
        p=p,
        q=q,
        d=d,
        dmp1=rsa.rsa_crt_dmp1(d, p),
        dmq1=rsa.rsa_crt_dmq1(d, q),
        iqmp=rsa.rsa_crt_iqmp(p, q),
        public_numbers=rsa.RSAPublicNumbers(RSA_PUBLIC_EXPONENT, n),
    ).private_key()

def self_signed_certificate(private_key, domain_context, serial_seed, use_rsa=False):
    """
    Builds the self-signed certificate for an already-derived private key and
    19 serial bytes. Pure formatting.
    """
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, domain_context),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Passweird Self-Signed CA"),
    ])
    
    # Anchored to UTC midnight, not the current instant: X.509 validity fields have
    # one-second granularity, so two runs even a second apart used to emit different
    # certificate bytes despite identical key material. That was invisible while only
    # Ed25519 was deterministic (it generates in microseconds), but RSA generation
    # takes 0.2-4s, which would have made "--rsa is reproducible" a half-truth.
    # Truncating to the day makes the certificate byte-identical for any run within
    # the same UTC day; the key material itself is always identical.
    now = datetime.datetime.now(datetime.timezone.utc).replace(
        hour=0, minute=0, second=0, microsecond=0
    )

    # Deterministic serial number (derived from the same seed material) so the
    # certificate is reproducible run-to-run for the Ed25519 path; x509.random_serial_number()
    # would silently break determinism despite the key material being reproducible.
    serial_number = int.from_bytes(serial_seed, "big") | 1

    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        serial_number
    ).not_valid_before(
        now - datetime.timedelta(days=1)
    ).not_valid_after(
        now + datetime.timedelta(days=365)
    ).sign(private_key, None if not use_rsa else hashes.SHA256())
    
    # PKCS8 (not TraditionalOpenSSL) because TraditionalOpenSSL does not support Ed25519 keys.
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode('utf-8')
    
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode('utf-8')

    return private_pem, cert_pem
