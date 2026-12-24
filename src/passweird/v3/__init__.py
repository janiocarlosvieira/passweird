# Passweird v3 - derivation, key hierarchy and journal (ADR-0009)
# Licensed under the GNU General Public License v3.0
"""
Implementation of docs/adr/0009. Section numbers in comments refer to that ADR.

passweird.crypto holds the SSH/TLS/OpenPGP format builders and the prime
search that artifacts.py uses; it derives nothing. The v2 engine was retired
by ADR-0014 §1.
"""
