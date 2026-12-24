# ADR-0014 — Separating passnoid and passnoid-mgr, and adjustments to the derivation

**Status:** Accepted
**Date:** proposed 2026-11-26; the author's decisions of 2026-12-24 incorporated (three rounds,
listed at the end, and the adjustments made on acceptance); accepted 2026-12-24.
**Builds on:** [ADR-0009](0009-v3-key-stretching-and-derivation.md), revision 6.
**Amends:** ADR-0009, ADR-0010, ADR-0011 and ADR-0013, standing alone.
**Supersedes:** ADR-0006 (the v2 engine is retired), and ADR-0004, ADR-0005, ADR-0007 and
ADR-0008, which describe or plan the v2 engine (§4).
No text of those ADRs is edited: each of the nine got one header line, "Amended by ADR-0014" or
"Superseded by ADR-0014", saying what changed (§4 gives the nine lines), and nothing else;
`docs/adr/README.md` records that such a line is the only edit allowed in an accepted ADR. §5
lists the passages of ADR-0009 that this ADR overrides. No output of ADR-0009 changes and no
existing vector moves.
**Followed by:** [ADR-0015](0015-mgr-initial-architecture.md), a draft that depends on this one.

The project is renamed **Passnoid** (§1). Below, *passnoid* is the stateless core and
*passnoid-mgr* the manager; `passweird` names today's code, packages and paths, which keep their
names until the separate renaming task.

## Context

v3 is one package doing two jobs, with different threat models:

- **Deriving from memory**: `canon`, `derive`, `artifacts`, the boost word list. Pure functions
  from what the user remembers to a password or a key. They have to work on a freshly installed
  device that holds nothing else.
- **Keeping state**: the journal (`keys.pw3`, per-device streams, `seen`, the merge), the
  recovery wrap, profiles and the keyfile pin (ADR-0013), the KDBX export, the v2 migration, and
  the applications of ADR-0010 to ADR-0012.

All the work planned next is of the second kind: containers, a browser plugin, a remote key
store, a rotation mode (ADR-0015). In one package, the code that decides what a password is
would be released with, and reviewed beside, network and interface code.

Tony Arcieri's "4 fatal flaws in deterministic password managers" (2016) draws the line.
Without state, a deterministic generator cannot (1) follow varied password policies, (2) revoke
an exposed password, or (3) hold secrets that already exist; and (4) whoever learns the master
learns every password. The first three are problems of state. The fourth is the price of
deriving.

`ALG` is final (ADR-0009 §9), but no second implementation exists yet: `kotlin/passweird-core`
still implements v2 (`Derivation.kt`, `ENGINE_VERSION = "v2"`) and phase A0 of ADR-0011 has not
started. Optional inputs can still be added, as long as leaving them out reproduces v3 bit for
bit.

Found while reading ADR-0009 and the code, and used below:

1. **A change of generation already exists.** `--mass-rekey` (§12, `cmd_mass_rekey`) asks for a
   new master and a new boost, writes the old and the new password of every entry to a KDBX
   file, keeps the counters and prints a new recovery text. Typing the same master again with a
   newly drawn boost is a new generation.
2. **What the recovery sheet holds** (§6, §13.9): 134 bytes, `"PW3R" ‖ U8(1) ‖ journal_id ‖
   LP(ALG) ‖ nonce ‖ AES-256-GCM(KEK_r, DEK)`, with `KEK_r = OKM(PRK["none"],
   "journal-recovery", journal_id)`; printed as 215 Base32 characters and a QR code, under a
   line with the profile name and the user id (ADR-0013 §5). That is the journal key wrapped
   under master + boost + user id. No keyfile, no site, no counter.
3. **A secret already enters outside Argon2id.** The keyfile factor is the key of an
   HKDF-Extract (§3). It is 32 random bytes and needs no stretching, but "secrets only enter
   Argon2id" is not literally true today.
4. **The keyfile is not in the head.** A site derived with one cannot be reached from memory
   alone, and forgetting it is silent: ADR-0013 §9 pins it to the profile for that reason.
5. **The journal is tied to files and to a file synchroniser** (§7): a directory layout,
   replacement by rename, one writer per file, `*.sync-conflict-*` copies, and `seen`/`pending`
   defined over file replacement (§13.7). Its headers are in clear: magic bytes, `journal_id`,
   `device_id`, record sizes. The record schema and the merge (§7 State, §13.5, §13.6) are pure
   and depend on no file.
6. **`config` holds a default length and classes** (§7). No command sets them, but
   `cmd_generate` and `--import-list` read them. Nothing that knows only what the user
   remembers can know a non-default value there.
7. **`--pgp` puts key material on disk.** `crypto.export_pgp_key_armored` runs `gpg` in a
   temporary home directory to armor the key; ADR-0008 (hazard 3) already noted that there is
   no `gpg` on Android.

## Decision

### 1. Two packages, one direction

**passnoid** is the method and the knife: it derives passwords and keys, deterministically,
from what the user remembers. No network, no full interface, no knowledge of where files live,
no state. It delivers the reference library, the test vectors (the contract every
implementation follows, in Python and in Kotlin), a minimal CLI and a one-screen Android
application. The library is wider than the knife: it also takes inputs the knife's front ends
refuse, such as the keyfile factor (§3, rule 1), so that every construction has one
implementation and vectors.

**passnoid-mgr** is everything that keeps state: containers, the inventory and the journal with
its recovery sheet, synchronisation, full interfaces, the browser plugin and the store.

| Today | Goes to | Note |
|---|---|---|
| `v3/canon.py`, `v3/derive.py` | passnoid | plus §2.1 |
| `v3/artifacts.py`, and the key-format builders it takes from `crypto.py` | passnoid | SSH and TLS. OpenPGP is not carried over (below) |
| The OpenPGP packets, the armor through `gpg`, `--pgp` | neither | the `pgp-*` purposes stay reserved in the library (rule 3); OpenPGP is a future question (below) |
| The `totp` purpose and `--totp` | library: passnoid; front end: not the knife | `totp` stays reserved in the library (rule 3); whether passnoid-mgr derives or stores TOTP secrets is ADR-0015's question 9 |
| `v3/wordlist.py`, `v3/data/` | passnoid | boost drawing (§2.2) |
| The keyfile factor as derivation: `factor_tag`, `extract("keyfile")`, opening a `PW3F` blob | passnoid, library only | the knife's front ends take no keyfile (§3, rule 1); file handling and the pin go to passnoid-mgr |
| `v3/journal.py`; `v3/keys.py` (access slot, recovery wrap and recovery sheet); `v3/fileio.py` | passnoid-mgr | entirely, recovery sheet included; the core keeps no state |
| `v3/profiles.py`, `v3/kdbx.py`, `v3/app.py`, `main.py` | passnoid-mgr | today's CLI behaviour, and its test suite, move with them |
| `v3/migrate.py`; the v2 engine (`storage.py`, the v2 half of `crypto.py`) | neither | withdrawn with the v2 migration (Names, below) |
| What `artifacts.py` uses from `crypto.py` for SSH and TLS: `openssh_keypair_from_seed` (and `_ssh_string`), `derive_prime_from_candidates` (and `_is_probable_prime`, `_miller_rabin_bases`), `rsa_key_from_primes`, `self_signed_certificate` | passnoid | stays, with its tests: `test_v3_artifacts.py`, and the primality tests of `test_crypto.py`. The two tests that reach `derive_prime_from_candidates` through the v2 wrapper `_derive_prime` are rewritten against it, so the coverage of `avoid` stays. The OpenPGP helpers (`pgp_packets_from_seed`, `export_pgp_key_armored`) follow the OpenPGP row |
| `tests/vectors/derivation-v1.json`, its `README.md`, `tools/generate_vectors.py`, `tests/test_vectors.py` | neither | the v2 vectors leave with the v2 engine; so does the Kotlin v2 code that reads them (`Derivation.kt`, `DerivationVectorsTest.kt`), as ADR-0011's A0 already planned |
| The tests that cover only v2: `test_storage.py`, `test_regressions.py`, `test_v3_migrate.py`, and the rest of `test_crypto.py` (`modified_hash`, `generate_password_hkdf`, the v2 keyfile, SSH, TLS, RSA, TOTP, PGP and FIDO2 paths) | neither | leave with the v2 engine |
| `tests/vectors/v3/canonical.json`, `derivation.json` | passnoid | unchanged, the reserved purposes included |
| `tests/vectors/v3/journal.json` | passnoid-mgr | unchanged |
| `kotlin/passweird-core`, `kotlin/composeApp` | passnoid | the one-screen app is ADR-0011's phase A1 (§3) |

A *reserved* purpose keeps its label, its construction and its vectors in the library. Every
implementation of the library, the Kotlin one included, computes it and passes its vectors; no
front end of the knife offers it, and its label is never reused for anything else.

**Why OpenPGP has no home, and SSH and TLS stay.** An OpenPGP key is a long-lived identity: it
is published, third parties trust it, it needs revocation, and it must keep opening old
messages. A key that changes with every root (§2.2) cannot be that, so OpenPGP is a future
question for both packages. SSH keys and TLS certificates are credentials their owner replaces
on their own servers, so a new key at a new generation is routine, and they stay in the knife's
CLI.

Rules, each a test once implemented:

1. **passnoid-mgr depends on passnoid, never the reverse.** No passnoid module imports
   passnoid-mgr: an import check, like rule 1 of ADR-0010 §3.
2. **passnoid takes values and returns values.** No user file, socket, environment variable or
   clock in the library (the bundled word list is package data). Its front ends may remember the
   user id, which is not secret, as an option the user turns on, and nothing else; each also
   works with the user id typed every time.
3. **passnoid owns the purposes.** Every purpose of ADR-0009 §4, and every construction that
   reads `K0` or a `PRK`, is specified in passnoid with vectors, including those only
   passnoid-mgr uses (`journal-recovery`, `keyfile-wrap`) and those reserved (`totp`, `pgp-*`).
   passnoid-mgr owns the formats around
   them (`PW3S`, `PW3R`, `PW3F`, `PW3J`, the recovery sheet), but never builds an `info`, never
   keys an HMAC with a `PRK` and never invents a purpose: it asks passnoid for the output of a
   registered one.
4. **The vectors are the contract.** passnoid's bind every implementation of the knife;
   passnoid-mgr has its own, starting with `journal.json`.

One repository holding two packages is enough.

**Names.** The project becomes Passnoid. The core is the package and the command `passnoid`; the
manager is the package and the command `passnoid-mgr`, which takes over what `passweird` does
today. There is no compatibility layer: no `passweird` alias, no old import path. The protocol
constants do not change, because they name the protocol and not the product: `ALG`
(`"passweird-v3/argon2id-v19-m262144-t3-p4/hkdf-sha512"`), the magic bytes `PW3S`, `PW3R`,
`PW3F` and `PW3J`, and every label that enters a derivation. Everything else that carries the
old name is renamed:

| Today | Becomes |
|---|---|
| `~/.passweird/v3/` (ADR-0009 §7, ADR-0013 §2) | `~/.passnoid/v3/` |
| `%LOCALAPPDATA%\Passweird\v3` (ADR-0012, ADR-0013 §2) | `%LOCALAPPDATA%\Passnoid\v3` |
| `PASSWEIRD_PROFILE` (ADR-0013 §4, §7) | `PASSNOID_PROFILE` |
| KDBX group `Passweird`; fields `passweird_alg`, `passweird_site`, `passweird_counter`, `passweird_length`, `passweird_classes` | group `Passnoid`; fields `passnoid_*` |
| OpenPGP User ID `"Passweird <login>"` (`artifacts.py`) | `"Passnoid <login>"`, should OpenPGP return |
| Kotlin module `passweird-core` | `passnoid-core` |
| Android application id | to be defined before the first publication: it depends on a registered domain |

**No migration.** No generated password is in use and today's journal is disposable, so nothing
moves from the old paths: the renamed tools start empty. The migration from v2 goes with it:
`migrate.py`, `--migrate-v2`, `--v2-show` and the v2 engine (ADR-0009 §11) are withdrawn.
Renaming the code is a separate task, outside the implementation of this ADR.

### 2. Changes to the derivation, before v3 is frozen

**The rule.** With the new input absent, every output is identical to v3 as it is.
`canonical.json`, `derivation.json` and `journal.json` stay byte for byte as they are, which
`generate_vectors_v3.py --check` shows; each new case gets vectors of its own, in a new file. A
test runs every case of `derivation.json` through the new entry points with `ctx` absent.

#### 2.1 Optional context per container (`ctx`)

Absent, nothing changes. Present, `ctx` is stretched by an Argon2id of its own, salted by the
root, and the result enters one more HKDF-Extract; every site expansion starts from that. There
is one path, for every `ctx`:

```
PRK_sel   = PRK[kind] of §3                              # the root site outputs use today
ctx       = typed text, canonicalised (below)            # absent: PRK_site = PRK_sel, nothing below runs
                                                         # bytes after canonicalisation: 1 … 65535

S_ctx     = OKM(PRK_sel, "ctx-salt", 32)                 # new purpose; site and login empty, counter 0
X         = Argon2id(password=LP(ctx), salt=S_ctx, t=3, m=262144 KiB, p=4,
                     taglen=64, version=0x13, secret=∅, ad=∅)
C         = SHA-512( LP(ALG) || LP("ctx") || LP(X) )
PRK_site  = HMAC-SHA512(key=C, message=PRK_sel)          # HKDF-Extract(salt=C, IKM=PRK_sel)
```

- **What moves.** Every site purpose (`password`, `totp`, `ssh-*`, `tls-*`, `pgp-*`) reads
  `PRK_site`. The local purposes (`fingerprint`, `journal-recovery`, `keyfile-wrap`) keep
  reading `PRK["none"]`, so the root fingerprint, the recovery sheet and the keyfile wrap do
  not depend on `ctx`.
- **Order.** The factor first, then `ctx`: in the library a keyfile and a `ctx` compose, with
  vectors of their own.
- **A `ctx` is a memorised secret, always.** A stored random key is not a `ctx`: a container
  isolated by a key that passnoid-mgr keeps uses the keyfile factor of ADR-0009 §3, which
  already enters an HKDF-Extract and needs no stretching. Such a container is out of the knife's
  reach (§3, rule 1), and the documentation says so.
- **At most one keyfile per derivation**, as ADR-0009 §3 has one factor at a time. A
  container's stored key enters as the keyfile and replaces the profile's, if the profile has
  one; the two are never combined.
- **Typed form.** A `ctx` meets the same phone keyboards as the boost, so passnoid specifies its
  text form, with vectors: the boost rule of §1, then UTF-8. The library takes `ctx` as typed
  and applies that form itself. The knife asks for `ctx` hidden, never from `argv`.
- **A `ctx` equal to the master or the boost is refused**, compared in the typed form after both
  are put through the same rule, as `--init` refuses such an access password. The check is a
  library function, with vectors; the knife and passnoid-mgr must both call it before using a
  `ctx`, and neither has a check of its own.
- **Strength.** Recommended: 4 words or more, drawn by the program from the boost list
  (51.7 bits; the table below). A `ctx` the user made up is accepted but counts zero bits, as a
  made-up boost does (§2.2), and the tools say so.
- **One fingerprint for each input that changes the root.** A typo in `ctx`, or the wrong
  keyfile, would otherwise be silent. Each fingerprint is the rendering of §13.2 over
  `OKM(·, "fingerprint", 3)` of the root *as combined so far*, never of the input alone:

  | Shown when | Over | Shown by |
  |---|---|---|
  | always | `PRK["none"]` (today's fingerprint) | the knife and passnoid-mgr |
  | a keyfile is given | `PRK["keyfile"]` | passnoid-mgr only (the knife takes no keyfile) |
  | a `ctx` is given | `PRK_site`, over the keyfile's `PRK` when both are given | the knife and passnoid-mgr |

  A fingerprint of `ctx` alone would let whoever sees it test guesses of `ctx` without the root.
  Over the combined root, each guess costs the root and one Argon2id. Shown and stored nowhere,
  like the first one.

**Why `ctx` is stretched.** The discussion of 2026-11-26 proposed a plain HKDF-Extract with
`ctx` as the salt. For a stored random key, that is enough; it is how the keyfile works, and it
is why a stored key takes that path instead. For a memorised `ctx` it is not. Whoever holds the
root and one output of the
container (a password, a published key) tests guesses of `ctx` at the cost of about ten SHA-512
compressions, on the order of 10⁹ per second per GPU (ADR-0009 §10 cites 2.8×10¹⁰ SHA-256 per
second per card), against the planning figure of 100 for Argon2id. Time to exhaust a `ctx`
drawn from the boost list, the root being known (halve for the average):

| `ctx` | Bits | Extract only, 1 GPU | Extract only, 10 000 GPUs | Stretched, 1 GPU | Stretched, 10 000 GPUs |
|---|---|---|---|---|---|
| 3 words | 38.8 | 8 minutes | under a second | 150 years | 5 days |
| 4 words | 51.7 | 42 days | 6 minutes | 1.2×10⁶ years | 117 years |
| 5 words | 64.6 | 900 years | 33 days | 8.8×10⁹ years | 880 000 years |

Unstretched, a memorised `ctx` does not isolate a container from a leaked root, which is the
one thing isolation is for, and it would break the rule of §2.2. Stretched, it costs one
Argon2id per container and session: 0.17 s on the desktop, 0.93 s on the target phone (§9).
The salt comes from the root, so no work on `ctx` can start before the root is known and
nothing is shared between users. There is no `kind` byte letting some `ctx` skip the stretch:
a key that needs no stretching is a keyfile, not a `ctx`, so one path is enough.

#### 2.2 A generation is a boost

- **No new field.** A generation is a `(master, boost)` pair. After a leak of the root, the
  next generation is a newly drawn boost; the master may stay. If the master leaked with the
  boost (typed where keys were logged), the new generation rests on the new boost alone, which
  is ADR-0009 §10's floor: 64.6 bits, 880 000 years with 10 000 GPUs. Changing the master as
  well is advised in that case.
- **Where secrets go, stated exactly** (fact 3). Memorised secrets (master, boost, access
  password, `ctx`) enter Argon2id only. Random keys (keyfile, DEK) may enter an HKDF-Extract.
  Nothing secret enters an `info`. Today's code complies: the
  `info` of §4 carries `ALG`, the purpose, site, login, counter and `extra` (length, classes and
  template; RSA size and candidate; `journal_id`), none of them secret; the stream key's `info`
  is a label and the device id.
- **Drawing the boost.** By the program, from the OS CSPRNG, as today: 5 words, 64.6 bits.
  **Option, for 5 words or more only:** draw 8 candidates, show all 8 at once, and let the user
  pick one. However the user picks, no boost then has a probability above 8 × 2⁻ᴴ, so the
  min-entropy stays at or above H − 3 bits:

  | Boost | Drawn | Chosen from 8 | 10 000 GPUs, drawn | 10 000 GPUs, chosen |
  |---|---|---|---|---|
  | 4 words | 51.7 | 48.7 | 117 years | 15 years |
  | **5 words** | **64.6** | **61.6** | 880 000 years | 110 000 years |
  | 6 words | 77.5 | 74.5 | 6.8×10⁹ years | 8.5×10⁸ years |

  The bound covers one set of 8. Every candidate seen counts: running `--gen-boost` again until
  a boost looks nice costs log₂ of the number of candidates seen. The tool cannot stop that, and
  says so beside the count. With 4 words (ADR-0009's minimum) there is no choice: one boost is
  drawn and shown. No interface offers a button to draw again. ADR-0010 §6.1 step 2 has one; its
  text is not edited, its header line on acceptance says the button goes (§4), and
  implementations follow this ADR.
- **Words chosen by the user are a bonus.** The core cannot tell a drawn boost from a typed one
  and keeps taking both (§1: "a user may supply their own"). The budget counts drawn bits only;
  a boost the user made up counts zero, and the tools say so.
- **The recovery sheet.** A new generation changes `PRK["none"]`, so the old sheet no longer
  opens with the new secrets: a new sheet is required, and `--mass-rekey` prints one. The old
  sheet still opens the journal with the old secrets, because the DEK does not change (ADR-0009,
  Consequences). After a routine change that is hygiene: destroy it. After a **leak of the
  root** it is no longer an oracle but a key: whoever has the old secrets and the old sheet (or
  a `recovery.pw3` kept with `--keep-recovery-file`, or a versioned copy of one) reads the
  journal, every later record included. Destroying the sheet is necessary; revoking is rotating
  the DEK, which ADR-0009 left out of v3.0 and which goes to passnoid-mgr with the journal and
  the sheet (§1; ADR-0015, rotation mode). `ctx` does not touch the sheet (§2.1).
- **What else a generation changes.** Everything derived from the root: SSH keys, in every
  `authorized_keys`; TLS certificates, to publish again; TOTP secrets, to enrol again at every
  site, if passnoid-mgr derives them (ADR-0015, question 9). A generation migrates every
  artefact, not only the passwords. That change is routine for SSH and TLS and not for OpenPGP,
  which has no home for now (§1).

#### 2.3 The generation label (a date)

- **Metadata in the inventory, and only there.** passnoid-mgr records, per site, the
  generation its current password belongs to. A label, never a fingerprint: a stored
  fingerprint is 24 bits of verifier (ADR-0010 §5). This keeps apart what v2's `-T` conflated
  (ADR-0009, Context item 3): the boost is the secret, the label is the version, and neither
  stands in for the other.
- **Never inside `info`.** The label does not enter any derivation:
  - It gives nothing when the root has leaked, the one case where rotating matters: the label
    is not secret, and the root computes every label.
  - It is a second rotation mechanism beside `counter` (§4: "counter is the only rotation
    mechanism") and does not fit the journal's monotonic counter (§7, rule 3). Under a new label
    the counters must start again at 1, or the knife must be told each of them again. Starting
    again needs a record field the journal lacks (`x` "never enters any derivation"), a fold
    that takes the maximum per `(site, login, label)` and a conflict rule over `(label, counter,
    length, classes)`.
  - It is one more thing to keep in the head.
  - Changes without evidence of compromise buy little: NIST SP 800-63B tells verifiers not to
    impose periodic changes, only changes after a compromise. A breached site is answered by
    `--bump` on that site, a leaked root by a new boost.

#### 2.4 Discarded: a secret step inside the derivation

A secret process or transformation adds no entropy anyone can measure, cannot be changed in a
rotation without changing every password, and adds a way to get every password wrong. Whoever
wants one applies it outside, when composing the master password.

### 3. Rules of the knife

They bind passnoid's front ends: the minimal CLI, `passnoid`, and the one-screen Android
application. The library may take more (§1).

1. **It reaches only what is in the head**: master, boost, user id (typed, or remembered if the
   user turns that on) and, if there is one, a `ctx`. Site and login are typed. **No keyfile:**
   a profile or a container that uses one (including a container isolated by a stored key,
   §2.1) is out of the knife's reach, and the documentation says so.
2. **Whatever changes a password is in the head or fixed in the specification.** Counter and
   policy take the defaults fixed in the specification (counter 1, length 18, classes 15)
   unless the user types an exception. The knife reads no `config` (fact 6), no journal and no
   external table: neither Apple's password rules nor the Public Suffix List (§1). Custom
   defaults are passnoid-mgr's; it records every entry's policy explicitly, as the journal
   already does, so an entry made under a custom default is reachable from the knife only by
   typing that policy. passnoid-mgr may read an external table to *suggest* a policy, which it
   then records as an exception; the derivation never reads one.
3. **While migrating to a new generation, the new one first, then the old.** Without state the
   knife cannot know which generation a site is on: it derives with the boost typed and, on
   request, derives the same site under the previous boost, typed and never stored. The
   fingerprint tells the generations apart. The user remembers both boosts until the migration
   is finished, which passnoid-mgr's inventory tells.
4. **Intended use: the user's own device, even freshly installed.** Typing master and boost on a
   device someone else controls exposes the root, and the remedy is a new generation (§2.2). It
   is the reason ADR-0012 (open question 5) gives against a portable build.
5. **Threat model.** Of Arcieri's four flaws, varied policies, revocation and existing secrets
   are passnoid-mgr's. The fourth, an exposed master exposing everything, is the knife's
   accepted risk, reduced by the change of generation and by the boost as a floor. Two
   consequences, plainly: a TOTP secret derived from the root is no second factor against a
   leaked root, which derives it too; and every published public key remains an offline oracle
   (ADR-0003).
6. **Entropy budget: about 65 bits drawn in the boost** (61.6 with the choice among 8). Words
   the user chooses are a bonus and stay out of the budget.
7. **No TOTP and no OpenPGP**, in the CLI or on Android. Their purposes stay reserved in the
   library (§1). OpenPGP is a long-lived identity that a changing root cannot carry (§1), and
   `--pgp` needed `gpg` and its temporary home on disk (fact 7). The knife's CLI keeps
   passwords, SSH and TLS; the Android application has passwords only.

**The one-screen Android application** is ADR-0011's phase A1 without TOTP: derivation, unlock
sheet, fingerprint, copy and reveal. It adds the optional `ctx`, the container fingerprint, and
the derivation under the previous boost of rule 3, typed and never stored. Remembering the user
id becomes an option (§1, rule 2). With a `ctx` and the previous boost, one derivation costs
four Argon2id runs, about 3.7 s on the target phone; accepted.

### 4. Impact on the existing ADRs

No text of these ADRs is edited. On acceptance, the four ADRs this one amends and the five it
supersedes each got one header line, given below the table.

| ADR | State | What changes | Conflicts |
|---|---|---|---|
| 0009 | Accepted, rev 6 | Amended by this ADR (§5). §1–§5, §8–§10 and §13.1–§13.2 describe passnoid; §6–§7 and §13.3–§13.9 describe passnoid-mgr; §11 (migration) is withdrawn; §12 splits between the two command lines | §7's `config` defaults bind passnoid-mgr only (§3, rule 2). §6, "nothing on disk can derive a password", stays true of passnoid; ADR-0015 drops it for passnoid-mgr |
| 0010 | Accepted; G0 not implemented (no `service.py`) | An interface of passnoid-mgr. §6.1 step 2 keeps its re-roll button in the text; the header line withdraws it (§2.2) | With ADR-0015: the plugin against the non-goal "no browser extension and no autofill"; the remote store against "no daemon, no network listener, no cloud"; stored passwords and the stored old root against "no storage of generated passwords, of `PRK`"; native messaging, which needs a running process, against "tray icon: none" and the 2-minute derivation timeout |
| 0011 | Accepted; A0 not started | A0 (Kotlin core) and A1 (stateless derivation) become passnoid's one-screen app, without TOTP and with the additions of §3; A2 and A3 (registry on the phone) become passnoid-mgr's | §1 and §8 put journal parsing, the merge and `journal.json` in `passweird-core`, which the knife does not need. §4: "the user id is the only thing it remembers" becomes an option (§1, rule 2). Non-goals and §7: TOTP was in scope. §5, "nothing that derives is stored", against ADR-0015's stored old root, for passnoid-mgr's phone side |
| 0012 | Proposed | An interface of passnoid-mgr; its paths renamed (§1, Names) | The non-goals "no credential under DPAPI" and "no browser extension, no background service", against ADR-0015 |
| 0013 | Accepted; P1 implemented on `v3` | Superseded by passnoid-mgr's container ADR; `profiles.py`, the keyfile pin and `--list-profiles` become passnoid-mgr code. A profile with a keyfile is out of the knife's reach (§3, rule 1). The paths of §2 and `PASSWEIRD_PROFILE` (§4, §7) are renamed, without migration; `--migrate-v2` and `--v2-show` are withdrawn | §9 pins one keyfile to the profile and refuses another, where a container's stored key replaces it (§2.1). With ADR-0015's deniable slots: `--list-profiles` (the interface must never list containers) and §6.1, which reads the `journal_id` in clear. A profile with its own master and boost (§6.3) has no container type in ADR-0015 yet |
| 0006 | Accepted (implemented) | Superseded: it describes the v2 log (`~/.passweird/passweird.log`, `storage.py`), retired with the v2 engine (§1, Names) | ADR-0009's header already lists "the log format of ADR-0006" among what it supersedes, though ADR-0006 still reads Accepted |
| 0004 | Accepted | Superseded: it describes v2's `info`, fields joined by `:`, which no code uses once the v2 engine is retired; its rule lives on in ADR-0009 §2, where every field is length-prefixed | ADR-0009's header already lists "the `info` layout of ADR-0004" among what it supersedes |
| 0005 | Proposed | Superseded: it plans batch processing over the seven v2 export formats of `storage.py`; passnoid-mgr exports KDBX only | – |
| 0007 | Proposed | Superseded: it verifies passwords against the v2 log (`--audit`, `storage.find_in_log`) | ADR-0009's header already lists "the proposal in ADR-0007" among what it supersedes |
| 0008 | Proposed | Superseded: it ports the v2 functions of `crypto.py` to Kotlin; the port is ADR-0011's, over the v3 core, and ADR-0010 and ADR-0011 had already narrowed it | – |
| 0001, 0002 | Accepted | Unchanged: their v2 labels and `--rsa` go, but the decision holds in v3, whose `tls-rsa-p` and `tls-rsa-q` primes are assembled and sampled the same way (`derive_prime_from_candidates`, `rsa_key_from_primes`) | – |
| 0003 | Accepted, risk accepted | Unchanged, still in force: a published public key remains an offline oracle (§3, rule 5), and a new generation replaces every published key (§2.2). ADR-0009 already superseded its acceptance of the fast hash | – |

**Header lines added on acceptance**, each the only edit to its ADR, with a link to this one:

- **ADR-0004:** "Superseded by ADR-0014 (v2 engine retired): it describes v2's `info`, fields
  joined by `:`; ADR-0009 §2 length-prefixes every field."
- **ADR-0005:** "Superseded by ADR-0014 (v2 engine retired): it plans batch processing over the
  v2 export formats of `storage.py`; passnoid-mgr exports KDBX only."
- **ADR-0006:** "Superseded by ADR-0014 (v2 engine retired)."
- **ADR-0007:** "Superseded by ADR-0014 (v2 engine retired): it verifies passwords against the
  v2 log (`--audit`, `storage.find_in_log`)."
- **ADR-0008:** "Superseded by ADR-0014 (v2 engine retired): it ports the v2 functions to
  Kotlin; the port is ADR-0011's, over the v3 core."
- **ADR-0009:** "Amended by ADR-0014: an optional `ctx` per container (its §2.1); a
  generation is a new boost, with an optional choice among 8 (its §2.2); the rules of the knife
  (its §3); the journal, the recovery sheet and `config` belong to passnoid-mgr; the v2
  migration (§11) is withdrawn; local paths renamed to Passnoid. The protocol constants do not
  change."
- **ADR-0010:** "Amended by ADR-0014: an interface of passnoid-mgr; §6.1 step 2 has no re-roll
  button (one boost drawn, or 8 candidates shown at once for 5 words or more); paths renamed to
  Passnoid."
- **ADR-0011:** "Amended by ADR-0014: A1 is passnoid's one-screen application, without TOTP,
  with an optional `ctx` and derivation under the previous boost; remembering the user id is
  optional; A2 and A3 belong to passnoid-mgr; the module is `passnoid-core`, and the
  application id is to be defined before the first publication."
- **ADR-0013:** "Amended by ADR-0014: profiles belong to passnoid-mgr; at most one keyfile per
  derivation, and a container's stored key replaces the profile's; paths and `PASSWEIRD_PROFILE`
  renamed to Passnoid, without migration; `--migrate-v2` and `--v2-show` withdrawn."

### 5. Where this ADR overrides ADR-0009

ADR-0009 is accepted and its text is not revised: on acceptance it gets the header line of §4,
and nothing else. Where the two disagree, this ADR wins; the table says where. Line numbers are
those of revision 6.

| ADR-0009 | Lines | What this ADR says instead, or adds |
|---|---|---|
| Header | 3–9 | The one line added on acceptance (§4) |
| §1, table | 49–58 | A new input: `ctx` · secret, memorised · typed: the boost rule, then UTF-8; 1…65535 bytes after it. The defaults that change a password are fixed in the specification: counter 1, length 18, classes 15 |
| §1, boost | 60–61 | "drawn once by `--gen-boost`": once per generation |
| §1, `--gen-boost` | 101–106 | The choice among 8 for 5 words or more, and its bound (§2.2). "A user may supply their own" stays; such a boost counts zero bits |
| §3 | 122–138 | After `PRK[kind]`, the block of §2.1. Lines 137–138, "Site outputs derive from the `PRK` of the factor the user selected": from `PRK_site`, that `PRK` or, with a `ctx`, the result of §2.1. A stored key isolating a container is the keyfile factor, not a `ctx`, and replaces the profile's keyfile: at most one per derivation |
| §4, table | 151–161 | A new purpose: `ctx-salt` · selected · no (empty, 0) · – · 32. Site purposes read `PRK_site`. `fingerprint` also over `PRK["keyfile"]` and over `PRK_site` (§2.1). `totp` and `pgp-*` reserved (§1) |
| §4 | 163–164 | "`counter` is the only rotation mechanism": per site; a new boost, a generation (§12, `--mass-rekey`), rotates every site at once. The generation label never enters a derivation (§2.3) |
| §6, "Where the oracle is" | 246–254 | The old recovery sheet after a leak of the root (§2.2) |
| §6–§7 | 192–350 | Unchanged; from now on part of passnoid-mgr's specification, recovery sheet included. `config`'s defaults (line 291) bind passnoid-mgr only. `~/.passweird/v3/` becomes `~/.passnoid/v3/` (§1, Names) |
| §8 | 352–364 | Unchanged, plus: a site derived with a keyfile is out of the knife's reach; the library keeps the factor |
| §10 | 423–462 | The chosen boost (§2.2) and the `ctx` table (§2.1) |
| §11 | 464–487 | Withdrawn: no migration from v2, and the v2 engine goes (§1, Names) |
| §12 | 489–516 | Split: `passnoid`, the knife's command line (derivation, passwords, SSH, TLS, `--gen-boost`; no journal, no `config`, no keyfile, no TOTP, no OpenPGP), and `passnoid-mgr` (the rest, as today, without `--pgp`, `--migrate-v2` and `--v2-show`; `--totp` waits for ADR-0015's question 9) |
| §13 | 518–634 | §13.1–§13.2 passnoid; §13.3–§13.9 passnoid-mgr |
| Test vectors | 636–651 | `ctx.json`; the existing files untouched |
| Consequences | 653–673 | The rules of the knife (§3); one Argon2id per container with a `ctx` |

## Test vectors, to be written

A new `tests/vectors/v3/ctx.json`, with the discipline of `derivation.json`:

- two full-cost cases, `ctx` stretched over a fixed `PRK_sel` (`S_ctx`, `X`, `C`, `PRK_site`),
  and the rest from a fixed `X`, so that a port pays 256 MiB twice and not once per case;
- every site purpose under `PRK_site`; a keyfile and a `ctx` together;
- the three fingerprints of §2.1: over `PRK["keyfile"]`, over `PRK_site` without a keyfile, and
  over `PRK_site` with one;
- the typed form of `ctx`, and the library's check, accept and reject, including one equal to
  the boost and one equal to the master after the same rule;
- as tests: with `ctx` absent, the new entry point reproduces every case of `derivation.json`;
  with `ctx` present, every site output changes and no local output does.

The vectors keep their place under `tests/vectors/v3/` and every label in them stays as it is
(§1, Names). The reserved purposes keep their current vectors in `derivation.json` (`totp`,
`pgp-ed25519`, `pgp-ctime`), and every implementation of the library passes them.

## Conflicts found

1. **§2.1 as first proposed against the rule of §2.2.** A plain Extract over a memorised `ctx`
   is a secret outside Argon2id. Resolved: `ctx` is always stretched, and a stored key is a
   keyfile.
2. **"Secrets only enter Argon2id" against ADR-0009 §3**, where the keyfile enters an Extract.
   Resolved by the exact wording of §2.2.
3. **The generation label inside `info` against ADR-0009 §4 and §7**: a second rotation
   mechanism, and counters that must restart against a counter that never decreases. Resolved:
   the label stays in the inventory.
4. **The choice among 8 against ADR-0010 §6.1 step 2**: an unlimited re-roll has no bound.
   Resolved: the button goes. ADR-0010's text stays; its header line says so (§4).
5. **The knife against ADR-0009 §7 and §8**: `config` defaults and the keyfile change passwords
   and are not in the head (facts 4 and 6). Resolved: the knife reads no `config` and takes no
   keyfile (§3, rules 1 and 2).
6. **ADR-0009 §12**, "when the journal has an entry for the site its values win", describes
   passnoid-mgr's command line; the knife has no journal.
7. **ADR-0011 §1 and §8** put the journal in the Kotlin core; the knife does not use it.
8. **ADR-0010 to ADR-0013 against ADR-0015**, listed in §4: ADR-0015's to settle.
9. **`docs/adr/README.md` against ADR-0009's history**: an accepted ADR "is not edited", yet
   ADR-0009 was revised in place after acceptance (revisions 5 and 6). Resolved: this ADR stands
   alone; the accepted ADRs it amends or supersedes only get a header line, and the README, on
   acceptance, records an amendment or supersession line as the only edit allowed.

## Consequences

- No password, key or vector of v3 changes. New outputs exist only when a `ctx` is given, plus
  the keyfile fingerprint, which is display only.
- The knife becomes a small thing to review and to port: canonical forms, Argon2id, HKDF,
  sampling, fingerprint, and the SSH and TLS key material; the library adds the reserved
  purposes, which are expansions with vectors. ADR-0011's A0 shrinks with it.
- Today's `passweird` command becomes `passnoid-mgr`. The knife, `passnoid`, is today's
  `--no-journal`, with the specification's defaults instead of `config`'s, and without the
  keyfile, TOTP and OpenPGP.
- `--pgp` disappears from both commands, and `--totp` has no front end until ADR-0015's
  question 9 is settled.
- The renamed tools start with no state; today's journal and local files are discarded, and
  nothing reads `~/.passweird` any more.
- A `ctx` costs one Argon2id per container and session; passnoid-mgr opens containers one at a
  time, not all at once. On the phone, deriving under the previous boost with a `ctx` costs two
  more: about 3.7 s in all on the target phone, accepted.
- A change of generation, which migrates every artefact (§2.2), becomes passnoid-mgr's main job
  (ADR-0015, rotation mode); the knife only derives both sides while it lasts.
- The old recovery sheet after a leak, and rotating the DEK, become requirements of
  passnoid-mgr.
- A container isolated by a stored key, and every profile with a keyfile, can only be reached
  through passnoid-mgr. Losing passnoid-mgr's state loses them; losing it never loses what the
  knife reaches.

## Alternatives rejected

1. **`ctx` through a plain HKDF-Extract**, as first proposed: right for a stored key, not for a
   memorised secret (the table of §2.1). A stored key takes the keyfile path instead.
2. **`ctx` inside the main Argon2id**, `P = LP(master) ‖ LP(boost) ‖ LP(ctx)`: the same cost per
   container and stronger against a `K0` read from memory, but passnoid-mgr would need master
   and boost again to open each container, instead of the root it already holds.
3. **`ctx` as a third factor kind** beside `none` and `keyfile` in `F`: there is one factor at a
   time, so a keyfile and a `ctx` could not compose, and `F` does not stretch.
4. **A `kind` byte letting a stored key skip the stretch of `ctx`**: a second path through the
   same construction, for what the keyfile already does.
5. **The generation label inside `info`** (§2.3). The construction that would have left v3
   intact was a suffix on the site purposes, `info = … || LP(extra) || LP(label)`, present only
   with a non-empty label.
6. **A secret step inside the derivation** (§2.4).
7. **One package with internal layers**: the import rule could be tested inside it, but
   releases, reviews and the Kotlin port would still follow the larger whole.
8. **A compatibility layer for the old name** (a `passweird` alias or import path), or a
   migration of today's local state to the new paths: none.
9. **Combining a container's stored key with the profile's keyfile**: a second factor in the
   same derivation would need a new construction; the container's key replaces the profile's.

## Decisions of the author (2026-12-24)

**First round**: the answers to the eleven questions of 2026-11-26, and to one conflict found
while reading. Where the second round changed an answer, the row says so.

| # | Question | Decision | Where |
|---|---|---|---|
| 1 | The journal | Entirely in passnoid-mgr, with the recovery sheet (the DEK); the core keeps no state | §1 |
| 2 | The generation label | In the inventory only, never in `info` | §2.3 |
| 3 | The one-screen Android application | Yes, with the optional `ctx` and the derivation under the previous boost, typed and never stored. Without TOTP (R5) | §3 |
| 4 | `ctx` | Always through its own Argon2id, one path. A stored key is not a `ctx`: it uses the keyfile input, already an Extract | §2.1, §2.2 |
| 5 | Keyfile in the knife | No; the library takes it. A profile or container with a keyfile is out of the knife's reach, documented | §1, §3 |
| 6 | Remembering the user id | Allowed, as an option; typing it must always work | §1, §3 |
| 7 | The choice among 8 | From 5 words up, all 8 shown at once. ADR-0010's re-roll button goes; its text is not edited, only a header line (R6) | §2.2, §4 |
| 8 | How this lands in ADR-0009 | ADR-0014 stands alone; ADR-0009 gets one line, "Amended by ADR-0014", on acceptance | Header, §4, §5 |
| 9 | `--pgp` | Leaves the knife; passnoid-mgr does not take it either (R8) | §1, §3, §5 |
| 10 | Names | The project becomes Passnoid: `passnoid` (package and command) for the core, `passnoid-mgr` for the manager. No compatibility layer. The protocol constants (`ALG`, `PW3S`, `PW3R`, `PW3F`, `PW3J`) do not change. Renaming the code is a separate task | Preamble, §1 |
| 11 | Fingerprints | One for each input that changes the root (keyfile or `ctx`), always over the root as combined so far, never over the input alone | §2.1 |
| 12 | `config` defaults (conflict 5) | Fixed in the specification; the knife reads no `config`, exceptions are typed; custom defaults are passnoid-mgr's | §3, §5 |

**Second round**: the decisions on the four questions the first round raised, and on the
conflicts reported with them.

| # | Subject | Decision | Where |
|---|---|---|---|
| R1 | The old name | Everything that is not a protocol constant is renamed: directories, environment variable, KDBX group and fields, OpenPGP User ID, Kotlin module. No migration: no generated password is in use and today's journal is disposable. The v2 migration goes too. The Android application id is to be defined before the first publication, because it depends on a registered domain | §1, Names |
| R2 | Factors | At most one keyfile per derivation. A container's stored key enters as the keyfile and replaces the profile's. A keyfile and a `ctx` still compose, in the order of §2.1, with vectors of their own | §2.1, §5 |
| R3 | §2.1 | Approved: `ctx` always stretched, its salt derived from the root, including the cost of four Argon2id runs with a `ctx` and the previous boost | §2.1, §3 |
| R4 | ADR-0015 | Its change (a stored key enters as a keyfile, not as a `ctx`) waits for the acceptance of this ADR | – |
| R5 | ADR-0011 | Gets a header line on acceptance. Remembering the user id becomes optional, and phase A1 holds without TOTP | §3, §4 |
| R6 | Accepted ADRs | No text is edited, not even ADR-0010 §6.1's button: this replaces answer 7 on that point. Only the header line, saying what changed; on acceptance the README records it as the only edit allowed | Header, §4 |
| R7 | `journal-recovery` | Registered in the core: confirmed | §1, rule 3 |
| R8 | OpenPGP and TOTP | Both leave the knife, CLI and Android. The `pgp-*` and `totp` purposes stay reserved in the library, with the current vectors. passnoid-mgr does not take OpenPGP: a future question, because the key would change identity at every change of root. Whether passnoid-mgr stores TOTP seeds is ADR-0015's question 9, still open | §1, §3, §5 |

**Third round**: the decisions on the six points reported with the second.

| # | Subject | Decision | Where |
|---|---|---|---|
| T1 | Why OpenPGP and not SSH or TLS | OpenPGP is a long-lived, published identity that third parties trust, that needs revocation and that must keep opening old messages. SSH and TLS are credentials the owner replaces on their own servers, so they stay in the knife's CLI | §1, §2.2, §3 |
| T2 | The OpenPGP User ID | Renamed "should OpenPGP return" | §1, Names |
| T3 | ADR-0013 | Confirmed: it gets an amendment line | §4 |
| T4 | ADR-0006 | On acceptance its header gets "Superseded by ADR-0014 (v2 engine retired)". The README's rule allows only an amendment or a supersession line in the header | Header, §4 |
| T5 | Reserved purposes | Confirmed: every implementation of the library, the Kotlin one included, computes them and passes their vectors | §1 |
| T6 | ADR-0015 | Changed after this ADR is accepted (as R4) | – |

**On acceptance**: the adjustments the author asked for before the status changed, and the
ADRs retired with the v2 engine.

| # | Subject | Decision | Where |
|---|---|---|---|
| X1 | Strength of `ctx` | Recommended: 4 words or more, drawn by the program from the boost list. A made-up `ctx` is accepted, counts zero bits, and the tools say so | §2.1 |
| X2 | `ctx` equal to the master or the boost | The check is a library function, with vectors; the knife and passnoid-mgr must both call it | §2.1, test vectors |
| X3 | v2 tests and vectors | `tests/vectors/derivation-v1.json` and the tests that cover only v2 leave with the v2 engine; what `artifacts.py` uses from `crypto.py` stays, with its tests | §1 |
| X4 | Rounds | The header counts three rounds of decisions | Header |
| X5 | ADRs retired with v2 | ADR-0004, ADR-0005, ADR-0007 and ADR-0008 get a "Superseded by ADR-0014" line, each with its reason, as ADR-0006 does. ADR-0003 stays in force; ADR-0001 and ADR-0002 are unchanged | Header, §4 |

## Open questions

None of the questions raised on 2026-12-24 remains open. Left for later, outside this ADR:
OpenPGP (R8), TOTP in passnoid-mgr (ADR-0015, question 9), the Android application id (R1),
and the change to ADR-0015 (R4).
