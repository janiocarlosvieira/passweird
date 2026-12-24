# ADR-0014 — Separating passweird and mgr, and adjustments to the derivation

**Status:** Proposed
**Date:** 2026-11-26
**Builds on:** [ADR-0009](0009-v3-key-stretching-and-derivation.md), revision 6.
**Amends, when accepted:** ADR-0009 §1, §3, §4, §10, §12, its test-vector section and its
Consequences (§5 lists each place). No output of ADR-0009 changes and no existing vector moves.
**Touches:** ADR-0010 to ADR-0013, listed in §4 and not changed here.
**Followed by:** [ADR-0015](0015-mgr-initial-architecture.md), a draft that depends on this one.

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

**passweird** is the method and the knife: it derives passwords and keys, deterministically,
from what the user remembers. No network, no full interface, no knowledge of where files live,
no state. It delivers the reference library, the test vectors (the contract every
implementation follows, in Python and in Kotlin), a minimal CLI and a one-screen Android
application.

**mgr** (provisional name) is everything that keeps state: containers, the inventory and the
journal, synchronisation, full interfaces, the browser plugin and the store.

| Today | Goes to | Note |
|---|---|---|
| `v3/canon.py`, `v3/derive.py` | passweird | plus §2.1 |
| `v3/artifacts.py`, and the key-format builders it takes from `crypto.py` | passweird | `--pgp`: question 9 |
| `v3/wordlist.py`, `v3/data/` | passweird | boost drawing (§2.2) |
| The keyfile factor as derivation: `factor_tag`, `extract("keyfile")`, opening a `PW3F` blob | passweird | file handling and the pin go to mgr; whether the knife takes a keyfile is question 5 |
| `v3/journal.py`; `v3/keys.py` (access slot, recovery wrap); `v3/fileio.py` | mgr | question 1 |
| `v3/profiles.py`, `v3/kdbx.py`, `v3/migrate.py`, `v3/app.py`, `main.py`; the v2 engine (`storage.py`, the v2 half of `crypto.py`) | mgr | today's CLI behaviour, and its test suite, move with them |
| `tests/vectors/v3/canonical.json`, `derivation.json` | passweird | unchanged |
| `tests/vectors/v3/journal.json` | mgr | unchanged |
| `kotlin/passweird-core`, `kotlin/composeApp` | passweird | the one-screen app is ADR-0011's phase A1 |

Rules, each a test once implemented:

1. **mgr depends on passweird, never the reverse.** No passweird module imports mgr: an import
   check, like rule 1 of ADR-0010 §3.
2. **passweird takes values and returns values.** No user file, socket, environment variable or
   clock in the library (the bundled word list is package data). Its front ends may remember the
   user id, which is not secret (question 6), and nothing else.
3. **passweird owns the purposes.** Every purpose of ADR-0009 §4, and every construction that
   reads `K0` or a `PRK`, is specified in passweird with vectors, including those only mgr uses
   (`journal-recovery`, `keyfile-wrap`). mgr never builds an `info`, never keys an HMAC with a
   `PRK` and never invents a purpose: it asks passweird for the output of a registered one.
4. **The vectors are the contract.** passweird's bind every implementation of the knife; mgr has
   its own, starting with `journal.json`.

One repository holding two packages is enough. Names and commands are question 10.

### 2. Changes to the derivation, before v3 is frozen

**The rule.** With the new inputs absent, every output is identical to v3 as it is.
`canonical.json`, `derivation.json` and `journal.json` stay byte for byte as they are, which
`generate_vectors_v3.py --check` shows; each new case gets vectors of its own, in new files. A
test runs every case of `derivation.json` through the new entry points with the new inputs
absent.

#### 2.1 Optional context per container (`ctx`)

Absent, nothing changes. Present, the root goes through one more HKDF-Extract salted by `ctx`,
and every site expansion starts from the result:

```
PRK_sel   = PRK[kind] of §3                              # the root site outputs use today
ctx       = bytes, 1 … 65535, opaque to the core         # absent: PRK_site = PRK_sel, nothing below runs

S_ctx     = OKM(PRK_sel, "ctx-salt", 32)                 # new purpose; site and login empty, counter 0
X         = Argon2id(password=LP(ctx), salt=S_ctx, t=3, m=262144 KiB, p=4,
                     taglen=64, version=0x13, secret=∅, ad=∅)
C         = SHA-512( LP(ALG) || LP("ctx") || LP(X) )
PRK_site  = HMAC-SHA512(key=C, message=PRK_sel)          # HKDF-Extract(salt=C, IKM=PRK_sel)
```

- **What moves.** Every site purpose (`password`, `totp`, `ssh-*`, `tls-*`, `pgp-*`) reads
  `PRK_site`. The local purposes (`fingerprint`, `journal-recovery`, `keyfile-wrap`) keep
  reading `PRK["none"]`, so the fingerprint, the recovery sheet and the keyfile wrap do not
  depend on `ctx`.
- **Order.** The factor first, then `ctx`: a keyfile and a `ctx` compose.
- **The core sees bytes.** Whether a container's `ctx` is a secret its owner memorises or a key
  mgr keeps is mgr's decision (ADR-0015). A container whose `ctx` is not memorised is out of the
  knife's reach, by construction, and the documentation says so.
- **Typed form.** A memorised `ctx` meets the same phone keyboards as the boost, so passweird
  specifies its text form, with vectors: the boost rule of §1, then UTF-8. mgr uses it for any
  container the knife must reach. The knife asks for `ctx` hidden, never from `argv`, and
  refuses one that, in this form, equals the boost or the master put through the same rule, as
  `--init` refuses such an access password.
- **A typo in `ctx` would be silent.** With `ctx` present the knife also shows a *container
  fingerprint*: the rendering of §13.2 over `OKM(PRK_site, "fingerprint", 3)`. Shown and stored
  nowhere, like the first one.

**Why `ctx` is stretched.** The discussion of 2026-11-26 proposed a plain HKDF-Extract with
`ctx` as the salt. For a `ctx` that is a stored random key, that is enough; it is how the
keyfile works. For a memorised `ctx` it is not. Whoever holds the root and one output of the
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
nothing is shared between users. A `ctx` that is a 32-byte key pays the same cost for nothing;
a `kind` byte that lets keys skip the stretch is possible, at the price of a second path
(question 4).

#### 2.2 A generation is a boost

- **No new field.** A generation is a `(master, boost)` pair. After a leak of the root, the
  next generation is a newly drawn boost; the master may stay. If the master leaked with the
  boost (typed where keys were logged), the new generation rests on the new boost alone, which
  is ADR-0009 §10's floor: 64.6 bits, 880 000 years with 10 000 GPUs. Changing the master as
  well is advised in that case.
- **Where secrets go, stated exactly** (fact 3). Memorised secrets (master, boost, access
  password, a memorised `ctx`) enter Argon2id only. Random keys (keyfile, DEK, a `ctx` that is a
  key) may enter an HKDF-Extract. Nothing secret enters an `info`. Today's code complies: the
  `info` of §4 carries `ALG`, the purpose, site, login, counter and `extra` (length, classes and
  template; RSA size and candidate; `journal_id`), none of them secret; the stream key's `info`
  is a label and the device id.
- **Drawing the boost.** By the program, from the OS CSPRNG, as today: 5 words, 64.6 bits.
  **Option:** show 8 candidates and let the user pick one. However the user picks, no boost then
  has a probability above 8 × 2⁻ᴴ, so the min-entropy stays at or above H − 3 bits:

  | Boost | Drawn | Chosen from 8 | 10 000 GPUs, drawn | 10 000 GPUs, chosen |
  |---|---|---|---|---|
  | 4 words | 51.7 | 48.7 | 117 years | 15 years |
  | **5 words** | **64.6** | **61.6** | 880 000 years | 110 000 years |
  | 6 words | 77.5 | 74.5 | 6.8×10⁹ years | 8.5×10⁸ years |

  The bound covers one set of 8. Every candidate seen counts: drawing again, or running
  `--gen-boost` until a boost looks nice, costs log₂ of the number of candidates seen. The tool
  cannot stop that, and says so beside the count. Proposal: the choice is offered from 5 words
  up (question 7).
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
  the DEK, which ADR-0009 left out of v3.0 and which goes to mgr with the journal (ADR-0015,
  rotation mode). `ctx` does not touch the sheet (§2.1).
- **What else a generation changes.** Everything derived from the root: TOTP secrets, to enrol
  again at every site; SSH keys, in every `authorized_keys`; TLS certificates and OpenPGP keys,
  to publish again and, for OpenPGP, to revoke. A generation migrates every artefact, not only
  the passwords.

#### 2.3 The generation label (a date)

- **Always: metadata in the inventory.** mgr records, per site, the generation its current
  password belongs to. A label, never a fingerprint: a stored fingerprint is 24 bits of
  verifier (ADR-0010 §5). This keeps apart what v2's `-T` conflated (ADR-0009, Context item 3):
  the boost is the secret, the label is the version, and neither stands in for the other.
- **Optionally inside `info`**, for routine changes without a new boost. **Recommendation:
  no.**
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

  If the author wants it anyway, the construction that leaves v3 intact is a suffix on the site
  purposes only, `info = … || LP(extra) || LP(label)`, present only when `label` is not empty
  (an empty label is no label). It cannot collide with a v3 `info`: the six fields of a v3
  `info` delimit themselves, so a v3 `info` ends right after `LP(extra)` and a labelled one does
  not. Local purposes do not take it, so a new label needs no new recovery sheet. The
  documentation then says plainly that a label does not protect against a leaked root.

#### 2.4 Discarded: a secret step inside the derivation

A secret process or transformation adds no entropy anyone can measure, cannot be changed in a
rotation without changing every password, and adds a way to get every password wrong. Whoever
wants one applies it outside, when composing the master password.

### 3. Rules of the knife

They bind passweird's front ends, the minimal CLI and the one-screen application.

1. **It reaches only what is in the head**: master, boost, user id and, if there is one, a
   memorised `ctx`. Site and login are typed.
2. **Whatever changes a password is in the head or fixed in the specification.** Counter and
   policy take the v3 defaults (counter 1, length 18, classes 15) unless the user types an
   exception. No journal, no `config` default (fact 6), no external table: neither Apple's
   password rules nor the Public Suffix List (§1). mgr may read such a table to *suggest* a
   policy, which it then records as an exception; the derivation never reads one.
3. **While migrating to a new generation, the new one first, then the old.** Without state the
   knife cannot know which generation a site is on: it derives with the boost typed and, on
   request, derives the same site under a second boost. The fingerprint tells the generations
   apart. The user remembers both boosts until the migration is finished, which mgr's inventory
   tells.
4. **Intended use: the user's own device, even freshly installed.** Typing master and boost on a
   device someone else controls exposes the root, and the remedy is a new generation (§2.2). It
   is the reason ADR-0012 (open question 5) gives against a portable build.
5. **Threat model.** Of Arcieri's four flaws, varied policies, revocation and existing secrets
   are mgr's. The fourth, an exposed master exposing everything, is the knife's accepted risk,
   reduced by the change of generation and by the boost as a floor. Two consequences, plainly:
   a TOTP secret derived by passweird is no second factor against a leaked root, which derives
   it too; and every published public key remains an offline oracle (ADR-0003).
6. **Entropy budget: about 65 bits drawn in the boost** (61.6 with the choice among 8). Words
   the user chooses are a bonus and stay out of the budget.

### 4. Impact on the existing ADRs (listed, not changed)

| ADR | State | What changes | Conflicts |
|---|---|---|---|
| 0009 | Accepted, rev 6 | Splits by section (§5): §1–§5, §8–§10 and §13.1–§13.2 describe passweird; §6–§7, §11 and §13.3–§13.9 describe mgr; §12 splits between the two command lines | §4, "counter is the only rotation mechanism", only if §2.3 goes into `info`. §6, "nothing on disk can derive a password", stays true of passweird; ADR-0015 drops it for mgr |
| 0010 | Accepted; G0 not implemented (no `service.py`) | An interface of mgr | With ADR-0015: the plugin against the non-goal "no browser extension and no autofill"; the remote store against "no daemon, no network listener, no cloud"; stored passwords and the stored old root against "no storage of generated passwords, of `PRK`"; native messaging, which needs a running process, against "tray icon: none" and the 2-minute derivation timeout. With §2.2: the unbounded re-roll of §6.1 step 2 |
| 0011 | Accepted; A0 not started | A0 (Kotlin core) and A1 (stateless derivation) become passweird's one-screen app; A2 and A3 (registry on the phone) become mgr's | §1 and §8 put journal parsing, the merge and `journal.json` in `passweird-core`, which the knife does not need. §5, "nothing that derives is stored", against ADR-0015's stored old root, for mgr's phone side |
| 0012 | Proposed | An interface of mgr | The non-goals "no credential under DPAPI" and "no browser extension, no background service", against ADR-0015 |
| 0013 | Accepted; P1 implemented on `v3` | Superseded by mgr's container ADR; `profiles.py`, the keyfile pin and `--list-profiles` become mgr code | With ADR-0015's deniable slots: `--list-profiles` (the interface must never list containers) and §6.1, which reads the `journal_id` in clear. A profile with its own master and boost (§6.3) has no container type in ADR-0015 yet |
| 0003 | Accepted, risk accepted | Unchanged; a new generation replaces every published key (§2.2) | – |
| 0008 | Proposed | Already narrowed by ADR-0011 | – |

### 5. Where each change goes in ADR-0009

ADR-0009 is accepted, so this section proposes and changes nothing; how the changes land is
question 8. Line numbers are those of revision 6.

| ADR-0009 | Lines | Proposed change |
|---|---|---|
| Header | 3–9 | "Amended by ADR-0014" |
| §1, table | 49–58 | New row: `ctx` · secret when memorised · bytes, 1…65535; typed: the boost rule, then UTF-8. The defaults written out: counter 1, length 18, classes 15 |
| §1, boost | 60–61 | "drawn once by `--gen-boost`" becomes "drawn once per generation by `--gen-boost`" |
| §1, `--gen-boost` | 101–106 | The choice among 8 and its bound (§2.2). "A user may supply their own" stays, with "and it counts zero bits" |
| §3 | 122–138 | After `PRK[kind]`, the block of §2.1. Lines 137–138, "Site outputs derive from the `PRK` of the factor the user selected", become "… from `PRK_site`: that `PRK` or, with a `ctx`, the result of §2.1" |
| §4, table | 151–161 | New row: `ctx-salt` · selected · no (empty, 0) · – · 32. Site purposes read `PRK_site`. `fingerprint` also over `PRK_site`, as the container fingerprint |
| §4 | 163–164 | "`counter` is the only rotation mechanism" becomes "Per site, `counter` is the only rotation mechanism; a new boost, a generation (§12, `--mass-rekey`), rotates every site at once" |
| §6, "Where the oracle is" | 246–254 | The old recovery sheet after a leak of the root (§2.2) |
| §6–§7 | 192–350 | Unchanged; from now on part of mgr's specification |
| §8 | 352–364 | Unchanged, plus: a site derived with a keyfile is out of the knife's reach |
| §10 | 423–462 | The chosen boost (§2.2) and the `ctx` table (§2.1) |
| §12 | 489–516 | Split: the knife's command line (derivation, artefacts, `--gen-boost`; no journal, no `config`) and mgr's (all the rest, as today) |
| §13 | 518–634 | §13.1–§13.2 passweird; §13.3–§13.9 mgr |
| Test vectors | 636–651 | `ctx.json`, and `label.json` if §2.3 goes into `info`; the existing files untouched |
| Consequences | 653–673 | The rules of the knife (§3); one Argon2id per container with a memorised `ctx` |
| Open questions | 675–687 | A "revision 7" line |

## Test vectors, once accepted

A new `tests/vectors/v3/ctx.json`, with the discipline of `derivation.json`:

- two full-cost cases, `ctx` stretched over a fixed `PRK_sel` (`S_ctx`, `X`, `C`, `PRK_site`),
  and the rest from a fixed `X`, so that a port pays 256 MiB twice and not once per case;
- every site purpose under `PRK_site`; a keyfile and a `ctx` together; the container
  fingerprint;
- the typed form of `ctx`, accept and reject, including one equal to the boost;
- as tests: with `ctx` absent, the new entry point reproduces every case of `derivation.json`;
  with `ctx` present, every site output changes and no local output does.

If §2.3 goes into `info`: `label.json`, with the `info` bytes of every site purpose, with and
without a label.

## Conflicts found

1. **§2.1 as first proposed against the rule of §2.2.** A plain Extract over a memorised `ctx`
   is a secret outside Argon2id. Resolved by stretching `ctx` (question 4).
2. **"Secrets only enter Argon2id" against ADR-0009 §3**, where the keyfile enters an Extract.
   Resolved by the exact wording of §2.2.
3. **§2.3 inside `info` against ADR-0009 §4 and §7**: a second rotation mechanism, and counters
   that must restart against a counter that never decreases. Avoided by the recommendation.
4. **The choice among 8 against ADR-0010 §6.1 step 2**: an unlimited re-roll has no bound. It
   must be capped or counted.
5. **The knife against ADR-0009 §7 and §8**: `config` defaults and the keyfile change passwords
   and are not in the head (facts 4 and 6).
6. **ADR-0009 §12**, "when the journal has an entry for the site its values win", describes
   mgr's command line; the knife has no journal.
7. **ADR-0011 §1 and §8** put the journal in the Kotlin core; the knife does not use it.
8. **ADR-0010 to ADR-0013 against ADR-0015**, listed in §4: ADR-0015's to settle.
9. **`docs/adr/README.md` against ADR-0009's history**: an accepted ADR "is not edited", yet
   ADR-0009 was revised in place after acceptance (revisions 5 and 6). Question 8.

## Consequences

- No password, key or vector of v3 changes. New outputs exist only when a `ctx`, or a label if
  chosen, is given.
- The knife becomes a small thing to review and to port: canonical forms, Argon2id, HKDF,
  sampling, fingerprint, TOTP and key material. ADR-0011's A0 shrinks with it.
- Today's `passweird` command is mostly mgr. The knife's derivation is today's `--no-journal`,
  with the specification's defaults instead of `config`'s.
- A memorised `ctx` costs one Argon2id per container and session; mgr opens containers one at
  a time, not all at once.
- A change of generation, which migrates every artefact (§2.2), becomes mgr's main job
  (ADR-0015, rotation mode); the knife only derives both sides while it lasts.
- The old recovery sheet after a leak, and rotating the DEK, become requirements of mgr.

## Alternatives rejected

1. **`ctx` through a plain HKDF-Extract**, as first proposed: right for a stored key, not for a
   memorised secret (the table of §2.1).
2. **`ctx` inside the main Argon2id**, `P = LP(master) ‖ LP(boost) ‖ LP(ctx)`: the same cost per
   container and stronger against a `K0` read from memory, but mgr would need master and boost
   again to open each container, instead of the root it already holds.
3. **`ctx` as a third factor kind** beside `none` and `keyfile` in `F`: there is one factor at a
   time, so a keyfile and a `ctx` could not compose, and `F` does not stretch.
4. **The generation label inside `info`** (§2.3).
5. **A secret step inside the derivation** (§2.4).
6. **One package with internal layers**: the import rule could be tested inside it, but
   releases, reviews and the Kotlin port would still follow the larger whole.

## Open questions

From the discussion of 2026-11-26:

1. **The journal: a passweird library with replaceable storage, or entirely in mgr?** ADR-0009
   ties it to files (fact 5), and its headers in clear cannot survive ADR-0015's deniable
   slots; the record schema, its canonical JSON and the merge are pure and would move without
   change. **Proposal: entirely in mgr**, `journal.json` unchanged; passweird keeps the purposes
   the journal uses (`journal-recovery`, `keyfile-wrap`) in its table.
2. **The generation label: inside `info`, or only in the inventory?** Proposal: only in the
   inventory (§2.3).
3. **The one-screen Android application for the knife.** It is ADR-0011's A1 as written
   (derivation, unlock sheet, fingerprint, copy and reveal, TOTP), plus the optional `ctx` and
   the second boost of §3 rule 3. Confirm.

Found while reading:

4. **`ctx` stretched, as proposed, or a plain Extract, as first written?** If stretched, one
   path for every `ctx`, or a `kind` byte that lets stored keys skip it?
5. **Does the knife take a keyfile?** Rule 1 says no, unless the device carries the file. The
   factor stays in the specification and in the vectors either way.
6. **May the knife's front ends remember the user id?** ADR-0011 A1 does; it is not secret, and
   the fingerprint catches a wrong one.
7. **The choice among 8**: from 5 words up only? And ADR-0010's re-roll button: removed, or
   counted?
8. **How this lands in ADR-0009**: a revision 7 in place, as revisions 5 and 6 were, or
   ADR-0014 standing alone, with one header line in ADR-0009 pointing to it.
9. **`--pgp` in the knife**: keep it with `gpg` and its temporary home, write the armor without
   `gpg` (Android needs that anyway), or leave OpenPGP to mgr.
10. **Names and commands**: the two packages' names, and which command keeps what `passweird`
    does today.
11. **The container fingerprint**: also for a keyfile without `ctx`? It would catch the
    forgotten keyfile that ADR-0013 §9 pins against.
