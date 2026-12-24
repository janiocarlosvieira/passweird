# ADR-0015 — Initial architecture of mgr

**Status:** Proposed (draft: proposals from the discussion of 2026-11-26, nothing decided)
**Date:** 2026-11-26
**Depends on:** [ADR-0014](0014-passweird-mgr-split-and-derivation-adjustments.md), to be
accepted first.
**Would supersede:** [ADR-0013](0013-profiles.md), through the containers of §1 to §4.
**Would turn into interfaces of mgr:** [ADR-0010](0010-linux-desktop-application.md), phases
A2–A3 of [ADR-0011](0011-android-application-for-v3.md), and
[ADR-0012](0012-windows-application.md).

This draft writes the proposals down so that they can be examined. Each one is given as
proposed, then what the reading adds, what is still open, and which accepted text it
contradicts. It authorises no code.

## Context

ADR-0014 gives mgr everything that keeps state, and with it the first three of Arcieri's flaws:
varied password policies, revocation, secrets that already exist. What mgr inherits was not
built for what is proposed here:

- the journal's files announce themselves: magic bytes, `journal_id`, `device_id`, number and
  size of records (ADR-0009 §6–§7);
- ADR-0013 lists profiles without asking for any secret (`--list-profiles`) and finds two
  profiles on one journal through the `journal_id` in clear;
- replication assumes one folder under Syncthing, each device writing a stream of its own;
- ADR-0009 §6 promises that nothing on disk can derive a password, and ADR-0010 to ADR-0012
  that no derivation material is kept. A container of stored passwords, and an old root kept
  during a migration, break both on purpose. That is the largest change in this draft, and it is
  mgr's alone: passweird keeps the promise (ADR-0014 §1).

## Proposals

### 1. Deniable containers

**Proposed.** N slots of fixed size (for example 256 × 100 KB, 25.6 MB in all), each
indistinguishable from random data. No metadata in clear, and the interface never lists the
containers. Everything about a container (type, name, keyslots, entries) is inside it.

**From the reading.**

- A container is found by trying its key on every slot: 256 attempts over 25.6 MB take
  milliseconds. AES-GCM, used everywhere in ADR-0009, does not commit to its key, and under
  trial decryption a crafted slot can open under several keys (partitioning oracles: Len,
  Grubbs and Ristenpart, 2021). The slot encryption must commit to its key.
- A fixed size forces compaction. With records padded to 256 bytes (ADR-0009 §13.5) plus
  framing, 100 KB holds a few hundred records, history included. ADR-0009 §7 left compaction
  out of v3.0; here it cannot be left out.
- An unused slot is fresh random bytes at every publication (§5), never a fixed filler.

**Open.** Number and size of the slots; the AEAD; what a full container does.

**Contradicts.** ADR-0013 §5 (`--list-profiles`) and §6.1 (the `journal_id` in clear);
ADR-0010 §6.6 (a panel listing each device's stream); the clear headers of ADR-0009 §6–§7.

### 2. Types of container

**Proposed.** Three, the type recorded inside each container:

- **stored**: random passwords kept as such, never derived from the root. It is "the thief's
  container", and the place for secrets that already exist;
- **derived** from the root: the inventory only (site, login, counter, policy, generation,
  notes); the passwords come from passweird;
- **isolated**: derived from the root and a `ctx` (ADR-0014 §2.1).

**From the reading.**

- For a derived container the container's key protects metadata; for a stored one it protects
  the passwords themselves. The same keyslots (§3) guard very different values.
- An isolated container with a memorised `ctx` is within the knife's reach; with a `ctx` mgr
  keeps (its K2, say) it is not (ADR-0014 §3, rule 1).
- A profile with its own master and boost (ADR-0013 §6.3) is none of the three: it is a second
  root. Either mgr holds several roots, or that kind of separation becomes an isolated
  container with a memorised, stretched `ctx`.

**Open.** Whether the thief's container is a decoy to hand over under duress or after a theft, a
store for existing secrets, or both; how plausible it is to someone who knows that mgr has other
types (§8).

**Contradicts.** ADR-0009 §6 ("nothing on disk can derive a password") and ADR-0010's non-goal
"no storage of generated passwords", for the stored type.

### 3. K2 per container, with keyslots

**Proposed.** Each container has its own key, K2, reachable through keyslots: a remote store
(OPAQUE or Juicebox, with an attempt limit and revocation), a YubiKey, and a paper recovery.
The store is never the only way to K2.

**From the reading.**

- This is ADR-0009's access slot, generalised: one key, several wraps. It inherits its limit:
  wrapping K2 again does not revoke a copy taken before (ADR-0009, Consequences); only a new K2
  does.
- OPAQUE is an augmented PAKE: the server never sees the PIN, but whoever steals the server's
  record can run an offline dictionary attack against it, and the attempt limit is the server's
  policy. Juicebox spreads the secret over several realms, each limiting guesses, some of them
  in hardware. A short PIN is as strong as those limits.
- A YubiKey keyslot uses what ADR-0009 §8 removed as a derivation factor (hmac-secret, which
  cannot be copied to a second key). As one keyslot among several, that objection does not
  apply.
- The paper slot is K2 in Base32 and QR, like the recovery text (ADR-0009 §13.9).
- Keyslots live in the slot space too; there is no table of them in clear.

**Open.** Who holds the account at the store; what "revocation" revokes (the store's copy, not
what a device already holds in memory); how the YubiKey slot finds its container; which parts of
mgr may use the network at all.

**Contradicts.** ADR-0010, "no daemon, no network listener, no cloud"; ADR-0012's non-goal on
stored credentials. The knife keeps ADR-0011 §5's missing `INTERNET` permission; mgr's phone
side would not.

### 4. One set of slots per trust domain

**Proposed.** For example the work set, published by the work machine, and the personal set,
by the desktop at home. The phone receives only the personal one.

**From the reading.** It answers ADR-0013's need (a work registry that never leaves the work
machine) with sets instead of profiles. A set is the unit of replication and of publication:
each one has its own master session, public key and schedule (§5).

**Open.** Whether one device may hold two sets (the work desktop, both?); how a device knows
which sets it holds without a list in clear. Its local configuration names them, and that is
metadata on that device (§8).

**Contradicts.** ADR-0013, which it would supersede.

### 5. The master as a session

**Proposed.** Whoever unlocks the manifest container (the list of the real containers and their
keys) publishes the whole set re-randomised. Replicas never write slots: they send changes of
fixed size, encrypted to the set's public key. Publications happen at fixed times.

**From the reading.**

- A slot the master cannot open is, to it, empty, and gets re-randomised: its container is
  lost. Every container of the set must therefore be in the manifest, the thief's included, and
  the manifest is the one key never to hand over.
- It replaces ADR-0009 §7's "every device writes its own stream". The merge of §7 (heads, the
  counter maximum, conflicts) still serves: the master folds the changes it receives.
- Re-randomising everything at each publication is what keeps two snapshots from showing which
  slots are in use (§8). It also means the whole set changes every time: 25.6 MB per
  publication at the example size, about 600 MB a day for each receiving device with hourly
  publications, which matters on a phone.
- Fixed size and fixed times hide activity only if replicas send dummy changes when nothing
  changed.
- Encryption to a public key: HPKE (RFC 9180) over X25519, for example. A raw X25519 public key
  is not a uniform string; the encapsulated key in every change must be encoded to look random
  (Elligator 2), or the changes announce themselves.

**Open.** Two devices unlocking the manifest at once (a lease, or a rule for merging two
publications); where the changes wait; who publishes at the fixed time when no master is
running; where the replicas keep the set's public key.

**Contradicts.** ADR-0009 §7 (one writer per stream, no server, no locking); ADR-0010's "no
daemon": publishing at fixed times needs a process running at those times.

### 6. Rotation mode

**Proposed.** The inventory holds a state per site: pending, changed, confirmed. Priority: the
recovery e-mail, then accounts of high impact, then the rest. The change page comes from
`/.well-known/change-password` or, when the site lacks it, from Apple's
`change-password-URLs.json`. The plugin fills in the old and the new password. No automatic test
login. The old root stays stored, encrypted, until the migration ends.

**From the reading.**

- ADR-0010 §6.4 (preview, then record: "the journal must never run ahead of the site") is this,
  for one site. The states make it a campaign over every site, one generation at a time
  (ADR-0014 §2.2).
- Proposed meaning of the states: *pending*, not changed yet; *changed*, the user said the site
  took the new password; *confirmed*, the new password was used successfully afterwards.
- The recovery e-mail comes first because whoever holds it resets the rest.
- A generation moves more than passwords: TOTP secrets, SSH, TLS and OpenPGP keys (ADR-0014
  §2.2). The inventory lists them, with the same states.
- Both URL sources serve to navigate, never to derive (ADR-0014 §3, rule 2). Apple's file is
  bundled with a release or fetched: the network again.
- The old root is encrypted under the manifest's key and deleted once the last site is
  confirmed. Deleting does not erase a snapshot (§8; ADR-0009 §11 says the same of the v2
  files). After a leak, the inventory's own key must change as well, or the old recovery sheet
  keeps opening it (ADR-0014 §2.2).

**Open.** What "confirmed" requires; whether the knife's "new, then old" (ADR-0014 §3, rule 3)
ends when mgr says so; what happens to sites the knife derived and mgr never recorded.

**Contradicts.** ADR-0009 §6, ADR-0011 §5 and ADR-0012, which keep no derivation material at
rest, for the stored old root.

### 7. Browser plugin

**Proposed.** The keys stay in the desktop application, reached through native messaging. First
step: implement the KeePassXC-Browser protocol in the application. An extension of mgr's own
only to associate the browser's containers with mgr's. Filling only on an explicit action of the
user and, by default, only on the exact origin.

**From the reading.**

- KeePassXC-Browser talks to a native-messaging host registered as
  `org.keepassxc.keepassxc_browser` (`keepassxc-proxy`), which relays to the running KeePassXC;
  once keys are exchanged the messages are NaCl boxes, and the extension is paired by an
  "associate" request. Serving the extension means registering a host under that name, so mgr
  and KeePassXC cannot both serve it in one browser profile: a choice made at installation.
- The exact origin is a field the inventory lacks. ADR-0009 §1's site drops scheme and port on
  purpose (`https://example.com:8443` is `example.com`), for derivation; the origins a site may
  be filled on are kept beside it.
- Keys in the desktop application mean a process holding an unlocked container while the
  browser is in use, much longer than ADR-0010 §4's two minutes.

**Open.** How long a container stays open for the plugin; browser containers (Firefox) and
profiles (Chromium); filling on the phone (ADR-0011 excludes Autofill).

**Contradicts.** ADR-0010's non-goals (no browser extension, no autofill), its "tray icon:
none" and its §4 timeouts.

### 8. What deniability protects against

**Proposed.** Strong against one inspection (the thief), weak against whoever holds several
snapshots (backups, versioning). To be documented without promising more.

**From the reading**, what an observer still learns:

- that mgr is installed and a set exists: 25.6 MB of random data is a sign in itself.
  Deniability covers how many containers there are and which, not the use of mgr;
- from several snapshots, when publications happened and, wherever re-randomising failed, which
  slots are in use. Syncthing's own file versioning keeps such snapshots on every device
  (ADR-0009 already names it for `keys.pw3`);
- a device's local configuration (which sets it holds, §4);
- the thief's container is believable only to someone who does not know, or does not believe,
  that other types exist.

## Order of work, if accepted

Each step its own ADR, each usable alone:

1. ADR-0014's split, with no change of behaviour.
2. Rotation mode over today's journal (states, generation label, priorities): flaw 2, without
   containers.
3. The KeePassXC-Browser protocol, filling on the exact origin.
4. Containers and keyslots, paper and YubiKey only.
5. Deniable slots and the master session.
6. The remote store.

## Conflicts with accepted ADRs

| ADR | Text | Proposal here |
|---|---|---|
| 0009 §6 | "Nothing on disk can derive a password" | §2 (stored type), §6 (old root) |
| 0009 §6–§7 | Headers in clear; one writer per stream; no server | §1, §5 |
| 0010 | No browser extension, no autofill; no daemon, network or cloud; no stored passwords or `PRK`; no tray icon; two minutes of derivation | §3, §5, §6, §7 |
| 0011 §5 | Nothing that derives is stored | §6, for mgr's phone side |
| 0012 | No stored credential, no browser extension, no background service | §3, §7 |
| 0013 | Profiles listed without a secret; `journal_id` in clear; the profile as the unit of separation | §1, §4 (it would be superseded) |

## Open questions

1. The thief's container: a decoy, a store for existing secrets, or both (§2)?
2. Several roots, or isolated containers in their place (§2)?
3. Which parts of mgr use the network, and on which devices (§3, §6)?
4. Process model: native messaging and fixed-time publications need a running process (§5,
   §7). How long may a container stay unlocked?
5. Two masters at once (§5).
6. Size and number of slots, and compaction (§1).
7. The phone: a read-only receiver of the personal set, as ADR-0011 A2, or a replica that sends
   changes?
8. The journal's merge inside containers: depends on ADR-0014's question 1.
9. TOTP: derived (no second factor against a leaked root, ADR-0014 §3 rule 5), or stored in a
   container?
