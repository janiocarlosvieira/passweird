# ADR-0015 — Initial architecture of passnoid-mgr

**Status:** Proposed (draft: proposals from the discussion of 2026-11-26; only §9 is decided)
**Date:** 2026-11-26; revised 2026-12-24, after ADR-0014 was accepted
**Depends on:** [ADR-0014](0014-passweird-mgr-split-and-derivation-adjustments.md), accepted
2026-12-24.
**Would amend:** ADR-0014 §2.1, on when the `ctx` check runs (§9). On acceptance, ADR-0014 gets
the header line "Amended by ADR-0015", and nothing else.
**Would supersede:** [ADR-0013](0013-profiles.md), through the containers of §1 to §4.
**Would turn into interfaces of passnoid-mgr:** [ADR-0010](0010-linux-desktop-application.md),
phases A2–A3 of [ADR-0011](0011-android-application-for-v3.md), and
[ADR-0012](0012-windows-application.md).

This draft writes the proposals down so that they can be examined. Each one is given as
proposed, then what the reading adds, what is still open, and which accepted text it
contradicts. It authorises no code. §9 is the exception: its text was decided by the author on
2026-12-24 and waits only for this ADR's acceptance.

## Context

ADR-0014 gives passnoid-mgr everything that keeps state, and with it the first three of
Arcieri's flaws: varied password policies, revocation, secrets that already exist. What
passnoid-mgr inherits was not built for what is proposed here:

- the journal's files announce themselves: magic bytes, `journal_id`, `device_id`, number and
  size of records (ADR-0009 §6–§7);
- ADR-0013 lists profiles without asking for any secret (`--list-profiles`) and finds two
  profiles on one journal through the `journal_id` in clear;
- replication assumes one folder under Syncthing, each device writing a stream of its own;
- ADR-0009 §6 promises that nothing on disk can derive a password, and ADR-0010 to ADR-0012
  that no derivation material is kept. A container of stored passwords, and an old root kept
  during a migration, break both on purpose. That is the largest change in this draft, and it is
  passnoid-mgr's alone: passnoid keeps the promise (ADR-0014 §1).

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
  notes); the passwords come from passnoid;
- **isolated**: derived from the root and one more input, in one of two ways:
  - a memorised `ctx`, typed by the user and stretched (ADR-0014 §2.1);
  - a random key that passnoid-mgr stores. It enters as the keyfile factor of ADR-0009 §3, never
    as a `ctx`, and replaces the profile's keyfile if there is one: at most one keyfile per
    derivation (ADR-0014 §2.1, decisions R2 and R4).

**From the reading.**

- For a derived container the container's key protects metadata; for a stored one it protects
  the passwords themselves. The same keyslots (§3) guard very different values.
- A container isolated by a memorised `ctx` is within the knife's reach. One isolated by a
  stored key is not, because the knife takes no keyfile (ADR-0014 §3, rule 1).
- A keyfile and a `ctx` compose in the library, the keyfile first (ADR-0014 §2.1), so one
  container could use both.
- If the stored key were K2 itself (§3), the new K2 that revokes a leaked container key would
  also change every password of the container. A separate key, kept under K2, would avoid that.
- Each input that changes the root has its fingerprint, over the root as combined so far and
  stored nowhere (ADR-0014 §2.1). passnoid-mgr always shows the root's, shows the keyfile's
  when a container or profile uses a keyfile, and shows the `ctx`'s when a container has a
  `ctx`. The knife shows the root's and the `ctx`'s only, since it takes no keyfile.
- A profile with its own master and boost (ADR-0013 §6.3) is none of the three: it is a second
  root. Either passnoid-mgr holds several roots, or that kind of separation becomes an isolated
  container with a memorised, stretched `ctx`.

**Open.** Whether the thief's container is a decoy to hand over under duress or after a theft, a
store for existing secrets, or both; how plausible it is to someone who knows that passnoid-mgr
has other types (§8). Where the stored key of an isolated container lives: inside the container,
under K2, or apart. Whether passnoid-mgr offers a stored key and a `ctx` on the same container.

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
passnoid-mgr may use the network at all.

**Contradicts.** ADR-0010, "no daemon, no network listener, no cloud"; ADR-0012's non-goal on
stored credentials. The knife keeps ADR-0011 §5's missing `INTERNET` permission;
passnoid-mgr's phone side would not.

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
- A generation moves more than passwords: SSH keys and TLS certificates, and TOTP secrets if
  passnoid-mgr derives them (question 9; ADR-0014 §2.2). The inventory lists them, with the same
  states. OpenPGP keys are not among them: passnoid-mgr does not take OpenPGP (ADR-0014, R8).
- Both URL sources serve to navigate, never to derive (ADR-0014 §3, rule 2). Apple's file is
  bundled with a release or fetched: the network again.
- The old root is encrypted under the manifest's key and deleted once the last site is
  confirmed. Deleting does not erase a snapshot (§8). ADR-0009 §11 said the same of the v2
  files, before ADR-0014 withdrew that section with the v2 migration.
- After a leak of the root, the DEK must be rotated as well, or the old recovery sheet keeps
  opening the inventory (ADR-0014 §2.2). ADR-0009 left that rotation out of v3.0; ADR-0014
  gives it to passnoid-mgr, with the journal and the sheet, and it belongs to this mode.

**Open.** What "confirmed" requires; whether the knife's "new, then old" (ADR-0014 §3, rule 3)
ends when passnoid-mgr says so; what happens to sites the knife derived and passnoid-mgr never
recorded.

**Contradicts.** ADR-0009 §6, ADR-0011 §5 and ADR-0012, which keep no derivation material at
rest, for the stored old root.

### 7. Browser plugin

**Proposed.** The keys stay in the desktop application, reached through native messaging. First
step: implement the KeePassXC-Browser protocol in the application. An extension of
passnoid-mgr's own only to associate the browser's containers with passnoid-mgr's. Filling only
on an explicit action of the user and, by default, only on the exact origin.

**From the reading.**

- KeePassXC-Browser talks to a native-messaging host registered as
  `org.keepassxc.keepassxc_browser` (`keepassxc-proxy`), which relays to the running KeePassXC;
  once keys are exchanged the messages are NaCl boxes, and the extension is paired by an
  "associate" request. Serving the extension means registering a host under that name, so
  passnoid-mgr and KeePassXC cannot both serve it in one browser profile: a choice made at
  installation.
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

- that passnoid-mgr is installed and a set exists: 25.6 MB of random data is a sign in itself.
  Deniability covers how many containers there are and which, not the use of passnoid-mgr;
- from several snapshots, when publications happened and, wherever re-randomising failed, which
  slots are in use. Syncthing's own file versioning keeps such snapshots on every device
  (ADR-0009 already names it for `keys.pw3`);
- a device's local configuration (which sets it holds, §4);
- the thief's container is believable only to someone who does not know, or does not believe,
  that other types exist.

### 9. When the `ctx` check runs (amends ADR-0014 §2.1)

**Decided** by the author on 2026-12-24, to take effect when this ADR is accepted. ADR-0014 §2.1
says that the knife and passnoid-mgr "must both call it before using a `ctx`". This section
replaces that sentence:

> **Amends ADR-0014 §2.1 (when the `ctx` check runs).** The check runs where the master and the
> boost are in hand:
>
> - the knife calls it on every run that takes a `ctx`;
> - passnoid-mgr calls it when a container's `ctx` is created, and again when a container moves
>   to a new master or boost (mass-rekey), since both are in hand then;
> - opening an existing container uses the root only, through `site_prk`, and does not run the
>   check: the `ctx` was checked when it was created, and the master is not in hand.
>
> Neither front end has a check of its own. The rest of §2.1 is unchanged.

**From the reading.** Opening a container with the root only needs a library entry point that
takes the root and a `ctx` without the master. Today `Session.use_ctx` takes the master and the
boost so that it can run the check. That is a change to the API, not to the derivation: no
output and no vector moves.

## Order of work, if accepted

Each step its own ADR, each usable alone, after ADR-0014's own implementation.

1. ADR-0014's implementation. It changes behaviour: the knife loses `--pgp`, `--totp`, the v2
   migration, the journal and `config`. It runs in stages:
   - **done:** the optional `ctx`, with its vectors (the derivation is frozen at the tag
     `derivacao-v3-congelada`), and the cleanup: the v2 engine, OpenPGP and the TOTP front end
     removed;
   - **next:** the split into two packages, `passnoid` and `passnoid-mgr`, with the renaming;
   - then the knife's command line.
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
| 0011 §5 | Nothing that derives is stored | §6, for passnoid-mgr's phone side |
| 0012 | No stored credential, no browser extension, no background service | §3, §7 |
| 0013 | Profiles listed without a secret; `journal_id` in clear; the profile as the unit of separation | §1, §4 (it would be superseded) |
| 0013 §9 | One keyfile pinned to the profile; any other is refused | §2: a container's stored key replaces the profile's keyfile (ADR-0014, R2) |
| 0014 §2.1 | The knife and passnoid-mgr "must both call it before using a `ctx`" | §9 (it would be amended) |

## Open questions

1. The thief's container: a decoy, a store for existing secrets, or both (§2)?
2. Several roots, or isolated containers in their place (§2)?
3. Which parts of passnoid-mgr use the network, and on which devices (§3, §6)?
4. Process model: native messaging and fixed-time publications need a running process (§5,
   §7). How long may a container stay unlocked?
5. Two masters at once (§5).
6. Size and number of slots, and compaction (§1).
7. The phone: a read-only receiver of the personal set, as ADR-0011 A2, or a replica that sends
   changes?
8. The journal's merge inside containers. ADR-0014 settled that the journal belongs entirely to
   passnoid-mgr (its decision 1); what remains is how the merge of ADR-0009 §7 works inside
   containers and under the master session (§5).
9. TOTP: derived (no second factor against a leaked root, ADR-0014 §3 rule 5), or stored in a
   container?
10. Existing SSH keys and passkeys: does passnoid-mgr store them, so that it can replace
    KeePassXC, or are they out of scope? No recommendation yet. What each option would require:

    **In scope.**
    - Both live in the stored type (§2): they are not derived, so a new generation does not
      replace them. The inventory marks them as stored, outside the rotation states of §6.
    - SSH keys: import of OpenSSH and PEM private keys, passphrase-protected ones included. Using
      them means either loading them into the system's agent (ssh-agent, Pageant, Windows'
      OpenSSH agent) or being an agent. Either way a process holds unlocked keys while they are
      in use (question 4), against ADR-0010's "no daemon".
    - Passkeys: passnoid-mgr acts as a WebAuthn authenticator. The browser plugin of §7 must
      answer the page's credential requests, beyond filling passwords. Each passkey keeps a
      private key, its credential id, the relying party and the user handle. The signature
      counter can stay at 0, so a sign-in need not write to the container.
    - Passkeys on the phone mean an Android credential provider, against ADR-0011, which excludes
      Autofill, and a phone side that writes (question 7).
    - Importing from KeePassXC and other managers, and exporting back. KDBX export (ADR-0009 §6)
      today carries passwords only.
    - Slot size (§1): private keys and passkeys take room the inventory does not.
    - The threat model: these secrets are as safe as K2 and its keyslots (§3). No root protects
      them, and none exposes them.

    **Out of scope.**
    - passnoid-mgr does not replace KeePassXC: the user keeps another manager for existing SSH
      keys and passkeys, and the stored type holds passwords, plus TOTP seeds if question 9 says
      so.
    - §7's first step meets a conflict. KeePassXC-Browser talks to one native-messaging host, so
      a user who keeps KeePassXC for passkeys keeps that host for KeePassXC. passnoid-mgr then
      needs an extension of its own, or a separate browser profile.
    - KDBX export stays the bridge for passwords; nothing comes back.
    - The documentation states it as a non-goal.
