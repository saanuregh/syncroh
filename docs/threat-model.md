# Threat model

This document says what syncroh protects, from whom, and where the protection ends. It is for
people deciding whether to trust syncroh with their files and for reviewers of its security.
Decision numbers refer to the design plan.

## What syncroh protects

| Asset | Protection |
| --- | --- |
| File content and names in transit | Device-to-device QUIC with ML-KEM-1024 key exchange and AES-256-GCM; peers authenticate with ML-DSA-87 (decision 9) |
| Who may read and write each folder | A signed membership log rooted in the recovery key, plus Cedar policies checked on every record (decisions 5, 26, 51). Reads are granted per folder; path conditions narrow writes and deletes only |
| Device identity | An ML-DSA-87 key derived from a per-device seed, stored owner-only (decisions 25, 65), or sealed by the TPM on NixOS (`tpm.enable`) |
| The cluster root | 24 recovery words, never stored (decision 10); replaceable with `syncroh root rotate` |
| Edits and deletes | Trash, conflict copies and a delete guard, so no peer can silently destroy content (decisions 3, 15, 55, 64) |

## Trust structure

- **Root**: the key behind the 24 recovery words. It signs the first log entry and every admin
  certificate (decisions 10, 49). `syncroh root rotate` moves this role to a new key; the first
  root's fingerprint stays the cluster ID.
- **Admins**: devices holding a certificate from the current root. They change the cluster spec:
  devices, folders, sharing and policies (decision 26). They cannot make new admins without the
  words (decision 54). With `approvals` above 1, a change needs that many admins, except removing
  devices; removing admins needs the admins that stay (see docs/cluster-spec.md).
- **Devices**: listed in the spec by key fingerprint and EndpointId. A device may write only
  where the spec and policies allow.

Every device verifies the log from its first entry, or from a root-signed snapshot, and checks
that the root fingerprint pinned in its own `syncroh.toml` is the first root or one a rotation
reached.

## Attackers and what they can do

### Network attacker, including a future quantum computer

- Device-to-device traffic uses ML-KEM-1024 only. A device connection that negotiated anything
  else is closed before any data moves (decision 9). Recorded traffic stays confidential
  against a later quantum attacker.
- Peers prove their identity with an ML-DSA-87 signature over the TLS exporter, both
  EndpointIds, both fingerprints and the cluster ID (the first root fingerprint). A signature
  from one connection or role cannot be replayed on another.
- Devices offer and accept `syncroh/4` and `syncroh/3` and run the newest both speak. The
  hello's exporter label is the negotiated ALPN and the hello announces that version, so a
  `syncroh/3` connection is byte for byte as before and never carries `Held` messages.
- Not protected: connections to relays and discovery servers use classical TLS (X25519). A
  future quantum attacker could recover their metadata, never file data (decision 8).

### Relay and discovery operators (n0 by default)

- They see EndpointIds, IP addresses, which devices talk, when, and how much. Discovery publishes
  each device's relay URL, not its IP addresses.
- They cannot read or change file data: device traffic through a relay is still end-to-end
  encrypted and authenticated.
- They can refuse service. Use your own relays, or `relays = "none"` with fixed addresses.

### Weakened Ed25519

The EndpointId is iroh's Ed25519 routing key. syncroh never trusts it for authentication
(decision 9). Forging an EndpointId gets an attacker routing, not access: every session needs the
ML-DSA-87 hello of a key the spec lists.

### Stolen or lost device

- The thief has the device key and every file the device synced, in clear. syncroh does not
  encrypt files at rest; use disk encryption. A TPM-sealed key (NixOS `tpm.enable`) cannot be
  read from a copied disk image, only on that machine; plain key files from before sealing may
  remain in backups. A key in the OS keychain is encrypted at rest under the login password
  but readable by any program running as the user while the keychain is unlocked, the same
  exposure as an owner-only file; `store-in-keychain` deletes the old file without a secure
  wipe. A secret manager (sops-nix, agenix) that recreates `keyFile` puts the key
  back in clear on every activation until syncroh removes it again, and its encrypted copy
  unlocks the key without the TPM, so sealing protects such a key only as well as that
  secret manager does.
- Remove the device with `syncroh device remove`. Every other device closes its sessions and
  refuses it from then on, including sessions already open (decision 50).
- Edits the thief makes before the removal are signed by that device and accepted where it may
  write. They can be undone from trash and conflict copies.

### Compromised admin device

- It can do anything an admin may: with `approvals = 1`, add devices, share folders, change
  policies, remove members. With `approvals` above 1 it can alone only remove devices; every
  grant needs other admins too, and it cannot strip the other admins alone (except in a cluster of
  two admins, where either may remove the other).
- It cannot create admins: that needs the recovery words, and the CLI checks the daemon's signing
  plan against the spec before asking for them, so a compromised daemon cannot slip an extra
  certificate past the user (decision 54).
- Another admin or the root revokes it. A root revocation always wins. While the log is forked,
  every removal on any branch applies and no addition does until a merge (decision 50), so a
  revoked admin cannot readmit itself or remove others by signing on an old branch.

### Leaked recovery words

Rotate them with `syncroh root rotate` and update `[cluster] root` on every device. A device
pinned to the new root ignores everything the old root signs that the rotation did not already
include. A device still pinned to the old root follows the rotation but can still be disrupted by
the leaked key until it is re-pinned: the thief can fork the log and freeze cluster changes there,
and on that device its revocations count. If the thief's rotation arrives inside a snapshot, it
competes with the owner's rotation in either order of arrival and freezes cluster changes on that
device; it is not followed silently. A device that holds neither rotation's parent takes the
first snapshot it sees and freezes when the other arrives. Lost words cannot be replaced:
rotation needs them.

### Compromised receive-only device

Every device signs its own edits, and every receiver checks them against the spec and policies
(decisions 47, 51). A receive-only device's edits are refused everywhere, even when another
device relays them. It can still read the folder.

### Malicious or broken member

- It can write only where it may. Within that, the receiving side keeps what it replaces in
  `.syncroh/trash`, makes conflict copies for concurrent edits, and pauses a folder when deletes
  pass the delete guard threshold until a user confirms (decisions 3, 15, 55, 64).
- Local deletes are judged together: the guard waits until no new local delete came for 2 s (at
  most 10 s after the first) and counts them against the folder's size before the first, so one
  `rm -r` that the watcher reports in several scans cannot send a first part under the
  threshold. Each local delete reaches peers about 2 s later. Deletes not yet judged are not
  saved; after a restart the full scan finds the missing files again.
- Protocol input is bounded: frame sizes per message type (memory grows only as a frame's
  bytes arrive), log entry and batch limits, a few streams per peer, one session per device,
  and a few enrollment setups at once on a device that is not enrolled yet.
- Batches are signed by their author and bound to the cluster ID before they are stored.
  A batch whose author may neither write nor delete in its folder is dropped unstored, and a
  batch is relayed only after this device's own checks accepted it.

- A send-only member (`send_only`) never applies other devices' changes; its own changes are
  checked like any member's.
- Delete markers are pruned in two phases once every counted member has applied them: first the
  marker's author compacts it out of its base, then non-publishing devices (receive-only members,
  paths forbidden by policy, ignored paths, or unrepresentable names) drop the orphaned marker
  before acknowledging that base, and writers drop it only after every counted member has learned
  the base. A member silent for `absence_limit_days` stops counting; when it returns, files whose
  deletes it missed and whose history was compacted go to its trash under the delete guard rather
  than coming back.
- Narrow known limit: if a receive-only device is silent past `absence_limit_days` while holding a
  delete marker that writers prune and then recreate, and on return receives the recreated file
  before the author's base that omitted the marker, it can still merge the old marker into the new
  version without being able to publish the merge. No content is lost; the writers' copies stay
  correct.
- Acknowledgements of applied changes are signed by each device and bound to the cluster ID, so a
  peer cannot forge another device's progress to make history be dropped early.

### Cloned device identity

Two running devices with one key are detected and the folder stops (decision 30). Peers that see
two versions of the same signed sequence refuse that author until the spec changes.

### Pairing

- An invite is a 128-bit secret, never stored or logged, valid for 10 minutes and one use. The
  inviter listens on a temporary endpoint whose key derives from the secret, so only someone
  holding the secret can find and be that endpoint. Its key is published to discovery like any
  endpoint's, unlinkable to the cluster except by IP address and timing.
- Both sides prove the secret with HMAC-SHA-384, keyed from it, over a transcript bound to the
  TLS session that also names both device keys, the joiner's endpoint, the root and the cluster
  ID; each side also signs the transcript with its ML-DSA-87 device key. There is no PAKE
  (decision 11), so the secret must stay as private as a password while the invite is open.
- A failed proof is logged and the invite stays open; proofs are checked at most once per
  second per invite, which bounds online guessing of a 128-bit secret to nothing useful.
- A link pins the root, so the joiner refuses any other cluster. With the 12 words the user
  confirms the root shown; on that path the device is already in the spec before the user
  confirms, so a declined confirm leaves an entry to `device remove`.
- Invites are admin-only. With `approvals` above 1 an invite opens a proposal and the device
  enrolls only once enough admins approve.
- A connection must send its join request within 5 s of the offer, and when the 4 slots are
  full the oldest connection still waiting for its request is dropped, so idle connections
  cannot block an invite. Once a proof is accepted, the joiner gets its reply (within 10 s)
  even if the invite expires meanwhile.

### Reusing content already on this device

Whole-file reuse copies content already on this device (another path, another folder, or a
trash entry) instead of fetching it. Every reused copy is hashed in full against the record's
BLAKE3 root before use, like fetched content, so a stale index, an edited file or tampered trash
metadata only costs a fallback to the network. Sources are opened beneath their folder root
without following symlinks. Content is copied from another folder only when every device that
may read the receiving folder may also read the source folder; otherwise a member who knows a
hash could have this device fill a shared folder from a private one and then fetch it.

### In-place delta

From `syncroh/3` on a fetcher may keep 64 KiB groups of the older file at the same path. It keeps a
peer's outboard (the file's BLAKE3 hash tree) only if every hash pair chains to the content's
root, writes a group only from the bytes it just hashed against that outboard, and hashes the
whole result again before use; a mismatch means the content is fetched whole, so a file changing
meanwhile costs only bandwidth. Outboards are answered only to devices that may read the folder
and are derived from content they could fetch anyway. While no peer gives the outboard and one
says it is still fetching the file, a fetch that holds nothing of it yet takes no blocks and asks
again later (`MAX_OUTBOARD_WAITS` in `transfer.rs`), so such a peer can delay an edit by some
minutes when no other gives the outboard.

### Fetching from several peers

One file may come in pieces from several peers that may read the folder (at most
`MAX_PEERS_PER_FETCH` in `transfer/pieces.rs`). Each piece arrives as
BLAKE3-verified groups against the content's root, and only verified groups are written. A peer
whose data does not verify leaves the attempt and is not asked again in it; its pieces go
back to the queue. When two copies of a piece are in flight, the first that verifies is
written and the other is checked and dropped, never written over it. A dishonest peer can cost
only bandwidth and time.

### Sharing a file while fetching it

A device serves the pieces it verified of a file it is still fetching, and the file's outboard
once it has it, under the same read check as any request. Each group is checked against the
content's root again as it is served, so a part file damaged on disk is refused, not passed on.
On `syncroh/4` the device names those pieces
(`Held`) to devices that may read the folder; the index already told them the file exists, so
they learn only how far this device got. What a peer says it holds only decides whom to ask: a
piece it claimed and then refused is not asked of it again in that attempt, and every block is
verified as usual. False claims can cost time, never content.

### The local web UI

- It listens on loopback only; a non-loopback `[ui] address` is refused by `config check` and
  at start. Other local users can reach the port but cannot sign in.
- Trust comes from the owner-only API socket: only the daemon's own user can get a login link,
  a random 128-bit token valid for 2 minutes and one use. The link sets an HttpOnly,
  SameSite=Strict session cookie holding a random 128-bit id, kept in memory only. Sessions end
  after 30 minutes without a request and 12 hours after login. Browsers send cookies to every
  port of a host, so any other server on 127.0.0.1 run by a local user receives the session
  cookie; HttpOnly and SameSite=Strict do not prevent that, and expiry limits how long a
  captured cookie stays useful.
- Every request must name the UI's address or `localhost:<port>` in `Host` (else 421), which
  blocks DNS rebinding; another site's `Origin` is refused; every POST carries
  HMAC-SHA-384(per-process key, session id), checked in constant time. No CORS headers are
  sent. Pages send a strict CSP with no inline script or style, `nosniff`, `no-referrer`,
  `frame-ancestors 'none'` and `no-store`, and all dynamic text is HTML-escaped.
- Tokens and session ids are never logged. `syncroh ui` opens the browser on an owner-only file
  that redirects to the login link, so the token never appears in a command line. An invite's
  link, words and QR code appear once, in the answer to the request that makes it; later visits
  show the device name and expiry only.

### Other users on the same machine

The daemon's API socket is owner-only and checks the caller's uid; the client checks the
daemon's uid too (decision 40). Key files must be owner-only 0600, except inside a private
systemd credentials directory (decision 65).

On Windows the API is a named pipe whose access list lets in the daemon's user alone, not even
administrators, and not over the network. Any user may take a free pipe name, so the daemon insists
on being the first with its name, and the client checks that its own user owns the pipe before it
sends anything. Key files and the state directory carry access lists for the user (and SYSTEM for
directories); a key file others can read is refused. SYSTEM and Administrators are trusted as root is
on Unix: they can take over any file.

### Phones

- The Android app runs the engine in its own process. Its key is encrypted with an AES-256 key that
  stays in the phone's secure hardware, where there is one, and needs no unlock, because syncing starts
  with the phone. A key that cannot be read stops the engine; it never becomes a new device.
- Settings, state and key are excluded from backups and from the transfer to a new phone, since two
  phones with one key are a cloned identity.
- Synced folders lie in shared storage, so every app with access to all files can read and change
  them, as every program of the user can on a computer. The app itself needs that access. Without it
  Android hides files from the app, which would look deleted, so the engine does not run then.
- The web UI listens on a random loopback port. Other apps can reach the port but cannot sign in; the
  app's own web view gets a one-use login link and opens no other address.
- Android refuses an app unencrypted HTTP unless its manifest allows it. The app needs it for that
  loopback page and can allow it only for every address, so nothing but the code keeps other plain
  HTTP out: iroh and the engine use none for the content or the keys of a cluster.
- An invite link pasted from the clipboard is removed from it.
- On iOS the key is in the Keychain, readable from the first unlock after a restart on, because the app
  also syncs while the phone is locked, and never in a backup or on another device. iOS keeps it when the
  app is deleted; a new installation removes it and joins as another device. The index is kept out of
  backups. Synced folders lie in the app's own directory, which the Files app shows and other apps do
  not see unless the user opens a file with them; they are part of the phone's backups.

### New devices joining

A new device trusts only the root fingerprint (and, after a rotation, the cluster ID) in its
config. It accepts a cluster log only if the log verifies from its first entry or a root-signed
snapshot, reaches that root, and lists both itself and the peer that sent it (decisions 26,
66). Limitation: a member holding an older valid log can enroll a device into that older view;
the first session with an up-to-date member brings it current.

## Out of scope

- Files at rest on a device: use disk encryption.
- Traffic analysis by relays, discovery, or anyone watching the network.
- Denial of service by relays, discovery, or the local network.
- Local network presence: with local discovery on, mDNS announces the device on the LAN.
- A FIPS-validated cryptographic module: syncroh uses aws-lc-rs algorithms at CNSA 2.0 strength,
  not a FIPS-certified build (decision 9).
- Lost recovery words: the cluster keeps working, but no new admin can be made and the root
  cannot be rotated.
- Hardware-backed keys other than TPM sealing on NixOS (decision 48): later milestones.
