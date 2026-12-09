# Threat model

This document says what syncroh protects, from whom, and where the protection ends. It is for
people deciding whether to trust syncroh with their files and for reviewers of its security.
Decision numbers refer to the design plan.

## What syncroh protects

| Asset | Protection |
| --- | --- |
| File content and names in transit | Device-to-device QUIC with ML-KEM-1024 key exchange and AES-256-GCM; peers authenticate with ML-DSA-87 (decision 9) |
| Who may read and write each folder | A signed membership log rooted in the recovery key, plus Cedar policies checked on every record (decisions 5, 26, 51). A path rule on reads keeps content, not names, sizes or hashes |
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
- Devices offer and accept their own protocol version and the one before (now `syncroh/4` and
  `syncroh/3`) and run the newest both speak. The hello's exporter label is the negotiated ALPN
  and the hello announces that version, so an older connection is byte for byte as before:
  `syncroh/2` never carries outboard messages and `syncroh/3` never carries path requests.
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
- Delete markers are dropped only once every member has applied them. A member silent for
  `absence_limit_days` stops counting; when it returns, files whose deletes it missed and whose
  history was compacted go to its trash under the delete guard rather than coming back.
- Known limit: a receive-only device that still holds a delete the writers have already pruned
  can merge that delete with a writer's new version of the file. It cannot publish the merge, so
  its version for that path differs from the writers' until the path changes again, and a later
  edit may reach it as a conflict there. No content is lost; the writers' copies stay correct.
  The ignored simulator test `gather_seed_99_converges` reproduces it.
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
without following symlinks. Content is copied from a path (in any folder, or a trash entry's
original path) only when the author of the record being filled may read that path; otherwise a
member who knows a hash could have this device fill a path it may read from one it may not, and
then fetch it (see "Path rules on reads").

### In-place delta

On `syncroh/3` a fetcher may keep 64 KiB groups of the older file at the same path. It keeps a
peer's outboard (the file's BLAKE3 hash tree) only if every hash pair chains to the content's
root, writes a group only from the bytes it just hashed against that outboard, and hashes the
whole result again before use; a mismatch means the content is fetched whole, so a file changing
meanwhile costs only bandwidth. Outboards are answered under the same rule as blocks and are
derived from content the asker could fetch anyway.

### Fetching from several peers

One file may come in pieces from several peers that may serve it (at most
`MAX_PEERS_PER_FETCH` in `transfer/pieces.rs`). Each piece arrives as
BLAKE3-verified groups against the content's root, and only verified groups are written. A peer
whose data does not verify leaves the fetch and is not asked again during it; its pieces go
back to the queue. When two copies of a piece are in flight, the first that verifies is
written and the other is checked and dropped, never written over it. A dishonest peer can cost
only bandwidth and time.

### Path rules on reads

A `forbid` on `Read` that tests `context.path` protects the content of the paths it covers, not
their names: index batches are signed per author and sent whole to every device that may read
the folder, so names, sizes and BLAKE3 roots stay visible, and a guessable file can be confirmed
by hashing a guess.

- The barred device handles those paths like ignored ones: it never fetches or writes them, and
  a local file there is left alone and not sent.
- From `syncroh/4` a request names the path it wants. A holder serves it only when its own index
  has a record at that path naming the content, the asker may read that path, and the file is
  served from that path or from one the record's author may read. Without the last condition a
  device that may write `public/` but not read `private/` could sign a record at `public/x`
  naming the hash of `private/y` and have a device that may read both fetch it there for it
  (hash laundering).
- The same rule guards every other way content reaches a path: a local copy, and fetched
  content written to another path waiting for the same hash.
- A hash-only request (`syncroh/3` and older) cannot say which path it wants, so it is refused
  once any such rule exists.
- Not protected: a device that may write a path can name any known hash there. It gets nothing,
  but a legitimate path waiting for the same content may stall until that fetch is given up.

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
