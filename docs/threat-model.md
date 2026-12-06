# Threat model

This document says what syncroh protects, from whom, and where the protection ends. It is for
people deciding whether to trust syncroh with their files and for reviewers of its security.
Decision numbers refer to the design plan.

## What syncroh protects

| Asset | Protection |
| --- | --- |
| File content and names in transit | Device-to-device QUIC with ML-KEM-1024 key exchange and AES-256-GCM; peers authenticate with ML-DSA-87 (decision 9) |
| Who may read and write each folder | A signed membership log rooted in the recovery key, plus Cedar policies checked on every record (decisions 5, 26, 51) |
| Device identity | An ML-DSA-87 key derived from a per-device seed, stored owner-only (decisions 25, 65) |
| The cluster root | 24 recovery words, never stored (decision 10) |
| Edits and deletes | Trash, conflict copies and a delete guard, so no peer can silently destroy content (decisions 3, 15, 55, 64) |

## Trust structure

- **Root**: the key behind the 24 recovery words. It signs the first log entry and every admin
  certificate (decisions 10, 49).
- **Admins**: devices holding a root-signed certificate. They change the cluster spec: devices,
  folders, sharing and policies (decision 26). They cannot make new admins without the words
  (decision 54).
- **Devices**: listed in the spec by key fingerprint and EndpointId. A device may write only
  where the spec and policies allow.

Every device verifies the whole log from the root fingerprint pinned in its own `syncroh.toml`.

## Attackers and what they can do

### Network attacker, including a future quantum computer

- Device-to-device traffic uses ML-KEM-1024 only. A device connection that negotiated anything
  else is closed before any data moves (decision 9). Recorded traffic stays confidential
  against a later quantum attacker.
- Peers prove their identity with an ML-DSA-87 signature over the TLS exporter, both
  EndpointIds, both fingerprints and the root fingerprint. A signature from one connection or
  role cannot be replayed on another.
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
  encrypt files at rest; use disk encryption.
- Remove the device with `syncroh device remove`. Every other device closes its sessions and
  refuses it from then on, including sessions already open (decision 50).
- Edits the thief makes before the removal are signed by that device and accepted where it may
  write. They can be undone from trash and conflict copies.

### Compromised admin device

- It can do anything an admin may: add devices, share folders, change policies, remove members.
- It cannot create admins: that needs the recovery words, and the CLI checks the daemon's signing
  plan against the spec before asking for them, so a compromised daemon cannot slip an extra
  certificate past the user (decision 54).
- Another admin or the root revokes it. A root revocation always wins. While the log is forked,
  every removal on any branch applies and no addition does until a merge (decision 50), so a
  revoked admin cannot readmit itself or remove others by signing on an old branch.

### Compromised receive-only device

Every device signs its own edits, and every receiver checks them against the spec and policies
(decisions 47, 51). A receive-only device's edits are refused everywhere, even when another
device relays them. It can still read the folder.

### Malicious or broken member

- It can write only where it may. Within that, the receiving side keeps what it replaces in
  `.syncroh/trash`, makes conflict copies for concurrent edits, and pauses a folder when deletes
  pass the delete guard threshold until a user confirms (decisions 3, 15, 55, 64).
- Protocol input is bounded: frame sizes per message type (memory grows only as a frame's
  bytes arrive), log entry and batch limits, a few streams per peer, one session per device,
  and a few enrollment setups at once on a device that is not enrolled yet.
- Batches are signed by their author and checked with the cluster root before they are stored.
  A batch whose author may neither write nor delete in its folder is dropped unstored, and a
  batch is relayed only after this device's own checks accepted it.

### Cloned device identity

Two running devices with one key are detected and the folder stops (decision 30). Peers that see
two versions of the same signed sequence refuse that author until the spec changes.

### Other users on the same machine

The daemon's API socket is owner-only and checks the caller's uid; the client checks the
daemon's uid too (decision 40). Key files must be owner-only 0600, except inside a private
systemd credentials directory (decision 65).

### New devices joining

A new device trusts only the root fingerprint in its config. It accepts a cluster log only if
the log verifies from that root and lists both itself and the peer that sent it (decisions 26,
66). Limitation: a member holding an older valid log can enroll a device into that older view;
the first session with an up-to-date member brings it current.

## Out of scope

- Files at rest on a device: use disk encryption.
- Traffic analysis by relays, discovery, or anyone watching the network.
- Denial of service by relays, discovery, or the local network.
- Local network presence: with local discovery on, mDNS announces the device on the LAN.
- A FIPS-validated cryptographic module: syncroh uses aws-lc-rs algorithms at CNSA 2.0 strength,
  not a FIPS-certified build (decision 9).
- Lost recovery words: the cluster keeps working, but no new admin can be made. Root rotation
  comes in a later milestone (decision 54).
- Hardware-backed keys, TPM sealing and multi-admin approval: later milestones (decisions 48, 63).
