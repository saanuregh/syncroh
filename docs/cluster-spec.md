# Cluster spec reference

The cluster spec describes who is in a syncroh cluster and what they share. It is a directory
holding one `cluster.toml` and any number of `*.cedar` policy files. Other files, such as a
`README` or `.git`, are ignored. Each device's own settings live in `syncroh.toml` instead.

- `syncroh cluster export <dir>` writes the current spec, including `base`.
- `syncroh cluster diff <dir>` shows what would change and records the current log head as
  `base`. If the spec was exported before later changes and applying it would undo them, it
  lists them and leaves `base` alone; export again, or pass `--rebase` to undo them on purpose.
- `syncroh cluster apply <dir>` signs the spec and appends it to the membership log. Only an
  admin device can do this; with `approvals` above 1 it may become a proposal instead (see
  `approvals`).
- `syncroh config check` validates the directory offline, for example in CI.

The files hold no secrets: only names, public key fingerprints, groups, sharing and rules.

## Example

```toml
format = 1
base = "sha384:3f9a…"            # written by export/diff; do not edit
admins = ["laptop"]
approvals = 1

[[device]]
name = "laptop"
fingerprint = "sha384:9c1e…"     # from `syncroh device key`
endpoint_id = "a41f…"            # 64 hex digits, from `syncroh device key`
groups = ["family"]

[[device]]
name = "nas"
fingerprint = "sha384:0b7d…"
endpoint_id = "e9c2…"

[[folder]]
id = "photos"
devices = ["nas"]
groups = ["family"]
receive_only = ["nas"]
```

## Top-level fields

| Field | Required | Meaning |
| --- | --- | --- |
| `format` | yes | File format version. This build reads `1`; any other value is refused. |
| `base` | for apply | The log head the spec was exported or diffed against. `apply` refuses the spec if the log has moved on since, or if `base` is missing. Export or diff again, then reapply your edits. `diff` keeps an old `base` when the spec would undo later changes, unless given `--rebase`. |
| `admins` | no | Device names that may change the cluster. Each one also needs a root-signed admin certificate, so adding an admin asks for the 24 recovery words. |
| `approvals` | no, default 1 | How many admins must approve a change, at least 1. Above 1, `apply` of a change one admin may not make alone becomes a proposal that other admins list with `syncroh cluster proposals` and approve with `syncroh cluster approve <id>`; it applies once enough have approved, and expires after 7 days or when another change lands first. Removing devices, folder members or whole folders needs one admin; removing or revoking admins needs `approvals` (at most all other admins) of the admins that stay; every other change needs `approvals`. The recovery words (`--words-file`) can make any change alone. With fewer admins than `approvals`, only the recovery words can make changes that need `approvals`; `config check` warns about it. Any value above 1 raises `min_version` to 2. |
| `absence_limit_days` | no, default 90 | Days after which a member that has not been heard from stops counting for compaction (below). When it returns, files whose deletes it missed and whose history was compacted away go to its trash. Any value other than 90 raises `min_version` to 2. |
| `min_version` | no, default 1 | The protocol version every member must run, at least 1. `apply` refuses to raise it while a member has not connected to this device with that version since its daemon started, and it can never be lowered. A root rotation, `approvals` above 1 or a folder's `send_only` raises it to 2 by itself. |

Unknown fields are errors, so a misspelt field cannot be silently ignored.

## `[[device]]`

| Field | Required | Meaning |
| --- | --- | --- |
| `name` | yes | Unique name, 1–64 ASCII letters, digits, `.`, `_` or `-`. |
| `fingerprint` | yes | `sha384:` followed by 96 hex digits: the device's ML-DSA-87 public key fingerprint. Unique. |
| `endpoint_id` | yes | The device's iroh address, 64 hex digits. Unique. Used for routing only, never trusted on its own. |
| `groups` | no | Group names, using the same characters as device names. A group exists when some device lists it. |

A device that is not listed is refused at connect, and its updates are rejected.

`syncroh device invite <name> [--folder <id>]` on an admin writes this entry (and the folder
memberships) itself once the new device proves the invite secret, as one spec change, or as a
proposal when `approvals` is above 1.

## `[[folder]]`

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Unique folder id, using the same characters as device names. Each device maps it to a local path in its `syncroh.toml`. |
| `devices` | no | Device names that share the folder. |
| `groups` | no | Groups whose devices share the folder. Each group must be listed by some device. |
| `receive_only` | no | Members whose changes the other devices refuse. Each must be a member of the folder. |
| `send_only` | no | Members that keep their own version: changes from other devices are not applied there, and `status` counts them as `out-of-sync`, until `syncroh folder override <id>` on that device pushes its version (its files replace the others' versions, and files it does not have are deleted under the delete guard). The other devices accept its changes as usual. Each must be a member of the folder and not receive-only. Using it raises `min_version` to 2. A change made while a device is stopped takes effect on its restart as it would live: leaving send-only hands held changes back (a file not published since an index reset becomes a conflict copy), and joining holds back what was not yet pulled. |

Only devices listed for a folder, directly or through a group, may read or write it.

## Policy files (`*.cedar`)

Every `*.cedar` file at the top of the directory is stored with the spec and signed with it. The
file name must end in `.cedar`. The files hold [Cedar](https://www.cedarpolicy.com/) rules that
narrow what `cluster.toml` grants. Write only `forbid` rules.

- `cluster.toml` already grants the basics: folder members may `Read`, `Write` and `Delete` in the
  folder, receive-only members may only `Read`, and admins may `Admin` the cluster.
- A `forbid` rule in a file overrides those grants.
- A `permit` rule has no effect: a request is allowed only when `cluster.toml` alone would allow
  it and no rule forbids it. `syncroh config check` warns about each `permit` rule.
- A device that is not in the spec is refused everything, whatever the files say.
- A `forbid` on `Read` with a `context.path` condition keeps those paths' content from the
  devices it names: they never fetch or write it, a local file there stays as it is and is not
  sent, and peers refuse to serve it to them. Their names, sizes and hashes still reach every
  device that may read the folder, so a file whose content can be guessed can be confirmed by
  hashing the guess. To hide names too, put the files in a folder the device is not a member of.
- Once such a rule exists, peers serve content only to devices on protocol `syncroh/4` or later,
  whose requests name the path; older devices are refused until they upgrade.
- A rule that fails at run time denies the request.
- Every file must parse and match the schema below. `syncroh config check` reports each problem
  with its file, line and column. Errors make a device refuse the spec rather than skip the file;
  warnings, such as a `permit` rule or text that mixes scripts (for example a Cyrillic `а` in
  `"nas"`), do not. Templates (`?principal`, `?resource`) are not supported.

Schema:

```cedar
entity Group;
entity Device in [Group] { name: String };
entity Folder;
entity Cluster;
type Request = { path: String };
action Read, Write, Delete appliesTo { principal: Device, resource: Folder, context: Request };
action Admin appliesTo { principal: Device, resource: Cluster, context: Request };
```

| Name | Value | Notes |
| --- | --- | --- |
| `Device` | key fingerprint, 96 hex digits without `sha384:` | `name` is the device name; parents are its groups. |
| `Group` | group name | |
| `Folder` | folder id | The resource of every `Read`, `Write` and `Delete`, including requests about one path in the folder. |
| `Cluster` | `cluster` | The only resource of `Admin`. |
| `context.path` | path relative to the folder root, separated by `/` | Empty when a request is about the whole folder or the cluster. |

Example: keep the content of the `private` directory of `photos` away from the `family` group.

```cedar
forbid (principal in Group::"family", action, resource in Folder::"photos")
  when { context.path like "private/*" };
```

## Admins and the recovery words

- Every admin needs a certificate signed by the cluster root, which is rebuilt from the 24
  recovery words. Promoting a device to admin therefore needs the words.
- Admins can add and remove devices, change folders, and demote or revoke other admins without the
  words.
- Admins are tracked by key fingerprint, not by name. When an applied spec no longer lists a key
  among its admins, that key's certificate is revoked, even if its name now belongs to another
  device. Making that key an admin again needs the words again.

## When two admins apply at the same time

If two admins apply changes on top of the same log head, the log forks. Until an admin merges the
two branches, every device:

- keeps syncing files,
- applies every removal and revocation from either branch,
- applies no additions from either branch,
- allows a request only when the policy files of every branch allow it,
- refuses new cluster changes except revocations and the merge.

`syncroh status` warns "cluster changes conflict", and `syncroh cluster status` lists each
"conflicting head". To resolve it, an admin that is still an admin on both branches (or the root)
runs `syncroh cluster export`, edits the spec if needed, and `syncroh cluster apply`: while the
log is forked, apply writes a merge of its own head and one conflicting head (`cluster diff` names
it). With more than two heads, repeat until none is left. A merge needs `approvals` admins like
any change. An admin revoked on either branch cannot sign the merge. An admin certificate the root
added on only one branch survives the merge.

## Revoked admins

Once an admin is revoked or demoted, every change it signed that does not come before the
revocation has no effect, unless enough other admins also signed it: a change signed by several
admins keeps its effect while at least the number it needed remain unrevoked. This holds even if the change sits on a branch that forks from before the
revocation. Such changes are stored but ignored: they cannot add, remove or revoke anything, and
they do not count as a fork. Every device reaches the same result from the same entries, whatever
order they arrive in.

- If two admins revoke each other on separate branches, both are revoked. Only the root can then
  act: it merges the branches and re-certifies the admins it trusts.
- A revocation signed by the root always holds.
- The log holds a limited number of entries, and fewer may lie off a device's own branch.
  Entries past either limit are refused with an error that names the limit; revocations and
  snapshots have extra room, so the limits never block them. A snapshot (below) resets the count.

## Root rotation

`syncroh root rotate` replaces the 24 recovery words. It asks for the current words, shows the
new ones once, and writes a rotation signed by both the old and the new root. Devices keep the
same cluster (`[cluster] id`, the first root) and keep syncing. A device still pinned to the old
root in `syncroh.toml` (NixOS: `clusterRoot`) follows the rotation and `status` warns until you
update the pin; a device pinned to the new root ignores anything the old root signs that the
rotation did not already include, so a leaked old root cannot disrupt it. Rotation needs the old
words: lost words still cannot be replaced. A new device that enrolls after a rotation needs
`[cluster] id` (NixOS: `clusterId`) besides the new root.

## Snapshots

`syncroh cluster snapshot` (with the recovery words) writes a root-signed snapshot of the current
spec, admin certificates and rotations. Devices then drop the log entries before it (they move to
an archive that `syncroh store vacuum` empties), and a new device starts from the snapshot.
`status` suggests one when the log passes 1000 entries. No snapshot is made while the log is
forked. An entry that arrives later for history a device dropped is accepted only if the root
signed it or it is a revocation by a device still an admin; otherwise cluster changes freeze
until an admin applies a merge as above. A merge lifts only the freeze of the refused entry it
names, so several refused entries need one merge each.

Snapshots are ordered: a device never goes back to an older snapshot, even after
`syncroh store vacuum`. No snapshot is made, and no device drops history for one, while an admin
it would certify is revoked by a counting revocation on another branch (for example two admins
revoking each other); devices then keep the full log until a merge.

## Compaction and deleted files

Each device's own history of file changes is compacted automatically once every member has
acknowledged it: the device replaces it with a base holding only its current records, and the
delete markers every member has applied are dropped. Members not heard from for
`absence_limit_days` stop counting. `syncroh status -v` names members compaction waits on and
members it no longer waits for.

- A send-only member never acknowledges changes it holds out of sync, so their author's
  compaction waits on it until it runs `folder override` or leaves send-only; `status -v` marks
  it `(send-only: until it overrides or catches up)`.
- While a device remembers a batch its policy refused, it drops no delete markers in that
  folder: a later policy change fetches the batch again, and it may hold a version such a marker
  replaced. A batch that stays refused therefore holds back both its author's compaction and
  this device's pruning in that folder.
