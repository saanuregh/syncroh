# syncroh

Post-quantum peer-to-peer folder sync. Devices sync folders directly over
[iroh](https://iroh.computer) with ML-KEM-1024 and ML-DSA-87. Membership and sharing are
declared in a signed cluster spec, and access is policy as code with Cedar.

Status: fourth milestone, not released. The wire and storage formats may still change.

- Declarative: each device has a `syncroh.toml`; the cluster is a `cluster.toml` plus `*.cedar`
  files you can keep in git.
- CLI first, with a tray icon and a web UI; pairing with an invite link, QR code or 12 words; the device key in
  the OS keychain where one is available.
- Safe by default: replaced and deleted files go to `.syncroh/trash`, concurrent edits make
  conflict copies, and mass deletes pause a folder until you confirm (`folder resume`) or undo
  them (`folder reject`). Local deletes are judged together a couple of seconds after the last
  one, so a large delete is caught as a whole.
- Files a device cannot store, such as two names that differ only in case on Android or macOS, are
  listed with the reason in its status, and arrive once they are renamed.
- Fast: an edited file arrives as only its changed 64 KiB blocks, a renamed or duplicated file
  is copied locally instead of downloaded, one file is fetched from up to 4 peers at once,
  devices share the pieces of a file they are still downloading, and local copies use
  `copy_file_range` (reflinks on btrfs and xfs). Every result is checked against the file's
  BLAKE3 hash.
- Trust operations: rotate the recovery words (`root rotate`), require several admins for
  changes (`approvals`, `cluster proposals`, `cluster approve`), snapshot the membership log
  (`cluster snapshot`), send-only folders (`send_only`, `folder override`), and automatic
  compaction of old history (`store vacuum` frees the archive).

Read [docs/threat-model.md](docs/threat-model.md) before trusting it with your files, and
[docs/cluster-spec.md](docs/cluster-spec.md) for the spec format.

## Build

```sh
nix build .#syncroh          # binary in ./result/bin/syncroh
nix develop -c cargo build   # or with the pinned toolchain from rust-toolchain.toml
```

## Install a release

There is no release yet; the files below come with the first one, on the
[releases page](https://github.com/saanuregh/syncroh/releases). On NixOS or with Home Manager use the
modules below instead. Nothing is signed by Apple or Microsoft yet. Check where a file comes from with
`gh attestation verify <file> --repo saanuregh/syncroh`.

**Linux** (x86_64 and aarch64, any distribution with glibc 2.28 or later, such as Debian 10 and
RHEL 8). The tarball holds `syncroh`, `syncroh-tray` and the entry for the applications menu:

```sh
tar -xzf syncroh-*-linux.tar.gz --strip-components=1 -C ~/.local
```

**macOS** (11 or later). `Syncroh.app` is the menu bar icon with the `syncroh` command inside; the
tarball has only the command. Move the app to Applications before you open it. macOS blocks it the
first time; allow it in System Settings > Privacy & Security. To use the command in a terminal:

```sh
sudo ln -s /Applications/Syncroh.app/Contents/MacOS/syncroh /usr/local/bin/syncroh
```

**Windows** (64-bit, 10 or later). The installer needs no administrator:

- It installs into `%LOCALAPPDATA%\Programs\syncroh` and offers to start the tray icon at login and to
  put `syncroh` into your `PATH`. SmartScreen warns about it: choose "More info", then "Run anyway".
- An update stops the daemon and the tray icon and starts them again after it. A daemon that you
  started in a terminal is yours to stop; until then the installer changes nothing.
- Uninstalling keeps your folders, config, keys and state. Tick the box, or pass `/PURGE`, to delete
  the last three; synced folders are never deleted.
- Silent: `syncroh-*-setup.exe /S /LOGIN /PATH`, where the last two are the choices above, and
  `uninstall.exe /S`. Exit code 2 means a syncroh program was in the way.
- The zip has the same programs without an installer.

**Android** (11 or later, 64-bit ARM). Install the APK from the releases page, or let
[Obtainium](https://obtainium.imranr.dev) keep it up to date. See [Android](#android) below.

**iOS**: written, but not released, and not run on an iPhone yet. See [iOS](#ios) below.

## Quick start (two machines, CLI)

On the first machine:

```sh
syncroh init                # creates the cluster; shows 24 recovery words once
syncroh run &               # the daemon; `syncroh service install` runs it at every login instead
syncroh folder add photos ~/Photos
```

Write the recovery words down. They are the only way to make another device an admin.

On the first machine, invite the second one and share the folder with it in the same step:

```sh
syncroh device invite nas --folder photos   # prints a link, 12 words, the root and a QR code
```

On the second machine, with the daemon running and no `[cluster]` in its `syncroh.toml`:

```sh
syncroh run &
syncroh device join 'syncroh://join?…'      # or: syncroh device join --words
syncroh folder add photos /srv/photos
```

An invite works once, within 10 minutes; at most 4 are open at a time. With the 12 words,
`join` shows the cluster root and asks you to confirm it matches the one the inviter printed
(`--root sha384:…` answers without asking). The new device writes `[cluster] root` and the
inviter's address to its `syncroh.toml` and enrolls itself; with `approvals` above 1 the invite
opens a proposal and the device enrolls once enough admins approve. Check progress with
`syncroh status` (`--watch` follows changes) and `syncroh sync`.

`syncroh pause` stops syncing on this device until `syncroh unpause`, across restarts too: nothing
is scanned, sent, fetched or served, while changes to the cluster still arrive. The web UI has the
same action (`u`). It is separate from `folder resume`, which confirms deletes the delete guard
holds.

With relays off (`[network] relays = "none"`), the inviting machine must accept inbound UDP on
the invite's random port as well as on the sync port.

### Run at login

On NixOS or with Home Manager, use the modules below (`services.syncroh`) instead; `install` refuses
a syncroh from the Nix store. Elsewhere, once `syncroh.toml` exists, stop a daemon you started by
hand and run:

```sh
syncroh service install     # start now, at every login, and again after a crash
syncroh service status      # installed, by whom, and running
syncroh service stop        # until the next login; also: start, restart
syncroh service uninstall   # your folders, config, keys and state stay
```

- Linux: a systemd user unit, `~/.config/systemd/user/syncroh.service`; logs are in
  `journalctl --user -u syncroh`. To run without a login, turn on lingering
  (`loginctl enable-linger`).
- macOS: a launchd agent in `~/Library/LaunchAgents`; logs are in `logs/` in the state directory, one
  file a day, kept for 7 days (`syncroh run --log-dir`).
- Windows: a logon task in the Task Scheduler; logs are in files as on macOS.
- The service does not see your shell's environment variables. Give `--config`, `--state-dir` or
  `--socket` to `install` when you use other paths, and to the other commands as well.
- `install` and `uninstall` never touch a service that something else set up. Run `install` again
  after moving the binary or to change the paths.

### Tray icon

`syncroh-tray` shows the daemon's state in the system tray, with a menu to pause syncing, open a folder
and open the web UI. It notifies you when something needs a decision. It is a client only: syncing goes
on when you quit it.

```sh
nix build .#syncroh-tray    # or: cargo build --release -p syncroh-tray
syncroh-tray                # give it the --config, --state-dir and --socket the daemon has, if any
```

- Tick `Start at login` in its menu. The line is missing for a program in the Nix store; use
  `services.syncroh.tray.enable` of the Home Manager module instead. On Windows, switching the entry
  off in the Task Manager works too.
- It runs the `syncroh` command beside it, or else the one in `PATH`; both must be of the same version.
- GNOME shows tray icons only with the AppIndicator extension. Without a tray, `syncroh-tray --open`,
  which is also the entry in the applications menu, opens the web UI.
- On macOS and Windows it is not tried out by hand yet.

### Android

The app runs the same engine as the daemon. A phone joins a cluster made on a computer, then syncs the
folders shared with it:

1. Allow access to files, and also notifications, the local network and no battery limits if you want
   what the app says about each.
2. On a computer run `syncroh device invite phone --folder photos`, and scan the code in the app.
3. Tap `Add` beside the folder and choose where it goes.

- It syncs only on Wi-Fi, not on metered networks and not in battery saver. The settings change that.
  On mobile data an idle connection alone costs about 1.4 GB a month.
- While it waits, the engine is stopped. `Sync now` runs it whatever the settings say, until this phone
  and the devices online have each other's files. It says so when no other device is online.
- It starts with the phone and shows one quiet notification, which Android requires. Some makers stop
  background apps anyway; [dontkillmyapp.com](https://dontkillmyapp.com) says what to change. When
  Android does not let it start again, a notification says so.
- `Manage` opens the web UI for devices, conflicts, trash and held deletes.
- Android's shared storage has no exec bits and no symlinks. Exec bits stay as the other devices set
  them; symlinks are listed, not created, so you cannot delete one from the phone.
- It is new and was tried only on emulators so far.

### iOS

The same app, with the limits iOS sets. It has been compiled, and has not run on a phone yet.

- iOS lets an app work while it is open, for some seconds after you leave it, and now and then while it
  is closed, at times iOS picks. So changes can arrive hours late, and nothing syncs after you swipe the
  app away until you open it again. Keep another device always on.
- Folders are in the Files app, below `On My iPhone › syncroh`. Folders of other apps cannot be synced.
- `Sync now` goes on after you leave the app, on iOS 26 or later.
- After a day without a sync it tells you, if you allow notifications.
- It finds your other devices through iroh's discovery, not on the local network, which needs a
  permission from Apple. On one network they still connect directly.

### Without an invite

Pin the cluster's root fingerprint (printed by `init`) in the second machine's
`~/.config/syncroh/syncroh.toml`:

```toml
[device]
name = "nas"

[cluster]
root = "sha384:…"
```

Then start it and print its entry for the spec:

```sh
syncroh run &
syncroh device key          # prints a [[device]] block
```

Back on the first machine, add that block, then share the folder:

```sh
syncroh cluster export spec/       # writes cluster.toml
$EDITOR spec/cluster.toml          # paste the [[device]] block
syncroh cluster diff spec/
syncroh cluster apply spec/
syncroh folder share photos nas    # shares photos between this device and nas, and applies it
```

The second machine enrolls itself when the first one connects; no secret moves. Add the folder
there with `syncroh folder add photos /srv/photos`.

### Where the device key lives

`[device] key_backend` (default `auto`) picks it once, at first start, and syncroh records the
choice; it never switches silently:

| Value | Where |
| --- | --- |
| `auto` | A configured `key_file`; else what was recorded; else an existing `device.key` in the state directory; else the OS keychain when one is available; else `device.key` in the state directory. |
| `keychain` | The macOS Keychain, or on Linux the Secret Service (needs `DBUS_SESSION_BUS_ADDRESS` and an unlocked default collection, so a desktop session, not a system service). |
| `file` | `key_file`, or `device.key` in the state directory. |
| `tpm` | A TPM2-sealed systemd credential (NixOS `tpm.enable`). |

`syncroh status` names the store in use. `syncroh device key store-in-keychain` moves a
state-directory key into the keychain without changing the device's identity, then deletes the
file; a `key_file` you manage is never moved or deleted.

### Web UI

The daemon serves a web UI on this machine only, at `127.0.0.1:7317` by default. Run
`syncroh ui` to open it: it asks the daemon for a one-time login link (one use, within 2
minutes) and opens your browser on a private file (owner-only, under `$XDG_RUNTIME_DIR/syncroh`)
that redirects to the link, so the token never appears in a command line. Sessions end after 30
minutes idle or 12 hours. On a server, run `syncroh ui --print`, open an ssh tunnel to
the port (`ssh -L 7317:127.0.0.1:7317 host`) and open the printed link locally; for the NixOS
system service use `sudo syncroh ui --print`. A daemon restart signs everyone out. Turn the UI
off with `[ui] enable = false` (NixOS and Home Manager: `ui.enable`) or move it with
`[ui] address` (loopback addresses only; give each daemon on one machine its own port).
Keyboard: `/` or Ctrl+K opens the command palette, `?` lists the keys.

### Platforms

Linux is supported. macOS builds and passes the test suite in CI; its socket path may be at
most 103 bytes. The `cross` dev shell checks macOS and Windows from Linux (see Development).

Windows works but is new and not yet tried on real computers beyond CI:

- Files live in `%LOCALAPPDATA%\syncroh` (`config\syncroh.toml` and `data`), the device key in the
  Windows Credential Manager, and the local API is a named pipe only you can open.
- Folders must be on an NTFS or ReFS drive in the computer, not on FAT, exFAT or a network drive.
- Symbolic links and names Windows cannot hold are listed by `syncroh status`, not created, so
  you cannot delete them from there. Exec bits stay as the other devices set them.
- Files that are only in the cloud (OneDrive "online-only") are neither downloaded nor synced.
- `syncroh service install` makes a logon task. There is no `--system` service.

## Headless setup on NixOS

Import the module from this flake and configure each host:

```nix
{
  inputs.syncroh.url = "git+https://…/syncroh";

  outputs = { nixpkgs, syncroh, ... }: {
    nixosConfigurations.nas = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        syncroh.nixosModules.default
        {
          services.syncroh = {
            enable = true;
            deviceName = "nas";
            clusterRoot = "sha384:…";            # from `syncroh init`
            keyFile = "/run/secrets/syncroh-key"; # optional; else generated on first start
            folders.photos.path = "/srv/photos";
          };
        }
      ];
    };
  };
}
```

What the module does:

- Generates a read-only `/etc/syncroh/syncroh.toml`. The daemon treats it as managed, so
  `folder add` and other edits refuse; change the Nix config instead.
- Runs a hardened `Type=notify` unit as its own `syncroh` user, with 0700 state and runtime
  directories. The unit waits for every folder's file system to be mounted.
- Creates a missing folder directory owned by `syncroh` with mode 0750. An existing directory
  keeps its owner and mode, so make sure `syncroh` can read and write it. The daemon makes the
  `.syncroh` marker itself when the folder first runs; a folder that already synced never runs
  in a directory it was not bound to, such as a bare mount point. If you restore or move the
  folder's files without `.syncroh/identity`, `status` shows the folder stopped; once the files
  are in place, `sudo syncroh folder rebind <id>` binds it again. The folder keeps its saved
  index, so any file missing from the directory then counts as deleted on every device, held
  by the delete guard when there are many.
- Installs a `syncroh` wrapper that runs CLI commands as the service user, so `sudo syncroh
  status` works.
- Hands `keyFile` over with `LoadCredential` (`keyFileViaCredential = true`, the default), so the
  key file may stay root-owned, as sops-nix and agenix create it.
- With `tpm.enable = true`, seals the device key into the TPM (`systemd-creds`, no PCR binding
  unless you list `tpm.pcrs`): a root `syncroh-keyseal` unit seals `keyFile`, keeping the
  device's identity, or a fresh key, and removes the plain file once syncroh is ready with the
  sealed one, and only while it still holds the sealed key (checked against
  `/var/lib/syncroh-key/device-key.sha384`); a `keyFile` holding a different key is kept, with a
  warning. Until that first ready start, turning `tpm.enable` off again goes back to the key
  file. Older plaintext copies may remain in backups, and a secret manager that recreates
  `keyFile` on every activation keeps recreating it (it is removed again). If the TPM is
  cleared or replaced, add the machine as a new device; there is no key backup. `device key`
  then needs the running daemon.
- `clusterId` is needed only on a host enrolling after `syncroh root rotate`: set it to the
  cluster's first root, and `clusterRoot` to the current one.
- Opens no ports unless `openFirewall = true`, which needs a fixed `network.port` and also opens
  mDNS. Connections still work through the firewall because each side dials out.

### Device keys from a secrets repository

To keep a server's identity across reinstalls, create its key once and store it with sops or
agenix:

```sh
syncroh device keygen syncroh-key --name nas   # also prints the [[device]] block
```

### Creating the cluster on a NixOS host

The module needs `clusterRoot` before the service can run, so the root comes first:

1. Get recovery words and their root fingerprint with a throwaway config and state directory,
   on any machine. Plain `init` generates new words and shows them once; with words you
   already have, add `--words-file <file>`:

   ```sh
   syncroh --config /tmp/scratch/syncroh.toml --state-dir /tmp/scratch/state init --name scratch
   ```

   Write the words down, note the printed `root sha384:…`, and delete `/tmp/scratch`.
2. Set `services.syncroh.clusterRoot` to that fingerprint and deploy the host.
3. Put the words in a file owned by `syncroh` with mode 0600, in a directory `syncroh` can
   read (the wrapper runs `init` as `syncroh`), then run `init` once with the service stopped:

   ```sh
   sudo install -m 600 -o syncroh -g syncroh /dev/null /run/syncroh-words
   sudoedit /run/syncroh-words        # the 24 words
   sudo systemctl stop syncroh
   sudo syncroh init --words-file /run/syncroh-words
   sudo rm /run/syncroh-words
   sudo systemctl start syncroh
   ```

With `keyFileViaCredential = true` the credential exists only while the service runs. On the
host where you run `init`, either set `keyFileViaCredential = false` (the key file must then be
owned by `syncroh` with mode 0600) or leave `keyFile` unset.

### Adding a host

1. Deploy the host with `clusterRoot` set. To reach the admin without relays, list its address:

   ```nix
   services.syncroh.network = {
     relays = "none";
     addresses."<admin endpoint id>" = [ "192.0.2.10:4100" ];
   };
   ```

2. Print its entry: `sudo syncroh device key`.
3. On an admin: `syncroh cluster export spec/`, add the entry and share folders, then
   `syncroh cluster diff spec/` and `syncroh cluster apply spec/`. On a NixOS admin the
   wrapper runs these as `syncroh`, so `spec/` must be readable and writable by `syncroh`
   (for example `sudo install -d -m 700 -o syncroh -g syncroh /var/tmp/spec`).

`syncroh config check spec/` validates a spec directory offline, for example in CI.

A host whose `syncroh.toml` the module manages cannot `device join` an invite: the config is
read-only and `clusterRoot` is required. Pin the root as above instead.

### After rotating the recovery words

`syncroh root rotate` updates the pin on the machine that runs it. On every other device set
`[cluster] root` (NixOS: `clusterRoot`) to the printed new root; until then `status` warns.

## Home Manager (Linux and macOS)

```nix
imports = [ inputs.syncroh.homeManagerModules.default ];
services.syncroh = {
  enable = true;
  deviceName = "laptop";
  clusterRoot = "sha384:…";
  folders.notes.path = "/home/alice/notes";
  tray.enable = true;                      # the tray icon; off by default
};
```

- Linux: `syncroh run` is a systemd user service with its config in
  `~/.config/syncroh/syncroh.toml`. For the daemon to start at boot without a login, turn on
  lingering (`users.users.<name>.linger = true` on NixOS). The tray icon starts and stops with
  `graphical-session.target`, which your desktop or compositor must start.
- macOS (Apple chips only, as nixpkgs no longer supports Intel): both are launchd agents, with the
  config and `logs/` in `~/Library/Application Support/syncroh`. Not tried on a real Mac yet.

Run the CLI as yourself, without `--system`. `keyBackend` defaults to `auto`, so the key goes to the keychain when one is reachable.
The user daemon serves its web UI on `127.0.0.1:7318` by default (the NixOS system service
uses `7317`), so both can run on one machine; set `services.syncroh.ui.address` to choose
another loopback port. If the port is taken, the daemon logs a warning and runs without the
web UI.

## Development

```sh
nix fmt                                              # format the Nix files
nix develop -c cargo test --workspace
nix develop -c sh -c 'PROPTEST_CASES=1024 cargo test --release -p syncroh-core --test sim'
# transfer benchmarks (1 GiB by default; SYNCROH_BENCH_MIB sets the size)
nix develop -c cargo test --release -p syncroh-node --test bench_m4 -- --ignored --nocapture --test-threads=1
nix build .#checks.x86_64-linux.syncroh-two-nodes   # NixOS VM test
nix build .#checks.x86_64-linux.syncroh-trial       # two-VM trial: poor link, cut link, sleep, power cut, mass delete, rotation, send-only
nix build .#checks.x86_64-linux.syncroh-tpm         # TPM-sealed device key in a VM
nix build .#checks.x86_64-linux.syncroh-keychain    # device key in a GNOME keyring
nix build .#checks.x86_64-linux.syncroh-pairing     # two VMs pair with an invite link
nix build .#checks.x86_64-linux.syncroh-home        # the Home Manager services, daemon and tray icon
nix build .#checks.x86_64-linux.syncroh-home-macos  # what the Home Manager module sets up on macOS
nix build .#checks.x86_64-linux.syncroh-service     # `syncroh service` with the real systemd
nix build .#checks.x86_64-linux.syncroh-tray        # the tray icon in a headless desktop
nix build .#checks.x86_64-linux.syncroh-speed       # three VMs on capped links: two holders beat one, two receivers share
# cargo check for macOS and Windows, and of the phone app for iOS; zig compiles the C code in build scripts
for t in aarch64-apple-darwin x86_64-pc-windows-gnu; do
  RUSTFLAGS='-D warnings' nix develop .#cross -c cargo check --locked --workspace --all-targets --target $t
done
nix develop .#cross -c cargo check --locked -p syncroh-phone-app --target aarch64-apple-ios
# the phone app for Android (`apps/phone/.nsh/out/syncroh.apk`)
nix develop .#android -c apps/phone/build.py package --target android --abi arm64-v8a
# its tests on an emulator that is gone afterwards (needs /dev/kvm); also -30, -36
nix develop .#android -c apps/phone/build.py package --target android --abi x86_64
nix develop .#android -c apps/phone/android/test/test_programs.py target/phone/programs
nix develop .#android-emulator-37 -c apps/phone/android/test/emulator.py apps/phone/android/test/device_test.py --apk apps/phone/.nsh/out/syncroh.apk --programs target/phone/programs
# the phone app for iOS, on a Mac with Xcode, and its test in a simulator
nix build .#nsh --out-link target/nsh
PATH="$PWD/target/nsh/bin:$PATH" apps/phone/build.py package --target ios-simulator
apps/phone/ios/test/simulator_test.py apps/phone/.nsh/out/syncroh.app
nix run .#sim-sweep                                 # large simulator sweep, before a release; uses the cargo on PATH
```

### Releases

A tag `v*` runs `.github/workflows/release.yml`. It fails when the tag is not the version in
`Cargo.toml`, tests the Windows installer, and makes a draft release with `SHA256SUMS` and build
attestations, which GitHub offers only for public repositories on most plans. You publish the draft.
`gh workflow run release.yml -f dry_run=true` builds and tests the same files without a release.

- Linux programs are built in the `manylinux_2_28` image: they need glibc 2.28 or later and no other
  library. `packaging/linux/archive.py` checks that.
- An APK needs your signing key in the repository secrets `ANDROID_KEYSTORE_BASE64` and
  `ANDROID_KEYSTORE_PASSWORD`; without them a release has none. Make it once and keep a copy offline,
  because Android accepts updates only with the same key:
  `keytool -genkeypair -keystore release.keystore -alias syncroh -keyalg RSA -keysize 4096 -validity 20000`.
- The run's artifact `package-managers` holds the Homebrew and winget files with the version and the
  checksums filled in (`packaging/fill.py`). Copy `syncroh-app.rb` into `Casks/` and `syncroh.rb`
  (the command only) into `Formula/` of your tap; both install the `syncroh` command, so people pick
  one. Check the winget files with `winget validate` and open a pull request in `microsoft/winget-pkgs`.
- The icons and the version of the Windows programs come from `nix build .#icons` and
  `nix build .#windows-resources`; a plain `cargo build` has neither.

```sh
# Syncroh.app, on a Mac
nix build .#icons && cargo build --release -p syncroh -p syncroh-tray
packaging/macos/bundle.py --bin-dir target/release --icon result/syncroh.icns --out .
```

The Windows installer is `packaging/windows/syncroh.nsi`, built on any system with NSIS; its first
lines show how. `packaging/windows/test_installer.py` installs, updates and uninstalls it, on a CI
machine or under Wine.

## License

MPL-2.0. See [LICENSE](LICENSE).
