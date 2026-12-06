# syncroh

Post-quantum peer-to-peer folder sync. Devices sync folders directly over
[iroh](https://iroh.computer) with ML-KEM-1024 and ML-DSA-87. Membership and sharing are
declared in a signed cluster spec, and access is policy as code with Cedar.

Status: first milestone, not released. The wire and storage formats may still change.

- Declarative: each device has a `syncroh.toml`; the cluster is a `cluster.toml` plus `*.cedar`
  files you can keep in git.
- One binary, CLI first; a local API for future UIs.
- Safe by default: replaced and deleted files go to `.syncroh/trash`, concurrent edits make
  conflict copies, and mass deletes pause a folder until you confirm.

Read [docs/threat-model.md](docs/threat-model.md) before trusting it with your files, and
[docs/cluster-spec.md](docs/cluster-spec.md) for the spec format.

## Build

```sh
nix build .#syncroh          # binary in ./result/bin/syncroh
nix develop -c cargo build   # or with the pinned toolchain from rust-toolchain.toml
```

## Quick start (two machines, CLI)

On the first machine:

```sh
syncroh init                # creates the cluster; shows 24 recovery words once
syncroh run &               # the daemon; or run it under your service manager
syncroh folder add photos ~/Photos
```

Write the recovery words down. They are the only way to make another device an admin.

On the second machine, pin the cluster's root fingerprint (printed by `init`) in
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

Back on the first machine, add that block and share the folder:

```sh
syncroh cluster export spec/       # writes cluster.toml
$EDITOR spec/cluster.toml          # paste the [[device]] block; add "nas" to the folder
syncroh cluster diff spec/
syncroh cluster apply spec/
```

The second machine enrolls itself when the first one connects; no secret moves. Add the folder
there with `syncroh folder add photos /srv/photos`. Check progress with `syncroh status` and
`syncroh sync`.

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
  directories, and creates each folder with its `.syncroh` marker.
- Installs a `syncroh` wrapper that runs CLI commands as the service user, so `sudo syncroh
  status` works.
- Hands `keyFile` over with `LoadCredential` (`keyFileViaCredential = true`, the default), so the
  key file may stay root-owned, as sops-nix and agenix create it.
- Opens no ports unless `openFirewall = true`, which needs a fixed `network.port` and also opens
  mDNS. Connections still work through the firewall because each side dials out.

### Device keys from a secrets repository

To keep a server's identity across reinstalls, create its key once and store it with sops or
agenix:

```sh
syncroh device keygen syncroh-key --name nas   # also prints the [[device]] block
```

### Creating the cluster on a NixOS host

`init` runs once, with the service stopped:

```sh
sudo systemctl stop syncroh
sudo syncroh init
sudo systemctl start syncroh
```

With `keyFileViaCredential = true` the credential exists only while the service runs. On the
host where you run `init`, either set `keyFileViaCredential = false` (the key file must then be
owned by `syncroh` with mode 0600) or leave `keyFile` unset.

For automation, `init --words-file <file>` reads existing words from an owner-only file instead
of generating them.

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
   `syncroh cluster diff spec/` and `syncroh cluster apply spec/`.

`syncroh config check spec/` validates a spec directory offline, for example in CI.

## Development

```sh
nix develop -c cargo test --workspace
nix develop -c sh -c 'PROPTEST_CASES=1024 cargo test --release -p syncroh-core --test sim'
nix build .#checks.x86_64-linux.syncroh-two-nodes   # NixOS VM test
```

## License

MPL-2.0. See [LICENSE](LICENSE).
