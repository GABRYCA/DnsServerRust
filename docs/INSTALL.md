# Installing tdns

`tdns` is the TechnitiumDNSRust DNS server. This guide covers the supported
installation methods:

- [Ubuntu/Debian install script](#ubuntudebian-install-script)
- [Docker](#docker)
- [Windows service](#windows-service)
- [Docker Desktop on Windows](#docker-desktop-on-windows)
- [ARM64 images with buildx](#arm64-images-with-buildx)
- [From source](#from-source)

After installing, see [OPERATIONS.md](OPERATIONS.md) for configuration,
permissions, health checks, logs and troubleshooting.

## Ubuntu/Debian install script

The script targets Ubuntu and Debian (systemd). It must run as root.

```sh
# Download, inspect, then run (never pipe a remote script straight into sh)
curl -fsSLO https://raw.githubusercontent.com/GABRYCA/DnsServerRust/master/scripts/install.sh
less install.sh
sudo sh install.sh
```

Install a specific release instead of the latest:

```sh
sudo VERSION=v0.11.1 sh install.sh
```

Release archives are built automatically by GitHub Actions. A push to `master`
that changes the workspace version creates the `v<version>` tag and starts the
Release workflow. The `Tag release` workflow also checks on every push that
the release has both Linux archives (`linux-x86_64` and `linux-aarch64`) and
their `.sha256` files, and starts the release again if they are missing. Older
releases use the Rust target triple names (`x86_64-unknown-linux-gnu` and
`aarch64-unknown-linux-gnu`); the workflows and the installer still accept
them.

What it does:

1. Detects `x86_64` or `aarch64` with `uname -m`.
2. Resolves the release (latest via the GitHub API, falling back to the
   `releases/latest` redirect when the API is rate limited, or `VERSION`).
3. Downloads `tdns-<version>-<platform>.tar.gz` (for example
   `tdns-v0.11.1-linux-x86_64.tar.gz`) from GitHub Releases and verifies its
   SHA-256 checksum (refuses to install unverified unless
   `ALLOW_UNVERIFIED=1`). Releases before 0.6.4 use the Rust target name
   (for example `tdns-v0.6.3-x86_64-unknown-linux-gnu.tar.gz`); the script
   falls back to it automatically.
4. Installs `/usr/local/bin/tdns`.
5. Creates the `tdns` system user/group (idempotent) and the directories
   `/etc/tdns` (with `zones/` and `blocklist-cache/`) and `/var/log/tdns`.
6. On a fresh install, generates the admin password once and writes it as a
   one-time seed to `/etc/tdns/tdns.env` (read by the systemd unit); the seed
   file is removed after the password hash is stored in `auth.json`.
7. Writes a sample `/etc/tdns/tdns.toml` **only if it does not exist**. The
   sample `[api] listen` defaults to `0.0.0.0:5380`, so the web console is
   reachable on the LAN right away; set `API_LISTEN=127.0.0.1:5380` on the
   first install to keep it on loopback only. The sample also sets
   `[blocklist] cache_dir` and `[logging] max_file_days = 30`.
8. Installs `packaging/systemd/tdns.service` and runs `systemctl daemon-reload`.
9. On a fresh install, enables and starts the `tdns` service and prints the
   admin username and generated password at the end of the install. On an
   existing installation, restarts a running `tdns` service so it uses the new
   binary. If it does not stay active, the previous binary and unit are
   restored. Existing configuration, auth state, zones and logs stay.

To update an existing installation, run the same script again:

```sh
sudo sh install.sh               # latest release
sudo VERSION=v0.11.1 sh install.sh  # or a specific release
```

The script keeps `/etc/tdns`, so configuration, users, zones and logs are not
lost. A running service is restarted automatically; a stopped service stays
stopped and the script prints how to start it. If the service does not come
back with the new binary, the script restores the previous binary and unit.

A fresh install already enables and starts the service and prints the admin
password. Check the result with:

```sh
systemctl status tdns
journalctl -u tdns -n 50 --no-pager
tdns healthcheck --url http://127.0.0.1:5380/health
```

The web console/API is at `http://<server-ip>:5380` by default (`[api] listen
= "0.0.0.0:5380"`), so another device on the LAN can open it directly; allow
tcp/5380 in the firewall if one is active. Sign in as `admin` with the
password printed at the end of the install. To keep the console on loopback
only, set `[api] listen = "127.0.0.1:5380"` in `/etc/tdns/tdns.toml` and run
`sudo systemctl restart tdns`.

DNS recursion works from the root servers without forwarders; configure
forwarders in the console under Settings → Proxy & Forwarders only when you
want them.

If `systemctl status tdns` shows `cannot bind 0.0.0.0:53: Address already in
use`, another resolver owns port 53 (often the `systemd-resolved` stub
listener). Stop it or set `DNSStubListener=no` in
`/etc/systemd/resolved.conf`, then restart `systemd-resolved` and `tdns`. See
[OPERATIONS.md](OPERATIONS.md#port-53-already-in-use). The installer also warns
about port 53 listeners it finds.

### Uninstall

`scripts/uninstall.sh` removes what the installer added: stops and disables the
systemd unit, deletes `/usr/local/bin/tdns`, `/etc/tdns` (configuration, auth
state, zones), `/var/log/tdns`, and the `tdns` user and group.

```sh
curl -fsSLO https://raw.githubusercontent.com/GABRYCA/DnsServerRust/master/scripts/uninstall.sh
less uninstall.sh
sudo sh uninstall.sh
```

Pass `--keep-config` to remove only the service and the binary and keep
`/etc/tdns`, `/var/log/tdns` and the `tdns` user. Run it before a clean
reinstall when you want a fresh sample configuration.

Prerequisites: `curl` or `wget`, `tar`, `sha256sum` (coreutils), `passwd`
(`useradd`/`groupadd`) and systemd.

Linux release binaries are built in the Debian 12 container, so they require
glibc **2.36+** (Debian 12+, Ubuntu 23.04+). On older distributions use the
multi-arch Docker image or build from source.

## Docker

The image is multi-arch (`linux/amd64`, `linux/arm64`) and runs as uid/gid `10001`.
Docker's default `net.ipv4.ip_unprivileged_port_start=0` lets it bind port 53 without
extra capabilities; the API is published on loopback only.

### Compose (recommended)

```sh
git clone https://github.com/GABRYCA/DnsServerRust.git
cd DnsServerRust
# Optionally set TDNS_ADMIN_PASSWORD in docker-compose.yml
docker compose up -d --build
docker compose logs -f tdns
```

The web console/API is on <http://127.0.0.1:5380>, DNS on port 53, and state
lives in the `tdns-data` volume mounted at `/etc/tdns`.

### docker build / docker run

```sh
docker build -t tdns .
docker run -d --name tdns \
  --restart unless-stopped \

  -p 53:53/udp -p 53:53/tcp -p 127.0.0.1:5380:5380 \
  -v tdns-data:/etc/tdns \
  tdns
```

Or use a published image:

```sh
docker run -d --name tdns \
  --restart unless-stopped \

  -p 53:53/udp -p 53:53/tcp -p 127.0.0.1:5380:5380 \
  -v tdns-data:/etc/tdns \
  ghcr.io/gabryca/dnsserverrust:latest
```

Edit the configuration inside the volume by copying it out and back:

```sh
docker cp tdns:/etc/tdns/tdns.toml ./tdns.toml
# edit ./tdns.toml
docker cp ./tdns.toml tdns:/etc/tdns/tdns.toml
docker restart tdns
```

## Windows service

On Windows `tdns` can register itself with the Service Control Manager. Run
these commands from an elevated (Administrator) PowerShell prompt; the
configuration file is required so the service knows what to load and is
validated at install time.

```powershell
tdns --config C:\tdns\tdns.toml service install
tdns service start
tdns service status
tdns service stop
tdns service uninstall
```

- `service install` registers the service as `tdns` (display name
  `TechnitiumDNSRust`) with start type `auto`, running as `LocalSystem`.
  Use `--name`, `--display-name`, `--description` and
  `--start manual|disabled` to customise it. The configuration path is
  stored as an absolute path in the service command line. The SCM failure
  recovery actions restart the service after 5 seconds when it stops with
  an error, including a restart requested from the web console.
- The service starts in the configuration file's directory, so relative
  paths in the config (`zones.dir`, `api.auth_file`, `server.stats_file`,
  `cache.persist_file`, app folders) resolve next to the configuration file
  instead of `C:\Windows\System32`.
- A service has no console: configure `[logging]` with a `file` path (and
  set `console = false`) to capture logs.
- `service stop` asks the service to shut down gracefully; the server
  cancels its tasks, persists stats/cache when configured, and reports
  stopped. `service restart` stops then starts it. `service status` prints
  the state and process id. `service uninstall` stops the service when
  running and removes it from the SCM.
- Settings that need a restart show a **Restart server** button in the web
  console (`POST /api/restart`). The server stops cleanly and the service
  manager starts it again: systemd `Restart=on-failure`, Windows service
  recovery, or the Docker restart policy. Sessions are kept in memory, so
  sign in again after a restart. A foreground `tdns serve` run exits and
  must be started again by hand.
- `tdns service run` is the internal entry point launched by the SCM; it
  refuses to run outside the Service Control Manager — use `tdns serve` for
  a foreground server.

## Docker Desktop on Windows

1. Install Docker Desktop with the WSL2 backend and start it.
2. Clone the repository in PowerShell or a WSL shell.
3. From the repository directory:

   ```powershell
   docker compose up -d --build
   docker compose logs -f tdns
   ```

4. Open <http://localhost:5380> for the web console.

Notes for Windows:

- Port 53 is sometimes occupied by another service or by a DNS container.
  Check with `netstat -ano | findstr :53`; if needed change the host side of the
  mapping (for example `"5353:53/udp"`) and query `127.0.0.1:5353`. To change
  the port tdns listens on inside the container, set
  `TDNS_LISTEN=0.0.0.0:5353` and map `53:5353/udp`/`53:5353/tcp`.
- The `tdns-data` volume stores configuration and zones; it survives
  `docker compose down` and is only removed with `docker compose down -v`.
- To use the DNS server from Windows itself, point the adapter's DNS at
  `127.0.0.1` (or the WSL address when the container runs there).
- Windows Firewall may ask for permission the first time the ports are
  published; allow private networks only.

## ARM64 images with buildx

The Dockerfile builds on the target platform, so an ARM64 build works with
buildx + QEMU/binfmt. Docker Desktop already provides binfmt; on a Linux host
install it once:

```sh
docker run --privileged --rm tonistiigi/binfmt --install arm64
```

Build a local ARM64 image:

```sh
docker buildx create --name multiarch --driver docker-container --use
docker buildx build --platform linux/arm64 -t tdns:arm64 --load .
```

Build and push both architectures:

```sh
docker login ghcr.io
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  -t ghcr.io/gabryca/dnsserverrust:dev \
  --push .
```

Cross-platform builds are emulated and therefore much slower; prefer a native
ARM64 host (or a native arm64 runner in CI) when possible. The release
workflow and `scripts/install.sh` already handle ARM64 for Raspberry Pi OS
64-bit and other aarch64 distributions.

## From source

Requirements:

- Rust 1.88 or newer (the workspace `rust-version`); `rust-toolchain.toml`
  selects the stable channel.
- A C toolchain and CMake for `aws-lc-rs` (the rustls crypto provider):
  `build-essential cmake` on Debian/Ubuntu, Visual Studio Build Tools + CMake +
  NASM on Windows, Xcode command line tools + CMake on macOS.

```sh
git clone https://github.com/GABRYCA/DnsServerRust.git
cd DnsServerRust
cargo build --locked --release -p tdns --bin tdns
```

The binary is `target/release/tdns` (`tdns.exe` on Windows). Run it directly:

```sh
./target/release/tdns serve --config ./tdns.toml
```

Or install it like the script does:

```sh
sudo install -m 0755 target/release/tdns /usr/local/bin/tdns
getent group tdns >/dev/null || sudo groupadd --system tdns
id -u tdns >/dev/null 2>&1 || sudo useradd --system --gid tdns --home-dir /etc/tdns --shell /usr/sbin/nologin tdns
sudo install -d -m 0750 -o tdns -g tdns /etc/tdns /etc/tdns/zones /var/log/tdns
sudo /usr/local/bin/tdns config-init --config /etc/tdns/tdns.toml
sudo chown root:tdns /etc/tdns/tdns.toml && sudo chmod 0640 /etc/tdns/tdns.toml
# edit /etc/tdns/tdns.toml if port 53 is already in use
sudo install -m 0644 packaging/systemd/tdns.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tdns
```

For a development run with logging:

```sh
TDNS_LOG_LEVEL=debug cargo run -p tdns -- serve --config tdns.toml
```

## Verifying the install

```sh
tdns healthcheck --url http://127.0.0.1:5380/health
dig @127.0.0.1 example.com
```

If the API is disabled the health check cannot succeed; enable it in
`tdns.toml` or test DNS directly with `dig`.

## Uninstalling

```sh
sudo systemctl disable --now tdns
sudo rm /etc/systemd/system/tdns.service
sudo systemctl daemon-reload
sudo rm /usr/local/bin/tdns
# Keep /etc/tdns if you want to preserve configuration, zones and credentials.
```

For Docker: `docker compose down -v` (the `-v` also deletes the data volume).
