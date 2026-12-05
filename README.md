# OpenVPN Cockpit (CLI & TUI)

**English** | [Bahasa Indonesia](README.id.md)

An interactive Python CLI and TUI application powered by `uv`, `Textual`, and `Rich` to manage, monitor, and diagnose OpenVPN connections in real time.

![OpenVPN Cockpit TUI](docs/screenshots/tui-cockpit.svg)

## Key Features

- **4-pane TUI Cockpit**: split into **Profiles** (switch `.ovpn` profiles inline), **Tunnel & Health** (state, active profile, endpoint, `tun0` IP, public IP, PID, uptime, `sudo` status, health verdict), **Traffic** (real-time RX/TX sparkline graphs and transfer totals), and a tabbed main pane.
- **4-tab main workspace**:
  - **Logs**: live log viewer for `logs/openvpn.log` with color-coded connection states, warnings, and errors.
  - **Config**: non-secret `.ovpn` directive summary without exposing certificates or private keys.
  - **Routes**: active routes on the `tun0` interface.
  - **Health**: layered network diagnostics directly inside the TUI.
- **Layered network diagnostics**: probes LAN, ISP, VPN tunnel, and DNS layers to isolate the root cause (`HEALTHY`, `LAN`, `ISP`, `VPN`, or `UNKNOWN`) with actionable recovery recommendations.
- **Full non-interactive CLI**: `up`, `down`, `restart`, `status`, `log`, `profiles`, and `diagnose` subcommands with `--json` output for automation and `--no-follow` to return immediately after `up`/`restart`.
- **Persistent application logging**: records connection actions, profile switches, diagnostic summaries, and errors in `logs/app.log` with automatic 512 KB x 5 rotation.
- **Credential-safe by design**: `.vpnpass` is only checked for existence and never read into memory. The `.ovpn` parser skips all XML certificate/private-key blocks, and `.ovpn` files live in `profiles/` which is ignored by Git.

## Prerequisites & Setup

- Linux with `openvpn`, `ip`, `pgrep`, `ping`, `getent`, `curl`, and `sudo` access.
- `uv` (Python 3.14 pinned in `.python-version`).
- Place your client `.ovpn` profile files into `profiles/` before running the app. By default, it looks for `profiles/client.ovpn` first; if not found, it automatically picks the first `.ovpn` file alphabetically in `profiles/` (or specify one manually via `--config`). Everything inside `profiles/` is ignored by Git via `.gitignore`, except `profiles/.gitkeep`.
- Create the private-key passphrase file `.vpnpass` at the project root with `600` permissions:

```bash
install -m 600 /dev/null .vpnpass
nano .vpnpass
```

## Installation with `uv`

### From GitHub Releases (Recommended)

Install directly from a SemVer release tag without cloning the repository:

```bash
uv tool install git+https://github.com/fajar7xx/openvpn-cockpit.git@v0.1.0
```

### From Local Source (Editable)

Sync project dependencies:

```bash
UV_LINK_MODE=copy uv sync --frozen
```

Install the global `openvpn-cockpit` command (editable mode) so you can run it from any directory:

```bash
uv tool install --editable --python 3.14 .
```

To uninstall the global command later:

```bash
uv tool uninstall openvpn-cockpit
```

## Usage

### 1. Interactive TUI Mode (Default)

Run from any directory:

```bash
openvpn-cockpit
```

Or directly from the project folder:

```bash
./vpn-tui
```

Before entering the TUI screen, the app runs `sudo -v` once if no `sudo` session is cached. To open the TUI in monitor mode without a `sudo` prompt:

```bash
openvpn-cockpit tui --no-sudo-check
```

Exiting the TUI (`q`) leaves the background OpenVPN process running.

#### TUI Keyboard Shortcuts

| Key | Action |
| :--- | :--- |
| `u` | Connect VPN in the background |
| `d` | Disconnect VPN |
| `r` | Restart VPN connection |
| `i` | Refresh public IP |
| `x` | Run layered network diagnostics (Health tab) |
| `p` | Focus the `.ovpn` profiles pane |
| `j` / `k` | Move down / up in the profiles list |
| `Enter` | Select and activate the highlighted `.ovpn` profile |
| `1`-`4` / `Tab` | Switch focus between panes (Profiles, Tunnel, Traffic, Main) |
| `[` / `]` | Switch to previous / next tab (Logs, Config, Routes, Health) |
| `z` | Zoom / unzoom the main pane |
| `f` | Toggle log auto-follow (`ON` / `OFF`) |
| `c` | Clear on-screen log output |
| `q` | Quit the TUI (VPN stays connected) |

### 2. Non-Interactive CLI Mode

| Command | Description |
| :--- | :--- |
| `openvpn-cockpit up` | Start VPN in the background, show status, then follow logs |
| `openvpn-cockpit up --no-follow` | Start VPN in the background and return to the shell immediately |
| `openvpn-cockpit down` | Stop the OpenVPN process and clean up the PID file |
| `openvpn-cockpit restart` | Stop and restart VPN, then follow logs |
| `openvpn-cockpit restart --no-follow` | Restart VPN without following logs afterward |
| `openvpn-cockpit status` | Display status table, `tun0` IP, public IP, and uptime |
| `openvpn-cockpit status --json` | Output status in JSON format |
| `openvpn-cockpit status --no-ip` | Display status without checking the public IP |
| `openvpn-cockpit log` | Show the last 50 lines of `logs/openvpn.log` |
| `openvpn-cockpit log -n 100 -f` | Show the last 100 lines and follow logs in real time |
| `openvpn-cockpit profiles` | List all `.ovpn` profiles detected in `profiles/` |
| `openvpn-cockpit diagnose` | Run layered LAN/ISP/VPN/DNS diagnostics in a table |
| `openvpn-cockpit diagnose --json` | Output diagnostic report as JSON (exits with code `1` if disrupted) |

#### Global Options

```bash
openvpn-cockpit --config /path/to/profile.ovpn status
openvpn-cockpit --dir /path/to/vpn-folder profiles
```

## Logs & Logrotate

| File | Contents |
| :--- | :--- |
| `logs/openvpn.log` | OpenVPN daemon logs (handshake, auth, disconnects, reconnects). Appended via `--log-append` so history is preserved across `up` runs. Owned by root and read via `sudo`. |
| `logs/app.log` | Application logs: `up`/`down`/`restart` actions, profile switches, `diagnose` summaries, errors, and crashes. Auto-rotated at 512 KB x 5 files. |

All logs live under `logs/` and are ignored by Git.
To rotate `logs/openvpn.log`, copy `logrotate/openvpn-cockpit` to `/etc/logrotate.d/` and adjust the project path.

## Development & Testing

Run the full suite of unit, CLI, diagnostics, logging, and headless TUI tests:

```bash
uv run --frozen --no-sync pytest -v
```

## Project Structure

```text
.
├── .gitignore                 # Ignores .vpnpass, *.ovpn, profiles/* (except .gitkeep), logs/
├── .python-version            # Pins Python 3.14 for uv
├── README.md                  # Main documentation (English)
├── README.id.md               # Indonesian documentation
├── pyproject.toml             # Project metadata, dependencies, and CLI entrypoint
├── uv.lock                    # Deterministic dependency lockfile
├── vpn-tui                    # Quick uv-based launcher wrapper
├── docs/
│   └── screenshots/
│       └── tui-cockpit.svg    # TUI Cockpit screenshot (simulated data)
├── logrotate/
│   └── openvpn-cockpit        # Sample logrotate config for logs/openvpn.log
├── profiles/
│   └── .gitkeep               # Directory for .ovpn profile files (ignored by Git)
├── src/openvpn_cockpit/
│   ├── applog.py              # Rotating application logger and global excepthook
│   ├── cli.py                 # argparse entrypoint and Rich table/JSON output
│   ├── diagnostics.py         # Layered network diagnostics (LAN, ISP, VPN tunnel, DNS)
│   ├── models.py              # VpnState state machine, default config resolver, domain dataclasses
│   ├── runner.py              # Subprocess adapter with non-blocking sudo -n
│   ├── service.py             # OpenVPN lifecycle control, .ovpn parser, traffic, and routes
│   └── tui.py                 # 4-pane Textual TUI cockpit and live log viewer
└── tests/
    ├── test_applog.py         # Rotating application logger tests
    ├── test_cli.py            # CLI subcommand and JSON output tests
    ├── test_diagnostics.py    # LAN/ISP/VPN/DNS fault isolation tests
    ├── test_service.py        # State machine, lifecycle, profile discovery, and parser tests
    └── test_tui.py            # Headless TUI interaction tests with Pilot
```
