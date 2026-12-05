# OpenVPN Cockpit (CLI & TUI)

[English](README.md) | **Bahasa Indonesia**

Aplikasi Python CLI dan TUI interaktif berbasis `uv`, `Textual`, dan `Rich` untuk mengelola, memantau, dan mendiagnosis koneksi OpenVPN secara real-time.

![OpenVPN Cockpit TUI](docs/screenshots/tui-cockpit.svg)

## Fitur Utama

- **Cockpit TUI 4-panel**: tampilan terbagi atas panel **Profiles** (ganti profil `.ovpn` langsung secara inline), **Tunnel Info** (state, profil aktif, endpoint, IP `tun0`, IP publik, PID, uptime, status `sudo`), **Traffic** (grafik sparkline RX/TX dan total transfer real-time), serta panel utama bertab.
- **Panel utama 4 tab**:
  - **Logs**: live log viewer dari `logs/openvpn.log` dengan pewarnaan status koneksi, peringatan, dan error.
  - **Config**: ringkasan directive `.ovpn` non-rahasia tanpa menampilkan sertifikat atau kunci privat.
  - **Routes**: daftar rute aktif pada interface `tun0`.
  - **Health**: hasil diagnostik jaringan berlapis langsung di dalam TUI.
- **Diagnostik jaringan berlapis**: memeriksa lapisan LAN, ISP, tunnel VPN, dan DNS untuk memisahkan sumber gangguan (`HEALTHY`, `LAN`, `ISP`, `VPN`, atau `UNKNOWN`) beserta rekomendasi langkah perbaikan.
- **CLI non-interaktif lengkap**: subcommand `up`, `down`, `restart`, `status`, `log`, `profiles`, dan `diagnose` dengan dukungan output `--json` untuk otomasi serta `--no-follow` agar tidak menahan terminal setelah `up`/`restart`.
- **Logging aplikasi persisten**: setiap aksi koneksi, ganti profil, hasil diagnostik, dan error tercatat di `logs/app.log` dengan rotasi otomatis 512 KB x 5 file.
- **Aman terhadap kredensial**: file `.vpnpass` hanya diperiksa keberadaannya dan tidak pernah dibaca isinya. Parser `.ovpn` melewati seluruh blok XML sertifikat/kunci privat, dan seluruh file `.ovpn` disimpan di folder `profiles/` yang diabaikan Git.

## Prasyarat & Setup Awal

- Linux dengan `openvpn`, `ip`, `pgrep`, `ping`, `getent`, `curl`, dan akses `sudo`.
- `uv` (Python 3.14 terkunci di `.python-version`).
- Letakkan file profil `.ovpn` client Anda ke dalam folder `profiles/` sebelum menggunakan aplikasi. Profil default yang dicari lebih dulu adalah `profiles/client.ovpn`; jika tidak ada, aplikasi otomatis memakai file `.ovpn` pertama secara alfabetis di `profiles/` (atau tentukan manual lewat `--config`). Seluruh isi `profiles/` diabaikan oleh Git melalui `.gitignore`, hanya `profiles/.gitkeep` yang dilacak.
- Buat file passphrase private key `.vpnpass` di root proyek dengan izin `600`:

```bash
install -m 600 /dev/null .vpnpass
nano .vpnpass
```

## Instalasi dengan `uv`

### Dari GitHub Releases (Direkomendasikan)

Pasang langsung dari tag rilis SemVer tanpa perlu clone repository:

```bash
uv tool install git+https://github.com/fajar7xx/openvpn-cockpit.git@v0.1.0
```

### Dari Source Lokal (Editable)

Sinkronkan dependensi proyek:

```bash
UV_LINK_MODE=copy uv sync --frozen
```

Pasang perintah global `openvpn-cockpit` (mode editable) agar bisa dijalankan dari direktori mana saja:

```bash
uv tool install --editable --python 3.14 .
```

Untuk menghapus instalasi global di kemudian hari:

```bash
uv tool uninstall openvpn-cockpit
```

## Cara Penggunaan

### 1. Mode TUI Interaktif (Default)

Jalankan dari direktori mana saja:

```bash
openvpn-cockpit
```

Atau langsung dari folder proyek:

```bash
./vpn-tui
```

Sebelum masuk layar TUI, aplikasi akan menjalankan `sudo -v` sekali jika sesi `sudo` belum aktif. Untuk membuka TUI dalam mode monitor tanpa prompt `sudo`:

```bash
openvpn-cockpit tui --no-sudo-check
```

Keluar dari TUI (`q`) tidak mematikan proses OpenVPN yang berjalan di background.

#### Shortcut Keyboard di TUI

| Tombol | Aksi |
| :--- | :--- |
| `u` | Connect VPN di background |
| `d` | Disconnect VPN |
| `r` | Restart koneksi VPN |
| `i` | Refresh IP publik |
| `x` | Jalankan diagnostik jaringan berlapis (tab Health) |
| `p` | Fokus ke panel daftar profil `.ovpn` |
| `j` / `k` | Navigasi turun / naik pada daftar profil |
| `Enter` | Pilih dan aktifkan profil `.ovpn` yang disorot |
| `1`-`4` / `Tab` | Pindah fokus antar panel (Profiles, Tunnel, Traffic, Main) |
| `[` / `]` | Pindah ke tab sebelumnya / berikutnya (Logs, Config, Routes, Health) |
| `z` | Zoom / unzoom panel utama |
| `f` | Toggle auto-follow log (`ON` / `OFF`) |
| `c` | Bersihkan tampilan log di layar |
| `q` | Keluar dari TUI (VPN tetap berjalan) |

### 2. Mode CLI Non-Interaktif

| Perintah | Fungsi |
| :--- | :--- |
| `openvpn-cockpit up` | Menyalakan VPN di background, tampilkan status, lalu ikuti log |
| `openvpn-cockpit up --no-follow` | Menyalakan VPN di background lalu langsung kembali ke shell |
| `openvpn-cockpit down` | Mematikan proses OpenVPN dan membersihkan PID file |
| `openvpn-cockpit restart` | Mematikan lalu menyalakan kembali VPN, kemudian ikuti log |
| `openvpn-cockpit restart --no-follow` | Restart VPN tanpa mengikuti log setelahnya |
| `openvpn-cockpit status` | Menampilkan tabel status, `tun0`, IP publik, dan uptime |
| `openvpn-cockpit status --json` | Menampilkan status dalam format JSON |
| `openvpn-cockpit status --no-ip` | Menampilkan status tanpa pengecekan IP publik |
| `openvpn-cockpit log` | Menampilkan 50 baris terakhir dari `logs/openvpn.log` |
| `openvpn-cockpit log -n 100 -f` | Menampilkan 100 baris terakhir lalu mengikuti log real-time |
| `openvpn-cockpit profiles` | Menampilkan daftar seluruh file `.ovpn` yang terdeteksi di `profiles/` |
| `openvpn-cockpit diagnose` | Menjalankan diagnostik jaringan LAN/ISP/VPN/DNS dalam bentuk tabel |
| `openvpn-cockpit diagnose --json` | Menampilkan laporan diagnostik dalam format JSON (exit code `1` jika terganggu) |

#### Opsi Global

```bash
openvpn-cockpit --config /path/ke/profil.ovpn status
openvpn-cockpit --dir /path/ke/folder-vpn profiles
```

## Log & Logrotate

| File | Isi |
| :--- | :--- |
| `logs/openvpn.log` | Log daemon OpenVPN (handshake, auth, putus, reconnect). Ditambah dengan `--log-append`, tidak terhapus tiap `up`. Dimiliki root karena ditulis daemon dan dibaca via sudo. |
| `logs/app.log` | Log aplikasi: aksi `up`/`down`/`restart`, ganti profil, ringkasan `diagnose`, error, dan crash. Rotasi otomatis 512 KB x 5 file. |

Seluruh log berada di folder `logs/` dan diabaikan oleh Git.
Untuk merotasi `logs/openvpn.log`, salin `logrotate/openvpn-cockpit` ke `/etc/logrotate.d/` dan sesuaikan path proyek Anda.

## Pengembangan & Pengujian

Jalankan seluruh unit test, CLI test, diagnostics test, logging test, dan headless TUI test:

```bash
uv run --frozen --no-sync pytest -v
```

## Struktur Proyek

```text
.
├── .gitignore                 # Mengabaikan .vpnpass, *.ovpn, profiles/* (kecuali .gitkeep), logs/
├── .python-version            # Pin Python 3.14 untuk uv
├── README.md                  # Dokumentasi utama (Bahasa Inggris)
├── README.id.md               # Dokumentasi Bahasa Indonesia
├── pyproject.toml             # Konfigurasi proyek, dependensi, dan entrypoint CLI
├── uv.lock                    # Lockfile dependensi deterministik
├── vpn-tui                    # Wrapper launcher cepat berbasis uv
├── docs/
│   └── screenshots/
│       └── tui-cockpit.svg    # Screenshot tampilan TUI Cockpit (data simulasi)
├── logrotate/
│   └── openvpn-cockpit        # Contoh konfigurasi logrotate untuk logs/openvpn.log
├── profiles/
│   └── .gitkeep               # Tempat menyimpan file profil .ovpn (diabaikan Git)
├── src/openvpn_cockpit/
│   ├── applog.py              # Rotating file logger aplikasi dan global excepthook
│   ├── cli.py                 # Entrypoint argparse dan output tabel/JSON Rich
│   ├── diagnostics.py         # Diagnostik jaringan berlapis (LAN, ISP, VPN tunnel, DNS)
│   ├── models.py              # State machine VpnState, resolver config default, dan dataclass domain
│   ├── runner.py              # Adapter subprocess dengan sudo -n non-blocking
│   ├── service.py             # Kontrol lifecycle OpenVPN, parser .ovpn, traffic, dan rute
│   └── tui.py                 # Aplikasi cockpit Textual TUI 4-pane dan live log
└── tests/
    ├── test_applog.py         # Pengujian rotating logger aplikasi
    ├── test_cli.py            # Pengujian subcommand CLI dan output JSON
    ├── test_diagnostics.py    # Pengujian isolasi gangguan LAN/ISP/VPN/DNS
    ├── test_service.py        # Pengujian state machine, lifecycle, discovery profil, dan parser
    └── test_tui.py            # Pengujian interaksi TUI headless dengan Pilot
```
