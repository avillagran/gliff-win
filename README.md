# gliff-win

A native Windows server for **[Gliff](https://github.com/omacom/gliff)** — the fast, crisp, 4:4:4 remote desktop client for Linux.

Connect directly from your unmodified Linux `gliff` client to any Windows 10/11 PC with full-resolution **4:4:4 (AVC444)** H.264 color on the GPU (NVIDIA NVENC, AMD AMF, Intel QuickSync) and automatic CPU fallback — **no WSL, no Windows OpenSSH Server, no background Electron/Flutter bloat, and zero changes to the Linux `gliff` client.**

---

## Why gliff-win?

- **Zero-copy GPU 4:4:4 pipeline (default):** DXGI Desktop Duplication (`ID3D11Texture2D`) → D3D11 HLSL compute shader ([`shaders/split.hlsl`](shaders/split.hlsl), bit-exact port of `gliff-vk`'s `split.comp`) → dual Hardware H.264 encoders via Windows Media Foundation (`IMFDXGIDeviceManager`, High profile, CABAC, 8×8 DCT, `MaxQP=18` on luma).
- **Automatic CPU fallback:** If hardware encoding is unavailable (or with `--video cpu`), seamlessly falls back to upstream `gliff-sw` (OpenH264).
- **Embedded SSH server (`russh`) with interactive key approval:** Pure Rust, public-key authentication only (`authorized_keys`), running directly in the interactive desktop session — no Windows OpenSSH Server or WSL required. When a new Linux device connects with an unrecognized SSH key, Windows pops up a native confirmation dialog showing the source IP and SHA-256 fingerprint (defaults to **No**, auto-denies in 45s); click **Yes** to approve and save it permanently (or disable prompts with `--no-prompt-new-keys`).
- **Full control over Task Manager, UAC & Lock Screen:** Built-in `--install` registers `gliff-win` as a native Windows `SYSTEM` service (`GliffWin`) in `C:\Program Files\gliff-win\`, auto-starting on boot before login and switching automatically between the user desktop and the Windows Secure Desktop (`OpenInputDesktop` / `SetThreadDesktop`).
- **Effortless multi-monitor & combined desktop support:** Open individual monitors (`winpc`, `2@winpc`, `3@winpc`) in separate Gliff tabs, **or** connect to **`all@winpc`** (`--output all`) to composite every monitor zero-copy on the GPU into one continuous virtual desktop (drag icons and windows seamlessly across monitors!).
- **Native cursor, input & clipboard:** Hardware cursor shape/position from DXGI, evdev → PS/2 Set 1 scancode keyboard + clamped virtual-desktop absolute pointer via `SendInput`, and lazy bidirectional clipboard (UTF-8 text, PNG images, and files via `CF_HDROP`).
- **100% compatible with Linux Gliff:** Reuses upstream [`gliff-proto`](https://github.com/omacom/gliff), `gliff-transport`, and `gliff-sw` directly over the Gliff v1 wire protocol, including GCC/BBR congestion control and the 7-level adaptive quality ladder.

---

## Resource Usage vs. RustDesk

`gliff-win` is engineered for minimal host footprint: event-driven Media Foundation async callbacks (`IMFAsyncCallback`, zero busy-spinning), a 3-slot NV12 GPU surface ring (zero per-frame GPU texture allocations), DXGI dirty-metadata skipping on unchanged frames, adaptive idle polling with instant wake on input, and a single-threaded SSH listener.

Measured side-by-side on **Windows 11 (12 logical CPUs, NVIDIA GeForce RTX 3080, 1920×1080 @ 60 fps 4:4:4)**:

<p align="center">
  <img src="docs/resource-comparison.svg" alt="gliff-win vs RustDesk resource consumption chart" width="820" />
</p>

| Metric | `gliff-win` | RustDesk (host) | Difference |
| --- | ---: | ---: | --- |
| **Idle CPU** | **0.00%** | 0.09% | Zero wake overhead when idle |
| **Active Streaming CPU** | **0.10–0.13%** | 0.60% | **~4.6×–6× lower CPU** |
| **Idle Memory (RAM)** | **12–29.7 MB** *(1 proc)* | 306.2 MB *(4 procs)* | **~10× less RAM** |
| **Active Streaming RAM** | **51.8–70.4 MB** *(1 proc)* | 306.9 MB *(4 procs)* | **~4.4×–5.9× less RAM** |
| **OS Threads (Idle)** | **4–5** | 193 | **~38× fewer threads** |
| **Color Subsampling** | **4:4:4 (AVC444 Dual H.264)** | 4:2:0 (default) | Razor-sharp subpixel text |

### Live Windows Task Manager Capture

Captured directly on Windows 11 with both servers running simultaneously (sorted by Memory; `gliff-win.exe` actively streaming 1080p 4:4:4 on GPU):

<p align="center">
  <img src="docs/task-manager-comparison.png" alt="Windows Task Manager comparing RustDesk (163.9 MB, 0.1% CPU) and gliff-win.exe (51.8 MB, 0% CPU)" width="788" />
</p>

---

## Quick Start

### 1. Install on Windows (one-line PowerShell command)

Run this in PowerShell on your Windows PC (auto-prompts UAC once):

```powershell
irm https://github.com/avillagran/gliff-win/releases/latest/download/gliff-win.exe -OutFile "$env:TEMP\gliff-win.exe"; & "$env:TEMP\gliff-win.exe" --install
```

`--install` automatically:
- Copies `gliff-win.exe` to `C:\Program Files\gliff-win\gliff-win.exe`
- Migrates any existing SSH host key and `authorized_keys` to `C:\ProgramData\gliff-win\`
- Opens TCP port `2222` in Windows Defender Firewall
- Registers and starts the **`GliffWin`** Windows Service (`LocalSystem`, `Automatic` start on reboot, full control over Task Manager, elevated apps, UAC prompts, and the Lock Screen, with no console window)

> **Headless / pre-authorized setup:** You can also pre-add keys without interactive prompts using:
> ```powershell
> .\gliff-win.exe --add-key "ssh-ed25519 AAAA... you@linux" --install --no-prompt-new-keys
> ```
> **Quick foreground test (no elevation):** Run `.\gliff-win.exe` directly from PowerShell. Note that Windows UIPI blocks input to elevated windows (like Task Manager) unless installed as the `GliffWin` service.

To remove the service, firewall rule, and installed binary later:

```powershell
"C:\Program Files\gliff-win\gliff-win.exe" --uninstall
```

### 2. Add the host on Linux (`~/.ssh/config`)

```sshconfig
Host winpc
  HostName <windows-ip-or-tailscale-host>
  Port 2222
  User windows
```

### 3. Connect with [Gliff](https://github.com/omacom/gliff)

On your first connection from a new Linux machine, Windows displays a confirmation dialog showing the client IP and SSH key fingerprint — click **Yes** once to authorize and save it to `C:\ProgramData\gliff-win\authorized_keys`:

```bash
# Primary display (DISPLAY1)
gliff winpc

# Secondary / tertiary displays (works both from CLI and Gliff's "+" tab bar!)
gliff 2@winpc              # DISPLAY2
gliff display2@winpc       # DISPLAY2
gliff 3@winpc              # DISPLAY3
gliff --output DISPLAY2 winpc

# Combined virtual desktop across ALL monitors in one continuous view
gliff all@winpc            # or: gliff --output all winpc
```

You can open individual monitors and **`all@winpc`** **simultaneously** in separate Gliff tabs — or connect multiple Linux clients at the same time — thanks to a shared per-output DXGI capture hub (`CopySubresourceRegion` compositing with zero duplicate DXGI sessions).

### Useful SSH utilities

```bash
ssh winpc displays   # List all attached Windows monitors, resolutions, and DPI scales
ssh winpc status     # Show server PID, elevation status (SYSTEM), and attached monitors
```

---

## CLI Options

| Flag | Description |
| --- | --- |
| `--install` | Install/upgrade `gliff-win.exe` to `C:\Program Files\gliff-win\`, add Firewall rule, and start the `GliffWin` `SYSTEM` service (auto-elevates via UAC). |
| `--uninstall` | Stop and remove the `GliffWin` service, Firewall rule, and installed binary. |
| `--add-key "<pubkey>"` | Add an OpenSSH public key to `authorized_keys` (can be combined with `--install`). |
| `--no-prompt-new-keys` | Disable the interactive Windows confirmation prompt for unknown SSH keys (strict `authorized_keys`-only mode). |
| `--ssh 0.0.0.0:2222` | Embedded SSH server bind address (default `0.0.0.0:2222`). |
| `--output <name>` | Mirror a specific display (`DISPLAY1`, `2`, `display2`, `m2`, `primary`, `auto`) or `all` for a combined multi-monitor canvas. |
| `--list-outputs` | Print attached Windows displays and exit. |
| `--video gpu\|cpu` | Force GPU (`D3D11 + Media Foundation`, default with CPU fallback) or CPU (`OpenH264`). |
| `--low-bandwidth` | Use single-stream 4:2:0 instead of dual-stream 4:4:4. |
| `--full-chroma` | Keep dual-stream 4:4:4 on the CPU fallback pipeline too. |
| `--bitrate <bps>` | Override maximum target bitrate in bits per second. |
| `--data-dir <path>` | Override directory for `ssh_host_ed25519_key` and `authorized_keys`. |
| `--log-file <path>` | Write server logs to a file instead of `stderr`. |
| `--stdio` | Serve a single Gliff session over `stdin`/`stdout` (for external OpenSSH Server). |
| `--listen 127.0.0.1:9000` | Unauthenticated raw TCP dev mode (`--allow-remote` required for non-loopback). |

---

## Building from Source

### Cross-compiling from Linux (x86_64 or aarch64)

```bash
rustup target add x86_64-pc-windows-msvc
cargo install --locked cargo-xwin
cargo xwin build --release --target x86_64-pc-windows-msvc
```

The standalone executable is produced at `target/x86_64-pc-windows-msvc/release/gliff-win.exe`.

### Native build on Windows (MSVC)

```powershell
cargo build --release
```

---

## Credits & License

- Built as a native Windows server companion for **[Gliff (`omacom/gliff`)](https://github.com/omacom/gliff)**, reusing its protocol (`gliff-proto`), transport (`gliff-transport`), and software video (`gliff-sw`) crates.
- Licensed under the [MIT License](LICENSE).
