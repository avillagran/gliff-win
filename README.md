# gliff-win

[![CI](https://github.com/avillagran/gliff-win/actions/workflows/ci.yml/badge.svg)](https://github.com/avillagran/gliff-win/actions/workflows/ci.yml)

`gliff-win` is a native Windows server for **[Gliff](https://github.com/omacom/gliff)** — the remote desktop for Hyprland. It lets an unmodified Linux `gliff` client connect directly to any Windows 10 or 11 PC over SSH: no WSL, no Windows OpenSSH Server, no accounts, and no relay.

Text stays sharp. Just like Gliff on Linux, `gliff-win` sends full-resolution colour (**4:4:4 / AVC444**) through the hardware H.264 encoder every GPU already has (NVIDIA NVENC, AMD AMF, Intel QuickSync), and falls back automatically to the CPU (`gliff-sw` / OpenH264) when hardware encoding is unavailable.

## What you get

- **4:4:4 GPU video by default:** Zero-copy DXGI Desktop Duplication → D3D11 HLSL compute shader ([`shaders/split.hlsl`](shaders/split.hlsl)) → dual Media Foundation hardware H.264 encoders, with automatic CPU fallback.
- **Single-binary embedded SSH server:** Pure Rust (`russh`), public-key auth only, running directly in the interactive desktop session.
- **One-click approval for new Linux machines:** When a new SSH key connects, Windows shows a native confirmation dialog with the source IP and SHA-256 fingerprint (defaults to **No**, auto-denies in 45 s). Click **Yes** once to save it to `authorized_keys` — or disable prompts with `--no-prompt-new-keys`.
- **Full control over Task Manager, UAC, and Lock Screen:** `--install` registers `gliff-win` as an elevated Windows `SYSTEM` service (`GliffWin`) that starts at boot and follows transitions across the Secure Desktop.
- **Multi-monitor, combined desktop, and simultaneous clients:** Open individual displays (`winpc`, `2@winpc`, `3@winpc`), composite every monitor into one continuous virtual desktop (`all@winpc`), or connect multiple Linux machines at the same time through a shared per-output DXGI capture hub.
- **Native input, hardware cursor, and bidirectional clipboard:** Evdev → PS/2 Set 1 scancodes, absolute virtual-desktop pointer via `SendInput`, DXGI cursor shapes, and lazy clipboard sharing (UTF-8 text, PNG images, and files via `CF_HDROP`).
- **Computer-use agent (CUA) control:** Let an AI agent on Linux or macOS drive the Windows desktop over the same SSH connection through the official [`cua-driver`](https://github.com/trycua/cua) MCP server. It is enabled by default in **Background (Standard)** mode for already-authorized SSH keys; disable it anytime with `--disable-cua` (see [CUA agent control](#cua-agent-control)).

## Resource usage vs. RustDesk

`gliff-win` is built to stay out of the way: event-driven Media Foundation async callbacks (`IMFAsyncCallback`, zero busy-spinning), a 3-slot NV12 GPU surface ring, adaptive idle polling with instant input wake, and a single-threaded SSH listener.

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

Captured live in Windows Task Manager with both servers running simultaneously (`gliff-win.exe` actively streaming 1080p 4:4:4 on GPU):

<p align="center">
  <img src="docs/task-manager-comparison.png" alt="Windows Task Manager comparing RustDesk (163.9 MB, 0.1% CPU) and gliff-win.exe (51.8 MB, 0% CPU)" width="788" />
</p>

## Install

### Windows (one-line PowerShell install or upgrade)

Run this in PowerShell on your Windows PC (prompts UAC once):

```powershell
irm https://raw.githubusercontent.com/avillagran/gliff-win/main/scripts/install.ps1 | iex
```

`install.ps1` downloads the latest `gliff-win.exe`, prints its SHA-256, and runs `gliff-win.exe --install` elevated. `--install` stages the binary, atomically swaps it into `C:\Program Files\gliff-win\gliff-win.exe` (rolling back and restarting the previous service if anything fails), migrates any existing SSH keys to `C:\ProgramData\gliff-win\`, opens TCP port `2222` in Windows Defender Firewall, and starts the **`GliffWin`** `SYSTEM` service (`Automatic` start on reboot, no console window).

For headless or pre-authorized setups without desktop approval popups:

```powershell
.\gliff-win.exe --add-key "ssh-ed25519 AAAA... you@linux" --install --no-prompt-new-keys
```

To remove the service, firewall rule, and installed binary:

```powershell
"C:\Program Files\gliff-win\gliff-win.exe" --uninstall
```

### Omarchy — install this Gliff client

The stock `gliff` package only reaches this server through an `~/.ssh/config` entry (next section). To type the address straight into Gliff, install this client build on your Omarchy machine:

```bash
curl -fsSL https://raw.githubusercontent.com/avillagran/gliff/patch/gliff-perf/install.sh | bash
```

Then connect from a terminal or Gliff's address bar:

```bash
gliff you@<windows-ip>
```

The client finds port 2222 by itself, also when the system's own SSH server answers on port 22. If it says the key there is unknown, add `:2222` to the address to trust it. Run the installer again after a `gliff` package update, which puts the stock client back. To undo it, run the same command with `bash -s -- --uninstall` in place of `bash`.

### Linux (`~/.ssh/config`)

With the stock client, add the Windows host to `~/.ssh/config` on your Linux machine:

```sshconfig
Host winpc
  HostName <windows-ip-or-tailscale-host>
  Port 2222
  User windows
```

## Use

Connect with your regular Linux **[Gliff](https://github.com/omacom/gliff)** client. On the first connection from a new Linux machine, click **Yes** in the Windows confirmation dialog to authorize and save its key:

```bash
# Primary display (DISPLAY1)
gliff winpc

# Secondary / tertiary displays (also works from Gliff's "+" tab bar)
gliff 2@winpc              # DISPLAY2
gliff display2@winpc       # DISPLAY2
gliff 3@winpc              # DISPLAY3
gliff --output DISPLAY2 winpc

# Combined continuous virtual desktop across ALL monitors
gliff all@winpc            # or: gliff --output all winpc
```

You can keep multiple tabs (`winpc`, `2@winpc`, `all@winpc`) or multiple Linux clients connected simultaneously. Consumer NVIDIA GPUs allow up to 8 concurrent NVENC encode sessions (4 simultaneous 4:4:4 clients, or 8 with `--low-bandwidth`); any additional client falls back to CPU encoding automatically.

### Utility SSH commands

```bash
ssh winpc displays   # List attached Windows monitors, resolutions, and DPI scales
ssh winpc status     # Show version, PID, elevation status (SYSTEM), CUA state, and monitors
```

## CUA agent control

`gliff-win` can expose the Windows desktop to a computer-use agent through the official [`cua-driver`](https://github.com/trycua/cua) MCP server, using the shared `gliff-cua` integration from Gliff. It starts **enabled by default** in **Background (Standard)** mode for already-authorized SSH keys (persisted in `C:\ProgramData\gliff-win\cua.json`), and you can disable it at any time with `--disable-cua`.

The driver has two permission modes:

| Mode | `--cua-permission-mode` | What the agent can do |
| --- | --- | --- |
| **Background (Standard)** | `standard` (default) | Routine automation runs without prompts; `cua-driver` still asks before the actions it treats as sensitive. |
| **Full Control (Unrestricted)** | `unrestricted` | `cua-driver` runs with every approval bypassed, so a prompt injection (such as text on a web page the agent reads) can make the agent do anything. Only use it on a machine you are willing to hand over completely. |

Security model: the `GliffWin` service runs as `NT AUTHORITY\SYSTEM` and launches the server elevated inside the interactive console session (Session 1+), so an agent session acts with full `SYSTEM` rights on the desktop, including UAC prompts and the lock screen. To keep that safe, `--install` (and every service start) locks `C:\ProgramData\gliff-win` down to a protected ACL that grants access only to `SYSTEM` and Administrators, so standard users cannot read the SSH host key or plant `authorized_keys`, `cua.json`, or a `bin\cua-driver.exe`. A missing data directory is created with that ACL already in place. An existing one is kept only if it and everything in it are owned by `SYSTEM`, Administrators, or `TrustedInstaller`, with no symbolic links, junctions, or hard-linked files; otherwise its contents may have been planted, so it is renamed to `gliff-win.untrusted-<pid>-<time>` and replaced by a new, empty directory (add your SSH keys again and re-run `--install-cua`; clients will see a new host key). The service only starts `cua-driver.exe` from that directory or from next to `gliff-win.exe`, never from `PATH`, and the server and every driver process it starts run in a Job Object that kills them when the service stops. Changing CUA settings therefore needs an Administrator terminal.

Install `gliff-win` with the verified driver pre-installed in one step (one UAC prompt):

```powershell
irm https://github.com/avillagran/gliff-win/releases/latest/download/gliff-win.exe -OutFile "$env:TEMP\gliff-win.exe"; & "$env:TEMP\gliff-win.exe" --install --install-cua
```

Or with the install script, which waits for the elevated installer and reports failures:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/avillagran/gliff-win/main/scripts/install.ps1))) -InstallCua
# Same thing for `irm | iex`: $env:GLIFF_WITH_CUA = 1
# More options: -DisableCua, -CuaMode Unrestricted, -AddKey "ssh-ed25519 AAAA...", -NoPromptNewKeys,
#   -Url <custom gliff-win.exe>, -Sha256 <expected hash of gliff-win.exe>
# Environment equivalents: GLIFF_DISABLE_CUA=1, GLIFF_CUA_PERMISSION_MODE (or GLIFF_CUA_MODE), GLIFF_SHA256
```

`--install-cua` downloads the official `cua-driver.exe`, verifies its SHA-256 against a hash compiled into `gliff-win.exe` for the pinned driver release, and installs it to `C:\ProgramData\gliff-win\bin\cua-driver.exe` together with a `bin\cua-driver.sha256` manifest. The service checks the driver against that manifest before every start and refuses to run a binary that does not match. `--cua-permission-mode standard|unrestricted` picks the mode from the table above (**Background (Standard)** by default); a driver keeps its mode until it stops, so changing the mode cuts the running agent sessions and the next session starts the driver in the new mode.

Toggle it later from an Administrator terminal, with no service restart. Every running agent session re-reads `cua.json` once a second, so `--disable-cua` or a permission mode change ends live sessions within about a second, even though it runs in a separate process from the service. The service records its driver's pipe in `C:\ProgramData\gliff-win\.cua-endpoint`, which `--disable-cua` uses to stop that driver right away:

```powershell
& "C:\Program Files\gliff-win\gliff-win.exe" --allow-cua
& "C:\Program Files\gliff-win\gliff-win.exe" --disable-cua   # also stops the driver and cuts every agent session
& "C:\Program Files\gliff-win\gliff-win.exe" --install-cua   # install or update the driver
```

Connect an agent from Linux or macOS with the Gliff client, which speaks MCP on stdio:

```bash
gliff mcp winpc                          # MCP server command for your agent (e.g. Claude Code, Codex)
ssh winpc gliff-server --cua-status      # JSON status: enabled, installed, mode, active sessions
ssh winpc gliff-server --cua-stop        # kill switch from the client side
```

Why this works on Windows: the `GliffWin` service runs `gliff-win.exe` inside the interactive console session (Session 1+), so the driver it starts sees and controls the real desktop. A server started by Windows OpenSSH runs in Session 0, which has no access to the user's desktop, so computer use through it cannot see or click anything.

## If something does not work

- **Check service health:** Run `ssh winpc status`. If `elevated=false`, Task Manager and elevated windows will block input (Windows UIPI) — re-install with `--install`.
- **Inspect server logs:** Service logs live in `C:\ProgramData\gliff-win\gliff-win.log`, service supervisor logs in `service.log`, and installer logs in `install.log`.
- **Rule out GPU driver issues:** Connect with `gliff --server-bin 'gliff-server --video cpu' winpc` to force the CPU pipeline.
- **No confirmation popup for a new key:** Interactive prompts require an active, unlocked Windows desktop session and are disabled when installed with `--no-prompt-new-keys`. Pre-add a key anytime with `gliff-win.exe --add-key "ssh-ed25519 ..."`.
- **Port 2222 unreachable:** Verify the `GliffWin` service is running (`Get-Service GliffWin`) and that the `Gliff Windows Remote Desktop` inbound firewall rule allows your network profile.

## CLI options

| Flag | Description |
| --- | --- |
| `--install` | Install or upgrade `gliff-win.exe` to `C:\Program Files\gliff-win\`, add Firewall rule, and start the `GliffWin` `SYSTEM` service (auto-elevates via UAC). |
| `--uninstall` | Stop and remove the `GliffWin` service, Firewall rule, and installed binary. |
| `--add-key "<pubkey>"` | Add an OpenSSH public key to `authorized_keys` (can be combined with `--install`). |
| `--allow-cua` | Enable CUA agent control in `cua.json` under the data directory and exit (or apply as part of `--install`). |
| `--disable-cua` | Disable CUA agent control, stop the driver and every agent session, and exit (or apply as part of `--install`). |
| `--cua-permission-mode standard\|unrestricted` | Persist the CUA driver permission mode: `standard` = Background (Standard, the default), `unrestricted` = Full Control (Unrestricted). |
| `--install-cua` | Download and SHA-256-verify the official `cua-driver.exe` into `<data dir>\bin\` (standalone or with `--install`). |
| `--no-prompt-new-keys` | Disable the interactive Windows desktop confirmation prompt for unknown SSH keys. |
| `--ssh 0.0.0.0:2222` | Embedded SSH server bind address (default `0.0.0.0:2222`). |
| `--output <name>` | Mirror a display (`DISPLAY1`, `2`, `display2`, `m2`, `primary`, `auto`) or `all` for a combined multi-monitor canvas. |
| `--list-outputs` | Print attached Windows displays and exit. |
| `--video gpu\|cpu` | Force GPU (`D3D11 + Media Foundation`, default with CPU fallback) or CPU (`OpenH264`). |
| `--low-bandwidth` | Single-stream 4:2:0 instead of dual-stream 4:4:4. |
| `--full-chroma` | Keep dual-stream 4:4:4 on the CPU fallback pipeline too. |
| `--bitrate <bps>` | Override maximum target bitrate in bits per second. |
| `--data-dir <path>` | Override directory for `ssh_host_ed25519_key`, `authorized_keys`, and the CUA files (`cua.json`, `bin\cua-driver.exe`). With `--install` it must be a dedicated directory (such as the default `%ProgramData%\gliff-win`): drive roots, system and profile folders, and folders holding files gliff-win does not create are refused. |
| `--log-file <path>` | Write server logs to a file instead of `stderr`. |
| `--stdio` | Serve one session over `stdin`/`stdout` (for external OpenSSH Server). |
| `--listen 127.0.0.1:9000` | Unauthenticated raw TCP dev mode (`--allow-remote` required for non-loopback). |

## Building from source

### Cross-compiling from Linux

```bash
rustup target add x86_64-pc-windows-msvc
cargo install --locked cargo-xwin
cargo xwin build --release --target x86_64-pc-windows-msvc
```

### Native build on Windows (MSVC)

```powershell
cargo build --release --locked
```

## More

- [docs/architecture.md](docs/architecture.md): video pipeline, shared DXGI capture hub, elevated service launcher, key approval, and trade-offs.
- [NOTICE](NOTICE): third-party license notice for Cisco OpenH264 (used in the CPU fallback via upstream `gliff-sw`).

Built as a native Windows server companion for **[Gliff (`omacom/gliff`)](https://github.com/omacom/gliff)**, reusing `gliff-proto`, `gliff-transport`, and `gliff-sw`. Released under the [MIT License](LICENSE).
