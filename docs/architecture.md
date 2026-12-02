# Architecture

`gliff-win` implements the server side of the [Gliff](https://github.com/omacom/gliff)
v1 wire protocol directly on Windows 10/11, speaking to an unmodified Linux
`gliff` client over SSH.

## Video pipeline

```
DXGI Desktop Duplication (ID3D11Texture2D, BGRA)
        │
        ▼  zero-copy GPU texture (Arc<PooledTexture>)
D3D11 Compute Shader (shaders/split.hlsl)
        │  exact HLSL port of gliff-vk's split.comp (BT.709 limited range)
        ├──► main NV12 (Y + even chroma) ──► Media Foundation H.264 MFT (High, CABAC)
        └──► aux  NV12 (odd chroma)      ──► Media Foundation H.264 MFT (High, CABAC)
                                                  │
                                                  ▼  Annex-B NALs + SPS/PPS cache
                                          Gliff v1 frame writer (CBOR + raw payload)
```

- **Zero-copy GPU path (default):** Capture, 4:4:4 AVC444 chroma splitting, and
  hardware H.264 encoding (NVIDIA NVENC, AMD AMF, Intel QuickSync) stay on one
  shared `ID3D11Device` (`IMFDXGIDeviceManager`).
- **Event-driven MFT scheduling:** Media Foundation async events use
  `IMFAsyncCallback` (`BeginGetEvent`/`EndGetEvent`) backed by a kernel wait
  instead of busy-polling, keeping CPU overhead near 0%.
- **Surface ring:** A 3-slot NV12 surface ring avoids per-frame GPU texture and
  UAV allocations even when the driver retains input samples across frames.
- **CPU fallback:** If no hardware H.264 MFT is available, or if the GPU
  session limit is exceeded (e.g., consumer NVIDIA NVENC allows 8 concurrent
  hardware encode sessions = 4 simultaneous 4:4:4 clients), `gliff-win` falls
  back automatically to upstream `gliff-sw` (OpenH264).

## Shared DXGI capture hub & multi-monitor compositing

Windows allows only one `IDXGIOutputDuplication` handle per physical output per
process (`E_INVALIDARG` otherwise). `src/capture.rs` solves this with two
process-wide registries:

- **`SharedDevice` cache:** One multithread-protected `ID3D11Device` per DXGI
  adapter.
- **`SharedFeed` hub:** One `IDXGIOutputDuplication` worker per `(adapter,
  output)` under a single `Mutex<FeedState> + Condvar`. Captured GPU textures
  are fanned out to every subscribed session via `Arc<PooledTexture>` with zero
  extra GPU copies.
- **Combined virtual desktop (`all@winpc`):** A dedicated `gliff-composite`
  thread subscribes to every output on the primary adapter and blits updates
  with `CopySubresourceRegion` onto a single bounding-box canvas. Static
  secondary monitors are seeded once via GDI `BitBlt` if DXGI has not yet
  presented a frame.

## Elevated `SYSTEM` service (`--install`)

Windows UIPI (User Interface Privilege Isolation) blocks `SendInput` to
elevated windows (Task Manager, installers, UAC prompts) from normal user
processes.

`gliff-win --install` installs a single binary at
`C:\Program Files\gliff-win\gliff-win.exe` and registers the `GliffWin` service
as `LocalSystem` (`SERVICE_AUTO_START`). The service watches
`WTSGetActiveConsoleSessionId()`, duplicates a `SYSTEM` primary token
retargeted to the active console session (`TokenSessionId`, with a
`winlogon.exe` fallback), and spawns the worker inside the interactive desktop
session with no console window. Both capture and input call
`ensure_input_desktop()` (`OpenInputDesktop` / `SetThreadDesktop`) to follow
transitions across the normal desktop, UAC Secure Desktop, and Lock Screen.

Upgrades via `--install` stage the new binary to `gliff-win.exe.new` before
stopping the running service, wait for worker exit, perform a retrying atomic
rename-swap (`gliff-win.exe` -> `.old`, `.new` -> `gliff-win.exe`), and arm a
rollback guard that restores and restarts the previous service if anything
fails.

## Embedded SSH server & key approval

`src/ssh_server.rs` embeds a pure-Rust `russh` server (public-key auth only; no
interactive shells, no port forwarding) on a single-threaded Tokio runtime.
Each active Gliff session runs on its own dedicated OS thread with a `LocalSet`
runtime so COM, D3D11, and Media Foundation remain apartment-clean.

When an unknown public key connects:

1. `russh` verifies the client's cryptographic signature first (proving
   possession of the private key).
2. `gliff-win` displays a native top-most confirmation dialog on the active
   Windows console via `WTSSendMessageW` showing the source IP, SSH user, key
   algorithm, and SHA-256 fingerprint.
3. The dialog defaults to **No** (`MB_DEFBUTTON2`), auto-denies after 45
   seconds, serializes concurrent prompts, and caches denials for 60 seconds.
   Clicking **Yes** appends the key to `C:\ProgramData\gliff-win\authorized_keys`
   and starts the session immediately.

Pass `--no-prompt-new-keys` for strict pre-authorized headless deployments.

## Deliberate trade-offs

- **No audio yet:** Matches upstream Gliff v1 (video, cursor, keyboard, mouse,
  and clipboard).
- **Physical desktop mirroring only:** Unlike Hyprland's `--headless` virtual
  outputs, Windows mirrors attached physical or virtual display outputs.
- **Shared desktop control:** Multiple simultaneous clients view and share the
  same physical Windows cursor, keyboard focus, and clipboard.
