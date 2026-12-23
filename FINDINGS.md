# OpenIHU — firmware analysis findings (Volvo SPA "Sensus" IHU 3.0)

**What this is:** a map of what lives where in the IHU firmware, so you don't have to
re-scan 600 modules. These are our own interoperability notes — conclusions, module names,
addresses, and IPC/API names. **No Volvo firmware, binaries, or decompiler output are
included or redistributed here.**

**Legal / scope:** unofficial interoperability research on our own vehicle. Not affiliated
with, endorsed by, or connected to Volvo. Under the EU Software Directive (2009/24/EC Art. 6,
implemented in Finnish copyright law) decompiling for interoperability is permitted, and the
*interoperability information* below may be shared; the program itself may not. We therefore
publish findings only, never the firmware (`*.vbf`, `nk.bin`, `app.bin`), the extracted
`.exe`/`.dll` modules, or raw decompiler/string dumps. Addresses and symbol names are facts
cited as evidence, not reproductions of code.

---

## Platform (verified)

| Property | Value |
|---|---|
| Unit | Volvo SPA "Sensus" **IHU 3.0** (Mitsubishi-built) |
| SoC | Renesas **R-Car** (ARM Cortex-A9-class) |
| OS | **Windows Embedded Compact 7** |
| CPU/ABI | **ARMv7 Thumb-2**, little-endian; PE machine **0x01c2**; modules link **`coredll.dll`** |
| Screen | 9" portrait **768×1024** |
| OS image | `nk.bin` — XIP ROM, BINFS, **462 modules**, read-only |
| App partition | `\SD2\APL` (FAT32, writable) — **141 modules** incl. Volvo's Qt apps |
| Qt tile apps | `\HDD3\Qt` — self-healing install location |
| UI toolkit | Full **Qt5** on device (Core/Gui/Widgets/Quick/Qml/Multimedia/Network/WebKit…) |
| Volvo app framework | `QtUICommonLib.dll` (shared UI) + `QtIPCCommLib.dll` / `IPILib.dll` (IPC) |

## Analysis method (reproducible — extend without re-scanning)

- Extract OS ROM: `gweslab/extract-wince-rom` on `nk.bin` → per-module PEs.
- Extract app partition: `mcopy -s -n -i app.bin ::/APL <dest>` (mtools; `hdiutil` cannot
  attach it).
- Disassembly: **Ghidra 12.2** driven headless by a patched **`akiselev/ghidra-cli`** (one
  fix for the 12.2 `DataTypeManager.remove` API change). 599/600 modules import+analyze
  cleanly (`SysCspsRes.dll` is a resource-only DLL, no code).
- Query a module by name with a small wrapper that maps module → Ghidra project:
  `gq <module> decompile <fn>` / `find string "…"` / `function list --filter "name ~ 'x'"`.

---

## Findings

### 1. Custom-app install — no signature gate (USB, no dealer, no flash)
Two stages that fit together:
- **Delivery — a `DATA`/CDDB VBF** installed via the unit's own software-download. The VBF's
  inner `description={…}` descriptor borrows CDDB part `32218469` (`ecu_address 0x1201`) and,
  per file, records dest path, length, absolute offset and a **CRC-32**. The dest path trick
  `HDD4\z\..\..\HDD3\Qt\0x<PackageID>\app\` lands the files under `\HDD3\Qt`. Integrity is
  **CRC only** (CRC16/CCITT per block, CRC32 of the body, CRC32 per file) — no signature, no
  key, confirmed at the byte level by the container format. The unit re-installs only when
  `sw_version` is bumped (the "version rule"); the change is IHU-local and reversible.
- **Registration — `QtArbiter.exe`.** Once files are in `\HDD3\Qt\<id>\app`, QtArbiter reads
  `ManifestFile.ini` and registers the launcher tile.
- **Matches the disassembly:** `QtArbiter.exe` imports **zero `Crypt*`/signature APIs** and is
  not among the modules that reference signature verification; its OTA handlers
  (`OTAReplyInstallPermission`, `HMIReplyInstallCheck`, `OTAInstallStatus`) are **IPC
  permission/coordination handshakes, not authorization**.
- **Tooling:** [`madboydwg/vbf-usb-pack`](https://github.com/madboydwg/vbf-usb-pack) (MIT)
  builds the installable DATA VBF and documents the `ManifestFile.ini` contract (incl.
  `QtVersionRequirement = 511` → Qt 5.1.1, `AudioOutputPriority`, `ServiceProcessName`). This
  repo's `sdk/tools/` (`ihu-manifest.py` etc.) help build the app binary.
- **Status:** CRC-only path confirmed by both static analysis and the published byte format.
  Still unproven: whether a given unit accepts this **unsigned** DATA container (per
  vbf-usb-pack's own caveat) — verify a hello-tile on the car first.

### 2. Full-screen CarPlay — requires flash or USB-boot (no in-place no-flash edit)
- The CarPlay video rectangle is a `748x480` layout literal (`%dx%d+%d+%d`), vs the
  `768x592` full portrait content area. It lives in **`HMIManager.exe`** (a ~46 MB module
  **baked into the `nk.bin` OS ROM**), *not* in `layoutCreators.dat` (earlier reports were
  wrong about the file).
- Decoder/source/renderer modules carry **no geometry constants** (`DecoderFilterH264.dll`,
  `DipoSourceFilter.dll`, `DTDVideoRenderer.dll` — size is HMI-side). So repointing the
  decoder COM object does not change the video size.
- The OS ROM is XIP and read-only. `MountAsROM` (in `tuxera_ntfs.dll`, decision at
  `FUN_ef11cf44`, a registry-driven check) governs **NTFS data volumes, not the ROM**.
- **No no-flash OS-write path found:** `SetBootArea` lives in **`Diag.exe` / `NDeviceLib.dll`**
  — the dealer **DoIP/SWDL flash path, SecurityAccess-gated**. `EnableWrite` in
  `NStorageLib.dll` resolves to `NBackupSectMng::EnableWriteErrRecover` (disk bad-sector
  recovery), unrelated to OS writes.
- **Conclusion:** patching `748x480 → 768x592` in `HMIManager.exe` needs an **OS flash** (via
  the SecurityAccess-gated DoIP session) **or a USB-boot of a patched `nk.bin`** (bootloader
  support unconfirmed — the BL is a separate part not in these files).

### 3. Audio focus — how an app gets to play
- **`AMM.exe`** (audio media manager) arbitrates sources via an IPC (IPI) event protocol.
- A client **sends `AudioSourceStartRequest` / `IPI_AMMChangeAudioSourceEvent`** (and an End
  request to release) through **`IPILib.dll`**; AMM replies with
  `IPI_AVAudioSourceStatusEvent` / `IPI_AMMNotifyStartEndAudioSourceEvent`.
- **`Player.exe` is the working template** (it, `QtArbiter.exe` and `IPILib.dll` are the
  senders of the start request). Output PCM goes to WinCE **WaveOut** (`waveapi` /
  `wavedev*`), optionally via `Qt5Multimedia` `QAudioOutput` — but do the AMM focus handshake
  explicitly.

### 4. Network for a third-party app — allowed, link permitting
- A Qt app does its **own HTTP via `QNetworkAccessManager` (`Qt5Network`)**. **No per-app
  network-permission gate** exists in the firmware.
- The modem link itself is **system-managed**; apps get `IPI_COMInternetConnectedEvent` /
  `IPI_COMInternetConnectStatusEvent` status. `Player.exe` delegating its streaming to a
  Volvo service is an architecture choice, not a restriction on app networking.

### 5. Audio codecs on device
- Hardware DirectShow decoders: **AAC, MP3, WMA, AC3** (`DecodeFilterAAC/MP3/WMA/AC3.dll`,
  `aacparser.dll`). **No Ogg Vorbis, no Opus.**
- Implication: Spotify's native **Ogg Vorbis** must be **software-decoded** (CPU cost on a
  weak ARM core). Streaming **AAC** through the hardware decoder is the performance lever.

### 6. Where the real crypto is (security boundary map)
- Signature/crypto verification is referenced by **system providers** (`bcrypt`, `crypt32`,
  `ncrypt`, `schannel`, `secur32`, `spnego`, `rsaenh`) and **network/TLS consumers**
  (`Browser`/`WebKit`, `CommManager`, `DTS`, `MapUpdate`, `ADB`, `Player`).
- **The security boundaries sit at network/TLS — not at app install or app load.** No
  `OEMCertifyModule`/`CeGetModuleTrust` gate on module load was found.

### 7. USB networking — CDC-NCM / RNDIS / USB tether are present
- The firmware carries **CDC-NCM** (`CdcNcm`, `cdc_ncm`, `CDC_NCM`, `USB_NCM`), **RNDIS**,
  **USBFN** (USB device/function mode) and **USB tethering** (`UsbTether`) strings. (Keyword
  credit: sls13n / saki.)
- **Why it's there:** wired Apple CarPlay runs over exactly this — the iPhone presents as a
  USB-Ethernet (NCM) device and tunnels the CarPlay IP protocol (H.264 + audio + touch). So
  the IHU's existing wired-CarPlay transport *is* CDC-NCM.
- **What it enables:**
  - A **generic wireless CarPlay adapter** (CarlinKit / U2W-style) can present to the IHU's
    stock CarPlay (`DiPO`) as a wired iPhone over this same CDC-NCM path and bridge wirelessly
    → **wireless CarPlay with no firmware mod** (still the stock `748×480` window, not
    fullscreen). Precedented on factory CarPlay units; verify on a given unit.
  - A **custom app can get IP over USB** (tether a phone / SBC as USB-Ethernet) instead of the
    car modem — an alternative network path for a third-party app (see finding #4).
- **Not** a route to run LIVI on the IHU: CDC-NCM is only the transport. `f-io/LIVI` and its
  "LIVI Link" dongle need a **LIVI host** (Linux/macOS) running LIVI's CarPlay stack; the IHU
  runs Volvo's `DiPO` on WinCE 7 and cannot drive a LIVI Link. The shared CDC-NCM driver does
  not change that.

### 8. A third-party app's window is the `RunningAppArea`, **not** the CarPlay window
- A running third-party (QtArbiter-registered) app is placed by **`HMIManager.exe`** into
  **`ST/RunningAppArea/RunningAppArea.usc`**. `QtArbiter.exe` registers/launches the app but
  does **not** size its window (it has no geometry/resize/fullscreen functions, only surface
  flush) — the HMI shell owns placement.
- The app-render rects in `layoutCreators.dat` are large: **`768x876+0+0`** (the common app
  area), up to `768x913` and full-screen `768x1024`. There are **per-category fullscreen
  layouts** — `bMediaFullScreen`, `bNaviFullScreen`, `bPhoneFullScreen`, `bOtherFullScreen` —
  matching the manifest's `ApplicationCategory`.
- **The `748x480` CarPlay size belongs to DiPO's own screen** (`CarPlay/ScrCarPlay.lyt` →
  `ScrCarPlayVideoArea.lyt`), which is **separate** from `RunningAppArea`. So that limit is
  DiPO-specific, not an app-window limit.
- **Implication:** a custom MEDIA app can render into **~768×876** (≈3× DiPO's 748×480).
  A "draw CarPlay yourself" app — e.g. fed H.264 from an external Raspberry Pi (running LIVI /
  node-carplay) over the CDC-NCM link in finding #7 — can be **near-fullscreen without
  flashing `HMIManager`**. This is the one no-flash path to (near-)fullscreen CarPlay.
- **Caveat (not fully proven):** the exact `RunningAppArea` rect is read from the layout data,
  not confirmed by decompiling the window assignment; and whether a third-party app may *claim*
  a full `768×1024` fullscreen layout (vs the ~768×876 app area) is unverified. Status-bar
  edge-to-edge may still need HMI changes.

---

## Still open
1. Does the `\HDD3\Qt` self-heal install actually register a tile on a running unit? (Untested.)
2. Does the IHU bootloader support booting a patched `nk.bin` from USB? (BL not in these files.)
3. Exact Qt5 build/version to match for ABI compatibility.

## Not published here (and why)
The firmware (`*.vbf`, `nk.bin`, `app.bin`), the extracted `.exe`/`.dll` modules, and raw
Ghidra decompiler / string dumps are Volvo's copyrighted code — omitted deliberately. Bring
your own firmware (from your own unit / VIDA) to reproduce or extend the analysis with the
method above.

---

## Credits
- **[madboydwg/vbf-usb-pack](https://github.com/madboydwg/vbf-usb-pack)** (MIT) — the
  USB-installable `DATA`/CDDB VBF packer and the documented `ManifestFile.ini` contract. The
  install-path details in finding #1 (CDDB part borrow, CRC-only integrity, the `\HDD3\Qt`
  dest trick, the version rule, the manifest fields) come from that project; it independently
  confirms the no-signature install this analysis found in `QtArbiter.exe`.
- **[x119/OpenIHU](https://github.com/x119/OpenIHU)** — the upstream SDK and CarPlay tooling
  this fork builds on.
- **[sls13n (saki)](https://github.com/sls13n)** — the `CDC-NCM` keyword behind finding #7
  (USB networking / wireless-CarPlay-adapter path), and the Sensus SDK work.
