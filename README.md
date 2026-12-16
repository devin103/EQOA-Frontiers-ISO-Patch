# EQOA Frontiers ISO Patch

A patcher for the *EverQuest Online Adventures: Frontiers* PS2 ISO. It modifies an unmodified retail ISO so DNAS authentication is bypassed and the iLinkID check is zeroed out, allowing the game to decrypt its content using the same key path it would have used at install time on a console that originally had a zeroed iLinkID.

It also supports running **modified content**: a menu lets you patch the main game ELF so it loads plain, decrypted `.AUT` modules straight from the memory card (skipping the signature checks and the DNAS decryption), and convert the memory card's encrypted `.ENC` modules into those `.AUT` files — optionally rewriting the patch-server DNS address so the client talks to your own server. Double-click the patcher (no file needed) to get the menu.

## Simple Quick Start

If you just want to play EQOA Frontiers in PCSX2 and don't care about the technical details, here's the short version:

1. **Get the patcher.** Download the version for your computer from the [Releases page](https://github.com/devin103/EQOA-Frontiers-ISO-Patch/releases):
   - Windows → `eqoa-frontiers-iso-patch-windows-x86_64.exe`
   - macOS (Apple Silicon) → `eqoa-frontiers-iso-patch-macos-arm64`
   - Linux → `eqoa-frontiers-iso-patch-linux-x86_64`

2. **Make copies of your EQOA Frontiers ISO and your PS2 memory card.** The patcher modifies files **in place** — there's no undo. Always work on copies and keep your clean originals somewhere safe. **Put the memory-card copy (`.ps2`) in the same folder as the patcher** — the tool auto-detects a single `.ps2` sitting next to it (or in the folder you launch it from) for the memory-card operations (option `4` and the DNS/NewsURL edits). If the card isn't alongside the patcher, you'll have to drag it on or type its full path when prompted.

3. **Start the patcher.** Either **double-click** it (a console window opens with a menu), or **drag your ISO/memory-card copy onto it** (same menu, with that file pre-selected). The patcher modifies files **in place**, so always work on copies.

4. **Pick operations from the menu.** Type the numbers you want (e.g. `1 3 4`) or `A` for all:
   - `1` iLinkID fix · `2` DNAS2 bypass · `3` SLUS load-`.AUT` + signature bypass · `4` memory card `.ENC`→`.AUT` (with an optional DNS override).
   - For just playing retail content, options `1`+`2` are the classic combo. For running your own server / modded content, add `3` and `4`.
   - If you see a SHA-256 warning about the ISO not matching the expected hash, that's usually fine — different rippers produce different hashes. Press `y` to continue if you know your ISO works.
   - If it aborts with an "ELF checksum mismatch," it's not the right game build and the patcher can't safely modify it. Stop and verify your ISO.

5. **Wait for it to finish.** When you see `[+] Done.` and "Press any key to exit...", press a key to close the window. Your ISO is now patched.

6. **Move the patched ISO to your PCSX2 games folder.** Wherever you keep your PS2 ISOs/DVDs for PCSX2 to find them. Verify the file's "Modified" date is **today** — that confirms the patcher actually wrote to it.

7. **In PCSX2, before launching:**
   - Make sure the **patched ISO** is the one PCSX2 has selected to boot — not your old unpatched copy.
   - **Disable any DNAS-related cheats** you may have enabled previously (or just disable all cheats on this game). They'll fight the patches we just applied.
   - **Rescan your game library:** *Settings → Rescan All Games*. PCSX2 caches game info by file hash, and your patched ISO has a new hash — rescanning makes sure PCSX2 picks up the new file.

8. **Play EQOA!** 🎉

If anything goes wrong along the way, scroll down to [Troubleshooting](#troubleshooting) for the most common errors.

---

## What this patcher does (technical detail)

Given an unmodified EQOA Frontiers ISO, it can produce a modified ISO with one or both of these patches applied:

- **DNAS bypass** — replaces the relevant DNAS2 stub functions in `UTIL.REL` so they return success without contacting the (long-defunct) Sony auth servers.
- **iLinkID fix** — patches the `CDVDMAN.IRX` byte-store inside `DNAS255.IMG` so the runtime iLinkID returned to the game is always zero. This matches the iLinkID that the game's encrypted payload was originally protected against, allowing decryption to succeed.
- **SLUS load-`.AUT` + signature bypass** (menu option 3) — patches 13 bytes of the main game ELF (`SLUS_207.44`) so it (a) forces the four DNAS signature/MAC return-checks to succeed, (b) reads `%s.AUT` instead of `%s.ENC` from the memory card, and (c) feeds the decompressor from the pristine input buffer instead of the DNAS-decrypted one — i.e. inflates the plain `.AUT` directly, skipping decryption. ExtractData still runs on a throwaway copy, harmlessly. This patch changes the ELF, so its post-patch XOR checksums are added to the accepted set and re-runs stay idempotent.
- **Memory card `.ENC` → `.AUT`** (menu option 4) — **decrypts each module's `.ENC` directly off the card** (standalone RC6 reimplementation, ~1-2s each) and writes it back as plain, pre-decompressed `.AUT` (each carrying an 8-byte pad the loader skips), recomputing the PS2 ECC so the card is valid in PCSX2 and on real hardware. Optionally rewrites the patch-server DNS inside `SETUP` to point at your own server. Works on any card with the SLUS_207.44 client modules.
  - **Login host (`station.wad`)** — option 4 also prompts for a `host:port` to write into `stationLiveHosts.txt` inside `station.wad` (the login/world server, default port `9735`). It re-flows the `WADF` archive's four `.pak` blocks and fixes the directory offsets/sizes; the per-pak checksums are preserved (the client doesn't recompute them). Accepts a hostname **or** an IP, and works even on an already-converted (`.AUT`) card since `station.wad` isn't encrypted. Leave the prompt blank to skip.

> **Pairing:** options 3 and 4 go together — the SLUS patch makes the client expect plain `.AUT` on the card, and option 4 is what puts them there. Use both (or `A`) for modded-content / private-server setups.

### Content keys — bring your own (no keys shipped)

This tool ships **no decryption keys and no game content** — only algorithms. The keys needed to decrypt the card modules (option 4) are **derived on first run from your own game's `UTIL.REL`** (inside your ISO), then cached in `keysets.cache.json` next to the tool so you never redo it.

On launch, if no keys are cached yet, the tool explains this and asks once before proceeding. Derivation runs the game's real DNAS key-setup code in a bundled, dependency-free pure-Python PS2 interpreter (`eqoa_emu_byok.py` + `pydes_min.py`), using the trust public keys found in *your* `UTIL.REL`. It needs your ISO (for `UTIL.REL`) and the `.ENC` modules (read from your card, or from the ISO). The tool estimates how long it will take on your machine (it's CPU-bound, ~1-2 min per module, run in parallel across cores). After that first run everything is instant and fully offline.

Only options that touch card content (option 4) need the keys; the ISO-only options (1/2/3) don't. `keysets.cache.json` is machine-local and git-ignored — don't commit it.

Before patching, the script verifies:

- The whole-ISO **SHA-256** matches a known-good fingerprint of the unmodified retail ISO. On mismatch the script **warns and prompts** you to confirm before continuing — repackaged or differently-ripped ISOs can produce different hashes without being functionally different.
- The main game ELF (`SLUS_207.44`) **XOR checksum** matches the expected build. This check is **stricter**: on mismatch the script aborts without modification, because the patches use hardcoded offsets that only fit one specific build.

You can ignore the SHA-256 warning if you know your ISO is functionally correct (e.g., it's been working in PCSX2 unpatched), but **never** override the ELF checksum failure — applying the patches at the wrong offsets would corrupt the file.

## ⚠️ Before you start: back up your ISO

**This patcher modifies the ISO in place.** There is no undo. Before running the script, make a copy of your clean unmodified ISO and keep it somewhere safe — preferably on different storage from the working copy.

You will need that clean copy if any of these happen:

- Something goes wrong mid-patch (power loss, disk error)
- You apply the wrong patch and want to redo
- You initially apply only DNAS or only iLinkID, then later decide you want the other one too — see below

### About applying just one of the two patches

The script lets you pick: **DNAS only**, **iLinkID only**, or **Both**.

If you choose just one, the resulting ISO has only that patch applied. **You cannot run the script on it again to add the other patch later** — the integrity checks (SHA-256 + ELF checksum) only accept a clean unmodified ISO. A partially-patched ISO will be rejected with a checksum mismatch.

So if you applied DNAS-only and decide you want the iLinkID fix added too, you have to:

1. Discard the partially-patched ISO
2. Get a fresh copy of your clean backup
3. Run the script again and pick "Both" (or "iLinkID only" if you really only want that one)

This is by design — the integrity checks are what guarantee the script never lands patches on a build it doesn't understand. **Keep multiple backups of your clean ISO** so you can iterate without re-acquiring it.

## Compatibility

| Target | Status |
|---|---|
| **PCSX2 emulator** | ✅ Works |
| **Real PS2 hardware via burned DVD-R** | ✅ Should work (boot via FMCB → ESR) |
| **Real PS2 hardware via FreeMcBoot + OPL (USB/HDD)** | ❌ Doesn't currently work — OPL ships its own `CDVDMAN.IRX` that overrides the patched one in the ISO |

The OPL limitation is a known issue; OPL bundles its own CDVD modules and substitutes them at boot, so the iLinkID-zeroing patch in the disc ISO never executes on that boot path. A patched OPL build would be needed to fix this.

## Download

Pre-built executables for each platform are available on the [Releases page](https://github.com/devin103/EQOA-Frontiers-ISO-Patch/releases). No Python installation required — pick the binary matching your OS.

| Platform | Filename |
|---|---|
| Linux x86_64 | `eqoa-frontiers-iso-patch-linux-x86_64` |
| Windows x86_64 | `eqoa-frontiers-iso-patch-windows-x86_64.exe` |
| macOS Apple Silicon | `eqoa-frontiers-iso-patch-macos-arm64` |

If you have a Python 3.6+ installation, you can also run the source script directly without a binary download — see [Run from source](#run-from-source) below.

## Usage

### Quick start

The patcher takes one argument: the path to your unmodified EQOA Frontiers ISO. **It modifies the ISO in place — back up first.**

#### Windows

Three ways to run it:

**1. Drag-and-drop (simplest):** drag your ISO file onto `eqoa-frontiers-iso-patch-windows-x86_64.exe` in Explorer.

**2. Command Prompt or PowerShell:**
```
eqoa-frontiers-iso-patch-windows-x86_64.exe "C:\path\to\EQOA Frontiers.iso"
```

**3. Double-click then read the prompt:** double-clicking with no argument prints usage. The window stays open until you press a key, so you can see the message.

> **First run:** Windows SmartScreen may show "Windows protected your PC" — click **More info → Run anyway**. The binary isn't code-signed, which is normal for open-source releases.

#### Linux

```bash
# Mark executable (downloads strip the +x bit)
chmod +x eqoa-frontiers-iso-patch-linux-x86_64

# Run it
./eqoa-frontiers-iso-patch-linux-x86_64 /path/to/EQOA-Frontiers.iso
```

#### macOS (Apple Silicon)

```bash
# Mark executable
chmod +x eqoa-frontiers-iso-patch-macos-arm64

# First-time only: strip Gatekeeper quarantine attribute
xattr -d com.apple.quarantine eqoa-frontiers-iso-patch-macos-arm64

# Run it
./eqoa-frontiers-iso-patch-macos-arm64 /path/to/EQOA-Frontiers.iso
```

> The `xattr` step is required because the binary isn't signed by an Apple Developer ID. Alternative: right-click the binary in Finder → **Open** → confirm in the dialog.

If you have an Intel Mac, install Rosetta 2 first:
```bash
softwareupdate --install-rosetta --agree-to-license
```

### Run from source

If you prefer not to download a binary, the script runs directly with Python 3.6 or newer (no third-party dependencies):

```bash
# Linux / macOS
python3 "EQOA Frontiers ISO Patch.py" /path/to/EQOA-Frontiers.iso

# Windows
python "EQOA Frontiers ISO Patch.py" "C:\path\to\EQOA Frontiers.iso"
```

The double quotes around the script name are required on every platform because of the spaces in the filename.

### What happens if the SHA-256 doesn't match

The whole-ISO SHA-256 check is the script's first integrity gate. If your ISO doesn't match the expected hash, you'll see something like:

```
[!] WARNING: ISO SHA-256 does not match the expected unmodified retail
[!] build. This can happen for legitimate reasons (the ISO was ripped
[!] differently, repacked, or is a different region/revision), or it
[!] can mean the ISO is genuinely modified or corrupted.
[!]
[!]   expected f1db24a5...
[!]   actual   abc12345...
[!]
[!] If you continue, the script will still verify the main game ELF
[!] checksum below before patching anything. If that ELF check fails,
[!] the script WILL abort -- patches at hardcoded offsets cannot be
[!] safely applied to a different game build.
[!]
[!] BEFORE CONTINUING: make sure you have a backup copy of this ISO
[!] in case patching produces an unusable result.

Continue past the SHA-256 warning? [y/N]:
```

You have two safe ways to continue past this:

1. **Answer `y`** if you know the ISO is functionally correct — for example, if it's been working in PCSX2 unpatched, or if you got it from a different ripper than the one whose hash is hardcoded in the script. Make sure you have a backup first.
2. **Answer `n`** (or just press Enter) to abort. Do this if you're unsure where the ISO came from or whether it's been modified.

After you answer `y`, the script proceeds to the **ELF checksum check**, which is stricter and **cannot be overridden**. If the ELF checksum doesn't match, the script aborts without modification — applying the patches at the hardcoded offsets to a different game build would almost certainly corrupt the file.

For automation/scripting, set the `EQOA_OVERRIDE_INTEGRITY` environment variable to `1` to skip the prompt and auto-continue past the warning:
```bash
EQOA_OVERRIDE_INTEGRITY=1 ./eqoa-frontiers-iso-patch-linux-x86_64 my-iso.iso
```

In non-interactive contexts without this env var, the script defaults to refusing — automated runs on a wrong-hash ISO are rejected to avoid silent failures.

### Choosing which patches to apply

After integrity checks pass, the script asks which patches to apply:

```
Which patches do you want to apply?
  [1] DNAS bypass only       (modifies UTIL.REL)
  [2] iLinkID fix only       (modifies DNAS255.IMG)
  [3] Both                   (default)
```

Type `1`, `2`, `3`, or just press Enter to accept the default (Both). Most users will want option 3.

> **Reminder:** if you pick 1 or 2, you can't later run the script again on the same ISO to add the other patch. The integrity checks won't accept a partially-patched ISO. To add the missing patch, start from a fresh copy of your clean unmodified backup.

For automation/scripting, set the `EQOA_PATCH_MODE` environment variable to `dnas`, `ilink`, or `both` to skip the prompt:
```bash
EQOA_PATCH_MODE=both ./eqoa-frontiers-iso-patch-linux-x86_64 my-iso.iso
```

In non-interactive contexts (output redirected to a file, CI, etc.), the script defaults to applying both patches automatically.

## What you should see

A successful run on an unmodified ISO looks roughly like this:

```
[*] Opening EQOA-Frontiers.iso  (4,295,098,368 bytes, 4096 MB)
    Detected ISO9660 image
[*] Verifying ISO SHA-256...
    SHA-256:  f1db24a5...  ✓ (unmodified)
[*] Verifying main game ELF checksum
    File:     /SLUS_207.44  (400,296 bytes)
    Expected: 0xEEEE1FCC
    Actual:   0xEEEE1FCC  ✓ (unmodified game build)

Which patches do you want to apply?
  [1] DNAS bypass only       (modifies UTIL.REL)
  [2] iLinkID fix only       (modifies DNAS255.IMG)
  [3] Both                   (default)

Enter 1, 2, or 3 (or just press Enter for both): 3

[*] Locating MODULES/DNAS255.IMG ...
    [+] Patched at 0x000235CC
[*] Searching ISO for UTIL.REL files ...
    sceDNAS2InitNoHDD            ✓
    sceDNAS2AuthInstall          ✓
    ... (8 more functions) ...
[+] Done.

Press any key to exit...
```

If your ISO doesn't match the expected SHA-256, you'll see a warning prompt before the ELF check. See [What happens if the SHA-256 doesn't match](#what-happens-if-the-sha-256-doesnt-match) above.

If the ELF checksum check fails, the script aborts without modification.

## Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `WARNING: ISO SHA-256 does not match...` | Your ISO is repackaged, ripped differently, or genuinely modified | This is a **warning, not an abort**. If you know the ISO works in PCSX2 unpatched, you can answer `y` to continue. The ELF checksum check that follows is the real safety gate. **Always have a backup before continuing past this warning.** |
| `Game ELF checksum mismatch` | Main game ELF differs from the expected build | This **does** abort. The script's offsets only fit one specific build; patching a different one would corrupt the file. No safe override exists |
| PCSX2 doesn't detect the patched ISO as different | PCSX2 caches game info | Settings → Rescan All Games. Also confirm the patched ISO's modified date is "today" so you know the patcher actually wrote to it. |
| Game still tries to do DNAS auth in PCSX2 | Cheats overriding the patches | Disable all cheats on EQOA Frontiers in PCSX2's per-game settings |
| `cannot be opened because the developer cannot be verified` (macOS) | Gatekeeper quarantine | Run `xattr -d com.apple.quarantine ./binary-name` |
| `Permission denied` (Linux/macOS) | Forgot `chmod +x` | `chmod +x ./binary-name` |
| `'python' is not recognized` (Windows) | Python not on PATH | Reinstall Python with "Add to PATH" checked, or use the precompiled .exe |
| `python: command not found` (Linux/macOS) | Modern systems use `python3`, not `python` | Use `python3` instead |
| Want to add the missing patch after applying just one | Partially-patched ISO is rejected by integrity checks | Restore from clean backup, run again, pick "Both" |

## Building from source

The releases are built automatically by GitHub Actions on every tag push. If you want to build a binary yourself:

```bash
pip install pyinstaller
pyinstaller --onefile --console --noupx --name eqoa-frontiers-iso-patch "EQOA Frontiers ISO Patch.py"
```

The output binary appears in `dist/`.

## Disclaimer

This tool is intended for preserving access to legally-owned copies of EQOA Frontiers after the official servers shut down. Distributing patched ISOs or game files is your responsibility — this tool only modifies a copy you provide.

## License

MIT License
