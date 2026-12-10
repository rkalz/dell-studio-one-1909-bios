# Dell Studio One 19 (Model 1909 / `DMCP7AM01`) — Custom BIOS **A11** (`12/07/2026`)

> [!CAUTION]
> **LIMITED TESTING — FLASH AT YOUR OWN RISK.**
> Tested on **one** machine (Dell Studio One 1909, E8400, stock A10 beforehand). The current ROM (`94f00031…`) POSTs and boots Linux there, SMBIOS reports `A11` / `12/07/2026`, and the CPU loads the new microcode (`0xa0b`). Other features (512 MB frame buffer, unlocked Setup menus, ACPI v2.0 default, new splash) are patched and statically verified but have not been independently confirmed, and the LGA771 Xeon path is untested.
>
> **An earlier build of this ROM bricked the board** (black screen, blinking orange LED) because the Bootblock's Main-BIOS shadow checksum at `0xDFFF8` was not updated; fixed in commit `92388b9`. Do not use the old `fa8cc8ee…` ROM, or any A10/A11 module mix without `amibiosc_hdr`.
> There is no USB/CD crisis recovery on this board, so **have an external SPI programmer (3.3V-safe CH341A + SOIC-8 clip, or Pi/Pico) ready and back up your chip first.**

Modded AMIBIOS8 (`080015`) firmware, hardware reverse-engineering findings, and reproducible build tools for the **Dell Studio One 19 (1909)** all-in-one desktop, built from official [Dell BIOS **A10** (`SO19-A10.EXE` / `R286611`)](https://www.dell.com/support/product-details/en-us/product/studio-one-19/drivers?driverid=R286611&driveros=wlh&ld=R286611) (`851D1P46.BIN`, Foxconn `DELL FX09`, NVIDIA MCP79/MCP7A `NVMM 79B2P110`).

* **Download Ready-to-Flash ROM:** [`rom/851D1P46_A11_MOD.BIN`](rom/851D1P46_A11_MOD.BIN) or from [GitHub Releases (`A11-rev2`)](https://github.com/rkalz/dell-studio-one-1909-bios/releases/tag/A11-rev2)
* **Final ROM SHA-256 (`851D1P46_A11_MOD.BIN`, 1,048,576 bytes):** `94f00031eab4d70eb74fa6c2c56d43bdebdc3338d2565c2c002011653c2b2a23`

![Modern Dell Boot Splash Preview](assets/boot_splash_preview.png)

---

## Hardware & Reverse-Engineering Findings

### Motherboard & Chipset (`DMCP7AM01`)
* **System:** Dell Studio One 19 (Model 1909 All-in-One)
* **Board:** Foxconn OEM `DMCP7AM01` (Dell DP/N `D33F9` / `N683P`)
* **Socket / Chipset:** LGA775, NVIDIA MCP79 / MCP7A (integrated GeForce 9200 / 9400M iGPU)
* **Memory Slots:** 2× 200-pin DDR2 SO-DIMM
* **CPU Power Delivery:** 3-phase CPU VRM (`R30` chokes) with all-in-one thermal constraints

### 8 GB RAM Support (`NVMM 79B2P110`)
* Extracted and analyzed the uncompressed NVIDIA Memory Module (`NVMM 79B2P110`, `08/07/09`, `mobile_ddr2_100`) at `0xD0000..0xDFFEA`.
* The memory controller initialization code supports up to **16 row bits / 11 column bits / 8 banks / 2 ranks per DIMM** and full **64-bit Top-Of-Memory (TOM) / memory remapping above 4 GB**. There is **no BIOS 4 GB cap** in NVMM (`2 × 4 GB DDR2-800 SO-DIMMs` = 8 GB works with other MCP79/MCP7A systems).

### CPU Ceiling & LGA771 Xeon Upgrade Guidance
* **Official Dell BIOS A10 microcodes** already supported Socket 775 Pentium Dual-Core (`E5200`/`E5300`/`E5400`), Core 2 Duo (`E7400`–`E8500`), and Core 2 Quad (`Q8200`/`Q8400`/`Q9550`/`Q9650`), while also carrying obsolete NetBurst (`0x000Fxx` Pentium 4/D) and unusable Nehalem (`0x0106A4`) patches—and missing LGA771 Xeon platform-mask coverage for the E0/C0 Xeons.
* **Best Practical Upgrade Ceiling:** **Intel Xeon E5450 E0 (`SLBBM`)** (LGA771→775 pin-mod / pre-notched adapter) — 4 cores, 3.0 GHz, 12 MB L2, 1333 FSB, **80 W TDP** (matches Q9650-class clocks at Xeon pricing), or lower-power **50 W** quads (**`L5430`** 2.66 GHz / **`L5420`** 2.50 GHz).
* **Avoid 120–130 W chips** (`X54xx`, `QX9650`/`QX9770`) due to the motherboard's 3-phase VRM and Studio One AIO cooling capacity.

### AMIBIOS8 ROM Structure (`851D1P46.BIN`, 1 MB)
* **Header / Linked List:** `AMIBIOSC0800` at `0xDFFEA`, module chain head (`off:seg` = `0x9953:0x0014` → `0x99544`) at `0xDFFFC` linking **21 modules**.
* **Module Header & Checksum Invariant:** Every module has a 20-byte header at `hdr_pos = lin - 8` (`<IIHHHBB4s`: `sz32`, `dword_csum`, `nxt_off`, `nxt_seg`, `sz16`, `mod_id`, `flags`, `extra`). The 32-bit little-endian DWORD sum across `rom[hdr_pos : hdr_pos + 20 + sz32]` must equal `0x00000000`.
* **Main-BIOS Shadow Checksum (`0xDFFF8`):** In addition to per-module checksums, the Bootblock (`0xF3E20..0xF4022` and `0xF42BD..0xF42E0`) fills an `0xE0000`-byte (`0x00000..0xDFFFF`) RAM shadow buffer with `0xFF`, copies the 32-byte `AMIBIOSC0800` footer (`0xDFFE0..0xE0000`) and each linked module (`[hdr_pos : hdr_pos + 20 + sz32]`, ignoring mutable NVRAM/`$TAG`), and requires the 32-bit DWORD sum of that entire `0xE0000`-byte buffer to equal `0x00000000` via the complement stored at **`0xDFFF8`**.
* **Bootblock (`0xF0000..0x100000`):** Protected by its own 32-bit DWORD checksum (`== 0`) checked at checkpoint `D2` (`0xF0639`). Kept **100% untouched** for recovery safety.
* **NVMM (`0xD0000..0xDFFEA`):** Kept **100% untouched**.
* **CMOS Default Table (`mod1b+0x0EA0`):** Stores factory defaults for CMOS bytes `0x10..0xFF` (`tok_off = 0xEA0 + ((tok & 0xFFF) >> 3) - 0x10`); runtime computes CMOS checksum dynamically.

---

## Summary of Modifications (`rom/851D1P46_A11_MOD.BIN`)

### 1. BIOS Version (`A11`) & Date (`12/07/2026`) Branding (Modules `0x06` & `0x1B`)
* **SMBIOS / DMI Type 0 (`0x06` `_AMIDMI_` at `0x98998`):** Updated BIOS Version to **`A11`** and Release Date to **`12/07/2026`** so Windows (`msinfo32`, CPU-Z, HWiNFO) and Linux (`dmidecode`) report `A11` / `12/07/2026`. Recompressed with `-lh5-` (`581` bytes compressed, `sz32 = 592` → `2,175` bytes uncompressed; DWORD checksum `0x00000000`).
* **Module `0x1B` Strings:**
  * Setup `System Info -> BIOS Info` (`1B+0x00ABA`): `A10  10/29/2010` → **`A11  12/07/2026`**
  * F000 Dell Version (`1B+0x00AFA`): `A10` → **`A11`**
  * POST / F12 Splash Banner (`1B+0x4AC3D`): `A10` → **`A11`**
  * AMIBIOS F000 Header Date (`1B+0x0F7BA`), AMIBIOS ID String (`1B+0x0F83A`), and Runtime `F000:FFF5` Date (`1B+0x1039F`): `10/29/10` / `102910` → **`12/07/26`** / **`120726`**.
* **Preserved Untouched:** Bootblock (`0xF0000..0x100000`, incl. `0xF3D87`/`0xFFFF5`) and Dell's internal `$FB$B2$A10$102910$D1$Pinehurst$` ID (`1B+0x09A41`).

### 2. Modern Dell Boot Splash Logo (Module `0x0E`, `0x94C04..0x979E0`)
* Replaced the 2010 circled Dell splash graphic with the **2016+ flat white Dell wordmark** centered at `(400, 245)` on a pure black background (`Studio One`, the progress bar, and the `F2`/`F12` prompts sit cleanly beneath it).
* Encoded as an 800×600, 8-bit palettized ZSoft PCX (`18,939` bytes uncompressed) preserving the exact original 128-byte PCX header and 256-color palette (`idx 255` = `(0,0,0)`, anti-aliased grayscale ramp up to `(255,255,255)` at `idx 29`).
* Recompressed with `-lh5-` (`2,476` bytes compressed, `sz32 = 2,484 <= 11,720`; DWORD checksum `0x00000000`).

### 3. 512 MB GPU Frame Buffer Patch (Module `0x1B`, `0x00008..0x2EF48`)
* **Unlock Setup Callback (`1B+0x36035`):** `74 0c` → `eb 0c` (`je` → `jmp`), keeping the `32MB / 64MB / 128MB / 256MB / 512MB / Disabled` selector unlocked.
* **Raise Auto-Sizing Ceiling to 512 MB (`1B+0x17824` & `1B+0x3606F`):** `bb 04 00` → `bb 05 00` when system RAM > 1024 MB.
* **Preserve Manual Choice on POST (`1B+0x17329`):** `74 03` → `eb 03` (`je` → `jmp`), preventing POST from overwriting a manually selected VRAM size.
* **CMOS Default Set to 512 MB (`1B+0x00F2C`):** CMOS byte `0x9C` (token `0x34E0`): `0x3A` → `0x3D` (value `5` = `512MB`).
* **Re-linked into Setup:** Restored `Frame Buffer Size` (`0x0A19`) into **Advanced Chipset Features** (Dell had unlinked it from the page table in addition to gating its callback).

### 4. Unlocked Hidden Setup Menus & ACPI v2.0 Default (Module `0x1B`)
Placed expanded Setup page tables in the unreferenced PATA IDE page space (`1B+0x32A49..0x32C08`, strictly before `SATA0` at `0x32C09`, zeroing `0x32AAE..0x32C09`) and updated the two Main Menu submenu pointers in-place (`1B+0x3296E`: `bf 0e` → `06 0f`; `1B+0x32978`: `84 12` → `e0 0e`):
* **Advanced BIOS Features (`1B+0x32A6F`, rel `0x0F06`):** Retains `CPU Feature` & `USB Device Setting` and unlocks:
  * **Performance Options** (`CPU BSEL Select`, `System Clock Mode`, `FSB - Memory Ratio`, `FSB Clock (MHz)`, `Memory Clock (MHz)`, `Memory Timings`, `tCL`, `tRCD`, `tRP`, `tRAS`, `CMD`, `tRRD`, `tRC`, `tWR`, `tWTR`, `Burst Length`)
  * **General ACPI Configuration** (`ACPI Suspend Type`, `Repost Video on S3 Resume`)
  * **Advanced ACPI Configuration** (`ACPI Version Features`, `ACPI APIC support`, `AMI OEMB table`, `Headless mode`)
* **Advanced Chipset Features (`1B+0x32A49`, rel `0x0EE0`):** Retains all stock items (`Onboard Audio Controller`, `SATA Mode select`, `PCIE/SATA/iGPU Spread Spectrum`, `Onboard LAN Controller`, `Onboard LAN Boot ROM`) and unlocks **`Frame Buffer Size`** (`0x0A19`) and **`SouthBridge ACPI HPET TABLE`** (`0x0CD0`, `Enabled` by default).
* **ACPI v2.0 Default (`1B+0x00F33`):** CMOS byte `0xA3` (token `0x251E`): `0x2E` → `0x6E` (`ACPI v1.0` → `ACPI v2.0`), preserving `SATA Mode select` = `AHCI` (`2`). `v1.0` / `v2.0` / `v3.0` remain selectable in `Advanced ACPI Configuration`.
* **`Onboard LAN Boot ROM` Verified Already Disabled:** Disassembly of Setup item `0x32915` (`0='Enable'`, `1='Disabled'`) and POST hook `1B+0x19CDF` confirmed factory default (`0x15A8`) is already `1` (`Disabled`), so it was left untouched.
* **Module `0x1B` Compression & Checksum:** Recompressed cleanly with `-lh5-` (`192,042` bytes compressed <= `192,300` slot limit → `421,993` bytes uncompressed, verified byte-for-byte with `7z` and Python LH5; DWORD checksum `0x00000000`).

### 5. Holistic Intel CPU Microcodes (Module `0x11`, `0x9953C..0xB2D58`)
Replaced obsolete NetBurst (`0x000Fxx`) and Nehalem (`0x0106A4`) patches with **18 official Intel microcode updates** sourced from `intel-ucode` (`81,920` bytes total, 16-byte / 2048-byte aligned, DWORD checksum `0x00000000`):

| CPUID | Platform Mask | Rev | Date | Size | Target CPUs |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `0x0006F2` | `0x01` | `0x005D` | `2010-10-02` | 4096 | 65nm Conroe L2 |
| `0x0006F6` | `0x01` | `0x00D0` | `2010-09-30` | 4096 | 65nm Conroe / Kentsfield B2/B3 |
| `0x0006F6` | `0x04` | `0x00D2` | `2010-10-01` | 4096 | 65nm Xeon 3000/5100/5300 B2/B3 |
| `0x0006F7` | `0x10` | `0x006A` | `2010-10-02` | 4096 | 65nm Kentsfield B3 |
| `0x0006F7` | `0x40` | `0x006B` | `2010-10-02` | 4096 | 65nm Xeon 5300 B3 |
| `0x0006FB` | `0x01`, `0x10` | `0x00BA` | `2010-10-03` | 4096 ×2 | 65nm Conroe / Q6600 / Q6700 G0 |
| `0x0006FB` | `0x04`, `0x40` | `0x00BC` | `2010-10-03` | 4096 ×2 | 65nm Xeon 3000/5100/5300 G0 |
| `0x0006FD` | `0x01` | `0x00A4` | `2010-10-02` | 4096 | 65nm Conroe / Pentium E2xxx M0 |
| `0x010661` | `0x01` | `0x0043` | `2010-10-04` | 4096 | 65nm Celeron 4xx A1 |
| `0x010676` | `0x01`, `0x10` | `0x060F` | `2010-09-29` | 4096 ×2 | 45nm Wolfdale/Yorkfield C0/M0/M1 (E5200, E5300 M0, E7xxx, E8xxx C0, Q8200 M1) |
| `0x010676` | `0x04`, `0x40` | `0x060F` | `2010-09-29` | 4096 ×2 | 45nm Xeon E5450/L54xx C0 (`SLANQ`, etc.) |
| `0x010677` | `0x10` | `0x070A` | `2010-09-29` | 4096 | 45nm Yorkfield C1 (Q9300, Q9450, Q9550 C1) |
| `0x01067A` | `0x11` | `0x0A0B` | `2010-09-28` | 8192 | 45nm E0/R0 (E5300 R0, E5400, E7500, E8400/E8600 E0, Q8400/S, Q9550/S, Q9650) |
| `0x01067A` | `0x44` | `0x0A0B` | `2010-09-28` | 8192 | 45nm Xeon 5400 E0 (`E5450 SLBBM`, `L5420`, `L5430`, etc.) |

---

## Repository Contents & Reproducibility

* [`rom/851D1P46_A11_MOD.BIN`](rom/851D1P46_A11_MOD.BIN) — Patched 1 MB ROM (**A11**, `12/07/2026`)
* [`rom/dmcp7am01.layout`](rom/dmcp7am01.layout) — `flashrom` region layout (`MX25L8005` 1 MB SPI chip) scoping writes strictly to `mod_1b` (`0x000000:0x02efff`), `mod_0e_06_11` (`0x094000:0x0b2fff`), and `amibiosc_hdr` (`0x0df000:0x0dffff`) so factory NVRAM, `$TAG` (Service Tag), ESCD/DMI, NVMM, and Bootblock stay untouched
* [`tools/merge_backup.py`](tools/merge_backup.py) — Merges `rom/851D1P46_A11_MOD.BIN` into your live SPI flash backup while preserving your machine's `$TAG` / Service Tag, NVRAM, ESCD, NVMM, and Bootblock
* [`tools/build_mod_bios.py`](tools/build_mod_bios.py) — End-to-end builder & verifier (extracts stock `851D1P46.BIN` from `SO19-A10.EXE`, patches Modules `0x1B`/`0x11`/`0x06`/`0x0E`, checks all 21 module DWORD checksums, simulates Bootblock microcode lookups, round-trips Setup/CMOS/strings)
* [`tools/lh5_compress.c`](tools/lh5_compress.c) — C LHA `-lh5-` stream encoder matching AMIBIOS8 slot size limits
* [`assets/boot_splash_preview.png`](assets/boot_splash_preview.png) — 800×600 PNG preview decoded directly from Module `0x0E` in the final ROM

To rebuild locally on Linux (`gcc`, `7z`, `objdump`, `python3` with `pycairo` and `Pillow`, and `/lib/firmware/intel-ucode`), download [`SO19-A10.EXE` (`R286611`) from Dell](https://www.dell.com/support/product-details/en-us/product/studio-one-19/drivers?driverid=R286611&driveros=wlh&ld=R286611), place it in the repo root, and run:
```bash
gcc -O2 -o tools/lh5_compress tools/lh5_compress.c
python3 tools/build_mod_bios.py
```
(`SO19_EXE_PATH`, `SO19_OUT_DIR`, `SO19_LH5_BIN`, `SO19_PREVIEW_PATH`, and `SO19_UCODE_DIR` can be overridden via environment variables.)

### Reference Hashes
* Stock `851D1P46.BIN` (A10, 1,048,576 bytes, not redistributed): `a71cf493b94b91391d45624de67f92072ba0dcbe0900cad0e6e41c2e693d95c7`
* Modded `851D1P46_A11_MOD.BIN` (A11, 1,048,576 bytes): `94f00031eab4d70eb74fa6c2c56d43bdebdc3338d2565c2c002011653c2b2a23`

---

## Verification & Flashing Safety

* **Automated Checks Passed:**
  * Re-extracted Modules `0x1B`, `0x06`, and `0x0E` from the final ROM verified byte-for-byte with both `7z` and the Python LH5 decoder.
  * All 21 AMIBIOS8 modules linked cleanly with 32-bit DWORD checksum `== 0x00000000`.
  * Bootblock (`0xF0000..0x100000`) and NVMM (`0xD0000..0xDFFEA`) byte-identical to original `851D1P46.BIN`.
  * Simulated Bootblock microcode loader across 9 representative CPUs (E5300 M0/R0, Q8200, Q9550, Q9650, Q6600, Xeon E5450 C0/E0) — all matched latest revisions.
  * Round-trip Setup parsing confirmed all unlocked menus (`Advanced BIOS Features`, `Advanced Chipset Features`, `Performance Options`, ACPI menus) and intact `Standard CMOS Features` (`SATA0`/`SATA1`/`AHCI Port0`/`AHCI Port1`), plus CMOS defaults (`Frame Buffer Size = 5`, `SATA Mode = 2`, `ACPI Version = 1`, `LAN = 0`, `LAN Boot ROM = 1`) and `A11` / `12/07/2026` strings.
* **Linux `flashrom` Hardware Test & Service Tag Preservation (`MCP79` / `MX25L8005`):**
  * **Verified Live Chip Read & Write/Erase (`flashrom v1.6.0 -p internal`):** On a physical Dell Studio One 1909 (`10de:0aac` NVIDIA MCP79 LPC Bridge + Macronix `MX25L8005` 1024 kB SPI), `flashrom` works cleanly without `iomem=relaxed`:
    * **Read (`-r`):** Two consecutive 1 MB dumps matched byte-for-byte.
    * **Write / 4 KB Erase / Verify (`-w` & `-v`):** Tested on the unused 4 KB all-`0xFF` scratch sector `0x5F000..0x5FFFF` (`--flash-contents` + `-l` + `-i` + `-N`) — programmed a test pattern, verified, erased/restored back to `0xFF`, and re-verified cleanly (~3 s per pass, no GPIO write-protect lock).
    * *(Note: `851D1P46_A11_MOD.BIN` itself has still **NOT** yet been booted/POST-tested on physical hardware.)*
  * **Why Not Flash Raw 1 MB Blindly or Mix A10/A11 Regions?**
    * Live chip dumps show machine-specific NVRAM, ESCD/DMI, and factory Dell **`$TAG`** (Service Tag / PPID) live in `0x60000..0x89FFF` and `0xEC000..0xEFFFF`, plus an older factory Bootblock in `0xF0000..0xFFFFF`. Every A11 change lives strictly inside three 4 KB-aligned regions (`mod_1b` at `0x000000..0x02EFFF`, `mod_0e_06_11` at `0x094000..0x0B2FFF`, and `amibiosc_hdr` at `0x0DF000..0x0DFFFF` for the `0xDFFF8` checksum).
    * **Do NOT mix A10 `mod_1b` with A11 `mod_0e_06_11`** (or flash without `amibiosc_hdr`): shrinking compressed modules changes the number of `0xFFFFFFFF` gap DWORDs in the `0x00000..0xDFFFF` shadow buffer, so unless `0xDFFF8` matches the exact combination of modules on the chip, the Bootblock shadow checksum check (`0xF3E20..0xF4022`) fails and halts at POST `D7` with a black screen and blinking orange power LED.
  * **Bootblock Crisis-Recovery Audit (`0xF0000..0x100000`):** Inspection of the live 64 KB Bootblock shows only ~22.8 KB of active code (POST checkpoints `D0..DF` only) with **no USB OHCI/EHCI or ISO-9660 CD-ROM recovery drivers** compiled in (`AMIBOOT ROM` at `0xF004C` is only an unused AMI template string). **`Ctrl+Home` USB/CD crisis recovery is NOT available** on this board — an external SPI programmer (e.g., 3.3V-safe CH341A + SOIC-8 clip, or Raspberry Pi/Pico) is the only guaranteed recovery path if a flash fails to POST.
  * **Recommended Backup & Flashing Procedures:**
    1. **Back up twice and verify identical hashes (read-only):**
       ```bash
       sudo flashrom -p internal -r backup1.bin   # or -p ch341a_spi if using external programmer
       sudo flashrom -p internal -r backup2.bin
       sha256sum backup1.bin backup2.bin
       ```
    2. **Option A — Full-chip write with an external SPI programmer (recommended):**
       Build a Service-Tag-preserving personal 1 MB image (which also recalculates `0xDFFF8` for your backup) and flash the full chip:
       ```bash
       python3 tools/merge_backup.py backup1.bin 851D1P46_A11_PERSONAL.BIN
       sudo flashrom -p ch341a_spi -w 851D1P46_A11_PERSONAL.BIN
       ```
       To restore stock A10 at any time:
       ```bash
       sudo flashrom -p ch341a_spi -w backup1.bin
       ```
    3. **Option B — Single-pass internal `flashrom` write (all 3 regions together):**
       ```bash
       sudo flashrom -p internal --flash-contents backup1.bin \
         -l rom/dmcp7am01.layout -i mod_1b -i mod_0e_06_11 -i amibiosc_hdr -N \
         -w rom/851D1P46_A11_MOD.BIN
       ```
* **Flashing & Recovery Notes:**
  1. **Back up first & keep an external SPI programmer handy:** Because `Ctrl+Home` USB/CD Bootblock recovery is absent, a 3.3V-safe CH341A + SOIC-8 clip (or Pi/Pico) is required to unbrick if a POST failure occurs.
  2. **Flash with your current CPU (`E5300`) installed** before swapping in an LGA771 Xeon (e.g., pre-notched `E5450 SLBBM` with 771→775 adapter).
  3. After flashing A11, load BIOS defaults (`F9` → `F10`) on first boot so the **512 MB VRAM** and **ACPI v2.0** defaults take effect.
  4. **Caution with `Performance Options`:** Keep overclock/RAM timing changes conservative on this all-in-one chassis; an unbootable setting requires opening the rear cover to clear CMOS / pull the battery.
