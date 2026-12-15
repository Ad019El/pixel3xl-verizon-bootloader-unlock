# Pixel 3 XL (Verizon) bootloader unlock — Citadel AVB-state rescue + GhostLock

**Verified working on a Verizon-locked Pixel 3 XL (`crosshatch`, G013C) in December 2026.**

| | |
|---|---|
| Device | Google Pixel 3 XL — `crosshatch` / G013C (Verizon SKU) |
| Build | Android 12 `SP1A.210812.016.C1` |
| Kernel | `4.9.270-g862f51bac900-ab7613625` |
| Bootloader | `b1c1-0.4-7617406` |
| Citadel | C2-PVT, RO `0.0.3`, RW_B `0.0.3/chunk_ab7568588-df87227` (2021-07-21) |
| Before | `get_unlock_ability: 0`, `flashing unlock` → `FAILED (remote: 'flashing unlock is not allowed')`, Citadel locks `1,1,1,0` |
| After | `unlocked: yes`, `get_unlock_ability: 1`, Citadel locks `0,0,0,0` |

> **This is a one-way, data-destroying research procedure for an end-of-life device.**
> It requires a working Android userspace (for temporary root), then wipes your
> user secrets and the Citadel AVB state. Back up anything you care about first.
> After the procedure the device needs a data wipe (`fastboot -w`) to boot.
> **Do not relock the bootloader afterwards** — see [Important warnings](#important-warnings).

---

## TL;DR

```text
1.  Get temporary root with the GhostLock 4.9 port (`p3x rootd`).
2.  In the root command channel, run with the Citadel client SELinux context:
        citadel_updater --erase=0xc05fefee       # NUKE_FROM_ORBIT: erases slot A + user secrets
3.  On PC: build ec_zero.rec from the matching official ec.rec:
        python3 scripts/build_rec_p3.py ec.rec ec_zero.rec
4.  Reboot to fastboot:
        fastboot stage ec_zero.rec
        fastboot oem citadel rescue               # writes RW_A and zeroes slot-B AVB state
        fastboot oem citadel state                # Lock[0..3]: 0 0 0 0, Production state: 0
        fastboot getvar unlocked                  # unlocked: yes (or run flashing unlock)
5.  Wipe and boot:
        fastboot -w
        fastboot reboot
```

---

## Why this is needed (and what does *not* work)

The Verizon Pixel 3/3 XL has a permanently locked bootloader from Verizon's
carrier restriction. The usual "enable OEM unlocking" toggle is not the whole
story.

On a Pixel 3, `OemLockService` uses the vendor `android.hardware.oemlock@1.0-impl.nos.so`
HAL, which stores the lock state in Citadel (Titan M):

- the user "OEM unlocking" toggle / FRP last byte,
- the carrier-unlock restriction,
- the device/boot/owner AVB locks.

We tested the often-suggested FRP-only approach: rooted the phone, changed the
last byte of `/dev/block/by-name/frp` from `0x00` to `0x01`, and recomputed the
FRP SHA-256 digest. Result:

- `sys.oem_unlock_allowed` became `1` after boot,
- **but** `fastboot flashing get_unlock_ability` stayed `0`,
- **and** `fastboot flashing unlock` still returned `flashing unlock is not allowed`.

The carrier restriction is enforced from Citadel's AVB state. The procedure
below destroys the Citadel AVB-state slots so the boot-time migration rebuilds
them as all zeroes (`carrier=0`, `production=0`, all locks `0`).

The full technical details are in [`docs/TECHNICAL.md`](docs/TECHNICAL.md).

---

## Important warnings

- **Data loss is guaranteed.** `citadel_updater --erase=0xc05fefee` erases user
  secrets (including disk-encryption keys). Slot-B zeroing destroys the
  Citadel AVB state record.
- **Do not run `fastboot flashing lock` after this.** Production state is 0 and
  the AVB state was reset by migration; relocking from this state can brick the
  device. There is no need to relock.
- **Build/firmware specific.** This guide and the included `p3x` source/offsets
  are for `crosshatch` on `SP1A.210812.016.C1` / kernel
  `4.9.270-g862f51bac900-ab7613625` / Citadel `0.0.3` RW_B
  `chunk_ab7568588-df87227`. Another build or device needs its own kernel
  offsets and Citadel layout verification.
- **Keep the matching official factory image and `ec.rec`.** The official
  `ec.rec` is your Citadel recovery path. Do not distribute/use another build's
  `ec.rec`.
- **No eSIM unlock.** Unlocking the bootloader does not enable the eSIM on a
  Verizon Pixel 3 XL; see [eSIM](#esim).
- The `p3x` exploit is a race and can kernel-panic/reboot while trying. That is
  expected; see [Troubleshooting](#troubleshooting).

---

## Prerequisites

- A **Pixel 3 XL `crosshatch`** matching the build above, booted into Android
  with USB debugging authorized (`adb devices` shows `device`).
- A PC with:
  - Android platform-tools (`adb`, `fastboot`; `fastboot stage` is required —
    platform-tools 35+ is recommended, tested with 37.0.3).
  - Android NDK (tested with r27c) or a prebuilt `p3x` `aarch64` binary.
  - Python 3.
  - The matching official factory image:
    `crosshatch-sp1a.210812.016.c1-factory-67ea87fc.zip`
    (download from Google's Pixel factory images page and verify its SHA-256).
  - 7-Zip (or another ext4 image tool) to extract `vendor.img`.
- A willingness to lose all data on the phone.

### Verify the device

```bash
adb shell getprop ro.product.device        # crosshatch
adb shell getprop ro.build.display.id      # SP1A.210812.016.C1
adb shell uname -r                         # 4.9.270-g862f51bac900-ab7613625
adb shell getprop ro.boot.verifiedbootstate
adb shell getprop ro.boot.flash.locked
adb shell getprop sys.oem_unlock_allowed
adb reboot bootloader
fastboot oem citadel version
fastboot oem citadel state
fastboot reboot
```

The Citadel version output should include:

```text
RO_B:  * 0.0.3/874a9517 ok
RW_B:  * 0.0.3/chunk_ab7568588-df87227 ok
```

If your build/Citadel version differs, **stop** and recalibrate first.

---

## Step 1 — Extract the official `ec.rec` from the matching factory image

From the factory zip, extract `image-crosshatch-sp1a.210812.016.c1.zip`, then
from it extract `vendor.img`. Open `vendor.img` with 7-Zip and extract:

```text
firmware/citadel/ec.rec
firmware/citadel/ec.bin   (optional, for reference/verification)
```

For build `SP1A.210812.016.C1`, confirm the official `ec.rec`:

```text
size:   193248 bytes (183 packets × 0x420)
sha256: 42b83b1272f5bf1092bb9dc88f6c9f339add50785a1bc72181ebf2f11fa39658
```

```bash
sha256sum ec.rec
# Linux: 42b83b1272f5bf1092bb9dc88f6c9f339add50785a1bc72181ebf2f11fa39658
# macOS: shasum -a 256 ec.rec
```

Keep this file somewhere safe. Do not modify it yet.

> Alternative: while you have root later, you can copy
> `/vendor/firmware/citadel/ec.rec` to `/dev/` and `adb pull` it. Extracting it
> from the matching `vendor.img` is safer and easier.

---

## Step 2 — Build and push `p3x`

The included exploit is a port of
[GhostLock / CVE-2026-43499](https://github.com/IonStack/CVE-2026-43499) to the
Pixel 3 XL 4.9.270 kernel. It gives a temporary root command channel—no
bootloader unlock or flash is needed for this step.

```bash
# Linux/macOS:
export ANDROID_NDK_HOME=/path/to/android-ndk-r27c
bash scripts/p3x/build.sh

# Windows PowerShell example (adjust paths):
$ndk = "$env:LOCALAPPDATA\Android\Sdk\ndk\27.0.12077973" # or your NDK path
$cc  = "$ndk\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android24-clang.cmd"
& $cc -O2 -pthread -I .\scripts\p3x -o .\scripts\p3x\p3x.exe .\scripts\p3x\p3x.c

adb push scripts/p3x/p3x /data/local/tmp/p3x
adb shell "chmod 755 /data/local/tmp/p3x; sync"
```

Expected `p3x` size is about 48 KB. If you replace it after a crash, push to
`/data/local/tmp/p3x.new`, run `sync`, then `mv` it over `/data/local/tmp/p3x`
and `sync` again. A non-fsynced push can be lost when the device panics.

---

## Step 3 — Get temporary root and start the root command channel

```bash
adb shell "rm -f /dev/p3x_rootd.pid /dev/p3x_cmd.sh /dev/p3x_cmd.run /dev/p3x_out"
adb shell "cd /data/local/tmp && (setsid ./p3x rootd >/dev/null 2>&1 </dev/null &); echo launched"
sleep 20
adb shell "cat /dev/p3x_rootd.pid; ls -l /dev/p3x_*"
```

If successful, `/dev/p3x_rootd.pid` exists, along with `/dev/p3x_cmd.sh` and
`/dev/p3x_out`. To run a command as root:

```bash
adb shell "printf 'id\n' > /dev/p3x_cmd.sh; sleep 2; cat /dev/p3x_out"
```

The daemon's shell has garbage gid/group (from `init_cred`), so `id` may print
`gid ... No such file or directory`; use `cat /proc/self/status` or
`/system/bin/id -u` if you need clean output. The daemon is uid 0.

If the device panics/reboots instead, wait for it to come back and retry. The
exploit is a race; in testing it succeeded after 1–5 attempts. Do not run
multiple copies at once.

### About SELinux and the Citadel client

The first exploit stage writes `&init_thread_union` into `selinux_state`, which
makes the **kernel** SELinux hooks permissive (`/sys/fs/selinux/enforce` = 0).
However, Android's `vndservicemanager` runs with userspace libselinux and still
caches `permissive=1` from boot, so it will deny Binder lookups such as
`android.hardware.citadel.ICitadeld` from our `u:r:kernel:s0` root shell.

Do **not** try `setenforce 1; setenforce 0` from the kernel domain: after the
first write sets enforcing=1, the kernel domain may not have permission to set
it back to 0.

Instead, run the updater in the **keymaster Citadel client context**, which is
allowed to find the Citadel service:

```text
echo u:r:hal_keymaster_citadel:s0 > /proc/self/attr/current
```

This works because the kernel-side `setcurrent` check is permissive. The new
context is inherited by children of that shell.

---

## Step 4 — Erase Citadel AVB-state slot A (`NUKE_FROM_ORBIT`)

Send this through the root command channel:

```bash
adb shell "printf 'echo u:r:hal_keymaster_citadel:s0 > /proc/self/attr/current\n/vendor/bin/hw/citadel_updater --erase=0xc05fefee 2>&1\necho ERASE-DONE\n' > /dev/p3x_cmd.sh; sleep 5; cat /dev/p3x_out"
```

Expected output:

```text
Citadel erase and reboot requested
ERASE-DONE
```

`0xc05fefee` is `ERASE_CONFIRMATION`; `--erase` calls Nugget command 5
(`NUGGET_PARAM_NUKE_FROM_ORBIT`), which erases Citadel persistent slot A
(`0x30000..0x3F800`), including the AVB-state SFS record at `0x30800` and user
secrets. **Android data is now effectively gone**; do not expect a normal boot
until you wipe/reflash.

---

## Step 5 — Build `ec_zero.rec`

The official `ec.rec` contains 183 rescue packets covering addresses
`0x4000..0x2FB90` (RW_A). The rescue loader accepts valid packets at any
address `<= 0x80000` (per-packet SHA-256 is still enforced), and writes them
directly to NOR flash.

To destroy slot B's AVB-state record at `0x70800`, append five valid packets
filled with `0x00` bytes at `0x70800, 0x70BD8, 0x70FB0, 0x71388, 0x71760`
(covering `0x70800..0x71B38`, both 0x800 pages of the AVB state). On NOR flash,
writing `0x00` clears bits; the SFS header is destroyed.

```bash
python3 scripts/build_rec_p3.py ec.rec ec_zero.rec
```

Expected (for the matching official `ec.rec`):

```text
official packets: 183
wrote ec_zero.rec (198528 bytes, 188 packets)
output sha256: ee97ca67844c1f9768159d19b0abb56202e90fd1a4711961be460d4a60a262df
  zero packet count=0x000000b7 addr=0x70800
  zero packet count=0x000000b8 addr=0x70bd8
  zero packet count=0x000000b9 addr=0x70fb0
  zero packet count=0x000000ba addr=0x71388
  zero packet count=0x800000bb addr=0x71760
```

The script:
- clears the end flag on the official last packet (count `0x800000b6` → `0x000000b6`);
- appends 5 packets with counts `0xb7..0xbb`, setting the end flag on the last;
- recomputes both SHA-256 hashes for every changed/appended packet;
- verifies all official packet hashes before accepting the input.

---

## Step 6 — Rescue Citadel and unlock

```bash
adb reboot bootloader
fastboot devices
fastboot stage ec_zero.rec
fastboot oem citadel rescue
```

`rescue` takes roughly 30 seconds and prints:

```text
(bootloader) Recovering citadel - it may take a couple of minutes
OKAY [ 28.978s]
```

Check state:

```bash
fastboot oem citadel state
```

Expected after rescue on this device:

```text
(bootloader) Citadel state:
(bootloader) Version         : 1
(bootloader) Bootloader state: 0
(bootloader) Production state: 0
(bootloader) Number of locks : 4
(bootloader) 	Lock[0]: 0
(bootloader) 	Lock[1]: 0
(bootloader) 	Lock[2]: 0
(bootloader) 	Lock[3]: 0
```

`fastboot oem citadel version` after rescue may show RW_A active (`*`) and
RW_B as `Error`; that is a side effect of zeroing slot B's AVB state SFS record
and was harmless here.

Now unlock:

```bash
fastboot flashing get_unlock_ability
fastboot flashing unlock
fastboot getvar unlocked
```

On the test device `get_unlock_ability` was `1`, `fastboot flashing unlock`
returned `Device already unlocked`, and `fastboot getvar unlocked` returned
`unlocked: yes`. If your bootloader asks for confirmation on screen, confirm
with the volume keys/power as prompted.

A bootloader reboot preserves the state:

```bash
fastboot reboot bootloader
fastboot getvar unlocked
# unlocked: yes
```

> After a bootloader reboot, `oem citadel state` may show
> `Bootloader state: 1` again while `Production state: 0` and all
> `Lock[0..3]` remain `0`. Trust `fastboot getvar unlocked` and the lock array.

---

## Step 7 — Wipe data and boot Android

Because user secrets/encryption keys were erased, wipe userdata and metadata:

```bash
fastboot -w
fastboot reboot
```

Observed output:

```text
Erasing 'userdata'                                 OKAY [ 16.098s]
Erase successful, but not automatically formatting.
File system type raw not supported.
wipe task partition not found: cache
Erasing 'metadata'                                 OKAY [  0.109s]
Finished. Total time: 16.602s
```

The "not automatically formatting / raw not supported" and "cache not found"
messages are normal on this A/B Pixel layout. The device reboots into the
setup wizard and formats userdata on first boot.

If it still does not boot after several minutes, or shows corruption errors,
flash the complete matching factory image while unlocked:

- Use Google's `flash-all` script from the factory zip (`flash-all.bat` on
  Windows / `flash-all.sh` on Linux/macOS). It wipes data again and flashes
  bootloader, radio, and all system partitions for the device.
- Or flash a custom ROM (LineageOS 22.2 for crosshatch, /e/OS, iodéOS, etc.)
  following that ROM's fastboot instructions.

After the wipe, USB debugging is off again; enable Developer options/USB
debugging if you want ADB.

---

## Troubleshooting

### `p3x rootd` doesn't produce `/dev/p3x_rootd.pid`
- It likely kernel-panicked and rebooted. Wait ~20 s for the phone to come
  back, then retry.
- If ADB disappears and never returns, hold **Power** ~15–20 s to force a
  reboot. In testing it usually auto-rebooted in 6–9 s.
- Always verify `/data/local/tmp/p3x` hash/size after a panic; a push that was
  not `sync`ed can revert to an older binary.
- The exploit can race badly on occasional runs. Retrying took 1–5 attempts on
  the test device.

### `citadel_updater` says `ERROR: Unable to connect`
- You are running it in the wrong SELinux context. Prefix the root command with:
  `echo u:r:hal_keymaster_citadel:s0 > /proc/self/attr/current`
- Check `logcat -d | grep 'avc:.*denied'`; a denial with
  `scontext=u:r:kernel:s0 ... service_manager find ... citadeld_service`
  means the context switch didn't happen.

### `fastboot stage` / `fastboot oem citadel rescue` fails
- Make sure you're in the **bootloader** fastboot (not fastbootd) and using
  platform-tools that supports `stage`.
- If the modified rescue fails, re-stage and rescue the **official** `ec.rec`
  to restore the RW image, then re-check state. Keep the official file.
- Never modify/flash the first packet's signed header or any official packet
  hashes; only append zero packets via `build_rec_p3.py`.

### Phone says "Android system might be corrupted" / "device software can't be checked"
- After unlocking, the orange unlocked-bootloader warning is normal; press
  Power to continue.
- If Android then fails to boot because `/data` can't be decrypted (expected
  after `NUKE_FROM_ORBIT`), run `fastboot -w` as in Step 7.
- If it still fails after `fastboot -w`, flash the full stock factory image.

### I want to go back / relock
- Do **not** run `fastboot flashing lock` with `Production state: 0` and the
  reset lock state; it may brick the device.
- You can flash stock images and use the phone unlocked. If you truly need the
  orange warning gone, that is a separate risk; not covered by this guide.

---

## eSIM

The Verizon Pixel 3 XL has eSIM hardware (the second IMEI can often be seen via
`*#06#`), but Verizon's SKU/firmware disables eSIM at the carrier/software
level. Unlocking the bootloader does **not** enable eSIM by itself. On Pixel 3,
LineageOS also does not support adding/switching eSIM profiles.

On the test device (after unlock + wipe), `adb shell settings put global
euicc_provisioned 1` did expose the **“+” / Add SIM** entry under *Network &
internet → SIMs* and launched the EuiccGoogle **“Add a number using eSIM”**
flow. The flow stopped at **“Connect to Wi‑Fi — You’ll need it to download your
SIM”**. Actual eSIM provisioning was not completed/tested because no test eSIM
profile was available. The setting may be reset by a factory data reset; some
Verizon units reportedly lack a usable EID, in which case provisioning will fail
even with the UI visible. Treat actual eSIM service on this unit as
unverified/likely unavailable until tested with a carrier profile.

---

## How it works (short version)

1. **Temporary root via GhostLock (CVE-2026-43499).**
   The Pixel 3's 4.9.270 kernel has the vulnerable `remove_waiter()` logic in
   `kernel/locking/rtmutex.c`. `p3x` uses `perf_event_open` from the shell to
   leak the KASLR slide, the current `task_struct`, and a thread's kernel-stack
   base; then uses a futex PI waiter UAF to turn `rb_erase` into an 8-byte write
   into `selinux_state` (permissive) and `current->cred` (`init_cred`). It then
   forks a root child and starts a `/dev`-based command daemon.
2. **Erase Citadel slot A.**
   The updater's `--erase=0xc05fefee` sends `NUKE_FROM_ORBIT` to the Nugget app,
   erasing the persistent SFS region at `0x30000..0x3F800` (AVB state slot A +
   user secrets).
3. **Zero Citadel slot B.**
   The Citadel rescue loader accepts `0x420`-byte packets with per-packet
   SHA-256 but doesn't restrict destination addresses to the RW image range.
   Appended zero packets destroy the AVB-state SFS record at `0x70800` (slot B).
4. **Migration rebuilds all-zero AVB state.**
   On the next boot, `prepare_flash`/AVB migration sees both slots empty and
   formats the AVB state with zeros: `carrier=0`, `device=0`, `boot=0`,
   `owner=0`, `production=0`.
5. **Bootloader unlock.**
   `get_unlock_ability` becomes 1 and the bootloader accepts/reflects the
   unlocked state: `fastboot getvar unlocked` → `unlocked: yes`.

More detail (including the FRP experiment, firmware strings, disassembly
addresses, and SELinux notes) is in [`docs/TECHNICAL.md`](docs/TECHNICAL.md).

---

## Repository layout

```text
README.md                         this guide
LICENSE                           GPL-2.0 (see NOTICE for component provenance)
NOTICE                            upstream credits and component inventory
docs/TECHNICAL.md                 technical notes, firmware findings, FRP test
scripts/build_rec_p3.py           build ec_zero.rec from official ec.rec
scripts/p3x/p3x.c                 GhostLock 4.9.270 port (temporary root + daemon)
scripts/p3x/target_crosshatch.h   Pixel 3 XL kernel offsets / stack constants
scripts/p3x/build.sh              NDK build helper
```

No Google firmware images or `ec.rec` files are redistributed here. Obtain them
from the matching official factory image. `p3x` source is included under
GPL-2.0; `build_rec_p3.py` is adapted from the MIT-licensed Pixel 4 tool by
`wryzzew`.

---

## Credits and prior work

- **GhostLock / CVE-2026-43499 kernel exploit**:
  - [IonStack/CVE-2026-43499](https://github.com/IonStack/CVE-2026-43499) — original PoC (Apache-2.0)
  - [ccp-p/ghostlock-cve-2026-43499-4.19-k40](https://github.com/ccp-p/ghostlock-cve-2026-43499-4.19-k40)
  - [Repobor/ghostlock-cve-2026-43499-4.19-thyme](https://github.com/Repobor/ghostlock-cve-2026-43499-4.19-thyme) (GPL-2.0)
  - GhostLock 4.19 alioth port (`gl12.c`) — the base for the Pixel 3 XL adaptation in `scripts/p3x/`.
- **Citadel rescue / AVB-state migration technique**:
  - [wryzzew/pixel4-carrier-oem-unlock](https://github.com/wryzzew/pixel4-carrier-oem-unlock) — Pixel 4 (flame) write-up and `build_rec.py` (MIT). This repo adapts the method to Pixel 3 XL `crosshatch` and adds the Pixel 3 XL temporary-root port.
- **Titan M/Citadel background**:
  - Quarkslab's Titan M research (`titanm`, `bin2rec`, "Reversing and Fuzzing the Google Titan M Chip" / "A Titan M Odyssey").
  - AOSP `platform/external/nos` (`app_nugget.h`, `citadel_updater`) and `hardware/google/pixel`.
  - Google Pixel 3 XL factory image `crosshatch-sp1a.210812.016.c1-factory-67ea87fc.zip`.

### What was new in this adaptation

- Port of the GhostLock 4.19 exploit to the Pixel 3 XL 4.9.270 kernel:
  KASLR/current/stack leaks, 4.9 `rt_mutex_waiter`/`rt_mutex` layout, fake lock
  and dummy waiter in the stamp buffer, `target_crosshatch.h` offsets, and a
  retry/abort guard for failed `current` leaks.
- Identification of the two Citadel AVB-state SFS slots on Pixel 3 XL firmware
  `0.0.3/chunk_ab7568588-df87227` at `0x30800` and `0x70800` (2 pages each) and
  verification that the same slot-B zero-packet rescue works on `crosshatch`.
- Finding the SELinux context workaround (`u:r:hal_keymaster_citadel:s0`) needed
  to let `citadel_updater` reach `citadeld` through `vndservicemanager` after
  the kernel-only permissive write.
- Confirming the FRP-last-byte-only approach is insufficient on this Verizon
  unit.

---

## License

- `scripts/p3x/p3x.c`, `scripts/p3x/target_crosshatch.h`: **GPL-2.0** (derived from the GhostLock 4.19 alioth port; see `NOTICE`).
- `scripts/build_rec_p3.py`: adapted from `wryzzew/pixel4-carrier-oem-unlock` (MIT).
- Documentation: CC BY-SA 4.0 unless otherwise noted.

See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
