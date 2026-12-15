# Technical notes — Pixel 3 XL Verizon bootloader unlock

These notes record what was observed and verified on the test device. They are
not a general-purpose exploit write-up for every Pixel 3/3 XL build.

## 1. Test device baseline

| Item | Value |
|---|---|
| Model | Pixel 3 XL `crosshatch` / G013C (Verizon SKU) |
| Build | `SP1A.210812.016.C1` (Android 12) |
| Kernel | `4.9.270-g862f51bac900-ab7613625` |
| Bootloader | `b1c1-0.4-7617406` |
| Citadel | C2-PVT; RO_B `0.0.3/874a9517`; RW_B `0.0.3/chunk_ab7568588-df87227` (2021-07-21) |
| Initial bootloader | locked, `get_unlock_ability: 0`, `sys.oem_unlock_allowed=0` |
| Initial Citadel state | Bootloader state 1, Production state 1, Lock[0..3] = 1,1,1,0 |
| Initial verified boot | `green` |
| Kernel config | VA_BITS=39, KASLR, LTO+CFI_CLANG, PAN, VMAP_STACK, THREAD_INFO_IN_TASK, SLUB, ASHMEM, no USER_NS/USERFAULTFD/NF_TABLES, MODULES+MODVERSIONS, SELinux, HARDENED_USERCOPY, panic_timeout=1 |

## 2. Why the FRP OEM-unlock byte alone is not enough

The persistent data block (`frp`) partition is 512 KiB (`0x80000`). In Android
12's `PersistentDataBlockService`:

- the first 32 bytes are a SHA-256 of the remaining partition with the digest
  field zeroed;
- the last byte is the OEM-unlock toggle (`0` or `1`).

With temporary root, the last byte was changed from `0x00` to `0x01`, the digest
was recomputed, and the result was written back and verified. After boot:

```text
sys.oem_unlock_allowed = 1
ro.boot.flash.locked = 1
ro.boot.vbmeta.device_state = locked
getenforce = Enforcing
```

But in fastboot:

```text
get_unlock_ability: 0
unlocked: no
flashing unlock -> FAILED (remote: 'flashing unlock is not allowed')
```

This matches the Android 12 `OemLockService` design on Pixel 3: when the vendor
`IOemLock` HAL is present, the framework uses it instead of the persistent data
block lock. The carrier restriction and AVB locks live in Citadel.

## 3. Temporary root: GhostLock on 4.9.270

### Vulnerable logic

The Pixel 3 4.9.270 kernel has the same vulnerable `remove_waiter()` pattern as
CVE-2026-43499: it operates on `current->pi_lock` / `current->pi_blocked_on`
instead of `waiter->task`, allowing a dangling `rt_mutex_waiter` after a
requeue-PI sequence.

### Leaks

- **KASLR slide**: `perf_event_open` with `PERF_SAMPLE_REGS_INTR`; syscall entry
  hot anchors `{0x4254, 0x4014, 0x4240, 0x424c}` vote on the slide. KASLR
  changes on every boot.
- **Current `task_struct`**: perf samples in the `__schedule` window
  (`g_text+0x192e170..+0xe88`), reading `x20` (current); a majority vote with a
  minimum hit count. A retry/abort guard skips the credential stage if the leak
  fails, avoiding the wild write to `0x828`.
- **Stack base**: the W thread profiles itself with perf while looping
  `getppid`; the majority 16 KiB-aligned block of sampled `sp` values is the
  kernel stack.

### Write primitive

A futex PI requeue sequence leaves a dangling waiter; the waiter is stamped from
the W thread's own `do_ip_setsockopt` stack frame (`MCAST_BLOCK_SOURCE`,
264-byte copy) so that its fields become:

- `tree_entry.__rb_parent_color = pc` (value to write)
- `rb_right = target`
- `rb_left = 0`
- `task = init_task`
- `lock = FL` (fake `rt_mutex`)

On 4.9, `rt_mutex_top_waiter()` unconditionally dereferences
`lock->waiters_leftmost` and `BUG_ON(w->lock != lock)`. Therefore `FL` and a
dummy waiter `D` are placed inside the stamped buffer:

- `FL.waiters.rb_node = NULL`
- `FL.waiters_leftmost = D`
- `FL.owner = NULL`
- `D->lock = FL`

This prevents the `rt_mutex_adjust_prio_chain` BUG seen with a zero fake lock.
Triggering with a high-priority H_B thread causes `rb_erase` to write:

```text
*(target) = pc
```

### Stages

1. **r1**: `*(selinux_state) = &init_thread_union` → `selinux_state.enforcing = 0`.
2. **r2**: `*(current->cred) = &init_cred` → euid 0 / full capabilities.
3. The child is created with `clone(SIGCHLD)` (fresh `cred`/`real_cred`) and
   execs a root shell. Avoid `setresgid`/`setresuid`: after only `->cred` was
   replaced, a `commit_creds()` path hits `BUG_ON(task->cred != old)` in
   `kernel/cred.c:435`.

### Important SELinux detail

Writing `selinux_state` directly makes the **kernel** permissive, so
`getenforce` returns `Permissive` and `/sys/fs/selinux/enforce` is 0. However,
`vndservicemanager` had already cached the enforcing state in userspace
libselinux and continues to deny Binder `service_manager find` requests from
`u:r:kernel:s0`:

```text
avc: denied { find } for ... name=android.hardware.citadel.ICitadeld
scontext=u:r:kernel:s0 tcontext=u:object_r:citadeld_service:s0
tclass=service_manager permissive=0
```

Calling `setenforce 0` when enforcing is already 0 does not fix the cached
userspace state. Do not call `setenforce 1` from the root kernel-domain shell:
writing `enforce=1` succeeds under permissive, but the follow-up `setenforce 0`
may be denied, leaving the device enforcing and locking the shell out of
`/dev/p3x_*`.

Because kernel-side `setcurrent` is permissive, a root shell can instead switch
its own context before executing the updater:

```sh
echo u:r:hal_keymaster_citadel:s0 > /proc/self/attr/current
```

`u:r:hal_keymaster_citadel:s0` is allowed to find
`android.hardware.citadel.ICitadeld`, so `citadel_updater` connects.

## 4. Citadel layout on Pixel 3 XL (firmware 0.0.3 RW_B `chunk_ab7568588-df87227`)

Files from `vendor.img`:

- `/vendor/firmware/citadel/ec.bin` — 512 KiB full flash image (`0x80000`).
- `/vendor/firmware/citadel/ec.rec` — 193,248 bytes = 183 packets × `0x420`;
  official rescue writes addresses `0x4000..0x2FB90` (RW_A).

The firmware image contains duplicated firmware at `+0x40000`. Strings and
disassembly show:

- `AVB load`, `AVB magic %08x`, `AVB state version %d`, `AVB init old`,
  `AVB load old`, `AVB migrating to versioned`, `AVB init`, `AVB migrating`
- `load_state`, `prepare_flash`, `unlock_carrier`, `avb_task`, `avb_bootloader_done`
- SFS context functions and flash bounds checks for `0x30000..0x40000` and
  `0x70000..0x80000`.

A function at `0x13f28` (file offset in RW image) checks flash addresses:
it accepts `0x30000 <= addr < 0x40000` (slot A pages) and
`0x70000 <= addr < 0x80000` (slot B pages), mapping them onto SFS page indices.

`prepare_flash` (around `0x14368`) reads two pages at `0x30800` and two pages
at `0x70800` and compares 0x98-byte states. This is the same slot layout used by
the Pixel 4 method.

### Rescue format

Each packet is `0x420` bytes:

```text
0x000..0x01F  SHA-256(count || addr || data)
0x020..0x023  count (LE; high bit = last packet)
0x024..0x027  address (LE)
0x028..0x3FF  data (0x3D8 bytes)
0x400..0x41F  SHA-256(header_hash || count || addr || data), 0x00 -> 0x01
```

The rescue loader verifies packet hashes and the first packet's signed header
magic (`0xFFFFFFFE`, addr `0x4000`), then writes packet data at the packet's
address with only a coarse address bound (`addr + len*4 <= 0x80000`).

### Modified rescue (`ec_zero.rec`)

Starting from the matching official `ec.rec` (183 packets, last count
`0x800000B6` at `0x2FB90`):

- clear the end flag on packet `0xB6`;
- append 5 zero-data packets at `0x70800`, `0x70BD8`, `0x70FB0`, `0x71388`,
  `0x71760` (counts `0xB7..0xBB`, last count `0x800000BB`);
- recompute both hashes.

The zero packets cover `0x70800..0x71B38`, clearing both 0x800 pages of the
slot-B AVB-state SFS record on NOR flash.

### Sequence and observed result

1. `citadel_updater --erase=0xc05fefee` (NUKE_FROM_ORBIT) →
   `Citadel erase and reboot requested`. Erases slot A persistent region
   `0x30000..0x3F800` and user secrets.
2. `fastboot stage ec_zero.rec` → 193 KB staged.
3. `fastboot oem citadel rescue` → `Recovering citadel... OKAY [28.978s]`.
4. `fastboot oem citadel state` → Bootloader state 0, Production state 0,
   Lock[0..3] = 0,0,0,0.
5. `fastboot oem citadel version` → RW_A `* 0.0.3/chunk_ab7568588-df87227 ok`;
   RW_B `Error`. The active RW image still works; RW_B is degraded because its
   AVB-state SFS record was zeroed.
6. `fastboot flashing get_unlock_ability` → 1.
7. `fastboot flashing unlock` → `Device already unlocked`; `getvar unlocked` →
   `unlocked: yes`.
8. After `fastboot reboot bootloader`: `unlocked: yes` persists;
   `oem citadel state` shows Bootloader state 1, Production state 0, locks all 0.
   Trust `getvar unlocked` / `get_unlock_ability` and the lock array.
9. `fastboot getvar all` also reports `nos-production:no`.

### Recovery notes

- The official `ec.rec` remains re-stageable with `fastboot stage ec.rec` +
  `fastboot oem citadel rescue` if the modified rescue fails.
- Never relock with `fastboot flashing lock` after `Production state` is 0.
- `fastboot -w` erases `userdata` and `metadata`; on this device it printed
  "Erase successful, but not automatically formatting. File system type raw not
  supported" and "wipe task partition not found: cache". This is expected.
  Reboot and the setup wizard formats userdata; if not, flash the full matching
  factory image with the factory `flash-all` script.
- After the wipe, USB debugging is off again.

## 5. Exploit reliability

- On the test unit, `p3x rootd` completed after 1–5 attempts.
- Failures manifest as kernel panics/reboots (sometimes at r1/r2 trigger, caused
  by `rtmutex_common.h` BUGs or the exploit race). The device auto-rebooted in
  6–9 seconds in most cases.
- A push that wasn't `sync`ed was observed to revert to an older binary after a
  panic. Always push as a new file, `sync`, `mv` into place, and `sync` again.
- A `current` leak failure before the r2 stage otherwise causes a write to
  `0x828` and a panic; the guard in `p3x.c` aborts before the stage if no
  current pointer is found.
- After the rescue, do not run the exploit again; it is no longer needed.

## 6. eSIM

- Verizon Pixel 3/3 XL units have eSIM hardware but the Verizon SKU/firmware
  disables eSIM; bootloader unlock does not enable it.
- Pixel 3 LineageOS builds do not support adding/switching eSIM profiles.
- On the test device after unlock + wipe, `adb shell settings put global
  euicc_provisioned 1` immediately caused the Settings Network dashboard to show
  the **“+”** button next to SIMs. Tapping it launched
  `com.google.android.euicc` (`CurrentSuwInitActivity` → `SimMissingActivity`),
  which offered **“Download a SIM instead? / Add a number using eSIM”**. Tapping
  that showed the `Connect to Wi‑Fi` dialog (“You’ll need it to download your
  SIM”). The flow was not carried past Wi‑Fi because no test eSIM profile was
  available. Note that this setting is in the settings provider database and may
  be reset by a factory data reset; actual provisioning still depends on the
  eUICC reporting a usable EID to the carrier.

## 7. Unresolved / device-specific caveats

- This was verified on one build (`SP1A.210812.016.C1`, Citadel 0.0.3). The
  Pixel 3 (`blueline`) and other builds likely share the SFS layout but were not
  tested; do not assume.
- `Production state=0` and `RW_B Error` are consequences of the AVB-state reset.
  The device boots and is unlocked, but long-term behavior of Citadel
  attestation/keymaster with `nos-production:no` is not fully characterized.
  Avoid relocking.
- If you flash a full stock factory image later, make sure you know which slot
  is active and do not relock the bootloader.
