# Gentoo Custom Kernel Optimisation Guide

A repeatable, hardware-aware runbook for building a lean, CPU-native, low-latency Gentoo Linux kernel from `sys-kernel/gentoo-sources`. Paired with `gentoo_kernel_audit.py`.

---

## 1. Run the Hardware & Package Audit First

Before editing `/usr/src/linux/.config`, capture your currently loaded drivers, PCI/USB bindings, block devices, `/dev` nodes, and `@world` packages so `localmodconfig` does not silently strip features that are idle during the audit:

```bash
cd ~/src/github.com/MickCummins/scripts
sudo ./gentoo_kernel_audit.py
```

Review `~/downloads/gentoo_kernel_audit_*.txt` for:

* **Kernel symlink:** `/usr/src/linux` points to your target `linux-*-gentoo` source tree (`eselect kernel list`).
* **Rescue fallback:** Keep `sys-kernel/gentoo-kernel-bin` installed so GRUB retains a known-good distribution kernel entry.
* **Active drivers:** Bound PCI/USB drivers under `lspci -k`, `lsusb`, and `lsmod`.
* **Unloaded `@world` needs:** Features not loaded at idle that must be restored after `localmodconfig` (NFS/SMB network mounts, USB storage, exFAT/ISO/UDF mounts, WireGuard/TUN, USB audio interfaces, Bluetooth HID, KDE Connect `uinput`, ROCm `HSA_AMD`, and optional USB webcams).

---

## 2. Seed `.config` and Strip Unused Drivers (`localmodconfig`)

Seed from your running distribution kernel to preserve Gentoo hardened, systemd, Btrfs, and EFI defaults, then strip unused hardware drivers non-interactively:

```bash
cd /usr/src/linux
zcat /proc/config.gz | sudo tee .config > /dev/null
yes "" | sudo make localmodconfig
```

> **Note:** Piping `yes ""` auto-accepts defaults for any `(NEW)` Kconfig symbols. A notice about resetting a missing temporary Portage signing key is normal; your local build generates a new key automatically.

---

## 3. Isolate Kernel Identity & Restore Essential Modules

Set a distinct `CONFIG_LOCALVERSION` so `make install` installs alongside your `-gentoo-dist-bin` fallback instead of overwriting it, then restore unloaded modules:

```bash
cd /usr/src/linux

# 1. Distinct kernel suffix (protects your -gentoo-dist-bin fallback)
sudo ./scripts/config --set-str LOCALVERSION "-studio"

# 2. Removable media, loopback mounts & UTF-8 charsets
#    (NLS_UTF8 is required for mounting exFAT and CIFS shares with iocharset=utf8)
sudo ./scripts/config --module BLK_DEV_LOOP
sudo ./scripts/config --module USB_STORAGE
sudo ./scripts/config --module USB_UAS
sudo ./scripts/config --module ISO9660_FS
sudo ./scripts/config --module UDF_FS
sudo ./scripts/config --module EXFAT_FS
sudo ./scripts/config --enable NLS_UTF8
sudo ./scripts/config --module NLS_ISO8859_1

# 3. Network filesystems (for mounting remote NAS / Proxmox ZFS shares)
#    Client machines only need NFS/CIFS, not ZFS in the kernel
sudo ./scripts/config --module NFS_FS
sudo ./scripts/config --module NFS_V3
sudo ./scripts/config --module NFS_V4
sudo ./scripts/config --enable NFS_V4_1
sudo ./scripts/config --enable NFS_V4_2
sudo ./scripts/config --module CIFS

# 4. Desktop, VPN, Bluetooth HID & USB Audio
sudo ./scripts/config --module WIREGUARD
sudo ./scripts/config --module TUN
sudo ./scripts/config --module INPUT_UINPUT
sudo ./scripts/config --module UHID
sudo ./scripts/config --module BT_HIDP
sudo ./scripts/config --module SND_USB_AUDIO
```

### Optional Hardware Modules

* **AMD ROCm / OpenCL compute (`/dev/kfd`):**
```bash
sudo ./scripts/config --enable HSA_AMD
```
* **USB Webcams / HDMI Capture Cards (`obs-studio`):**
```bash
sudo ./scripts/config --module MEDIA_SUPPORT
sudo ./scripts/config --enable MEDIA_CAMERA_SUPPORT
sudo ./scripts/config --enable MEDIA_USB_SUPPORT
sudo ./scripts/config --module USB_VIDEO_CLASS
```

---

## 4. CPU Architecture, Topology & Preemption Tuning

### Native Codegen, Thread Count & ZSTD Compression

```bash
cd /usr/src/linux

# Compile kernel specifically for the host CPU (-march=native)
sudo ./scripts/config --enable X86_NATIVE_CPU

# Match exact logical thread count instead of 8,192-CPU server defaults
sudo ./scripts/config --disable MAXSMP
sudo ./scripts/config --set-val NR_CPUS $(nproc)

# Disable NUMA on single-socket consumer CPUs (SKIP on multi-socket servers)
sudo ./scripts/config --disable NUMA

# Remove VM guest paravirt overhead on bare metal (SKIP inside VMs)
sudo ./scripts/config --disable HYPERVISOR_GUEST

# Faster ZSTD kernel and module compression
sudo ./scripts/config --disable KERNEL_GZIP
sudo ./scripts/config --enable KERNEL_ZSTD
sudo ./scripts/config --disable MODULE_COMPRESS_XZ
sudo ./scripts/config --enable MODULE_COMPRESS_ZSTD
```

### Vendor-Specific CPU Selection

* **AMD Ryzen / EPYC hosts:**
```bash
sudo ./scripts/config --enable PROCESSOR_SELECT
sudo ./scripts/config --enable CPU_SUP_AMD
sudo ./scripts/config --disable CPU_SUP_INTEL
sudo ./scripts/config --disable CPU_SUP_HYGON
sudo ./scripts/config --disable CPU_SUP_CENTAUR
sudo ./scripts/config --disable CPU_SUP_ZHAOXIN
sudo ./scripts/config --disable X86_INTEL_PSTATE
sudo ./scripts/config --disable INTEL_IDLE
sudo ./scripts/config --disable INTEL_IOMMU
```
  > **Warning:** Keep `CONFIG_CRYPTO_AES_NI_INTEL=y` and `CONFIG_INTEL_RAPL=m` enabled—AMD Zen CPUs use both drivers for AES-NI acceleration and RAPL power telemetry. Leave `CONFIG_AMD_3D_VCACHE` off on single-CCD X3D chips (e.g. 5800X3D, 7800X3D, 9800X3D).

* **Intel Core / Xeon hosts:**
```bash
sudo ./scripts/config --enable PROCESSOR_SELECT
sudo ./scripts/config --enable CPU_SUP_INTEL
sudo ./scripts/config --disable CPU_SUP_AMD
sudo ./scripts/config --disable CPU_SUP_HYGON
sudo ./scripts/config --disable CPU_SUP_CENTAUR
sudo ./scripts/config --disable CPU_SUP_ZHAOXIN
sudo ./scripts/config --disable X86_AMD_PSTATE
sudo ./scripts/config --disable AMD_IOMMU
```

### Low-Latency Desktop / Audio Preemption & Systemd Guard

```bash
sudo ./scripts/config --enable PREEMPT_DYNAMIC
sudo ./scripts/config --disable PREEMPT_LAZY
sudo ./scripts/config --enable PREEMPT
sudo ./scripts/config --enable HZ_1000
sudo ./scripts/config --disable HZ_250
sudo ./scripts/config --disable HZ_300

# Enforce Gentoo systemd kernel requirements (use INIT_SCRIPT on OpenRC)
sudo ./scripts/config --disable GENTOO_LINUX_INIT_SCRIPT
sudo ./scripts/config --enable GENTOO_LINUX_INIT_SYSTEMD
```

---

## 5. Trim Kernel Debugging Bloat (Keep Production Hardening)

Disable developer-only tracing/verification monitors while keeping `KFENCE` (~2 MB slab memory-safety detector) and `UBSAN_BOUNDS`:

```bash
cd /usr/src/linux
sudo ./scripts/config --disable RV
sudo ./scripts/config --disable KGDB
sudo ./scripts/config --disable LATENCYTOP
sudo ./scripts/config --disable PAGE_OWNER

# Optional: disable DWARF/BTF debug symbols for fastest compile & smallest build
# (Skip these 4 lines if you use BPF_LSM, bpftrace, or sched_ext)
sudo ./scripts/config --disable DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT
sudo ./scripts/config --disable DEBUG_INFO_BTF
sudo ./scripts/config --disable DEBUG_INFO_BTF_MODULES
sudo ./scripts/config --enable DEBUG_INFO_NONE
```

---

## 6. Resolve Dependencies, Compile & Install

`make olddefconfig` validates `.config`, resolves Kconfig dependencies, updates derived values (such as `CONFIG_HZ=1000`), and fills defaults for newly unlocked sub-options automatically:

```bash
cd /usr/src/linux
sudo make olddefconfig

# Verify key options before compiling
grep -E "^CONFIG_(LOCALVERSION|X86_NATIVE_CPU|NR_CPUS|PREEMPT|HZ_1000|KERNEL_ZSTD|NLS_UTF8|KFENCE|GENTOO_LINUX_INIT_SYSTEMD)=" .config

# Compile and install (INSTALL_MOD_STRIP=1 keeps /lib/modules and initramfs small)
sudo make -j$(nproc) && sudo make INSTALL_MOD_STRIP=1 modules_install && sudo make install
```

* **Out-of-tree modules:** If using proprietary NVIDIA drivers or OpenZFS, run `sudo emerge @module-rebuild` before rebooting.
* **Bootloader:** Confirm `grub-mkconfig` lists both your custom kernel and your fallback `-gentoo-dist-bin` entry.

---

## 7. Post-Boot Verification

Reboot into your custom kernel entry in GRUB and verify:

```bash
uname -a
cat /proc/sys/kernel/tainted
zgrep -E "^CONFIG_(X86_NATIVE_CPU|HZ_1000|PREEMPT|KFENCE|NLS_UTF8)=" /proc/config.gz
```

Expected: `tainted` is `0`, `uname -a` shows your custom `LOCALVERSION` and `PREEMPT_DYNAMIC`, and all tuned flags report `=y`.
