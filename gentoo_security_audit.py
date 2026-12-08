#!/usr/bin/env python3
"""
gentoo_security_audit.py

Read-only Firewall & Desktop Security Integrity collector for Gentoo (systemd / KDE Plasma).
Gathers firewall rulesets, network exposure, kernel hardening flags, sysctls, binary
mitigations, PAM/Polkit/sudo-rs config, desktop sandboxing, and Portage security state
into a single timestamped report for offline review.
"""

from __future__ import annotations

import argparse
import datetime
import grp
import gzip
import os
import pwd
import re
import shutil
import socket
import stat
import subprocess
import sys
from pathlib import Path
from typing import Iterable

SEP = "=" * 76
SUB = "-" * 76

# Patterns to redact if any config file unexpectedly contains inline credentials
SECRET_PATTERNS = [
    re.compile(
        r"(?im)^(\s*(?:PrivateKey|PresharedKey|psk|password|passwd|secret|api[_-]?key|auth[_-]?token)\s*[:=]\s*)(.+)$"
    ),
    re.compile(r"(?im)(password=)([^\s,;]+)"),
]


def redact_secrets(text: str) -> str:
    """Mask sensitive key/value pairs to avoid leaking secrets into the report."""
    cleaned = text
    for pattern in SECRET_PATTERNS:
        cleaned = pattern.sub(r"\1<REDACTED>", cleaned)
    return cleaned


def run_cmd(
    cmd: list[str],
    timeout: int = 25,
    redact: bool = True,
    env: dict[str, str] | None = None,
) -> tuple[int, str]:
    """Execute a command safely without a shell and return (returncode, output)."""
    binary = cmd[0]
    if shutil.which(binary) is None:
        return 127, f"[not installed: {binary}]"

    merged_env = os.environ.copy()
    merged_env["LC_ALL"] = "C"
    if env:
        merged_env.update(env)

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            env=merged_env,
        )
    except subprocess.TimeoutExpired:
        return 124, f"[timed out after {timeout}s: {' '.join(cmd)}]"
    except OSError as exc:
        return 1, f"[execution error: {exc}]"

    parts = []
    if proc.stdout.strip():
        parts.append(proc.stdout.rstrip())
    if proc.stderr.strip():
        parts.append(f"[stderr]\n{proc.stderr.rstrip()}")
    output = "\n".join(parts) if parts else "[no output]"
    if redact:
        output = redact_secrets(output)
    return proc.returncode, output


def read_text_file(
    path: Path,
    max_lines: int = 300,
    strip_comments: bool = False,
    redact: bool = True,
) -> str:
    """Safely read a text file with optional comment stripping and line cap."""
    if not path.exists():
        return f"[not found: {path}]"
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except PermissionError:
        return f"[permission denied: {path}]"
    except OSError as exc:
        return f"[read error on {path}: {exc}]"

    lines = raw.splitlines()
    if strip_comments:
        lines = [
            ln for ln in lines if ln.strip() and not ln.lstrip().startswith("#")
        ]

    truncated = False
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        truncated = True

    content = "\n".join(lines) if lines else "[empty]"
    if truncated:
        content += f"\n... [truncated at {max_lines} lines]"
    return redact_secrets(content) if redact else content


def resolve_invoking_user() -> tuple[str, int, int, Path]:
    """Resolve the real user when executed under sudo/sudo-rs."""
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        try:
            pw = pwd.getpwnam(sudo_user)
            return pw.pw_name, pw.pw_uid, pw.pw_gid, Path(pw.pw_dir)
        except KeyError:
            pass
    pw = pwd.getpwuid(os.getuid())
    return pw.pw_name, pw.pw_uid, pw.pw_gid, Path(pw.pw_dir)


class AuditReport:
    def __init__(self) -> None:
        self.chunks: list[str] = []

    def add_header(self, title: str, meta: list[str]) -> None:
        self.chunks.append(title)
        self.chunks.extend(meta)
        self.chunks.append(SEP)

    def add_section(self, title: str) -> None:
        self.chunks.append(f"\n{SEP}\n### {title} ###\n{SEP}")

    def add_block(self, label: str, body: str) -> None:
        self.chunks.append(f"\n[{label}]\n{SUB}\n{body}")

    def add_cmd(
        self,
        label: str,
        cmd: list[str],
        timeout: int = 25,
        redact: bool = True,
    ) -> None:
        rc, out = run_cmd(cmd, timeout=timeout, redact=redact)
        cmd_str = " ".join(cmd)
        self.chunks.append(
            f"\n[{label}]\n$ {cmd_str}  (rc={rc})\n{SUB}\n{out}"
        )

    def render(self) -> str:
        return "\n".join(self.chunks) + "\n"


# ---------------------------------------------------------------------------
# 1. Boot, Hardware & Platform Integrity
# ---------------------------------------------------------------------------
def collect_platform_integrity(report: AuditReport) -> None:
    report.add_section("1. PLATFORM, BOOT & HARDWARE SECURITY INTEGRITY")

    report.add_cmd("Kernel & OS", ["uname", "-a"])
    report.add_block("Kernel Command Line", read_text_file(Path("/proc/cmdline")))
    report.add_block(
        "Kernel Taint Value (/proc/sys/kernel/tainted)",
        read_text_file(Path("/proc/sys/kernel/tainted")),
    )
    report.add_block(
        "Active LSMs (/sys/kernel/security/lsm)",
        read_text_file(Path("/sys/kernel/security/lsm")),
    )
    report.add_block(
        "Kernel Lockdown (/sys/kernel/security/lockdown)",
        read_text_file(Path("/sys/kernel/security/lockdown")),
    )

    # UEFI Secure Boot state
    sb_lines = []
    rc, mok_out = run_cmd(["mokutil", "--sb-state"])
    sb_lines.append(f"mokutil --sb-state (rc={rc}): {mok_out}")
    efivars = Path("/sys/firmware/efi/efivars")
    if efivars.is_dir():
        sb_vars = list(efivars.glob("SecureBoot-*"))
        if sb_vars:
            try:
                data = sb_vars[0].read_bytes()
                sb_val = data[-1] if data else -1
                sb_lines.append(
                    f"EFI var {sb_vars[0].name}: {'ENABLED (1)' if sb_val == 1 else f'DISABLED/OTHER ({sb_val})'}"
                )
            except OSError as exc:
                sb_lines.append(f"EFI var read error: {exc}")
        else:
            sb_lines.append("SecureBoot-* EFI variable not found")
    else:
        sb_lines.append("/sys/firmware/efi/efivars not mounted")
    report.add_block("UEFI Secure Boot Status", "\n".join(sb_lines))

    # CPU vulnerability mitigations
    vuln_dir = Path("/sys/devices/system/cpu/vulnerabilities")
    if vuln_dir.is_dir():
        vuln_lines = []
        for entry in sorted(vuln_dir.iterdir()):
            vuln_lines.append(
                f"{entry.name:28s}: {read_text_file(entry, redact=False)}"
            )
        report.add_block("CPU Vulnerability Mitigations", "\n".join(vuln_lines))

    # IOMMU groups & Thunderbolt
    iommu_dir = Path("/sys/kernel/iommu_groups")
    if iommu_dir.is_dir():
        groups = sorted(iommu_dir.iterdir(), key=lambda p: int(p.name) if p.name.isdigit() else 9999)
        report.add_block(
            "IOMMU Status",
            f"IOMMU active: {len(groups)} groups present in /sys/kernel/iommu_groups",
        )
    else:
        report.add_block("IOMMU Status", "No /sys/kernel/iommu_groups detected (IOMMU disabled or unavailable)")

    tb_dir = Path("/sys/bus/thunderbolt/devices")
    if tb_dir.is_dir():
        tb_entries = sorted(p.name for p in tb_dir.iterdir())
        sec_files = []
        for dom in sorted(tb_dir.glob("domain*")):
            sec_f = dom / "security"
            if sec_f.exists():
                sec_files.append(f"{dom.name}/security = {read_text_file(sec_f, redact=False)}")
        report.add_block(
            "Thunderbolt/USB4 Sysfs",
            f"Devices: {', '.join(tb_entries) or '[none]'}\n" + ("\n".join(sec_files) if sec_files else ""),
        )
    report.add_cmd("Bolt (Thunderbolt Security Daemon)", ["boltctl", "list"])

    # TPM & Firmware Security (fwupd HSI)
    tpm_nodes = sorted(str(p) for p in Path("/dev").glob("tpm*"))
    report.add_block("TPM Device Nodes", "\n".join(tpm_nodes) or "[none]")
    report.add_cmd("fwupd Host Security ID (HSI)", ["fwupdmgr", "security", "--force"], timeout=30)

    # Storage encryption & mount flags
    report.add_cmd(
        "Block Devices & Encryption Overview",
        ["lsblk", "-o", "NAME,TYPE,FSTYPE,SIZE,RO,RM,MOUNTPOINTS,UUID"],
    )
    report.add_block("/etc/fstab", read_text_file(Path("/etc/fstab"), strip_comments=True))
    report.add_cmd("Swap Status", ["swapon", "--show"])

    # Critical mount options
    mount_lines = []
    target_mounts = {"/", "/tmp", "/dev/shm", "/var/tmp", "/home", "/efi", "/boot"}
    proc_mounts = Path("/proc/mounts")
    if proc_mounts.exists():
        for line in proc_mounts.read_text(errors="replace").splitlines():
            cols = line.split()
            if len(cols) >= 4:
                mp = cols[1]
                if mp in target_mounts or mp.startswith("/run/media/"):
                    mount_lines.append(f"{mp:30s} ({cols[2]:6s}) -> {cols[3]}")
    report.add_block("Key Filesystem Mount Options", "\n".join(mount_lines) or "[none]")


# ---------------------------------------------------------------------------
# 2. Kernel Hardening Config & Live Sysctls
# ---------------------------------------------------------------------------
def collect_kernel_hardening(report: AuditReport) -> None:
    report.add_section("2. KERNEL HARDENING CONFIG & SYSCTL BASELINE")

    config_keys = [
        # Hardening & memory protection
        "CONFIG_SECURITY",
        "CONFIG_SECURITY_YAMA",
        "CONFIG_SECURITY_LANDLOCK",
        "CONFIG_SECURITY_LOCKDOWN_LSM",
        "CONFIG_SECURITY_LOCKDOWN_LSM_EARLY",
        "CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE",
        "CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY",
        "CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY",
        "CONFIG_SECURITY_APPARMOR",
        "CONFIG_SECURITY_SELINUX",
        "CONFIG_SECURITY_TOMOYO",
        "CONFIG_LSM",
        "CONFIG_HARDENED_USERCOPY",
        "CONFIG_FORTIFY_SOURCE",
        "CONFIG_INIT_ON_ALLOC_DEFAULT_ON",
        "CONFIG_INIT_ON_FREE_DEFAULT_ON",
        "CONFIG_INIT_STACK_ALL_ZERO",
        "CONFIG_ZERO_CALL_USED_REGS",
        "CONFIG_SLAB_FREELIST_HARDENED",
        "CONFIG_SLAB_FREELIST_RANDOM",
        "CONFIG_SHUFFLE_PAGE_ALLOCATOR",
        "CONFIG_RANDOMIZE_BASE",
        "CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT",
        "CONFIG_STRICT_KERNEL_RWX",
        "CONFIG_STRICT_MODULE_RWX",
        "CONFIG_MODULE_SIG",
        "CONFIG_MODULE_SIG_FORCE",
        "CONFIG_BPF_UNPRIV_DEFAULT_OFF",
        "CONFIG_BPF_JIT_ALWAYS_ON",
        "CONFIG_DEVMEM",
        "CONFIG_STRICT_DEVMEM",
        "CONFIG_IO_STRICT_DEVMEM",
        "CONFIG_USER_NS",
        "CONFIG_SECCOMP",
        "CONFIG_SECCOMP_FILTER",
        "CONFIG_GCC_PLUGIN_STRUCTLEAK_BYREF_ALL",
        "CONFIG_GCC_PLUGIN_LATENT_ENTROPY",
        "CONFIG_GCC_PLUGIN_RANDSTRUCT",
        "CONFIG_KFENCE",
        # Network & Netfilter
        "CONFIG_SYN_COOKIES",
        "CONFIG_NF_TABLES",
        "CONFIG_NF_TABLES_INET",
        "CONFIG_NF_TABLES_IPV4",
        "CONFIG_NF_TABLES_IPV6",
        "CONFIG_NFT_CT",
        "CONFIG_NFT_MASQ",
        "CONFIG_NFT_NAT",
        "CONFIG_NFT_REJECT",
        "CONFIG_NFT_LOG",
        "CONFIG_NFT_LIMIT",
        "CONFIG_IP_NF_IPTABLES",
        "CONFIG_IP6_NF_IPTABLES",
        "CONFIG_NETFILTER_INGRESS",
    ]

    cfg_path = Path("/proc/config.gz")
    if cfg_path.exists():
        cfg_map: dict[str, str] = {}
        try:
            with gzip.open(cfg_path, "rt", encoding="utf-8", errors="replace") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if line.startswith("CONFIG_") and "=" in line:
                        k, v = line.split("=", 1)
                        cfg_map[k] = v
                    elif line.startswith("# CONFIG_") and line.endswith(" is not set"):
                        k = line.split()[1]
                        cfg_map[k] = "not set"
            lines = [f"{k:46s} = {cfg_map.get(k, '[absent]')}" for k in config_keys]
            report.add_block("Security & Netfilter Kernel Config (/proc/config.gz)", "\n".join(lines))
        except OSError as exc:
            report.add_block("Kernel Config Error", str(exc))
    else:
        report.add_block("Kernel Config", "/proc/config.gz not available")

    sysctl_keys = [
        # Kernel
        "kernel.kptr_restrict",
        "kernel.dmesg_restrict",
        "kernel.yama.ptrace_scope",
        "kernel.unprivileged_bpf_disabled",
        "kernel.unprivileged_userns_clone",
        "kernel.kexec_load_disabled",
        "kernel.sysrq",
        "kernel.perf_event_paranoid",
        "kernel.randomize_va_space",
        "kernel.core_pattern",
        "kernel.modules_disabled",
        "kernel.io_uring_disabled",
        "net.core.bpf_jit_harden",
        # Filesystem
        "fs.protected_hardlinks",
        "fs.protected_symlinks",
        "fs.protected_fifos",
        "fs.protected_regular",
        "fs.suid_dumpable",
        # Network IPv4
        "net.ipv4.ip_forward",
        "net.ipv4.conf.all.rp_filter",
        "net.ipv4.conf.default.rp_filter",
        "net.ipv4.tcp_syncookies",
        "net.ipv4.tcp_rfc1337",
        "net.ipv4.conf.all.accept_redirects",
        "net.ipv4.conf.default.accept_redirects",
        "net.ipv4.conf.all.secure_redirects",
        "net.ipv4.conf.all.send_redirects",
        "net.ipv4.conf.all.accept_source_route",
        "net.ipv4.conf.all.log_martians",
        "net.ipv4.icmp_echo_ignore_broadcasts",
        "net.ipv4.icmp_ignore_bogus_error_responses",
        # Network IPv6
        "net.ipv6.conf.all.forwarding",
        "net.ipv6.conf.all.accept_redirects",
        "net.ipv6.conf.default.accept_redirects",
        "net.ipv6.conf.all.accept_source_route",
        "net.ipv6.conf.all.accept_ra",
        "net.ipv6.conf.default.use_tempaddr",
        "net.ipv6.conf.all.use_tempaddr",
        # Conntrack
        "net.netfilter.nf_conntrack_count",
        "net.netfilter.nf_conntrack_max",
    ]
    sysctl_lines = []
    for key in sysctl_keys:
        p = Path("/proc/sys") / key.replace(".", "/")
        if p.exists():
            val = read_text_file(p, redact=False)
        else:
            val = "[not present]"
        sysctl_lines.append(f"{key:48s} = {val}")
    report.add_block("Live Security & Network Sysctls", "\n".join(sysctl_lines))

    # Persistent sysctl drop-ins
    sysctl_files = [Path("/etc/sysctl.conf")]
    for d in (Path("/etc/sysctl.d"), Path("/usr/lib/sysctl.d")):
        if d.is_dir():
            sysctl_files.extend(sorted(d.glob("*.conf")))
    dropin_chunks = []
    for f in sysctl_files:
        if f.exists():
            dropin_chunks.append(f"--- {f} ---\n{read_text_file(f, strip_comments=True)}")
    report.add_block("Persistent Sysctl Files", "\n\n".join(dropin_chunks) or "[none]")


# ---------------------------------------------------------------------------
# 3. Firewall Architecture & Active Ruleset
# ---------------------------------------------------------------------------
def collect_firewall(report: AuditReport) -> None:
    report.add_section("3. FIREWALL ARCHITECTURE & ACTIVE RULESETS")

    # Installed net-firewall packages
    fw_pkg_dir = Path("/var/db/pkg/net-firewall")
    if fw_pkg_dir.is_dir():
        pkgs = sorted(p.name for p in fw_pkg_dir.iterdir())
        report.add_block("Installed net-firewall/* Packages", "\n".join(pkgs) or "[none]")
    else:
        report.add_block("Installed net-firewall/* Packages", "[none]")

    # Firewall systemd units
    fw_units = [
        "nftables.service",
        "iptables.service",
        "ip6tables.service",
        "iptables-restore.service",
        "ip6tables-restore.service",
        "ufw.service",
        "firewalld.service",
        "fail2ban.service",
        "shorewall.service",
    ]
    unit_lines = []
    for u in fw_units:
        _, active = run_cmd(["systemctl", "is-active", u])
        _, enabled = run_cmd(["systemctl", "is-enabled", u])
        if "not-found" not in enabled or active == "active":
            unit_lines.append(f"{u:30s} active={active.splitlines()[0]:12s} enabled={enabled.splitlines()[0]}")
    report.add_block("Firewall Systemd Units", "\n".join(unit_lines) or "[no standard firewall units found]")

    # Active rulesets across all common backends
    report.add_cmd("nftables Live Ruleset", ["nft", "list", "ruleset"])
    report.add_cmd("UFW Status Verbose", ["ufw", "status", "verbose"])
    report.add_cmd("Firewalld Active Zones", ["firewall-cmd", "--list-all-zones"])

    report.add_cmd("iptables (filter) Rules", ["iptables", "-L", "-n", "-v", "--line-numbers"])
    report.add_cmd("iptables (nat) Rules", ["iptables", "-t", "nat", "-L", "-n", "-v", "--line-numbers"])
    report.add_cmd("iptables-save", ["iptables-save"])
    report.add_cmd("ip6tables (filter) Rules", ["ip6tables", "-L", "-n", "-v", "--line-numbers"])
    report.add_cmd("ip6tables-save", ["ip6tables-save"])

    # Loaded netfilter kernel modules
    rc, lsmod_out = run_cmd(["lsmod"])
    if rc == 0:
        nf_mods = [
            ln for ln in lsmod_out.splitlines()
            if any(tok in ln for tok in ("nf_", "nft_", "xt_", "ip_tables", "ip6_tables", "ipt_", "ip6t_", "ebtables", "br_netfilter"))
        ]
        report.add_block("Loaded Netfilter Kernel Modules", "\n".join(nf_mods) or "[none]")

    # Persistent firewall config files
    fw_configs = [
        Path("/etc/nftables.conf"),
        Path("/etc/ufw/ufw.conf"),
        Path("/etc/default/ufw"),
        Path("/etc/ufw/before.rules"),
        Path("/etc/ufw/user.rules"),
        Path("/etc/ufw/user6.rules"),
        Path("/var/lib/iptables/rules-save"),
        Path("/var/lib/ip6tables/rules-save"),
    ]
    cfg_chunks = []
    for path in fw_configs:
        if path.exists():
            cfg_chunks.append(f"--- {path} ---\n{read_text_file(path, strip_comments=True)}")
    report.add_block("Persisted Firewall Config Files", "\n\n".join(cfg_chunks) or "[none found]")


# ---------------------------------------------------------------------------
# 4. Network Exposure, Interfaces, VPN, DNS & Wireless
# ---------------------------------------------------------------------------
def collect_network_exposure(report: AuditReport) -> None:
    report.add_section("4. NETWORK EXPOSURE, INTERFACES, VPN & WIRELESS")

    report.add_cmd("Network Links (ip -br link)", ["ip", "-br", "link"])
    report.add_cmd("Network Addresses (ip -br addr)", ["ip", "-br", "addr"])
    report.add_cmd("IPv4 Routes", ["ip", "route", "show"])
    report.add_cmd("IPv6 Routes", ["ip", "-6", "route", "show"])
    report.add_cmd("Policy Routing Rules (ip rule)", ["ip", "rule", "show"])

    report.add_cmd("Listening TCP/UDP Sockets (ss -tulpn)", ["ss", "-tulpn"])
    report.add_cmd("Listening RAW Sockets (ss -wlnp)", ["ss", "-wlnp"])

    # WireGuard & NetworkManager
    report.add_cmd("WireGuard Active Interfaces (wg show)", ["wg", "show"])
    wg_dir = Path("/etc/wireguard")
    if wg_dir.is_dir():
        wg_files = []
        for f in sorted(wg_dir.iterdir()):
            st = f.stat()
            wg_files.append(f"{f}  mode={oct(stat.S_IMODE(st.st_mode))}")
        report.add_block("/etc/wireguard File Permissions (contents omitted)", "\n".join(wg_files) or "[empty]")

    report.add_cmd(
        "NetworkManager Active Connections",
        ["nmcli", "-t", "-f", "NAME,TYPE,DEVICE,STATE", "connection", "show", "--active"],
    )
    report.add_cmd("NetworkManager Connectivity & General", ["nmcli", "general"])

    # DNS
    report.add_cmd("systemd-resolved Status", ["resolvectl", "status"])
    report.add_block("/etc/resolv.conf", read_text_file(Path("/etc/resolv.conf")))
    report.add_block("/etc/hosts", read_text_file(Path("/etc/hosts"), strip_comments=True))

    # Waydroid & Bluetooth
    report.add_cmd("Waydroid Status", ["waydroid", "status"])
    report.add_cmd("RFKill Wireless State", ["rfkill", "list"])
    report.add_cmd("Bluetooth Controller Posture", ["bluetoothctl", "show"], timeout=10)


# ---------------------------------------------------------------------------
# 5. Services, Targeted App Exposure & Systemd Sandboxing
# ---------------------------------------------------------------------------
def collect_services_and_exposure(report: AuditReport, user_home: Path) -> None:
    report.add_section("5. SERVICES, TARGETED APP EXPOSURE & SYSTEMD SANDBOXING")

    # Targeted check of services relevant to this workstation
    watch_units = [
        "sshd.service",
        "sshd.socket",
        "ttyd.service",
        "mariadb.service",
        "mysqld.service",
        "cups.service",
        "cups.socket",
        "avahi-daemon.service",
        "avahi-daemon.socket",
        "smbd.service",
        "nfs-server.service",
        "rpcbind.service",
        "rpcbind.socket",
        "waydroid-container.service",
        "bluetooth.service",
        "NetworkManager.service",
        "systemd-resolved.service",
        "systemd-timesyncd.service",
        "chronyd.service",
        "fwupd.service",
        "nordvpnd.service",
    ]
    rows = []
    for unit in watch_units:
        _, active = run_cmd(["systemctl", "is-active", unit])
        _, enabled = run_cmd(["systemctl", "is-enabled", unit])
        rows.append(
            f"{unit:32s} active={active.splitlines()[0]:12s} enabled={enabled.splitlines()[0]}"
        )
    report.add_block("Watched Systemd Services & Sockets", "\n".join(rows))

    # OpenSSH effective configuration
    rc, sshd_out = run_cmd(["sshd", "-T"])
    if rc == 0:
        keep_keys = {
            "port",
            "addressfamily",
            "listenaddress",
            "permitrootlogin",
            "pubkeyauthentication",
            "passwordauthentication",
            "kbdinteractiveauthentication",
            "permitemptypasswords",
            "usepam",
            "x11forwarding",
            "allowtcpforwarding",
            "gatewayports",
            "permituserenvironment",
            "allowagentforwarding",
            "maxauthtries",
            "maxsessions",
            "allowusers",
            "allowgroups",
            "denyusers",
            "denygroups",
            "authorizedkeysfile",
        }
        filtered = [
            ln for ln in sshd_out.splitlines() if ln.split(" ", 1)[0].lower() in keep_keys
        ]
        report.add_block("OpenSSH Effective Security Config (sshd -T)", "\n".join(filtered))
    else:
        report.add_block("/etc/ssh/sshd_config", read_text_file(Path("/etc/ssh/sshd_config"), strip_comments=True))

    # MariaDB bind-address & network config
    mysql_cfgs = []
    for base in (Path("/etc/mysql"), Path("/etc/my.cnf.d")):
        if base.is_dir():
            for f in sorted(base.rglob("*.cnf")):
                text = read_text_file(f, strip_comments=True)
                interesting = [
                    ln for ln in text.splitlines()
                    if any(k in ln.lower() for k in ("bind", "port", "skip-networking", "socket", "ssl", "tls"))
                ]
                if interesting:
                    mysql_cfgs.append(f"--- {f} ---\n" + "\n".join(interesting))
    report.add_block("MariaDB Network Directives", "\n\n".join(mysql_cfgs) or "[no network directives found]")

    # Running processes of interest (ttyd, kdeconnect, Xwayland, sshd, mariadbd, waydroid, nordvpn)
    rc, ps_out = run_cmd(["ps", "-eo", "pid,user,comm,args", "--no-headers"])
    if rc == 0:
        targets = ("ttyd", "kdeconnect", "xwayland", "sshd", "mariadb", "mysqld", "waydroid", "nordvpn", "ollama", "open-webui")
        matched = [ln for ln in ps_out.splitlines() if any(t in ln.lower() for t in targets)]
        report.add_block("Running High-Interest Desktop/Network Processes", "\n".join(matched) or "[none running]")

    # Systemd enabled units, sockets, timers, and security exposure scores
    report.add_cmd("Enabled Systemd Units", ["systemctl", "list-unit-files", "--state=enabled", "--no-pager"])
    report.add_cmd("Systemd Listening Sockets", ["systemctl", "list-sockets", "--all", "--no-pager"])
    report.add_cmd("Systemd Timers", ["systemctl", "list-timers", "--all", "--no-pager"])
    report.add_cmd("Systemd Service Exposure Audit", ["systemd-analyze", "security", "--no-pager"], timeout=30)

    # User SSH directory permissions (never reading private keys)
    ssh_dir = user_home / ".ssh"
    if ssh_dir.is_dir():
        report.add_cmd(f"User ~/.ssh Permissions ({ssh_dir})", ["ls", "-la", str(ssh_dir)])


# ---------------------------------------------------------------------------
# 6. Privileges, Auth, Polkit, SUID/Caps & Persistence
# ---------------------------------------------------------------------------
def collect_privs_and_auth(
    report: AuditReport,
    invoking_user: str,
    user_home: Path,
    skip_suid: bool,
) -> None:
    report.add_section("6. PRIVILEGES, AUTHENTICATION, POLKIT & PERSISTENCE")

    # Login-capable users & UID 0 check
    login_users = []
    uid0_users = []
    nologin_shells = {"/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/usr/bin/false"}
    for pw in pwd.getpwall():
        if pw.pw_uid == 0:
            uid0_users.append(f"{pw.pw_name} (shell={pw.pw_shell})")
        if pw.pw_shell not in nologin_shells:
            login_users.append(f"{pw.pw_name:18s} uid={pw.pw_uid:<6d} gid={pw.pw_gid:<6d} shell={pw.pw_shell}")
    report.add_block("UID 0 Accounts", "\n".join(uid0_users))
    report.add_block("Accounts with Interactive Shells", "\n".join(login_users))

    # Privileged groups & invoking user's groups
    priv_groups = [
        "root", "wheel", "sudo", "adm", "disk", "kmem", "kvm", "libvirt",
        "docker", "video", "render", "input", "plugdev", "portage", "usb", "dialout",
    ]
    grp_lines = []
    for gname in priv_groups:
        try:
            g = grp.getgrnam(gname)
            grp_lines.append(f"{gname:14s} (gid={g.gr_gid:<4d}): {', '.join(g.gr_mem) or '[none]'}")
        except KeyError:
            pass
    report.add_block("Privileged Group Memberships", "\n".join(grp_lines))
    report.add_cmd(f"Invoking User Groups (id {invoking_user})", ["id", invoking_user])

    # sudo / sudo-rs
    report.add_cmd("sudo Binary & Version", ["sudo", "--version"])
    sudo_files = [Path("/etc/sudoers")]
    sudoers_d = Path("/etc/sudoers.d")
    if sudoers_d.is_dir():
        try:
            sudo_files.extend(sorted(p for p in sudoers_d.iterdir() if p.is_file()))
        except PermissionError:
            sudo_files.append(sudoers_d)
    sudo_chunks = [f"--- {p} ---\n{read_text_file(p, strip_comments=True)}" for p in sudo_files]
    report.add_block("Sudo / Sudo-rs Rules", "\n\n".join(sudo_chunks))

    # Polkit rules (full contents of /etc/polkit-1/rules.d, listing of /usr/share)
    polkit_etc = Path("/etc/polkit-1/rules.d")
    pk_chunks = []
    if polkit_etc.is_dir():
        try:
            for rule in sorted(polkit_etc.iterdir()):
                if rule.is_file():
                    pk_chunks.append(f"--- {rule} ---\n{read_text_file(rule)}")
        except PermissionError:
            pk_chunks.append("[permission denied reading /etc/polkit-1/rules.d]")
    report.add_block("Custom Polkit Rules (/etc/polkit-1/rules.d)", "\n\n".join(pk_chunks) or "[none]")

    polkit_usr = Path("/usr/share/polkit-1/rules.d")
    if polkit_usr.is_dir():
        usr_rules = sorted(p.name for p in polkit_usr.iterdir())
        report.add_block("Vendor Polkit Rules (/usr/share/polkit-1/rules.d)", "\n".join(usr_rules) or "[none]")

    # PAM key stacks
    pam_files = [
        "system-auth",
        "system-login",
        "sudo",
        "su",
        "kde",
        "plasma-login-manager",
        "sddm",
        "sshd",
    ]
    pam_chunks = []
    for name in pam_files:
        p = Path("/etc/pam.d") / name
        if p.exists():
            pam_chunks.append(f"--- {p} ---\n{read_text_file(p, strip_comments=True)}")
    report.add_block("Key PAM Stacks (/etc/pam.d)", "\n\n".join(pam_chunks) or "[none]")

    # SUID / SGID & Linux Capabilities (scoped to standard executable paths)
    if skip_suid:
        report.add_block("SUID/SGID & File Capabilities", "[skipped via --skip-suid]")
    else:
        scan_roots = ["/usr/bin", "/usr/sbin", "/usr/libexec", "/usr/local", "/opt"]
        suid_entries = []
        seen_inodes: set[tuple[int, int]] = set()
        for root_str in scan_roots:
            root_path = Path(root_str)
            if not root_path.is_dir() or root_path.is_symlink():
                continue
            for dirpath, _, filenames in os.walk(root_path, followlinks=False):
                for fname in filenames:
                    fpath = Path(dirpath) / fname
                    try:
                        st = fpath.lstat()
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    key = (st.st_dev, st.st_ino)
                    if key in seen_inodes:
                        continue
                    if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                        seen_inodes.add(key)
                        flags = []
                        if st.st_mode & stat.S_ISUID:
                            flags.append("SUID")
                        if st.st_mode & stat.S_ISGID:
                            flags.append("SGID")
                        owner = pwd.getpwuid(st.st_uid).pw_name if st.st_uid < 65535 else str(st.st_uid)
                        group = grp.getgrgid(st.st_gid).gr_name if st.st_gid < 65535 else str(st.st_gid)
                        suid_entries.append(
                            f"{'/'.join(flags):9s} {oct(stat.S_IMODE(st.st_mode)):6s} {owner}:{group:12s} {fpath}"
                        )
        report.add_block("SUID/SGID Binaries (standard exec paths)", "\n".join(sorted(suid_entries)) or "[none]")
        report.add_cmd("Linux File Capabilities (getcap)", ["getcap", "-r", "/usr/bin", "/usr/sbin", "/usr/libexec"])

    # Persistence: cron, autostart, custom udev rules
    persist_lines = []
    for p in (Path("/etc/crontab"), Path("/etc/cron.d"), Path("/etc/cron.daily"), Path("/etc/cron.hourly"), Path("/var/spool/cron")):
        if p.is_file():
            persist_lines.append(f"FILE {p}:\n{read_text_file(p, strip_comments=True)}")
        elif p.is_dir():
            try:
                items = sorted(x.name for x in p.iterdir())
                persist_lines.append(f"DIR  {p}: {', '.join(items) or '[empty]'}")
            except PermissionError:
                persist_lines.append(f"DIR  {p}: [permission denied]")

    for auto_dir in (Path("/etc/xdg/autostart"), user_home / ".config/autostart"):
        if auto_dir.is_dir():
            items = sorted(x.name for x in auto_dir.iterdir())
            persist_lines.append(f"AUTO {auto_dir}: {', '.join(items) or '[empty]'}")

    udev_dir = Path("/etc/udev/rules.d")
    if udev_dir.is_dir():
        items = sorted(x.name for x in udev_dir.iterdir())
        persist_lines.append(f"UDEV {udev_dir}: {', '.join(items) or '[empty]'}")
    report.add_block("Persistence & Custom Udev Rules Summary", "\n".join(persist_lines))


# ---------------------------------------------------------------------------
# 7. Desktop Sandboxing, Binary Mitigations & Portage Integrity
# ---------------------------------------------------------------------------
def inspect_elf_hardening(binary: Path) -> str:
    """Use readelf to check PIE, NX, RELRO, and Stack Canary without external tools."""
    if not binary.exists():
        return f"{str(binary):28s} : [not present]"
    real = binary.resolve()

    rc_h, out_h = run_cmd(["readelf", "-h", str(real)], redact=False)
    rc_l, out_l = run_cmd(["readelf", "-l", "-W", str(real)], redact=False)
    rc_d, out_d = run_cmd(["readelf", "-d", "-W", str(real)], redact=False)
    rc_s, out_s = run_cmd(["readelf", "-s", "-W", "--dyn-syms", str(real)], redact=False)
    if rc_h != 0:
        return f"{str(binary):28s} : [readelf failed]"

    pie = "PIE" if re.search(r"Type:\s+DYN", out_h) else "NO-PIE"
    has_relro = "GNU_RELRO" in out_l
    has_bind_now = ("BIND_NOW" in out_d) or ("(FLAGS_1)" in out_d and "NOW" in out_d)
    relro = "Full-RELRO" if (has_relro and has_bind_now) else ("Partial-RELRO" if has_relro else "No-RELRO")

    nx = "NX-unknown"
    for ln in out_l.splitlines():
        if "GNU_STACK" in ln:
            nx = "NX-DISABLED(RWE)" if "RWE" in ln else "NX"
            break

    canary = "Canary" if ("__stack_chk_fail" in out_s and rc_s == 0) else "No-Canary/Rust"
    return f"{str(binary):28s} : {pie:6s} | {relro:13s} | {nx:16s} | {canary}"


def collect_desktop_and_portage(
    report: AuditReport,
    invoking_user: str,
    skip_glsa: bool,
) -> None:
    report.add_section("7. DESKTOP SANDBOXING, ELF HARDENING & PORTAGE INTEGRITY")

    # Binary hardening spot check (validates Gentoo hardened toolchain output)
    sample_bins = [
        Path("/usr/bin/sudo"),
        Path("/usr/sbin/sshd"),
        Path("/usr/bin/ttyd"),
        Path("/usr/bin/plasmashell"),
        Path("/usr/bin/dbus-daemon"),
        Path("/usr/sbin/NetworkManager"),
    ]
    elf_lines = [inspect_elf_hardening(b) for b in sample_bins]
    report.add_block("ELF Hardening Spot-Check (readelf)", "\n".join(elf_lines))

    # Flatpak apps and overrides
    report.add_cmd("Flatpak Installed Applications", ["flatpak", "list", "--app", "--columns=application,branch,origin,installation"])
    report.add_cmd("Flatpak System Global Overrides", ["flatpak", "override", "--show"])
    if invoking_user != "root" and shutil.which("runuser"):
        report.add_cmd(
            f"Flatpak User Global Overrides ({invoking_user})",
            ["runuser", "-u", invoking_user, "--", "flatpak", "override", "--user", "--show"],
        )

    # Portage hardening flags & repository posture
    report.add_cmd("Active Portage Profile", ["eselect", "profile", "show"])
    report.add_cmd(
        "Portage Toolchain & Security Env",
        [
            "portageq",
            "envvar",
            "-v",
            "CFLAGS",
            "CXXFLAGS",
            "LDFLAGS",
            "USE",
            "FEATURES",
            "ACCEPT_KEYWORDS",
            "EMERGE_DEFAULT_OPTS",
        ],
    )

    repos_dir = Path("/etc/portage/repos.conf")
    if repos_dir.is_dir():
        repo_chunks = [
            f"--- {f} ---\n{read_text_file(f, strip_comments=True)}"
            for f in sorted(repos_dir.iterdir())
            if f.is_file()
        ]
        report.add_block("Portage Repositories (/etc/portage/repos.conf)", "\n\n".join(repo_chunks))
    elif repos_dir.is_file():
        report.add_block("Portage Repositories (/etc/portage/repos.conf)", read_text_file(repos_dir, strip_comments=True))

    for portage_cfg in (Path("/etc/portage/package.accept_keywords"), Path("/etc/portage/package.unmask")):
        if portage_cfg.is_file():
            report.add_block(str(portage_cfg), read_text_file(portage_cfg, strip_comments=True, max_lines=150))
        elif portage_cfg.is_dir():
            chunks = [
                f"--- {f} ---\n{read_text_file(f, strip_comments=True, max_lines=80)}"
                for f in sorted(portage_cfg.iterdir())
                if f.is_file()
            ]
            report.add_block(str(portage_cfg), "\n\n".join(chunks) or "[empty]")

    # Gentoo Linux Security Advisories (GLSA)
    if skip_glsa:
        report.add_block("Gentoo Security Advisories (glsa-check)", "[skipped via --skip-glsa]")
    else:
        report.add_cmd("Gentoo Security Advisories (glsa-check -t all)", ["glsa-check", "-t", "all"], timeout=45)


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Collect Firewall & Desktop Security Integrity data on Gentoo Linux."
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Custom output file path (default: ~/downloads/gentoo_security_audit_<timestamp>.txt)",
    )
    parser.add_argument(
        "--skip-suid",
        action="store_true",
        help="Skip SUID/SGID and getcap filesystem scan for a faster run.",
    )
    parser.add_argument(
        "--skip-glsa",
        action="store_true",
        help="Skip glsa-check advisory scan.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    invoking_user, uid, gid, user_home = resolve_invoking_user()
    now = datetime.datetime.now()
    ts = now.strftime("%Y%m%d_%H%M%S")

    if args.output:
        out_path = args.output.expanduser()
    else:
        dl_dir = user_home / "downloads"
        target_dir = dl_dir if dl_dir.is_dir() else user_home
        out_path = target_dir / f"gentoo_security_audit_{ts}.txt"

    is_root = os.geteuid() == 0
    if not is_root:
        print(
            "Warning: Not running as root. Firewall rulesets, sudoers, Polkit rules, "
            "and ss process info will be incomplete. Run with 'sudo' for a full audit.",
            file=sys.stderr,
        )

    report = AuditReport()
    report.add_header(
        "Gentoo Firewall & Desktop Security Integrity Audit Report",
        [
            f"Generated : {now.isoformat(timespec='seconds')}",
            f"Host      : {socket.gethostname()}",
            f"User      : {invoking_user} (euid={os.geteuid()}, privileged={is_root})",
        ],
    )

    steps = [
        ("Platform & hardware integrity", lambda: collect_platform_integrity(report)),
        ("Kernel hardening & sysctls", lambda: collect_kernel_hardening(report)),
        ("Firewall architecture & rulesets", lambda: collect_firewall(report)),
        ("Network exposure, VPN & wireless", lambda: collect_network_exposure(report)),
        ("Services & systemd sandboxing", lambda: collect_services_and_exposure(report, user_home)),
        ("Privileges, PAM, Polkit & persistence", lambda: collect_privs_and_auth(report, invoking_user, user_home, args.skip_suid)),
        ("Desktop sandboxing, ELF & Portage", lambda: collect_desktop_and_portage(report, invoking_user, args.skip_glsa)),
    ]

    for idx, (desc, fn) in enumerate(steps, start=1):
        print(f"[{idx}/{len(steps)}] Collecting {desc}...", flush=True)
        fn()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(report.render(), encoding="utf-8")
    os.chmod(out_path, 0o600)
    if is_root and uid != 0:
        os.chown(out_path, uid, gid)

    print(f"\nAudit report written to: {out_path} (mode 0600, owner {invoking_user})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())