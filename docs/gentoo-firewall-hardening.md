# Gentoo Firewall & Desktop Security Hardening Guide

A repeatable firewall, kernel sysctl, IPv6 privacy, and capability-hardening runbook for Gentoo systemd workstations. Paired with `gentoo_security_audit.py`.

---

## 1. Run the Security & Exposure Audit First

Capture a read-only baseline of active LSMs, sysctls, firewall rulesets, listening sockets, systemd unit sandboxing, PAM, SUID binaries, file capabilities, and Gentoo Security Advisories (GLSAs):

```bash
cd ~/src/github.com/MickCummins/scripts
sudo ./gentoo_security_audit.py
```

Review `~/downloads/gentoo_security_audit_*.txt` for:

* **Single firewall owner:** Only one firewall service (`ufw.service` **or** `nftables.service`, never both) should be active.
* **Global IPv6 exposure:** Any UFW `ALLOW IN ... Anywhere (v6)` rule exposes that port directly to the internet on dual-stack hosts with a global IPv6 address (`2xxx:...`).
* **Loopback-only local services:** Confirm `mariadbd` (`3306`), `cupsd` (`631`), and `ttyd` (`7681`) bind strictly to `127.0.0.1` / `::1`, not `0.0.0.0` or `*`.
* **Over-privileged capabilities:** Check `getcap` for world-executable binaries holding `cap_dac_override` or `cap_sys_admin` (root-equivalent).
* **Patch status:** Confirm `glsa-check -t all` reports zero affected advisories.

---

## 2. Configure UFW (Default-Deny & LAN-Scoped Rules)

### Baseline Default Policies

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw default deny routed
sudo ufw logging low
sudo ufw enable
sudo systemctl enable --now ufw.service
```

### Scope LAN Services (Example: KDE Connect `1714:1764`)

Inspect your local IPv4 subnet and IPv6 ULA (`fd...`) prefix with `ip -br addr`, then replace any broad `Anywhere` rules with LAN-only subnets:

```bash
# Remove overly broad rules if present
sudo ufw delete allow 1714:1764/tcp
sudo ufw delete allow 1714:1764/udp

# Replace 192.168.1.0/24 and fd1b:cf57:bbf6::/48 with your local subnets
sudo ufw allow from 192.168.1.0/24 to any port 1714:1764 proto tcp comment 'KDE Connect LAN v4'
sudo ufw allow from 192.168.1.0/24 to any port 1714:1764 proto udp comment 'KDE Connect LAN v4'
sudo ufw allow from fd1b:cf57:bbf6::/48 to any port 1714:1764 proto tcp comment 'KDE Connect LAN ULA'
sudo ufw allow from fd1b:cf57:bbf6::/48 to any port 1714:1764 proto udp comment 'KDE Connect LAN ULA'
sudo ufw allow from fe80::/10 to any port 1714:1764 proto tcp comment 'KDE Connect Link-Local'
sudo ufw allow from fe80::/10 to any port 1714:1764 proto udp comment 'KDE Connect Link-Local'
```

### Least-Privilege Rules for Virtual Bridges (Optional)

If running local containers or VMs on a bridge (e.g. `virbr0`), keep `DEFAULT_FORWARD_POLICY="DROP"` globally and scope only DNS, DHCP, and outbound forwarding to that interface:

```bash
sudo ufw allow in on <bridge_if> to any port 53 proto udp comment 'Bridge DNS'
sudo ufw allow in on <bridge_if> to any port 67 proto udp comment 'Bridge DHCP'
sudo ufw route allow in on <bridge_if> out on <wan_if> comment 'Bridge WAN'
```

Verify rules:
```bash
sudo ufw status verbose
```

---

## 3. Harden Kernel & Network Sysctls

Override permissive distribution defaults persistently in `/etc/sysctl.d/99-desktop-hardening.conf`:

```bash
sudo tee /etc/sysctl.d/99-desktop-hardening.conf << 'EOF'
# Hide kernel pointer addresses from unprivileged users (protects KASLR)
kernel.kptr_restrict = 2

# Harden BPF JIT compiler against JIT spraying
net.core.bpf_jit_harden = 2

# Prevent runtime unsigned kernel replacement via kexec
kernel.kexec_load_disabled = 1

# Restrict SysRq to safe recovery keys only (128 reboot + 32 remount-ro + 16 sync)
kernel.sysrq = 176

# Protect against TCP TIME-WAIT assassination (RFC 1337)
net.ipv4.tcp_rfc1337 = 1

# Disable ICMP redirects on a non-router workstation
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Enable RFC 4941 IPv6 temporary privacy addresses
net.ipv6.conf.all.use_tempaddr = 2
net.ipv6.conf.default.use_tempaddr = 2
EOF

sudo sysctl --system
```

Verify live values:
```bash
sysctl kernel.kptr_restrict net.core.bpf_jit_harden kernel.kexec_load_disabled kernel.sysrq net.ipv4.tcp_rfc1337
```
Expected output: `2`, `2`, `1`, `176`, and `1`.

---

## 4. Enable IPv6 Privacy Extensions in NetworkManager

NetworkManager overrides kernel `use_tempaddr` settings per connection profile. Enable RFC 4941 temporary addresses on each active uplink so outbound traffic does not leak a static host identifier:

```bash
# List active connection profile names
nmcli -t -f NAME,DEVICE connection show --active

# Apply to your active profile (replace <CONNECTION_NAME>)
sudo nmcli connection modify "<CONNECTION_NAME>" ipv6.ip6-privacy 2
sudo nmcli connection up "<CONNECTION_NAME>"
```

Verify a `scope global temporary dynamic` IPv6 address appears:
```bash
ip -6 addr show scope global
```

---

## 5. Verify Local Service Bindings

```bash
sudo ss -tulpn
```

* **MariaDB (`3306`):** Bound strictly to `127.0.0.1:3306` (`bind-address = 127.0.0.1`).
* **CUPS (`631`):** Bound strictly to `127.0.0.1:631` and `[::1]:631`.
* **ttyd (`7681`):** Launched with `-i lo` (loopback only); optionally add `-c user:password` to guard against untrusted local browser scripts.
* **SSH (`22`):** Keep `sshd.service` and `sshd.socket` disabled unless remote shell access is actively needed.

---

## 6. Strip Unnecessary Root-Equivalent Capabilities

On Gentoo KDE workstations with `app-cdr/cdrtools` installed, `cdrecord`, `readcd`, and `cdda2wav` carry world-executable `cap_dac_override` and `cap_sys_admin` capabilities, and `/usr/bin/rscsi` is SUID root. On hosts without an optical burner, resolve symlinks first (`setcap` rejects symlinks) and strip them:

```bash
equery d cdrtools
sudo setcap -r $(readlink -f /usr/bin/cdrecord /usr/bin/readcd /usr/bin/cdda2wav) 2>/dev/null
sudo chmod u-s $(readlink -f /usr/bin/rscsi) 2>/dev/null
getcap $(readlink -f /usr/bin/cdrecord /usr/bin/readcd /usr/bin/cdda2wav)
```

Expected: empty output from `getcap`. *(Re-emerging `cdrtools` restores these unless the `cdr` USE flag is disabled.)*

---

## 7. Post-Hardening Verification Checklist

Re-run `sudo ./gentoo_security_audit.py` and confirm:

1. `ufw status verbose` shows `Default: deny (incoming), allow (outgoing), disabled (routed)` with zero `Anywhere (v6)` allow rules, and `nft list ruleset` is empty.
2. `kptr_restrict=2`, `bpf_jit_harden=2`, `kexec_load_disabled=1`, `sysrq=176`, `tcp_rfc1337=1`.
3. `ip -6 addr show scope global` lists a `temporary dynamic` address.
4. Only intended discovery sockets (`avahi-daemon` on `5353`, `kdeconnectd` on `1716`) listen beyond loopback.
5. `glsa-check -t all` reports `This system is not affected by any of the listed GLSAs`.
