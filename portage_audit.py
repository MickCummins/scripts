#!/usr/bin/env python3
"""Generate a Portage USE-flag & hardware-optimization diagnostic report."""

import argparse
import concurrent.futures
import datetime
import pathlib
import re
import shutil
import subprocess
import sys

ENV_VARS = [
    "ACCEPT_KEYWORDS",
    "CFLAGS",
    "CXXFLAGS",
    "LDFLAGS",
    "MAKEOPTS",
    "CPU_FLAGS_X86",
    "VIDEO_CARDS",
    "AMDGPU_TARGETS",
    "LLVM_TARGETS",
    "USE",
]

GPU_KEYWORDS = (
    "vaapi", "vulkan", "rocm", "hip", "hiprt", "opencl", "amf", "libplacebo",
    "opengl", "gles2", "cycles", "oidn", "opencolorio", "nvenc", "cuda", "qsv",
    "amdgpu_targets_", "video_cards_",
)
CPU_KEYWORDS = (
    "lto", "pgo", "openmp", "tbb", "threads", "jemalloc", "tcmalloc", "orc",
    "native", "double-precision", "cpu_flags_x86_",
)
STACK_KEYWORDS = (
    "wayland", "X", "pipewire", "jack", "pulseaudio", "alsa", "qt6", "qt5",
    "gtk", "kde", "kwallet", "gstreamer", "lv2", "vst", "vst3", "ladspa", "fdk",
)

FLAG_RE = re.compile(r"^\s*([+-])\s+([+-])\s+(\S+)\s*:\s*(.*)\$")


def run_cmd(cmd: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def get_system_baseline() -> list[str]:
    lines = ["## System & Portage Baseline", ""]
    if shutil.which("cpuid2cpuflags"):
        rc, out, _ = run_cmd(["cpuid2cpuflags"])
        if rc == 0 and out:
            lines.append(f"- **Detected (`cpuid2cpuflags`):** `{out}`")
    if shutil.which("portageq"):
        for var in ENV_VARS:
            rc, out, _ = run_cmd(["portageq", "envvar", var])
            val = out if (rc == 0 and out) else "(unset)"
            lines.append(f"- **{var}:** `{val}`")
    else:
        lines.append("- `portageq` not found; skipping Portage environment dump.")
    lines.append("")
    return lines


def matches_category(flag: str, keywords: tuple[str, ...]) -> bool:
    for kw in keywords:
        if kw.endswith("_"):
            if flag.startswith(kw):
                return True
        elif flag == kw:
            return True
    return False


def audit_package(atom: str) -> str:
    rc_list, out_list, _ = run_cmd(["equery", "-C", "-N", "list", "-po", atom])
    rc_uses, out_uses, err_uses = run_cmd(["equery", "-C", "-N", "uses", atom])
    rc_meta, out_meta, _ = run_cmd(["equery", "-C", "-N", "meta", atom])

    section = [f"## `{atom}`", ""]

    if rc_uses != 0 or not out_uses:
        section.append(f"**Status:** NOT FOUND or MASKED in active repositories.")
        if err_uses:
            section.append(f"```\n{err_uses}\n```")
        section.append("")
        return "\n".join(section)

    # Extract version/slot availability
    versions = [ln.strip() for ln in out_list.splitlines() if ln.strip().startswith("[")]
    if versions:
        section.append("**Tree / Installed Versions:**")
        section.append("```text")
        section.extend(versions)
        section.append("```")

    # Extract License & Description from equery meta
    if rc_meta == 0 and out_meta:
        meta_hits = []
        for ln in out_meta.splitlines():
            stripped = ln.strip()
            if stripped.startswith(("Description:", "License:", "Homepage:")):
                meta_hits.append(stripped)
        if meta_hits:
            section.append("- " + "\n- ".join(meta_hits))
            section.append("")

    # Parse USE flags & filter noisy l10n_* flags
    gpu_hits, cpu_hits, stack_hits = [], [], []
    cleaned_lines = []
    l10n_skipped = 0
    skip_cont = False
    header_line = ""

    for ln in out_uses.splitlines():
        if ln.startswith("[ Legend") or ln.startswith("[        :") or ln.startswith("[ Colors"):
            continue
        if ln.strip().startswith("* Found these USE flags"):
            header_line = ln.strip()
            continue

        m = FLAG_RE.match(ln)
        if m:
            u_state, i_state, flag, desc = m.groups()
            if flag.startswith("l10n_"):
                l10n_skipped += 1
                skip_cont = True
                continue
            skip_cont = False
            cleaned_lines.append(f" {u_state} {i_state} {flag:<28} : {desc}")

            tag = f"`{u_state}{flag}`"
            if matches_category(flag, GPU_KEYWORDS):
                gpu_hits.append(tag)
            if matches_category(flag, CPU_KEYWORDS):
                cpu_hits.append(tag)
            if matches_category(flag, STACK_KEYWORDS):
                stack_hits.append(tag)
        else:
            if skip_cont:
                continue
            if ln.strip() and ln.strip() != "U I":
                cleaned_lines.append(ln)

    if header_line:
        section.append(f"*{header_line}*")
        section.append("")

    section.append("**Optimization Watchlist** (`+` = enabled, `-` = disabled):")
    section.append(f"- **AMD GPU / Compute / Video:** {', '.join(gpu_hits) if gpu_hits else 'none'}")
    section.append(f"- **5800X3D / CPU / Allocators:** {', '.join(cpu_hits) if cpu_hits else 'none'}")
    section.append(f"- **Wayland / Audio / Toolkit:** {', '.join(stack_hits) if stack_hits else 'none'}")
    if l10n_skipped:
        section.append(f"- *(Omitted {l10n_skipped} `l10n_*` localization flags)*")
    section.append("")

    section.append("```text")
    section.append(" U I Flag                         : Description")
    section.extend(cleaned_lines)
    section.append("```")
    section.append("")
    return "\n".join(section)


def load_packages(path: pathlib.Path) -> list[str]:
    pkgs = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            pkgs.extend(line.split())
    # Deduplicate while preserving order
    return list(dict.fromkeys(pkgs))


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Gentoo packages via equery for hardware/USE optimization.")
    parser.add_argument("package_file", type=pathlib.Path, help="Text file with proposed package atoms")
    parser.add_argument("-o", "--output", type=pathlib.Path, default=pathlib.Path("portage_use_audit.md"),
                        help="Output diagnostic file (default: portage_use_audit.md)")
    parser.add_argument("-j", "--jobs", type=int, default=8, help="Parallel equery workers (default: 8)")
    args = parser.parse_args()

    if not shutil.which("equery"):
        print("Error: 'equery' not found (install app-portage/gentoolkit).", file=sys.stderr)
        return 1

    if not args.package_file.is_file():
        print(f"Error: package file not found: {args.package_file}", file=sys.stderr)
        return 1

    packages = load_packages(args.package_file)
    if not packages:
        print("Error: no packages found in input file.", file=sys.stderr)
        return 1

    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S %Z")
    report = [
        "# Gentoo Package & USE-Flag Diagnostic Audit",
        f"- **Generated:** {timestamp}",
        f"- **Source list:** `{args.package_file}` ({len(packages)} packages)",
        "",
    ]
    report.extend(get_system_baseline())

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(audit_package, packages))

    report.extend(results)
    args.output.write_text("\n".join(report), encoding="utf-8")
    print(f"Audit written to {args.output} ({len(packages)} packages processed).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
