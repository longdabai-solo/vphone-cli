#!/usr/bin/env python3
"""
fw_patch_jb.py — Apply jailbreak extension patches after base fw_patch.

Usage:
    python3 fw_patch_jb.py [vm_directory]

This script runs base `fw_patch.py` first, then applies additional JB-oriented
patches found dynamically.  Each patcher phase is wrapped in error handling
so failures report the component name clearly.
"""

import os
import subprocess
import sys

from fw_patch import (
    find_file,
    find_restore_dir,
    load_firmware,
    save_firmware,
)
from patchers.iboot_jb import IBootJBPatcher
from patchers.kernel_jb import KernelJBPatcher
from patchers.txm_jb import TXMJBPatcher


def patch_ibss_jb(data):
    try:
        p = IBootJBPatcher(data, mode="ibss", label="Loaded iBSS", verbose=True)
        n = p.apply()
        print(f"  [+] {n} iBSS JB patches applied dynamically")
        return n
    except Exception as e:
        print(f"  [-] iBSS JB patcher error: {e}")
        return 0


def patch_kernelcache_jb(data):
    try:
        kp = KernelJBPatcher(data, verbose=True)
        n = kp.apply()
        print(f"  [+] {n} kernel JB patches applied dynamically")
        return n
    except Exception as e:
        print(f"  [-] kernel JB patcher error: {e}")
        return 0


def patch_txm_jb(data):
    try:
        p = TXMJBPatcher(data, verbose=True)
        n = p.apply()
        print(f"  [+] {n} TXM JB patches applied dynamically")
        return n
    except Exception as e:
        print(f"  [-] TXM JB patcher error: {e}")
        return 0


COMPONENTS = [
    # (name, search_base_is_restore, search_patterns, patch_function, preserve_payp)
    ("iBSS (JB)", True,
     ["Firmware/dfu/iBSS.vresearch101.RELEASE.im4p"],
     patch_ibss_jb, False),
    ("TXM (JB)", True,
     ["Firmware/txm.iphoneos.research.im4p"],
     patch_txm_jb, True),
    ("kernelcache (JB)", True,
     ["kernelcache.release.vphone600"],
     patch_kernelcache_jb, True),
]


def patch_component(path, patch_fn, name, preserve_payp):
    """Load, patch, and save a single firmware component.

    Returns the number of patches applied, or 0 on failure.
    Each call is wrapped in its own try/except so failures are
    reported clearly with the component name.
    """
    print(f"\n{'=' * 60}")
    print(f"  [*] {name}: {path}")
    print(f"{'=' * 60}")

    try:
        im4p, data, was_im4p, original_raw = load_firmware(path)
        fmt = "IM4P" if was_im4p else "raw"
        extra = f", fourcc={im4p.fourcc}" if was_im4p and im4p else ""
        print(f"  format: {fmt}{extra}, {len(data)} bytes")

        n_patches = patch_fn(data)
        if n_patches <= 0:
            print(f"  [-] FAILED: {name}: patcher returned 0 patches")
            return 0

        save_firmware(path, im4p, data, was_im4p,
                      original_raw if preserve_payp else None)
        print(f"  [+] saved ({fmt})")
        return n_patches
    except Exception as e:
        print(f"  [-] FAILED: {name}: {e}")
        return 0


def main():
    vm_dir = sys.argv[1] if len(sys.argv) > 1 else os.getcwd()
    vm_dir = os.path.abspath(vm_dir)

    if not os.path.isdir(vm_dir):
        print(f"[-] Not a directory: {vm_dir}")
        sys.exit(1)

    script_dir = os.path.dirname(os.path.abspath(__file__))
    fw_patch_script = os.path.join(script_dir, "fw_patch.py")

    # ── Phase 1: Run base fw_patch ─────────────────────────────────
    print("[*] Running base fw_patch first ...", flush=True)
    try:
        subprocess.run([sys.executable, fw_patch_script, vm_dir], check=True)
    except subprocess.CalledProcessError as e:
        print(f"[-] Base fw_patch failed (exit {e.returncode})")
        sys.exit(1)

    restore_dir = find_restore_dir(vm_dir)
    if not restore_dir:
        print(f"[-] No *Restore* directory found in {vm_dir}")
        sys.exit(1)

    print(f"\n[*] VM directory:      {vm_dir}")
    print(f"[*] Restore directory: {restore_dir}")
    print(f"[*] Applying {len(COMPONENTS)} JB extension components ...")

    # ── Phase 2: Apply JB extension patches ────────────────────────
    summary = {}
    failed = False

    for name, in_restore, patterns, patch_fn, preserve_payp in COMPONENTS:
        search_base = restore_dir if in_restore else vm_dir
        path = find_file(search_base, patterns, name)
        n = patch_component(path, patch_fn, name, preserve_payp)
        summary[name] = n
        if n <= 0:
            failed = True

    # ── Summary ────────────────────────────────────────────────────
    total = sum(summary.values())
    print(f"\n{'=' * 60}")
    print(f"  JB Extension Patch Summary")
    print(f"{'=' * 60}")
    for comp_name, count in summary.items():
        status = "OK" if count > 0 else "FAIL"
        print(f"  {comp_name:20s}  {count:4d} patches  [{status}]")
    print(f"  {'─' * 40}")
    print(f"  {'Total':20s}  {total:4d} patches")
    print(f"{'=' * 60}")

    if failed:
        print("\n[-] One or more JB components failed. See above.")
        sys.exit(1)

    print("\n[+] All JB extension patches applied successfully!")
    sys.exit(0)


if __name__ == "__main__":
    main()
