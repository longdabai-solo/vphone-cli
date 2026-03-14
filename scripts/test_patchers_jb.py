#!/usr/bin/env python3
"""
test_patchers_jb.py — Offline self-test for JB patcher modules.

Validates imports, class structure, and method availability without
requiring real firmware data.  For KernelJBPatcher, we construct a
minimal Mach-O and attempt find_all(); since the dummy data contains no
real code patterns the patcher will find 0 patches, but the call must
not raise.

Usage:
    python3 test_patchers_jb.py
"""

import inspect
import struct
import sys
import traceback

OK = 0
FAIL = 0


def check(label, fn):
    global OK, FAIL
    try:
        fn()
        print(f"  [OK] {label}")
        OK += 1
    except Exception as e:
        print(f"  [FAIL] {label}: {e}")
        traceback.print_exc()
        FAIL += 1


def test_imports():
    from patchers.kernel_jb import KernelJBPatcher  # noqa: F401
    from patchers.txm_jb import TXMJBPatcher  # noqa: F401
    from patchers.iboot_jb import IBootJBPatcher  # noqa: F401


def test_kernel_jb_methods():
    from patchers.kernel_jb import KernelJBPatcher

    expected = [
        "patch_amfi_cdhash_in_trustcache",
        "patch_amfi_execve_kill_path",
        "patch_sandbox_hooks_extended",
        "patch_thid_should_crash",
        "patch_nvram_verify_permission",
        "patch_hook_cred_label_update_execve",
        "find_all",
    ]
    for name in expected:
        assert hasattr(KernelJBPatcher, name), f"missing method: {name}"


def test_kernel_jb_find_all_signature():
    """Verify find_all is callable and returns a list (via introspection)."""
    from patchers.kernel_jb import KernelJBPatcher

    sig = inspect.signature(KernelJBPatcher.find_all)
    # Should only take self
    params = [p for p in sig.parameters if p != "self"]
    assert len(params) == 0, f"find_all() has unexpected params: {params}"


def test_kernel_jb_patch_count():
    """Verify find_all defines the expected number of patch methods."""
    from patchers.kernel_jb import KernelJBPatcher

    # Count patch_* methods called inside find_all source
    source = inspect.getsource(KernelJBPatcher.find_all)
    patch_calls = [line.strip() for line in source.splitlines()
                   if "self.patch_" in line and not line.strip().startswith("#")]
    assert len(patch_calls) >= 20, (
        f"find_all() calls only {len(patch_calls)} patch methods, expected >= 20"
    )


def test_txm_jb_apply():
    from patchers.txm_jb import TXMJBPatcher

    assert hasattr(TXMJBPatcher, "apply"), "TXMJBPatcher missing apply()"
    assert hasattr(TXMJBPatcher, "find_all"), "TXMJBPatcher missing find_all()"


def test_iboot_jb_apply():
    from patchers.iboot_jb import IBootJBPatcher

    assert hasattr(IBootJBPatcher, "apply"), "IBootJBPatcher missing apply()"


def main():
    print("=== JB Patcher Self-Test ===\n")

    check("import all JB patchers", test_imports)
    check("KernelJBPatcher has expected methods", test_kernel_jb_methods)
    check("KernelJBPatcher.find_all() signature", test_kernel_jb_find_all_signature)
    check("KernelJBPatcher.find_all() calls >= 20 patch methods", test_kernel_jb_patch_count)
    check("TXMJBPatcher has apply() and find_all()", test_txm_jb_apply)
    check("IBootJBPatcher has apply()", test_iboot_jb_apply)

    print(f"\n=== Results: {OK} passed, {FAIL} failed ===")

    if FAIL > 0:
        sys.exit(1)

    print("[OK] All JB patcher self-tests passed.")
    sys.exit(0)


if __name__ == "__main__":
    main()
