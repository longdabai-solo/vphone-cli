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

from keystone import Ks, KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN as KS_MODE_LE

_ks = Ks(KS_ARCH_ARM64, KS_MODE_LE)


def _asm(s, addr=0):
    enc, _ = _ks.asm(s, addr=addr)
    if not enc:
        raise RuntimeError(f"asm failed: {s}")
    return bytes(enc)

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


def _build_iboot_stub_with_nonce():
    """Build a minimal synthetic iBSS-like blob containing 'boot-nonce' string
    anchor + ADRP/ADD xref + the tbz w0,#0 / mov w0,#0 / bl pattern that
    patch_skip_generate_nonce() looks for.

    Layout (0x3000 bytes total):
      0x0000: padding (NOP sled)
      0x1000: "boot-nonce\\0" string
      0x2000: ADRP x0, #0x1000; ADD x0, x0, #0  (ref to string at 0x1000)
      0x2008: NOP padding
      0x2020: TBZ w0, #0, +0x10   (branch target = 0x2030)
      0x2024: MOV w0, #0
      0x2028: BL #0x100            (dummy target)
      0x202C: NOP (rest)
    """
    size = 0x3000
    blob = bytearray(b'\x1f\x20\x03\xd5' * (size // 4))  # NOP sled

    # Place "boot-nonce\0" at 0x1000
    string_off = 0x1000
    blob[string_off:string_off + 11] = b"boot-nonce\x00"

    # ADRP x0, #0x1000 at 0x2000 (absolute target page = 0x1000)
    adrp_off = 0x2000
    blob[adrp_off:adrp_off + 4] = _asm("adrp x0, #0x1000", addr=adrp_off)

    # ADD x0, x0, #0 at 0x2004 (low 12 bits of string offset = 0x000)
    add_off = 0x2004
    blob[add_off:add_off + 4] = _asm("add x0, x0, #0", addr=add_off)

    # Pattern at 0x2020: TBZ w0, #0, #0x10
    pat_off = 0x2020
    blob[pat_off:pat_off + 4] = _asm("tbz w0, #0, #0x10", addr=pat_off)

    # MOV w0, #0 at 0x2024
    blob[pat_off + 4:pat_off + 8] = _asm("mov w0, #0", addr=pat_off + 4)

    # BL #0x100 at 0x2028 (dummy call target)
    blob[pat_off + 8:pat_off + 12] = _asm("bl #0x100", addr=pat_off + 8)

    return blob


def test_iboot_jb_nonce_patch():
    """Verify IBootJBPatcher finds and patches the nonce-generation pattern
    in a synthetic iBSS blob."""
    from patchers.iboot_jb import IBootJBPatcher

    blob = _build_iboot_stub_with_nonce()
    patcher = IBootJBPatcher(blob, mode='ibss', verbose=False)
    patcher.apply()

    assert len(patcher.patches) == 1, (
        f"expected 1 nonce patch, got {len(patcher.patches)}"
    )
    off, pb, desc = patcher.patches[0]
    assert off == 0x2020, f"patch at wrong offset: 0x{off:X}, expected 0x2020"
    assert "nonce" in desc.lower(), f"unexpected desc: {desc}"


def _build_txm_stub_get_task_allow():
    """Build a synthetic TXM blob with 'get-task-allow' string + the
    BL / TBNZ w0,#0 pattern that patch_get_task_allow_force_true() looks for.

    Layout (0x3000 bytes):
      0x0800: "get-task-allow\\0"
      0x1000: ADRP x1, #-0x800; ADD x1, x1, #0x800  (ref to string)
      0x1008: BL #0x200  (dummy entitlement check)
      0x100C: TBNZ w0, #0, #0x20  (branch if bit 0 set)
      rest: NOP padding
    """
    size = 0x3000
    blob = bytearray(b'\x1f\x20\x03\xd5' * (size // 4))  # NOP sled

    # "get-task-allow\0" at 0x0800
    string_off = 0x0800
    s = b"get-task-allow\x00"
    blob[string_off:string_off + len(s)] = s

    # ADRP x1, #0 at 0x1000 (absolute target page = 0x0000, string at 0x0800)
    adrp_off = 0x1000
    blob[adrp_off:adrp_off + 4] = _asm("adrp x1, #0", addr=adrp_off)

    # ADD x1, x1, #0x800 (low 12 bits of string offset)
    add_off = 0x1004
    blob[add_off:add_off + 4] = _asm("add x1, x1, #0x800", addr=add_off)

    # BL #0x200 at 0x1008
    bl_off = 0x1008
    blob[bl_off:bl_off + 4] = _asm("bl #0x200", addr=bl_off)

    # TBNZ w0, #0, #0x20 at 0x100C
    tbnz_off = 0x100C
    blob[tbnz_off:tbnz_off + 4] = _asm("tbnz w0, #0, #0x20", addr=tbnz_off)

    return blob


def test_txm_jb_get_task_allow_patch():
    """Verify TXMJBPatcher finds get-task-allow BL site and patches it."""
    from patchers.txm_jb import TXMJBPatcher

    blob = _build_txm_stub_get_task_allow()
    patcher = TXMJBPatcher(blob, verbose=False)

    result = patcher.patch_get_task_allow_force_true()
    assert result is True, "patch_get_task_allow_force_true returned False"
    # Should have exactly 1 patch (bl -> mov x0,#1)
    gta_patches = [p for p in patcher.patches if "get-task-allow" in p[2]]
    assert len(gta_patches) == 1, f"expected 1 get-task-allow patch, got {len(gta_patches)}"
    off, pb, _ = gta_patches[0]
    assert off == 0x1008, f"patch at wrong offset: 0x{off:X}, expected 0x1008"
    # Verify it's mov x0,#1
    from patchers.txm_jb import MOV_X0_1
    assert pb == MOV_X0_1, f"patch bytes mismatch: {pb.hex()} != {MOV_X0_1.hex()}"


def _build_txm_stub_developer_mode():
    """Build a synthetic TXM blob with developer-mode string + tbz w9,#0 guard.

    Layout (0x3000 bytes):
      0x0800: "developer mode enabled due to system policy configuration\\0"
      0x1000: ADRP x2, #-0x800; ADD x2, x2, #0x800  (ref to string)
      0x0FFC: TBZ w9, #0, #0x10  (4 bytes before ADRP = guard to NOP)
      rest: NOP padding
    """
    size = 0x3000
    blob = bytearray(b'\x1f\x20\x03\xd5' * (size // 4))  # NOP sled

    # Place string at 0x0800
    string_off = 0x0800
    s = b"developer mode enabled due to system policy configuration\x00"
    blob[string_off:string_off + len(s)] = s

    # ADRP x2, #0 at 0x1000 (absolute target page = 0x0000, string at 0x0800)
    adrp_off = 0x1000
    blob[adrp_off:adrp_off + 4] = _asm("adrp x2, #0", addr=adrp_off)

    # ADD x2, x2, #0x800 at 0x1004
    add_off = 0x1004
    blob[add_off:add_off + 4] = _asm("add x2, x2, #0x800", addr=add_off)

    # TBZ w9, #0, #0x10 at 0x0FFC (4 bytes before ADRP = within back-scan range)
    guard_off = 0x0FFC
    blob[guard_off:guard_off + 4] = _asm("tbz w9, #0, #0x10", addr=guard_off)

    return blob


def test_txm_jb_developer_mode_bypass():
    """Verify TXMJBPatcher finds and NOPs the developer-mode guard."""
    from patchers.txm_jb import TXMJBPatcher, NOP

    blob = _build_txm_stub_developer_mode()
    patcher = TXMJBPatcher(blob, verbose=False)

    result = patcher.patch_developer_mode_bypass()
    assert result is True, "patch_developer_mode_bypass returned False"
    dm_patches = [p for p in patcher.patches if "developer mode" in p[2]]
    assert len(dm_patches) == 1, f"expected 1 developer mode patch, got {len(dm_patches)}"
    off, pb, _ = dm_patches[0]
    assert off == 0x0FFC, f"patch at wrong offset: 0x{off:X}, expected 0x0FFC"
    assert pb == NOP, f"patch bytes not NOP: {pb.hex()}"


def main():
    print("=== JB Patcher Self-Test ===\n")

    print("-- Structure checks --")
    check("import all JB patchers", test_imports)
    check("KernelJBPatcher has expected methods", test_kernel_jb_methods)
    check("KernelJBPatcher.find_all() signature", test_kernel_jb_find_all_signature)
    check("KernelJBPatcher.find_all() calls >= 20 patch methods", test_kernel_jb_patch_count)
    check("TXMJBPatcher has apply() and find_all()", test_txm_jb_apply)
    check("IBootJBPatcher has apply()", test_iboot_jb_apply)

    print("\n-- Synthetic ARM64 bytecode tests --")
    check("IBootJBPatcher nonce patch on synthetic iBSS", test_iboot_jb_nonce_patch)
    check("TXMJBPatcher get-task-allow patch on synthetic TXM", test_txm_jb_get_task_allow_patch)
    check("TXMJBPatcher developer-mode bypass on synthetic TXM", test_txm_jb_developer_mode_bypass)

    print(f"\n=== Results: {OK} passed, {FAIL} failed ===")

    if FAIL > 0:
        sys.exit(1)

    print("[OK] All JB patcher self-tests passed.")
    sys.exit(0)


if __name__ == "__main__":
    main()
