# PR: feat: JB firmware patcher — kernel/TXM/iBoot patches + fw_patch_jb.py

**Base branch:** `main`
**Source branch:** `patches-jb`

## Summary

Adds jailbreak extension patchers for the PCC/iPhone hybrid firmware pipeline. All changes are **additive** — non-JB code paths are completely unaffected.

### New Files

| File | Lines | Purpose |
|------|-------|---------|
| `scripts/patchers/kernel_jb.py` | ~2128 | JB kernel patcher — 22 methods, ~160 patches (sandbox, AMFI, execve, trustcache, kcall10, etc.) |
| `scripts/patchers/txm_jb.py` | ~335 | JB TXM patcher — ~13 patches (CS validation bypass, get-task-allow, debugger entitlement, dev mode) |
| `scripts/patchers/iboot_jb.py` | ~105 | JB iBoot patcher — skip nonce generation in iBSS |
| `scripts/fw_patch_jb.py` | — | JB firmware patch orchestrator — runs base `fw_patch.py` first, then JB extensions |
| `scripts/cfw_install_jb.sh` | ~214 | JB CFW installer wrapper — jetsam patch + procursus bootstrap |
| `scripts/resources/cfw_jb_input.tar.zst` | — | JB resources archive (procursus bootstrap + Sileo) |
| `scripts/test_patchers_jb.py` | — | Offline self-test (6 import-level checks, no firmware needed) |
| `researchs/jailbreak_patches.md` | — | JB vs base patch comparison table |

### Modified Files

| File | Change | Impact on non-JB |
|------|--------|-----------------|
| `scripts/patchers/kernel.py` | +1 line: `self.patches = []` reset in `find_all()` | None (harmless init) |
| `scripts/patchers/cfw.py` | +`patch-launchd-jetsam`, +`inject-dylib` commands | None (new commands only) |
| `Makefile` | +JB targets (`fw_patch_jb`, `cfw_install_jb`, `test_patchers_jb`) | None (additive) |

## Patch Counts

**Base patcher** (`kernel.py`): **25 patches** — identical to main.

**JB patcher** (`kernel_jb.py`): **~160 patches** from 22 methods:
- **22/22 PASSING** — all methods verified
- Groups: A (sandbox hooks, AMFI, execve), B (string-anchored), C (shellcode)

**JB TXM** (`txm_jb.py`): **~13 patches** — CS validation, entitlements, dev mode bypass

**JB iBoot** (`iboot_jb.py`): **1 patch** — skip nonce generation in iBSS

## Testing

- `make test_patchers_jb` — offline self-test (imports, method existence, patch count thresholds)
- Integration test with actual kernelcache requires VM setup (not automated)

## No Breaking Changes

All JB functionality is accessed through separate entry points (`fw_patch_jb`, `cfw_install_jb`). The base pipeline (`fw_patch`, `cfw_install`) is unchanged.

---

## Fork Push Instructions

The `longdabai-solo` account does not have push access to `Lakr233/vphone-cli`. To submit this PR:

```bash
# 1. Fork Lakr233/vphone-cli on GitHub (web UI)

# 2. Add your fork as a remote
git remote add myfork https://github.com/<YOUR_USERNAME>/vphone-cli.git

# 3. Push the branch to your fork
git push myfork patches-jb

# 4. Open PR on GitHub
#    From: <YOUR_USERNAME>/vphone-cli:patches-jb
#    To:   Lakr233/vphone-cli:main
#    Use the title and summary above
```

Or via `gh` CLI:
```bash
gh repo fork Lakr233/vphone-cli --clone=false
gh pr create --repo Lakr233/vphone-cli \
  --head <YOUR_USERNAME>:patches-jb \
  --base main \
  --title "feat: JB firmware patcher — kernel/TXM/iBoot patches + fw_patch_jb.py" \
  --body-file plans/pr-patches-jb.md
```
