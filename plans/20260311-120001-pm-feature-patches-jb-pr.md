# 实施计划: Open PR to merge patches-jb into main
- 日期: 2026-03-11
- 项目: vphone-cli
- 预估子任务数: 2

## Background

The `patches-jb` branch is complete with 22/22 JB kernel patches passing (fixed in commit b2cc073).
The kernelcache filename bug was also fixed (commit afc8a56). The branch adds three new patcher
files (kernel_jb.py, txm_jb.py, iboot_jb.py) plus fw_patch_jb.py and cfw_install_jb.sh.
Non-JB code paths are unaffected (additive only).

Key findings from investigation:
- `gh` authenticated as `longdabai-solo` on github.com — PR creation will work
- Current branch confirmed: `patches-jb`
- Docstring coverage: iboot_jb.py + txm_jb.py have module/class docstrings; kernel_jb.py has
  docstrings on most methods. A few txm_jb.py patch methods may be missing method-level docstrings.
- `researchs/jailbreak_patches.md` exists and needs status update to "22/22 passing"
- plans/ directory created at project root

Scale: Small (3-4 files). Strategy: quality-pass then PR.

## Architecture Decision

Split into 2 sequential tasks:
1. Code quality pass — audit method docstrings, update research doc, commit if changed
2. Open PR — gh pr create targeting main (depends on Task 1 for clean final state)

Rejected: Single task combining both — risk of PR being opened before docstring work completes.

## Sub-Tasks

### Task 1: Audit docstrings + update jailbreak_patches.md
- **Type**: fix
- **Priority**: urgent
- **Depends on**: 无
- **Budget**: $0.40
- **Description**: Audit all `def patch_*` methods in `scripts/patchers/iboot_jb.py`,
  `scripts/patchers/txm_jb.py`, and `scripts/patchers/kernel_jb.py`. For any method missing
  a docstring, add a 1-2 line docstring: what it patches and what the patch does. Do NOT modify
  any patch logic. Also update `researchs/jailbreak_patches.md` to reflect 22/22 passing status
  — if it shows WIP or failures in the status table, update those rows. First check .venv exists:
  `test -d .venv || make setup_venv`. If any files changed, commit to patches-jb with message:
  `docs: add missing docstrings to JB patchers + update jailbreak_patches.md`. Do NOT push to main.
- **Output**: `researchs/jailbreak_patches.md` (updated), patcher files (possibly updated)
- **Acceptance**:
  ```bash
  cd /Users/clawdbot/.openclaw/workspace/vphone-cli
  test -d .venv || make setup_venv
  source .venv/bin/activate
  python3 -m py_compile scripts/patchers/kernel_jb.py scripts/patchers/txm_jb.py scripts/patchers/iboot_jb.py && echo "Syntax OK"
  grep -i "22/22\|passing\|complete" researchs/jailbreak_patches.md && echo "Status OK"
  ```

### Task 2: Open PR patches-jb → main
- **Type**: feature
- **Priority**: urgent
- **Depends on**: Task 1
- **Budget**: $0.30
- **Description**: Open a GitHub PR from `patches-jb` to `main` using `gh pr create`. First verify
  current branch is `patches-jb` (git branch --show-current). Check if PR already exists:
  `gh pr list --head patches-jb` — if found, print the URL and exit. Otherwise push branch if
  needed (`git push -u origin patches-jb`) then create PR with:
  Title: `feat: add JB kernel/TXM/iBSS extension patchers (22/22 patches)`
  Body: Summary of JB patches (trustcache bypass, AMFI, sandbox hooks, kcall10), patch counts per
  component (iBSS +1, TXM +13, kernel +34), list of new files added, note that non-JB code paths
  are unaffected. Do NOT merge — only open for review. Print the PR URL at the end.
- **Output**: PR URL printed to stdout
- **Acceptance**:
  ```bash
  cd /Users/clawdbot/.openclaw/workspace/vphone-cli
  gh pr list --head patches-jb --json url --jq '.[0].url'
  # Expected: a github.com PR URL (non-empty)
  ```

## Risks

1. **PR already exists**: gh pr create will fail. Mitigation: check gh pr list first, skip if found.
2. **Branch not pushed to remote**: Mitigation: git push -u origin patches-jb before gh pr create.
3. **.venv missing**: Python syntax checks require venv. Mitigation: check .venv exists, run
   `make setup_venv` if not (per ERR-20260311-003).
4. **Large diff confuses scope**: 78 files changed vs main (many non-JB base changes). PR body
   explicitly notes additive-only nature to help reviewers.

## Total Estimated Budget
$0.70
