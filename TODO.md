# TODO

## Current Branch: patches-jb
- [x] JB patchers: kernel_jb.py, txm_jb.py, iboot_jb.py created
- [x] 22/22 JB kernel patches passing
- [x] Fix kernelcache filename in fw_patch_jb.py
- [x] Pre-PR audit complete (2026-03-19) — see plans/pre-pr-audit.md
- [ ] Open PR: user action required (fork push or access grant) — see plans/pr-patches-jb.md
- [ ] Integration test with actual kernelcache (requires VM setup)

## Notes
- fw_patch_jb.py: runs base fw_patch.py first, then JB extension patches (iBSS, TXM, kernel)
- All patcher scripts are in scripts/patchers/

## BLOCKER: patches-jb PR creation failed (2026-03-12)

`git push -u origin patches-jb` returned HTTP 403 (Permission denied to longdabai-solo).
Account does not have push access to Lakr233/vphone-cli.

**Next action**: User needs to either fork the repo and push there, or grant push access.
PR creation cannot proceed until push succeeds.
