# TODO

## Current Branch: patches-jb
- [x] JB patchers: kernel_jb.py, txm_jb.py, iboot_jb.py created
- [x] 22/22 JB kernel patches passing
- [x] Fix kernelcache filename in fw_patch_jb.py
- [ ] Open PR: patches-jb → main
- [ ] Integration test with actual kernelcache (requires VM setup)

## Notes
- fw_patch_jb.py: runs base fw_patch.py first, then JB extension patches (iBSS, TXM, kernel)
- All patcher scripts are in scripts/patchers/
