# Changelog

All notable changes to **ClamCrawl** (`xgoldbug`) are documented in this file.

## [0.1.1] - 2026-12-24

### Added
- **Opt-In Scan Profiles (`--profile`):**
  - `--profile checkpoint` remains the strict **default** (`max_members = 2,000`, exact `v0.1.0` AI model checkpoint behavior — zero default weakening).
  - `--profile toolchain` (opt-in, `max_members = 50,000`, `100:1` compression-ratio cap, `2 GiB` single-member cap) for compiler and SDK archives and directories.
  - `--profile source-repo` (opt-in, `max_members = 100,000`, `100:1` compression-ratio cap, `256 MiB` single-member cap) for large source repositories (failing closed on unexpected binary executables).
- **Zero-Execution Toolchain & Source Inspectors (`clamcrawl/inspectors_toolchain.py`):**
  - ELF (`e_machine`), Mach-O (64/32/universal fat), static archive (`!<arch>\n` / `!<thin>\n`), and GNU `ld` linker script header validation, plus `--expected-arch aarch64|x86_64` consistency enforcement (`ARCH_MISMATCH_BINARY`).
  - Lean 4 compiled module magic-header validation (`.olean`, `.olean.private`, `.olean.server`, `.ir` — flags disguised scripts/binaries as `OLEAN_MAGIC_MISMATCH`).
  - Strict UTF-8 source/config/citation (`.cff`) text inspection with hard `FAIL` guards for NUL-byte binary polyglots (`TEXT_NUL_POLYGLOT`), CVE-2021-42574 Trojan Source bidirectional Unicode overrides (`TROJAN_SOURCE_BIDI_UNICODE`), and shell/CI droppers (`curl|sh`, `wget|bash`, `base64 -d | sh`, PowerShell encoded commands).
  - Archive safety invariants enforced as hard `FAIL` (`exit 2`) under every profile: `../` and absolute path traversal (`ARCHIVE_PATH_TRAVERSAL`), symlink/hardlink root escape (`ARCHIVE_SYMLINK_ESCAPE`), member-count bomb, single-member size cap, and `>100:1` compression-ratio bomb (`ARCHIVE_COMPRESSION_BOMB`).
- **Native `.tar.zst` Streaming & Parallel `clamd` (`--procs N`):**
  - Streams `.tar.zst` archives directly via Python 3.14+ stdlib `compression.zstd` or `zstd -dc` subprocess fallback (zero third-party Python dependencies).
  - Multi-threaded `clamd` `zINSTREAM` scanning (`--procs N`) across archive members and extracted directories, automatically splitting oversized members (`> 20 MiB` when `clamd.conf` limits are unverified) into overlapping windows.
  - `CLAMCRAWL_CLAMD_SOCKET` environment variable, `--clamd-socket PATH` CLI flag, and Homebrew socket path auto-detection.
  - Anti-hang `clamscan` multi-member protection: directories under `--backend clamscan` run a single recursive `clamscan` pass (one AV database load instead of `N`), and large archives (`> 50` members) fail fast recommending `--backend clamd --procs 8` (overridable with `--allow-slow-clamscan`).
- **Tests:** 11 new unit and security regression tests in `tests/test_v011_profiles.py` (`33` total, zero warnings).

## [0.1.0] - 2026-12-22

### Added
- Initial public release: dual-scanner staggered overlapping sliding-window engine (`250 MiB` windows, `4 MiB` overlap on both edges) defeating ClamAV's 400 MB filesize wall on multi-gigabyte AI models.
- Format-aware structural inspection (zero execution/unpickling) for GGUF v2/v3, Safetensors, multi-stream PyTorch/Pickle, and NumPy `.npy`/`.npz` object arrays.
- Resumable JSONL checkpoints (`--checkpoint`), fail-closed defaults (`CLAMAV_NOT_RUN`, `UNKNOWN_FORMAT_UNINSPECTED`), and optional strictly-bounded local AI triage notes for `REVIEW_NEEDED` findings only.
