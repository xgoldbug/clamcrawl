# Security Policy — ClamCrawl

## Security Design Invariants

1. **Zero Execution of Untrusted Artifacts:** ClamCrawl never calls `pickle.load()`, `torch.load()`, `eval()`, `exec()`, or imports scanned code. Pickle streams are audited strictly opcode-by-opcode via Python's stdlib `pickletools.genops`.
2. **Boundary-Evasion Resistance:** Every sliding window defaults to `250 MiB` with `4 MiB` overlap on both edges (`step = 246 MiB`), preventing split-signature evasion across chunk seams.
3. **Non-Stop Full-File Verification:** Scans run byte `0 → EOF` without aborting on the first hit, surfacing every infected or suspicious window independently.
4. **Deterministic Authority:** Optional AI triage helpers (`clamcrawl/triage.py`) only inspect `REVIEW_NEEDED` text excerpts to produce advisory notes. A deterministic `FAIL` finding can **never** be downgraded or suppressed by any LLM.
5. **Bounded Memory & Header Parsing:** GGUF KV strings/arrays/tensor tables, Safetensors JSON headers, and ZIP/TAR member reads enforce strict stream bounds to prevent OOM and archive-bomb denial of service.
6. **Fail-Closed Verification:** ClamCrawl never reports `PASS` when ClamAV did not run (unless explicitly opted in via `--allow-builtin-pass`), when a file's format is unrecognized, or when local `clamd.conf` limits (`StreamMaxLength`, `MaxFileSize`, `MaxScanSize`, `AlertExceedsMax yes`) cannot be verified for the configured window size.

## Reporting a Vulnerability

If you discover a parser bypass, boundary-evasion edge case, or security flaw in ClamCrawl, please open a private security advisory on the `xgoldbug/clamcrawl` repository with a minimal proof-of-concept test vector (such as a synthetic GGUF/Safetensors/Pickle fixture).
