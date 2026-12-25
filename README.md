# ClamCrawl (`xgoldbug`)

**Independent dual-scanner overlapping sliding-window security scanner for large AI model weights (`.gguf`, `.safetensors`, `.pt`, `.bin`, `.model`).**

> *Note: ClamCrawl is an independent MIT-licensed open-source tool authored by `xgoldbug`. It is **not** a fork of, nor affiliated with, ClamAV (Cisco); it runs standalone and optionally streams overlapping byte windows to a user's locally installed `clamd` (`zINSTREAM`) or `clamscan` binary.*

Standard antivirus tools like ClamAV hit a hard **400 MB** filesize ceiling (`--max-filesize`), silently skipping multi-gigabyte community repacks, quantized shards, and abliterated models. **ClamCrawl** solves this with zero third-party Python dependencies:

1. **Dual Staggered Overlapping Windows (`250 MiB` window, `4 MiB` overlap on both edges):**
   - **Scanner A** crawls even windows (`[0–250M]`, `[492–742M]`, …) while **Scanner B** concurrently crawls odd staggered windows (`[246–496M]`, `[738–988M]`, …).
   - Every chunk boundary is covered inside a contiguous `4 MiB` overlap — preventing split-signature evasion.
   - **Never stops early:** crawls byte `0 → EOF`, tagging **every single window** independently (`PASS` | `REVIEW_NEEDED` | `FAIL`) with exact byte offsets and SHA-256 digests so a second hidden payload deeper in a shard is never masked.
2. **Format-Aware Model Inspection (Never Executes or Unpickles):**
   - **GGUF:** Bounds-checked v2/v3 KV parser, full tensor-table offset/EOF validation, and `tokenizer.chat_template` Jinja2 SSTI/RCE detector.
   - **Safetensors:** Extension + magic-header detection, strict JSON & tensor offset bounds verification, and hidden trailing polyglot byte detector.
   - **Pickle / PyTorch / NumPy Archives:** Pure `pickletools.genops` opcode auditing across **all concatenated pickle streams to EOF**, plus `.npz`/`.npy` object-dtype (`|O`) pickle inspection.
   - **Fail-Closed Defaults:** Unrecognized file formats (`UNKNOWN_FORMAT_UNINSPECTED`), missing ClamAV (`CLAMAV_NOT_RUN`), and under-configured `clamd.conf` (`StreamMaxLength`/`MaxFileSize`/`MaxScanSize < window` or `AlertExceedsMax != yes`) all return `REVIEW_NEEDED` rather than silently reporting `PASS`.
3. **Opt-In Toolchain & Source-Repo Profiles (`v0.1.1`):**
   - `--profile checkpoint` remains the strict default (`max_members = 2,000`, zero default weakening).
   - `--profile toolchain` (opt-in, `max_members = 50,000`) inspects compiler/SDK archives (`.tar.zst`, `.tar.gz`, `.zip`) and directories — validating ELF/Mach-O/static-archive magic + `--expected-arch aarch64|x86_64`, compiled `.olean` headers, and streaming members in parallel via `clamd` (`--procs N`) while still hard-failing `../` traversal, symlink escapes, and `>100:1` compression bombs.
   - `--profile source-repo` (opt-in, `max_members = 100,000`) inspects source repositories for clean UTF-8, NUL-byte polyglots, CVE-2021-42574 Trojan Source bidi Unicode, and CI/shell droppers (`curl|sh`, `wget|bash`, `base64 -d | sh`).
4. **Optional Local AI Triage (Strictly Bounded):**
   - Optional `--decision-url` and `--llm-url` attach plain-English audit cards to `REVIEW_NEEDED` findings only.
   - **Hard Security Invariant:** Deterministic `FAIL` hits are **never** downgradable by any LLM.

## Documentation

- **[USAGE.md](USAGE.md)** — Full walkthrough of live Scanner A/B window output, NVMe vs. SMB scan times (75 MiB → 622 GiB), `clamd`/`clamscan`/`builtin` backends, checkpoint resume, and optional local AI triage.
- **[SECURITY.md](SECURITY.md)** — Security invariants (zero execution, overlap boundary defense, deterministic non-override rule) and disclosure policy.

## Quick Start

```bash
# Run directly without installing
python3 -m clamcrawl scan /path/to/model.gguf --window-mb 250 --overlap-mb 4 --out report.json

# Or install locally as a CLI command (zero external dependencies)
pip install .
clamcrawl scan /path/to/model.gguf --out report.json
```

Exit codes: `0` = `PASS`, `1` = `REVIEW_NEEDED`, `2` = `FAIL`, `3` = `ERROR` (missing file / invalid args), `130` = `SIGINT`.

## Testing

```bash
python3 -m unittest discover -s tests -v
```
