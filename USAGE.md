# ClamCrawl — How to Use & What to Expect

This guide explains how to run **ClamCrawl**, what live output looks like while scanning multi-gigabyte AI models, how long scans take across NVMe vs. NAS/SMB, and how to interpret `PASS`, `REVIEW_NEEDED`, and `FAIL` verdicts.

---

## 1. Quick Start

ClamCrawl requires **Python 3.10+** and **zero third-party Python packages**.

```bash
# Basic scan (live Scanner A/B window progress ON by default)
python3 -m clamcrawl scan /path/to/model.gguf

# Save the full JSON manifest + enable resumable checkpoints for giant shards
python3 -m clamcrawl scan /path/to/model.gguf \
  --checkpoint /tmp/model_scan.jsonl \
  --out /tmp/model_report.json

# Include an extra whole-file SHA-256 pass (in addition to per-window SHA-256)
python3 -m clamcrawl scan /path/to/model.gguf --whole-hash

# Quiet mode (summary line only, ideal for CI scripts)
python3 -m clamcrawl scan /path/to/model.gguf --quiet
```

---

## 2. What Live Output Looks Like (Dual-Scanner A/B Leapfrog)

By default, ClamCrawl launches **two parallel staggered scanners**:
- **Lane A** scans even windows (`W0000 [0–250 MiB]`, `W0002 [492–742 MiB]`, …)
- **Lane B** scans odd staggered windows (`W0001 [246–496 MiB]`, `W0003 [738–988 MiB]`, …) with a **4 MiB overlap** on both edges so a malicious payload split across a 250 MiB seam cannot evade detection.

As each window finishes, ClamCrawl prints and flushes a live progress line to `stderr`:

```text
[clamcrawl] starting example-30b-q4_k_m.gguf (17420.3 MiB) · 72 windows (250 MiB, 4 MiB overlap) · lanes=2 · backend=builtin
  [W0000/0072 lane=A     0.0..  250.0 MiB] PASS          (2.14s · 116.8 MiB/s) [1/72]
  [W0001/0072 lane=B   246.0..  496.0 MiB] PASS          (2.21s · 113.1 MiB/s) [2/72]
  [W0002/0072 lane=A   492.0..  742.0 MiB] PASS          (2.08s · 120.2 MiB/s) [3/72]
  ...
CLAMCRAWL PASS | example-30b-q4_k_m.gguf (17420.3 MiB) | format=gguf:PASS | windows=72 (PASS=72 REVIEW=0 FAIL=0) | backend=builtin | 158.4s (110.0 MiB/s)
```

**Non-stop crawl guarantee:** ClamCrawl **never stops early** on the first hit. It tags every single window from byte `0` to `EOF` so a second payload hidden deeper in a repack or abliterated model is always surfaced.

---

## 3. What to Expect: Scan Speeds & Resource Usage

| Model Size | Windows (`250 MiB` / `4 MiB` overlap) | Local NVMe (`~1.5–3 GB/s`) | 1 GbE NAS / SMB (`~110 MiB/s`) | Peak RAM (`2` lanes) |
| :--- | :---: | :---: | :---: | :---: |
| **75 MiB** (`.pt` / `.model` adapter) | 1 | `< 0.5 s` | `~1–2 s` | `~160 MiB` |
| **2.7 GiB** (4B Q4_K_M `.gguf`) | 12 | `~2–4 s` | `~25 s` | `~550 MiB` |
| **17 GiB** (30B Q4_K_M `.gguf`) | 72 | `~12–25 s` | `~2.5 min` | `~550 MiB` |
| **622 GiB** (1T+ `.gguf` shard) | ~2,590 | `~6–10 min` | `~95 min` (use `--checkpoint`) | `~550 MiB` |

*Tip:* Adding `--whole-hash` performs an additional sequential read of the entire file to compute a single whole-file SHA-256 (in addition to every window's SHA-256). Over 1 GbE SMB, leave `--whole-hash` off during exploratory crawls and turn it on when sealing final provenance receipts.

---

## 4. Scanner Backends (`--backend auto|clamd|clamscan|builtin`)

In `auto` mode (default), ClamCrawl automatically picks the fastest available antivirus backend and **always** runs its built-in format-aware + byte-signature scanner alongside it:

1. **`clamd` (Fastest — Zero Temp Disk Writes):** Connects directly to a local ClamAV daemon over `/var/run/clamav/clamd.ctl` or `127.0.0.1:3310` using `zPING`/`zINSTREAM`.
   - **Required `clamd.conf` settings for `250 MiB` windows** (stock ClamAV defaults to `StreamMaxLength 25M` and `MaxFileSize 25M` with `AlertExceedsMax no`, which can reject or silently short-scan!):
     ```text
     StreamMaxLength 300M
     MaxFileSize 300M
     MaxScanSize 300M
     AlertExceedsMax yes
     ```
   - At startup, ClamCrawl checks local `clamd.conf`; if limits are below `--window-mb` or `AlertExceedsMax` is not `yes`, `auto` mode prefers `clamscan` (or flags `CLAMD_LIMITS_UNVERIFIED_OR_LOW` → `REVIEW_NEEDED`).
2. **`clamscan` (Fallback — Zero SSD Wear):** Writes each `250 MiB` window into RAM-backed `/dev/shm` with strict `0600` temp permissions, passes explicit `--max-filesize` and `--max-scansize`, and deletes the slice in a `finally` block immediately.
3. **`builtin` (Fail-Closed Offline Structural & Byte Scanner):** Runs deterministic EICAR, embedded reverse-shell/dropper, Jinja2 SSTI, GGUF header/KV/tensor-table, Safetensors trailing-polyglot, multi-stream Pickle `pickletools.genops`, and `.npz`/`.npy` object-array scanning. Because ClamAV AV signatures did not run, builtin-only scans return **`REVIEW_NEEDED`** (`CLAMAV_NOT_RUN`) by default unless you explicitly pass `--allow-builtin-pass`.

---

## 5. Verdicts & Exit Codes

| Verdict | Exit Code | Meaning | Can Optional AI Triage Override? |
| :--- | :---: | :--- | :---: |
| **`PASS`** | `0` | Structural inspection and all `0 → EOF` windows are clean. | N/A |
| **`REVIEW_NEEDED`** | `1` | Non-standard metadata, unlisted pickle class (e.g., custom framework layer), unusual Jinja `chat_template`, or trailing Safetensors bytes. Inspect before loading with `trust_remote_code`. | Attaches an advisory audit note only; verdict stays `REVIEW_NEEDED`. |
| **`FAIL`** | `2` | Confirmed ClamAV signature hit, dangerous pickle opcode (`os.system`, `subprocess`, `eval`, `exec`, `socket`, etc.), GGUF Jinja SSTI RCE gadget, or embedded shell dropper. **Do not load.** | **NEVER.** Hard invariant enforced in code. |
| **`ERROR`** | `3` | File missing/unreadable, invalid CLI arguments, or unavailable forced backend. | N/A |
| **`SIGINT`** | `130` | Interrupted by operator (`Ctrl+C`); partial progress preserved if `--checkpoint` was set. | N/A |

---

## 6. Optional Local AI Triage (for `REVIEW_NEEDED` Only)

When scanning community or abliterated repacks that trigger `REVIEW_NEEDED` (for example, a long Jinja `chat_template` or custom PyTorch class), you can point ClamCrawl at any local Decision/LLM HTTP endpoint for a concise human-readable audit card:

```bash
python3 -m clamcrawl scan /path/to/model.pt \
  --decision-url http://127.0.0.1:8000/decide \
  --llm-url http://127.0.0.1:11434/api/generate \
  --llm-model my-local-model:q4 \
  --out report.json
```

---

## 7. Resuming Interrupted Scans (`--checkpoint`)

For huge 100 GB–622 GB models, pass `--checkpoint scan.jsonl`. Each finished window is atomically logged under a thread lock. If interrupted (`Ctrl+C` or reboot), re-running the exact same command skips all cached windows and resumes cleanly from the next unscanned offset.

---

## 8. Opt-In Toolchain & Source-Repo Profiles (`v0.1.1`)

Default scans use `--profile checkpoint` (`max_members = 2,000`, AI weights only). For compiler SDK tarballs (including `.tar.zst`) or large source repositories, pass an explicit opt-in profile and optional parallel `clamd` workers (`--procs N`):

```bash
# Scan a compiler/SDK tarball (.tar.zst/.tar.gz/.zip) verifying aarch64 ELF consistency
python3 -m clamcrawl scan /path/to/toolchain-linux_aarch64.tar.zst \
  --profile toolchain --expected-arch aarch64 --backend clamd --procs 8 \
  --out toolchain_report.json

# Scan an extracted source repository directory for Trojan Source & CI/shell droppers
python3 -m clamcrawl scan /path/to/repo \
  --profile source-repo --backend clamd --procs 8 \
  --out repo_report.json
```

All archive safety invariants (`../` path traversal, symlink/hardlink escape outside root, `>100:1` compression-ratio bombs, oversized members, and ClamAV signature hits) remain hard `FAIL` (`exit 2`) under every profile.
