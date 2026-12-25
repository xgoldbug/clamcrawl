"""cli.py — Command-line interface for ClamCrawl."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .inspectors_toolchain import scan_path_profiled
from .model_inspect import inspect_model_file
from .profiles import DEFAULT_PROFILE_NAME, PROFILES, VALID_EXPECTED_ARCHES
from .triage import triage_review_items
from .window_scan import DEFAULT_OVERLAP_BYTES, DEFAULT_WINDOW_BYTES, crawl_file

_KNOWN_VERDICTS = frozenset(("PASS", "REVIEW_NEEDED", "FAIL"))


def combine_verdict(v1: str, v2: str) -> str:
    if v1 == "FAIL" or v2 == "FAIL":
        return "FAIL"
    if v1 == "REVIEW_NEEDED" or v2 == "REVIEW_NEEDED":
        return "REVIEW_NEEDED"
    if v1 in _KNOWN_VERDICTS and v2 in _KNOWN_VERDICTS:
        return "PASS"
    return "REVIEW_NEEDED"


def _write_json_atomic(path: str, payload: dict) -> None:
    ap = os.path.abspath(path)
    if os.path.isdir(ap):
        raise IsADirectoryError(f"--out path is a directory: {ap}")
    parent = os.path.dirname(ap)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = ap + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, ap)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="clamcrawl",
        description="ClamCrawl — Dual-scanner overlapping sliding-window security scanner for large AI model files.",
    )
    ap.add_argument("--version", action="version", version=f"clamcrawl {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="Crawl a model file 0 -> EOF, or scan a toolchain/source-repo via --profile")
    sc.add_argument("path", help="Path to model file, archive (.tar.zst/.tar.gz/.zip), or directory (--profile toolchain|source-repo)")
    sc.add_argument(
        "--profile",
        default=DEFAULT_PROFILE_NAME,
        choices=sorted(PROFILES.keys()),
        help="Scan profile: checkpoint (default AI model weights), toolchain (compiler/SDK), or source-repo",
    )
    sc.add_argument(
        "--expected-arch",
        default="any",
        choices=list(VALID_EXPECTED_ARCHES),
        help="Expected ELF/Mach-O binary architecture under --profile toolchain (default: any)",
    )
    sc.add_argument(
        "--procs",
        type=int,
        default=1,
        help="Parallel worker threads for member/directory clamd streaming under toolchain/source-repo (default: 1)",
    )
    sc.add_argument("--window-mb", type=int, default=None, help="Sliding window size in MiB (default: 250)")
    sc.add_argument("--overlap-mb", type=int, default=None, help="Overlap on both edges in MiB (default: 4)")
    sc.add_argument("--workers", type=int, default=2, help="Parallel scanner lanes (default: 2 for A/B staggered)")
    sc.add_argument("--backend", default="auto", choices=["auto", "clamd", "clamscan", "builtin"])
    sc.add_argument("--clamd-socket", default="", help="Optional explicit clamd Unix socket path (overrides CLAMCRAWL_CLAMD_SOCKET)")
    sc.add_argument(
        "--allow-slow-clamscan",
        action="store_true",
        help="Allow one-shot clamscan per archive member on > 50 files (slow; prefer --backend clamd)",
    )
    sc.add_argument(
        "--allow-builtin-pass",
        action="store_true",
        help="Allow PASS verdict when ClamAV did not run (explicit builtin-only mode)",
    )
    sc.add_argument("--checkpoint", default="", help="Optional resumable JSONL checkpoint path")
    sc.add_argument("--decision-url", default="", help="Optional local Decision API URL for REVIEW_NEEDED triage")
    sc.add_argument("--llm-url", default="", help="Optional local OpenAI/Ollama URL for REVIEW_NEEDED audit notes")
    sc.add_argument("--llm-model", default="", help="Model name for --llm-url")
    sc.add_argument("--whole-hash", action="store_true", help="Also compute full-file SHA-256 (extra pass; off by default for fast SMB scans)")
    sc.add_argument("--quiet", action="store_true", help="Suppress live per-window Scanner A/B progress lines")
    sc.add_argument("--out", default="", help="Write complete JSON report to path")

    args = ap.parse_args(argv)
    if args.cmd == "scan":
        if args.window_mb is not None and args.window_mb <= 0:
            ap.error("--window-mb must be a positive integer")
        if args.overlap_mb is not None and args.overlap_mb < 0:
            ap.error("--overlap-mb must be >= 0")
        if args.workers < 1:
            ap.error("--workers must be >= 1")
        if args.procs < 1:
            ap.error("--procs must be >= 1")

        w_bytes = (args.window_mb * 1024 * 1024) if args.window_mb is not None else DEFAULT_WINDOW_BYTES
        o_bytes = (args.overlap_mb * 1024 * 1024) if args.overlap_mb is not None else DEFAULT_OVERLAP_BYTES
        if o_bytes >= w_bytes:
            ap.error("--overlap-mb must be strictly smaller than --window-mb")

        if args.profile != DEFAULT_PROFILE_NAME:
            try:
                prof_rep = scan_path_profiled(
                    args.path,
                    profile_name=args.profile,
                    expected_arch=args.expected_arch,
                    backend=args.backend,
                    procs=args.procs,
                    window_bytes=w_bytes,
                    overlap_bytes=o_bytes,
                    allow_builtin_pass=args.allow_builtin_pass,
                    progress=not args.quiet,
                    clamd_socket=args.clamd_socket or None,
                    allow_slow_clamscan=args.allow_slow_clamscan,
                )
            except KeyboardInterrupt:
                sys.stderr.write("\n[clamcrawl] interrupted by user (SIGINT)\n")
                return 130
            except (OSError, ValueError, RuntimeError) as e:
                sys.stderr.write(f"CLAMCRAWL ERROR | {args.path} | {type(e).__name__}: {e}\n")
                return 3

            final_verdict = prof_rep.get("final_verdict", "REVIEW_NEEDED")
            triage_notes = []
            if final_verdict == "REVIEW_NEEDED" and (args.decision_url or args.llm_url):
                triage_notes = triage_review_items(
                    list(prof_rep.get("reviews") or []),
                    decision_url=args.decision_url or None,
                    llm_url=args.llm_url or None,
                    llm_model=args.llm_model or None,
                )

            report = {
                "tool": f"clamcrawl {__version__}",
                "file": os.path.abspath(args.path),
                "profile": args.profile,
                "expected_arch": args.expected_arch,
                "final_verdict": final_verdict,
                "profiled_scan": prof_rep,
                "triage_notes": triage_notes,
            }
            if args.out:
                try:
                    _write_json_atomic(args.out, report)
                except OSError as e:
                    sys.stderr.write(f"CLAMCRAWL ERROR | could not write --out {args.out}: {type(e).__name__}: {e}\n")
                    return 3

            counts = prof_rep.get("counts") or {}
            try:
                print(
                    f"CLAMCRAWL {final_verdict} | {os.path.basename(args.path)} "
                    f"({prof_rep.get('total_uncompressed_bytes', 0) / (1024**2):.1f} MiB) | "
                    f"profile={args.profile} mode={prof_rep.get('scan_mode', 'unknown')} | "
                    f"members={prof_rep.get('members_scanned', 0)} "
                    f"(PASS={counts.get('PASS', 0)} REVIEW={counts.get('REVIEW_NEEDED', 0)} FAIL={counts.get('FAIL', 0)}) | "
                    f"backend={prof_rep.get('backend', 'unknown')} procs={prof_rep.get('procs', 1)} | "
                    f"{prof_rep.get('elapsed_s', 0)}s ({prof_rep.get('throughput_mib_s', 0)} MiB/s)"
                )
                for f in (prof_rep.get("fails") or [])[:25]:
                    print(f"  [PROFILE FAIL] {f}")
                for r in (prof_rep.get("reviews") or [])[:25]:
                    print(f"  [PROFILE REVIEW] {r}")
            except BrokenPipeError:
                pass
            return 2 if final_verdict == "FAIL" else (1 if final_verdict == "REVIEW_NEEDED" else 0)

        try:
            struct_rep = inspect_model_file(args.path)
            crawl_rep = crawl_file(
                args.path,
                window_bytes=w_bytes,
                overlap_bytes=o_bytes,
                backend=args.backend,
                workers=args.workers,
                checkpoint_jsonl=args.checkpoint or None,
                compute_whole_hash=args.whole_hash,
                progress=not args.quiet,
                allow_builtin_pass=args.allow_builtin_pass,
                clamd_socket=args.clamd_socket or None,
            )
        except KeyboardInterrupt:
            sys.stderr.write("\n[clamcrawl] interrupted by user (SIGINT)\n")
            return 130
        except (OSError, ValueError, RuntimeError) as e:
            sys.stderr.write(f"CLAMCRAWL ERROR | {args.path} | {type(e).__name__}: {e}\n")
            return 3

        final_verdict = combine_verdict(struct_rep.get("verdict", "REVIEW_NEEDED"), crawl_rep.get("final_verdict", "REVIEW_NEEDED"))

        all_reviews = list(struct_rep.get("reviews") or []) + list(crawl_rep.get("backend_reviews") or [])
        for w in crawl_rep.get("windows") or []:
            all_reviews.extend(w.get("reviews") or [])

        triage_notes = []
        if final_verdict == "REVIEW_NEEDED" and (args.decision_url or args.llm_url):
            triage_notes = triage_review_items(
                all_reviews,
                decision_url=args.decision_url or None,
                llm_url=args.llm_url or None,
                llm_model=args.llm_model or None,
            )

        report = {
            "tool": f"clamcrawl {__version__}",
            "file": os.path.abspath(args.path),
            "profile": args.profile,
            "final_verdict": final_verdict,
            "structural_inspection": struct_rep,
            "window_crawl": crawl_rep,
            "triage_notes": triage_notes,
        }
        if args.out:
            try:
                _write_json_atomic(args.out, report)
            except OSError as e:
                sys.stderr.write(f"CLAMCRAWL ERROR | could not write --out {args.out}: {type(e).__name__}: {e}\n")
                return 3

        counts = crawl_rep.get("counts") or {}
        try:
            print(
                f"CLAMCRAWL {final_verdict} | {os.path.basename(args.path)} "
                f"({crawl_rep.get('size_bytes', 0) / (1024**2):.1f} MiB) | "
                f"format={struct_rep.get('format', 'unknown')}:{struct_rep.get('verdict', 'UNKNOWN')} | "
                f"windows={crawl_rep.get('window_count', 0)} "
                f"(PASS={counts.get('PASS', 0)} REVIEW={counts.get('REVIEW_NEEDED', 0)} FAIL={counts.get('FAIL', 0)}) | "
                f"backend={crawl_rep.get('backend', 'unknown')} | {crawl_rep.get('elapsed_s', 0)}s ({crawl_rep.get('throughput_mib_s', 0)} MiB/s)"
            )
            for w in crawl_rep.get("windows") or []:
                if w.get("verdict") != "PASS":
                    print(
                        f"  [W{w.get('index', 0):04d} lane={w.get('lane', '?')} {w.get('start', 0)}..{w.get('end', 0)}] "
                        f"{w.get('verdict', 'UNKNOWN')} fails={len(w.get('fails') or [])} reviews={len(w.get('reviews') or [])}"
                    )
            for f in struct_rep.get("fails") or []:
                print(f"  [STRUCT FAIL] {f}")
            for r in struct_rep.get("reviews") or []:
                print(f"  [STRUCT REVIEW] {r}")
            for br in crawl_rep.get("backend_reviews") or []:
                print(f"  [BACKEND REVIEW] {br}")
        except BrokenPipeError:
            pass
        return 2 if final_verdict == "FAIL" else (1 if final_verdict == "REVIEW_NEEDED" else 0)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
