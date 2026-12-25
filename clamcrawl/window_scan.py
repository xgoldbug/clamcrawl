"""window_scan.py — Dual-scanner staggered overlap-and-slide engine (0 -> EOF, never aborts early).

Architecture:
  - Window size: default 250 MiB (safely below ClamAV's 400 MB max-filesize wall).
  - Overlap:     default 4 MiB on both edges (step = 246 MiB), guaranteeing no contiguous
                 payload < 4 MiB straddling a chunk boundary can evade signature detection.
  - Dual lanes:  Scanner A scans even windows (0, 2, 4, ...); Scanner B scans odd staggered
                 windows (1, 3, 5, ...) concurrently via ThreadPoolExecutor(max_workers=2).
  - Non-stop:    Every window is tagged independently (PASS | REVIEW_NEEDED | FAIL) all the
                 way to EOF so a second hidden payload deeper in a shard is never masked.
  - Fail-closed: If neither clamd nor clamscan ran (builtin-only fallback), the crawl returns
                 REVIEW_NEEDED (CLAMAV_NOT_RUN) unless allow_builtin_pass=True is explicitly set.
  - Backends:
      * clamd    — pure-Python zINSTREAM protocol over Unix socket or TCP (verifies local clamd.conf
                   StreamMaxLength/MaxFileSize/MaxScanSize/AlertExceedsMax against window_bytes)
      * clamscan — RAM-backed /dev/shm temporary window with guaranteed try/finally cleanup
      * builtin  — deterministic EICAR + embedded executable/shell/polyglot magic-byte hunter
                   (always runs in addition to ClamAV)
"""
from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Callable, Optional

DEFAULT_WINDOW_BYTES = 250 * 1024 * 1024   # 250 MiB
DEFAULT_OVERLAP_BYTES = 4 * 1024 * 1024    # 4 MiB
MAX_CLAMD_RESPONSE_BYTES = 65_536          # 64 KiB cap on clamd reply buffer
STOCK_CLAMD_SAFE_FLOOR = 25 * 1024 * 1024  # Conservative stock clamd StreamMaxLength / MaxFileSize
_VALID_VERDICTS = frozenset(("PASS", "REVIEW_NEEDED", "FAIL"))

_DEFAULT_CLAMD_CONF_PATHS = (
    "/etc/clamav/clamd.conf",
    "/usr/local/etc/clamav/clamd.conf",
    "/opt/homebrew/etc/clamav/clamd.conf",
    "/etc/clamd.d/scan.conf",
)

_DEFAULT_CLAMD_SOCKET_PATHS = (
    "/var/run/clamav/clamd.ctl",
    "/run/clamav/clamd.ctl",
    "/opt/homebrew/var/run/clamav/clamd.ctl",
    "/opt/homebrew/var/run/clamd.socket",
    "/tmp/clamd.socket",
)

# Standard EICAR antivirus test string (harmless industry test vector, split so AV doesn't flag source)
_EICAR_PARTS = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
)
EICAR_BYTES = _EICAR_PARTS[0] + _EICAR_PARTS[1]

# High-signal embedded payload patterns (checked across window scans)
DANGEROUS_PAYLOAD_PATTERNS = [
    ("EICAR_TEST_SIGNATURE", re.compile(re.escape(EICAR_BYTES))),
    ("BASH_DEV_TCP_REVSHELL", re.compile(rb"/dev/tcp/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,5}")),
    ("CURL_PIPE_SH_DROPPER", re.compile(rb"\b(?:curl|wget)\s+[^\n]{4,180}\|\s*(?:ba)?sh\b")),
    ("PYTHON_B64_EXEC_DROPPER", re.compile(rb"exec\s*\(\s*(?:base64\.b64decode|__import__\s*\(\s*['\"]base64['\"]\s*\))")),
]

# Suspicious binary/script signatures flagged as REVIEW_NEEDED (contextual, lower false-positive risk)
SUSPICIOUS_MAGIC_PATTERNS = [
    ("EMBEDDED_SHEBANG_SCRIPT", re.compile(rb"#!/usr/bin/env\s+(?:bash|sh|python3?)\b|#!/bin/(?:ba)?sh\b")),
    ("JINJA_SSTI_PROBE", re.compile(rb"\{\{[^}]{0,200}(?:__subclasses__|__globals__|__builtins__|popen\s*\()")),
]


def make_windows(
    file_size: int,
    window_bytes: int = DEFAULT_WINDOW_BYTES,
    overlap_bytes: int = DEFAULT_OVERLAP_BYTES,
) -> list[dict]:
    """Compute staggered overlapping windows [start, end) covering 0..file_size completely."""
    if file_size < 0:
        raise ValueError("file_size must be >= 0")
    if window_bytes <= 0:
        raise ValueError("window_bytes must be > 0")
    if overlap_bytes < 0 or overlap_bytes >= window_bytes:
        raise ValueError("overlap_bytes must satisfy 0 <= overlap_bytes < window_bytes")
    if file_size == 0:
        return [{"index": 0, "lane": "A", "start": 0, "end": 0, "length": 0}]

    step = window_bytes - overlap_bytes
    windows = []
    start = 0
    idx = 0
    while start < file_size:
        end = min(file_size, start + window_bytes)
        windows.append({
            "index": idx,
            "lane": "A" if (idx % 2 == 0) else "B",
            "start": start,
            "end": end,
            "length": end - start,
        })
        if end >= file_size:
            break
        start += step
        idx += 1
    return windows


def _parse_clamav_size(val: str) -> Optional[int]:
    m = re.match(r"^\s*(\d+)\s*([KkMmGg])?\s*$", val)
    if not m:
        return None
    n = int(m.group(1))
    unit = (m.group(2) or "").upper()
    mult = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}[unit]
    return n * mult


def _inspect_local_clamd_conf(conf_paths: tuple[str, ...] = _DEFAULT_CLAMD_CONF_PATHS) -> Optional[dict]:
    """Read local clamd.conf limits if readable (returns None when not found)."""
    for cp in conf_paths:
        if not os.path.isfile(cp):
            continue
        try:
            with open(cp, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        # Conservative ClamAV defaults when directives are absent
        cfg = {
            "path": cp,
            "StreamMaxLength": 25 * 1024 * 1024,
            "MaxFileSize": 25 * 1024 * 1024,
            "MaxScanSize": 100 * 1024 * 1024,
            "AlertExceedsMax": False,
        }
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            k, v = parts[0], parts[1].strip()
            if k in ("StreamMaxLength", "MaxFileSize", "MaxScanSize"):
                parsed = _parse_clamav_size(v)
                if parsed is not None:
                    cfg[k] = parsed
            elif k == "AlertExceedsMax":
                cfg[k] = v.lower() in ("yes", "true", "1")
        return cfg
    return None


def check_clamd_limits(
    window_bytes: int,
    conf_paths: tuple[str, ...] = _DEFAULT_CLAMD_CONF_PATHS,
) -> tuple[bool, str]:
    """Verify clamd.conf limits won't reject or silently short-scan windows of `window_bytes`."""
    if window_bytes <= STOCK_CLAMD_SAFE_FLOOR:
        return True, "window_bytes <= 25 MiB stock clamd floor"
    cfg = _inspect_local_clamd_conf(conf_paths=conf_paths)
    if cfg is None:
        return (
            False,
            f"clamd.conf not readable; cannot verify StreamMaxLength/MaxFileSize/MaxScanSize >= "
            f"{window_bytes // (1024**2)} MiB and AlertExceedsMax yes",
        )
    problems = []
    for key in ("StreamMaxLength", "MaxFileSize", "MaxScanSize"):
        lim = cfg[key]
        if lim != 0 and lim < window_bytes:
            problems.append(f"{key}={lim // (1024**2)}M < {window_bytes // (1024**2)}M")
    if not cfg["AlertExceedsMax"]:
        problems.append("AlertExceedsMax is not 'yes' (risk of silent short-scan OK)")
    if problems:
        return False, f"{cfg['path']}: " + "; ".join(problems)
    return True, f"{cfg['path']} limits verified"


def _detect_clamd_socket(explicit_socket: Optional[str] = None) -> Optional[str]:
    if explicit_socket:
        return explicit_socket if os.path.exists(explicit_socket) else None
    env_sock = os.environ.get("CLAMCRAWL_CLAMD_SOCKET", "").strip()
    if env_sock and os.path.exists(env_sock):
        return env_sock
    for cand in _DEFAULT_CLAMD_SOCKET_PATHS:
        if os.path.exists(cand):
            return cand
    return None


def _clamd_recv_bounded(sock: socket.socket) -> bytes:
    resp = b""
    while len(resp) < MAX_CLAMD_RESPONSE_BYTES:
        part = sock.recv(4096)
        if not part:
            break
        resp += part
        if b"\0" in resp or b"\n" in resp:
            break
    return resp[:MAX_CLAMD_RESPONSE_BYTES]


def _clamd_ping(
    unix_socket: Optional[str] = None,
    tcp_host: str = "127.0.0.1",
    tcp_port: int = 3310,
    timeout: float = 2.0,
) -> bool:
    """Probe clamd liveness via zPING (falls back to tiny zINSTREAM for minimal mock servers)."""
    sock = socket.socket(socket.AF_UNIX if unix_socket else socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(unix_socket if unix_socket else (tcp_host, tcp_port))
        sock.sendall(b"zPING\0")
        resp = _clamd_recv_bounded(sock).rstrip(b"\0\r\n").decode("utf-8", errors="replace").strip()
        if resp == "PONG":
            return True
    except OSError:
        return False
    finally:
        sock.close()
    try:
        st, _ = _clamd_instream_scan(b"ping", unix_socket=unix_socket, tcp_host=tcp_host, tcp_port=tcp_port, timeout=timeout)
        return st == "CLEAN"
    except OSError:
        return False


def _clamd_instream_scan(
    data: bytes,
    unix_socket: Optional[str] = None,
    tcp_host: str = "127.0.0.1",
    tcp_port: int = 3310,
    timeout: float = 120.0,
) -> tuple[str, str]:
    """Stream bytes directly to clamd via zINSTREAM protocol (zero temp files)."""
    sock = socket.socket(socket.AF_UNIX if unix_socket else socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(unix_socket if unix_socket else (tcp_host, tcp_port))
        sock.sendall(b"zINSTREAM\0")
        chunk_sz = 1 << 20  # 1 MiB frames
        mv = memoryview(data)
        for off in range(0, len(mv), chunk_sz):
            chunk = mv[off : off + chunk_sz]
            sock.sendall(struct.pack("!I", len(chunk)))
            sock.sendall(chunk)
        sock.sendall(struct.pack("!I", 0))

        resp = _clamd_recv_bounded(sock)
        text = resp.rstrip(b"\0\r\n").decode("utf-8", errors="replace").strip()
        if text == "OK" or text.endswith(": OK"):
            return "CLEAN", text
        if "FOUND" in text:
            return "INFECTED", text
        return "ERROR", text or "empty clamd reply"
    finally:
        sock.close()


def _clamscan_shm_scan(data: bytes, clamscan_bin: str, timeout: float = 180.0) -> tuple[str, str]:
    """Scan window via clamscan using RAM-backed /dev/shm (or system tmp) with guaranteed cleanup."""
    tmp_dir = "/dev/shm" if (os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK)) else None
    try:
        fd, tmp_path = tempfile.mkstemp(prefix="clamcrawl_", suffix=".win", dir=tmp_dir)
    except OSError:
        fd, tmp_path = tempfile.mkstemp(prefix="clamcrawl_", suffix=".win")

    proc = None
    try:
        try:
            fh = os.fdopen(fd, "wb")
        except Exception:
            os.close(fd)
            raise
        with fh:
            fh.write(data)
        max_mb = max(390, (len(data) // (1024 * 1024)) + 16)
        proc = subprocess.Popen(
            [
                clamscan_bin,
                "--no-summary",
                "--infected",
                f"--max-filesize={max_mb}M",
                f"--max-scansize={max_mb}M",
                tmp_path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            proc.kill()
            try:
                proc.communicate(timeout=5)
            except Exception:
                pass
            raise
        out = ((stdout or "") + " " + (stderr or "")).strip()
        if proc.returncode == 0:
            return "CLEAN", "OK"
        if proc.returncode == 1:
            return "INFECTED", out[:300]
        return "ERROR", f"rc={proc.returncode} {out[:200]}"
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.wait(timeout=5)
            except Exception:
                pass
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def _builtin_byte_scan(data: bytes, window_start: int) -> tuple[list[dict], list[dict]]:
    """Deterministic byte-level signature & polyglot scan (returns (fails, reviews))."""
    fails = []
    reviews = []
    for name, rx in DANGEROUS_PAYLOAD_PATTERNS:
        m = rx.search(data)
        if m:
            fails.append({
                "rule": name,
                "offset": window_start + m.start(),
                "length": m.end() - m.start(),
                "excerpt": data[m.start() : min(len(data), m.start() + 96)].decode("utf-8", errors="replace"),
            })
    for name, rx in SUSPICIOUS_MAGIC_PATTERNS:
        m = rx.search(data)
        if m:
            reviews.append({
                "rule": name,
                "offset": window_start + m.start(),
                "length": m.end() - m.start(),
                "excerpt": data[m.start() : min(len(data), m.start() + 140)].decode("utf-8", errors="replace"),
            })
    return fails, reviews


def resolve_backend(
    requested: str = "auto",
    clamd_host: str = "127.0.0.1",
    clamd_port: int = 3310,
    window_bytes: int = DEFAULT_WINDOW_BYTES,
    clamd_socket: Optional[str] = None,
) -> tuple[str, Optional[str]]:
    """Select best available ClamAV backend: clamd (if limits verified) -> clamscan -> builtin-only."""
    if requested == "builtin":
        return "builtin", None
    if requested in ("auto", "clamd"):
        clamd_cand: Optional[tuple[str, str]] = None
        ux = _detect_clamd_socket(explicit_socket=clamd_socket)
        if ux and _clamd_ping(unix_socket=ux, timeout=3.0):
            clamd_cand = ("clamd_unix", ux)
        elif not clamd_socket and _clamd_ping(tcp_host=clamd_host, tcp_port=clamd_port, timeout=2.0):
            clamd_cand = ("clamd_tcp", f"{clamd_host}:{clamd_port}")

        if clamd_cand is not None:
            ok_lim, _why = check_clamd_limits(window_bytes)
            if ok_lim or requested == "clamd":
                return clamd_cand
            # In auto mode, prefer clamscan (explicit --max-filesize/--max-scansize) over under-configured clamd
            cs = shutil.which("clamscan")
            if cs:
                return "clamscan", cs
            return clamd_cand
        if requested == "clamd":
            if clamd_socket:
                raise RuntimeError(f"clamd backend requested but socket {clamd_socket!r} did not answer zPING")
            raise RuntimeError("clamd backend requested but neither Unix socket nor TCP clamd answered")

    if requested in ("auto", "clamscan"):
        cs = shutil.which("clamscan")
        if cs:
            return "clamscan", cs
        if requested == "clamscan":
            raise RuntimeError("clamscan backend requested but clamscan binary not found in PATH")

    return "builtin", None


def scan_bytes_backend(
    data: bytes,
    resolved_kind: str,
    resolved_target: Optional[str],
    allow_builtin_pass: bool = False,
    custom_scanner: Optional[Callable[[bytes], tuple[str, str]]] = None,
) -> tuple[str, str]:
    """Scan a single in-memory byte buffer using an already-resolved ClamAV/custom backend."""
    if custom_scanner is not None:
        res = custom_scanner(data)
        if not isinstance(res, tuple) or len(res) != 2:
            return "ERROR", f"invalid custom_scanner return: {type(res).__name__}"
        return str(res[0]), str(res[1])
    if resolved_kind == "clamd_unix":
        return _clamd_instream_scan(data, unix_socket=resolved_target)
    if resolved_kind == "clamd_tcp":
        if not resolved_target or ":" not in resolved_target:
            return "ERROR", f"malformed clamd target: {resolved_target!r}"
        host, port = resolved_target.rsplit(":", 1)
        return _clamd_instream_scan(data, tcp_host=host, tcp_port=int(port))
    if resolved_kind == "clamscan":
        return _clamscan_shm_scan(data, resolved_target or "clamscan")
    if resolved_kind == "builtin" and allow_builtin_pass:
        return "SKIPPED_BY_USER", "builtin-only (explicit --allow-builtin-pass)"
    return "NOT_RUN", "builtin-only (install clamd/clamscan for full AV signatures)"


def compute_file_sha256(path: str, chunk_size: int = 4 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def _read_exact_window(path: str, start: int, length: int) -> bytes:
    """Read exactly `length` bytes starting at `start`, looping over short reads."""
    if length == 0:
        return b""
    chunks = []
    remaining = length
    with open(path, "rb") as fh:
        fh.seek(start)
        while remaining > 0:
            part = fh.read(min(remaining, 8 * 1024 * 1024))
            if not part:
                break
            chunks.append(part)
            remaining -= len(part)
    return b"".join(chunks)


def crawl_file(
    path: str,
    window_bytes: int = DEFAULT_WINDOW_BYTES,
    overlap_bytes: int = DEFAULT_OVERLAP_BYTES,
    backend: str = "auto",
    workers: int = 2,
    checkpoint_jsonl: Optional[str] = None,
    custom_scanner: Optional[Callable[[bytes], tuple[str, str]]] = None,
    compute_whole_hash: bool = False,
    progress: bool = False,
    allow_builtin_pass: bool = False,
    clamd_socket: Optional[str] = None,
) -> dict:
    """Crawl an entire file 0 -> EOF with two staggered parallel scanners, tagging every window.

    Fail-closed guarantee:
      If neither clamd nor clamscan ran (resolved backend == 'builtin' with no custom_scanner),
      final_verdict is REVIEW_NEEDED (CLAMAV_NOT_RUN) unless allow_builtin_pass=True is set.
    """
    t0 = time.perf_counter()
    ap = os.path.abspath(path)
    if not os.path.isfile(ap):
        raise FileNotFoundError(f"Not a regular file: {ap}")

    try:
        workers_int = int(workers)
    except (TypeError, ValueError) as e:
        raise ValueError(f"workers must be an integer >= 1, got {workers!r}") from e
    if workers_int < 1:
        raise ValueError(f"workers must be >= 1, got {workers_int}")

    st = os.stat(ap)
    size = st.st_size
    mtime_ns = st.st_mtime_ns
    file_base = os.path.basename(ap)
    windows = make_windows(size, window_bytes=window_bytes, overlap_bytes=overlap_bytes)
    win_by_idx = {w["index"]: w for w in windows}
    resolved_kind, resolved_target = (
        ("custom", "callable")
        if custom_scanner
        else resolve_backend(backend, window_bytes=window_bytes, clamd_socket=clamd_socket)
    )

    backend_reviews: list[dict] = []
    if custom_scanner is None and resolved_kind in ("clamd_unix", "clamd_tcp"):
        ok_lim, lim_msg = check_clamd_limits(window_bytes)
        if not ok_lim:
            backend_reviews.append({
                "rule": "CLAMD_LIMITS_UNVERIFIED_OR_LOW",
                "detail": lim_msg,
            })
    elif custom_scanner is None and resolved_kind == "builtin" and not allow_builtin_pass:
        backend_reviews.append({
            "rule": "CLAMAV_NOT_RUN",
            "detail": (
                "ClamAV (clamd/clamscan) did not run; only built-in patterns were scanned. "
                "Install ClamAV or pass --allow-builtin-pass to acknowledge builtin-only mode."
            ),
        })

    # Pre-create checkpoint directory once before worker threads start
    if checkpoint_jsonl:
        ck_dir = os.path.dirname(os.path.abspath(checkpoint_jsonl))
        if ck_dir:
            os.makedirs(ck_dir, exist_ok=True)

    # Load resumable checkpoint bound to file identity + exact window geometry + backend
    done_by_idx: dict[int, dict] = {}
    if checkpoint_jsonl and os.path.isfile(checkpoint_jsonl):
        with open(checkpoint_jsonl, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not line.endswith("\n"):
                    continue  # Ignore trailing truncated line from prior crash
                try:
                    rec = json.loads(line)
                    idx_r = int(rec["index"])
                    exp_w = win_by_idx.get(idx_r)
                    if (
                        exp_w is not None
                        and rec.get("verdict") in _VALID_VERDICTS
                        and rec.get("file_size") == size
                        and rec.get("window_bytes") == window_bytes
                        and rec.get("overlap_bytes") == overlap_bytes
                        and rec.get("start") == exp_w["start"]
                        and rec.get("end") == exp_w["end"]
                        and (rec.get("file_name") in (None, file_base))
                        and (rec.get("file_mtime_ns") in (None, mtime_ns))
                    ):
                        done_by_idx[idx_r] = rec
                except Exception:
                    pass

    io_lock = threading.Lock()
    done_counter = [0]
    total_w = len(windows)
    max_w = max(1, min(workers_int, total_w))
    if progress:
        sys.stderr.write(
            f"[clamcrawl] starting {file_base} ({size / (1024**2):.1f} MiB) · "
            f"{total_w} windows ({window_bytes // (1024**2)} MiB, {overlap_bytes // (1024**2)} MiB overlap) · "
            f"lanes={max_w} · backend={resolved_kind}\n"
        )
        sys.stderr.flush()

    def scan_one_window(win: dict) -> dict:
        idx = win["index"]
        with io_lock:
            cached = dict(done_by_idx[idx]) if idx in done_by_idx else None
        if cached is not None:
            with io_lock:
                done_counter[0] += 1
                if progress:
                    sys.stderr.write(
                        f"  [W{idx:04d}/{total_w:04d} lane={win['lane']}] CACHED ({cached.get('verdict', 'UNKNOWN')})\n"
                    )
                    sys.stderr.flush()
            return cached

        wt0 = time.perf_counter()
        fails: list[dict] = []
        reviews: list[dict] = []
        w_sha = ""
        clam_status = "SKIPPED_BY_USER" if (resolved_kind == "builtin" and allow_builtin_pass) else "NOT_RUN"
        clam_detail = "builtin-only (install clamd/clamscan for full AV signatures)"
        try:
            data = _read_exact_window(ap, win["start"], win["length"])
            if len(data) != win["length"]:
                reviews.append({
                    "rule": "WINDOW_SHORT_READ",
                    "offset": win["start"],
                    "expected_length": win["length"],
                    "actual_length": len(data),
                })
            w_sha = hashlib.sha256(data).hexdigest()
            f_b, r_b = _builtin_byte_scan(data, win["start"])
            fails.extend(f_b)
            reviews.extend(r_b)

            if custom_scanner is not None:
                res = custom_scanner(data)
                if not isinstance(res, tuple) or len(res) != 2:
                    clam_status, clam_detail = "ERROR", f"invalid custom_scanner return: {type(res).__name__}"
                else:
                    clam_status, clam_detail = str(res[0]), str(res[1])
            elif resolved_kind == "clamd_unix":
                clam_status, clam_detail = _clamd_instream_scan(data, unix_socket=resolved_target)
            elif resolved_kind == "clamd_tcp":
                if not resolved_target or ":" not in resolved_target:
                    clam_status, clam_detail = "ERROR", f"malformed clamd target: {resolved_target!r}"
                else:
                    host, port = resolved_target.rsplit(":", 1)
                    clam_status, clam_detail = _clamd_instream_scan(data, tcp_host=host, tcp_port=int(port))
            elif resolved_kind == "clamscan":
                clam_status, clam_detail = _clamscan_shm_scan(data, resolved_target)
        except KeyboardInterrupt:
            raise
        except Exception as e:
            clam_status = "ERROR"
            clam_detail = f"{type(e).__name__}: {e}"[:200]

        if clam_status == "INFECTED":
            fails.append({
                "rule": "CLAMAV_SIGNATURE",
                "offset": win["start"],
                "length": win["length"],
                "excerpt": clam_detail,
            })
        elif clam_status == "ERROR":
            reviews.append({
                "rule": "CLAMAV_SCAN_ERROR",
                "offset": win["start"],
                "length": 0,
                "excerpt": clam_detail,
            })

        if fails:
            verdict = "FAIL"
        elif reviews:
            verdict = "REVIEW_NEEDED"
        else:
            verdict = "PASS"

        row = {
            "index": idx,
            "lane": win["lane"],
            "start": win["start"],
            "end": win["end"],
            "length": win["length"],
            "file_name": file_base,
            "file_size": size,
            "file_mtime_ns": mtime_ns,
            "window_bytes": window_bytes,
            "overlap_bytes": overlap_bytes,
            "sha256": w_sha,
            "clam_status": clam_status,
            "clam_detail": clam_detail,
            "verdict": verdict,
            "fails": fails,
            "reviews": reviews,
            "elapsed_s": round(time.perf_counter() - wt0, 3),
        }
        if checkpoint_jsonl:
            with io_lock:
                with open(checkpoint_jsonl, "a", encoding="utf-8") as cf:
                    cf.write(json.dumps(row, ensure_ascii=False) + "\n")
                    cf.flush()
                    os.fsync(cf.fileno())
        with io_lock:
            done_counter[0] += 1
            if progress:
                s_mb = win["start"] / (1024 ** 2)
                e_mb = win["end"] / (1024 ** 2)
                rate = (win["length"] / (1024 ** 2)) / max(row["elapsed_s"], 1e-6)
                sys.stderr.write(
                    f"  [W{idx:04d}/{total_w:04d} lane={win['lane']} {s_mb:7.1f}..{e_mb:7.1f} MiB] "
                    f"{verdict:<13s} ({row['elapsed_s']:.2f}s · {rate:5.1f} MiB/s) "
                    f"[{done_counter[0]}/{total_w}]\n"
                )
                sys.stderr.flush()
        return row

    # Dual staggered scanners: Scanner A (even) & Scanner B (odd) run concurrently
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_w) as pool:
        for res in pool.map(scan_one_window, windows):
            results.append(res)
    results.sort(key=lambda r: r.get("index", 0))

    counts = {
        "PASS": sum(1 for r in results if r.get("verdict") == "PASS"),
        "REVIEW_NEEDED": sum(1 for r in results if r.get("verdict") == "REVIEW_NEEDED"),
        "FAIL": sum(1 for r in results if r.get("verdict") == "FAIL"),
    }
    if counts["FAIL"] > 0:
        final_verdict = "FAIL"
    elif counts["REVIEW_NEEDED"] > 0 or backend_reviews:
        final_verdict = "REVIEW_NEEDED"
    else:
        final_verdict = "PASS"

    whole_sha = compute_file_sha256(ap) if compute_whole_hash else None
    elapsed = round(time.perf_counter() - t0, 3)
    mb_per_s = round((size / (1024 * 1024)) / max(elapsed, 1e-6), 1)

    return {
        "file": ap,
        "size_bytes": size,
        "sha256": whole_sha,
        "backend": resolved_kind,
        "backend_target": resolved_target,
        "backend_reviews": backend_reviews,
        "window_bytes": window_bytes,
        "overlap_bytes": overlap_bytes,
        "workers": max_w,
        "window_count": len(results),
        "counts": counts,
        "final_verdict": final_verdict,
        "elapsed_s": elapsed,
        "throughput_mib_s": mb_per_s,
        "windows": results,
    }
