"""inspectors_toolchain.py — Deterministic compiler-toolchain & source-repo inspectors + parallel clamd streaming.

Implements opt-in `--profile toolchain` and `--profile source-repo` scanning with zero
third-party Python dependencies:
  - Hard-FAIL archive safety invariants: path traversal (`../` / absolute), symlink/hardlink
    escape outside archive root, member-count bomb, single-member size cap, compression-ratio bomb.
  - Binary header inspection (zero execution): ELF (`e_machine` arch check vs `--expected-arch`),
    Mach-O (64/32/fat), static archives (`!<arch>\\n` / `!<thin>\\n`), Lean compiled modules
    (`.olean` / `.olean.private` / `.olean.server` / `.ir` magic check).
  - Source/text inspection: strict UTF-8, NUL-byte polyglot block, CVE-2021-42574 Trojan Source
    bidirectional Unicode block, and shell/CI dropper detection (`curl|sh`, `wget|bash`,
    `base64 -d | sh`, reverse shells, PowerShell encoded commands, EICAR).
  - Native `.tar.zst` streaming (stdlib `compression.zstd` on Python 3.14+ or `zstd -dc` subprocess)
    plus parallel `clamd` `zINSTREAM` / `clamscan` scanning (`--procs N`) with automatic overlapping
    window splits for oversized members (e.g., 300+ MiB static libraries).
"""
from __future__ import annotations

import collections
import concurrent.futures
import hashlib
import os
import posixpath
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import threading
import time
import zipfile
from typing import Callable, Optional

from .model_inspect import (
    MAX_PICKLE_MEMBER_BYTES,
    _inspect_npy_bytes,
    _is_npy_member_name,
    _is_pickle_member_name,
    _scan_pickle_bytes,
)
from .profiles import ScanProfile, VALID_EXPECTED_ARCHES, get_profile
from .window_scan import (
    DANGEROUS_PAYLOAD_PATTERNS,
    DEFAULT_OVERLAP_BYTES,
    DEFAULT_WINDOW_BYTES,
    STOCK_CLAMD_SAFE_FLOOR,
    check_clamd_limits,
    resolve_backend,
    scan_bytes_backend,
)

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
SAFE_UNVERIFIED_CLAMD_CHUNK = 20 * 1024 * 1024  # 20 MiB (< stock 25 MiB clamd StreamMaxLength)
SAFE_UNVERIFIED_CLAMD_OVERLAP = 2 * 1024 * 1024  # 2 MiB overlap
RATIO_BOMB_MIN_BYTES = 1 * 1024 * 1024           # Only enforce ratio cap once > 1 MiB extracted
MAX_STORED_FINDINGS = 500
CLAMSCAN_ARCHIVE_MEMBER_GUARD = 50               # Guard against 50k x 4.5s per-file clamscan DB reloads


class ClamscanMultiMemberGuardError(ValueError):
    """Raised when one-shot clamscan would reload the AV database per member on a large archive."""
    pass

# CVE-2021-42574 Trojan Source bidirectional override/isolate Unicode codepoints
_TROJAN_SOURCE_BIDI_RX = re.compile(r"[\u202a-\u202e\u2066-\u2069]")

# Additional shell / CI workflow dropper signatures beyond window_scan.DANGEROUS_PAYLOAD_PATTERNS
EXTRA_DROPPER_PATTERNS = [
    ("BASE64_PIPE_SH_DROPPER", re.compile(rb"\bbase64\s+(?:-d|--decode)\b[^\n]{0,120}\|\s*(?:ba)?sh\b")),
    ("POWERSHELL_ENCODED_DROPPER", re.compile(rb"powershell(?:\.exe)?[^\n]{0,120}\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.IGNORECASE)),
]

ALL_DANGEROUS_BYTE_PATTERNS = list(DANGEROUS_PAYLOAD_PATTERNS) + list(EXTRA_DROPPER_PATTERNS)

_ELF_MACHINES = {
    3: "x86",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
}

_MACHO_CPUTYPES = {
    0x01000007: "x86_64",
    0x0100000C: "aarch64",
    0x00000007: "x86",
    0x0000000C: "arm",
}

_LEAN_COMPILED_SUFFIXES = (".olean", ".olean.private", ".olean.server", ".ir")

_BINARY_EXTS = frozenset((
    ".a", ".o", ".so", ".dylib", ".dll", ".exe", ".lld", ".bc",
))

_SO_VERSIONED_RX = re.compile(r"\.so(?:\.\d+)+$", re.IGNORECASE)

_SOURCE_TEXT_EXTS = frozenset((
    ".lean", ".ilean", ".md", ".markdown", ".txt", ".rst", ".adoc",
    ".toml", ".json", ".jsonl", ".yaml", ".yml", ".cff", ".xml", ".html", ".htm", ".css", ".svg",
    ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".inl", ".inc",
    ".rs", ".py", ".pyi", ".sh", ".bash", ".zsh", ".fish", ".bat", ".cmd", ".ps1",
    ".mk", ".mak", ".cmake", ".nix", ".bzl", ".bazel", ".gradle", ".sbt",
    ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx",
    ".go", ".java", ".kt", ".kts", ".scala", ".swift", ".m", ".mm", ".zig",
    ".hs", ".lhs", ".ml", ".mli", ".fs", ".fsi", ".el", ".lisp", ".scm", ".clj",
    ".f", ".f77", ".f90", ".f95", ".f03", ".for", ".sql", ".lua", ".rb", ".pl", ".pm", ".r", ".jl",
    ".tex", ".bib", ".cls", ".sty", ".csv", ".tsv", ".ini", ".cfg", ".conf", ".env",
    ".lock", ".in", ".ac", ".am", ".m4", ".pc", ".def", ".map", ".lds",
    ".patch", ".diff", ".log", ".sha256", ".sha512", ".md5", ".sum", ".asc", ".pub", ".pem",
    ".gitignore", ".gitattributes", ".gitmodules", ".editorconfig", ".dockerignore", ".clang-format",
    ".1", ".2", ".3", ".4", ".5", ".6", ".7", ".8",
))

_KNOWN_TEXT_BASENAMES = frozenset((
    "license", "licenses", "copying", "notice", "authors", "contributors",
    "readme", "changelog", "changes", "history", "todo", "news", "install",
    "makefile", "gnumakefile", "cmakelists.txt", "dockerfile", "containerfile",
    "vagrantfile", "justfile", "rakefile", "gemfile", "procfile", "brewfile",
    "codeowners", "lean-toolchain", "lakefile", "manifest", "version",
    ".gitignore", ".gitattributes", ".gitmodules", ".editorconfig", ".dockerignore",
    ".clang-format", ".clang-tidy", ".flake8", ".pylintrc", ".prettierrc", ".eslintrc",
))

_LD_SCRIPT_RX = re.compile(rb"(?:/\*\s*GNU ld script|\bGROUP\s*\(|\bINPUT\s*\(|\bOUTPUT_FORMAT\s*\()")


def _is_lean_compiled_name(name: str) -> bool:
    low = name.lower()
    return any(low.endswith(sfx) for sfx in _LEAN_COMPILED_SUFFIXES)


def _is_binary_ext_name(name: str) -> bool:
    low = os.path.basename(name).lower()
    if _SO_VERSIONED_RX.search(low):
        return True
    _, ext = os.path.splitext(low)
    return ext in _BINARY_EXTS


def _is_source_text_name(name: str) -> bool:
    base = os.path.basename(name).lower()
    if base in _KNOWN_TEXT_BASENAMES:
        return True
    _, ext = os.path.splitext(base)
    return ext in _SOURCE_TEXT_EXTS


def check_archive_member_path(name: str) -> Optional[dict]:
    """Return a FAIL dict if an archive member path escapes root via traversal or absolute path."""
    if not name:
        return {"rule": "ARCHIVE_EMPTY_PATH", "member": name}
    norm_raw = name.replace("\\", "/")
    if norm_raw.startswith("/") or re.match(r"^[A-Za-z]:", norm_raw):
        return {"rule": "ARCHIVE_PATH_TRAVERSAL", "member": name, "detail": "absolute path in archive"}
    parts = [p for p in norm_raw.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        return {"rule": "ARCHIVE_PATH_TRAVERSAL", "member": name, "detail": "parent-directory traversal (..) in archive"}
    return None


def check_archive_link_escape(member_name: str, linkname: str, is_hardlink: bool = False) -> Optional[dict]:
    """Return a FAIL dict if a symlink or hardlink target escapes the archive root."""
    if not linkname:
        return None
    raw_link = linkname.replace("\\", "/")
    if raw_link.startswith("/") or re.match(r"^[A-Za-z]:", raw_link):
        return {
            "rule": "ARCHIVE_SYMLINK_ESCAPE",
            "member": member_name,
            "linkname": linkname,
            "detail": "absolute link target escapes archive root",
        }
    if is_hardlink:
        resolved = posixpath.normpath(raw_link)
    else:
        m_clean = member_name.replace("\\", "/").lstrip("./")
        parent = posixpath.dirname(m_clean)
        resolved = posixpath.normpath(posixpath.join(parent, raw_link)) if parent else posixpath.normpath(raw_link)
    if resolved == ".." or resolved.startswith("../") or resolved.startswith("/"):
        return {
            "rule": "ARCHIVE_SYMLINK_ESCAPE",
            "member": member_name,
            "linkname": linkname,
            "resolved": resolved,
            "detail": "relative link target escapes archive root",
        }
    return None


def inspect_elf_macho_ar(head: bytes, member_name: str, expected_arch: str = "any") -> Optional[dict]:
    """Inspect ELF, Mach-O, or static archive (.a) magic header (zero execution).

    Returns a dict with keys {kind, arch, fails, reviews}, or None if `head` does not carry
    binary executable/library magic.
    """
    if len(head) >= 4 and head[:4] == b"\x7fELF":
        fails: list[dict] = []
        reviews: list[dict] = []
        arch = "unknown"
        if len(head) < 20:
            fails.append({"rule": "TRUNCATED_ELF_HEADER", "member": member_name, "bytes": len(head)})
        else:
            ei_data = head[5]
            endian = "<" if ei_data == 1 else (">" if ei_data == 2 else None)
            if endian is None:
                fails.append({"rule": "MALFORMED_ELF_HEADER", "member": member_name, "ei_data": ei_data})
            else:
                e_machine = struct.unpack(endian + "H", head[18:20])[0]
                arch = _ELF_MACHINES.get(e_machine, f"elf_machine_{e_machine}")
                if expected_arch != "any" and arch != expected_arch:
                    fails.append({
                        "rule": "ARCH_MISMATCH_BINARY",
                        "member": member_name,
                        "expected_arch": expected_arch,
                        "actual_arch": arch,
                    })
        return {"kind": "elf", "arch": arch, "fails": fails, "reviews": reviews}

    if len(head) >= 8 and head[:8] in (b"!<arch>\n", b"!<thin>\n"):
        return {"kind": "static_archive", "arch": "archive", "fails": [], "reviews": []}

    if len(head) >= 8:
        magic_be = struct.unpack(">I", head[:4])[0]
        if magic_be in (0xFEEDFACE, 0xFEEDFACF, 0xCEFAEDFE, 0xCFFAEDFE):
            fails = []
            endian = ">" if magic_be in (0xFEEDFACE, 0xFEEDFACF) else "<"
            cputype = struct.unpack(endian + "I", head[4:8])[0]
            arch = _MACHO_CPUTYPES.get(cputype, f"macho_cpu_{hex(cputype)}")
            if expected_arch != "any" and arch != expected_arch:
                fails.append({
                    "rule": "ARCH_MISMATCH_BINARY",
                    "member": member_name,
                    "expected_arch": expected_arch,
                    "actual_arch": arch,
                })
            return {"kind": "macho", "arch": arch, "fails": fails, "reviews": []}
        if magic_be == 0xCAFEBABE:
            # Distinguish Mach-O universal fat binary (nfat_arch <= 32) from Java .class (version >= 45)
            nfat = struct.unpack(">I", head[4:8])[0]
            if 1 <= nfat <= 32:
                arches: list[str] = []
                for idx in range(nfat):
                    off = 8 + idx * 20
                    if off + 4 <= len(head):
                        ct = struct.unpack(">I", head[off : off + 4])[0]
                        arches.append(_MACHO_CPUTYPES.get(ct, f"macho_cpu_{hex(ct)}"))
                fails = []
                if expected_arch != "any" and arches and expected_arch not in arches:
                    fails.append({
                        "rule": "ARCH_MISMATCH_BINARY",
                        "member": member_name,
                        "expected_arch": expected_arch,
                        "actual_arch": ",".join(arches),
                    })
                return {"kind": "macho_fat", "arch": ",".join(arches) or "fat", "fails": fails, "reviews": []}

    return None


def inspect_olean_head(head: bytes, member_name: str) -> dict:
    """Validate Lean 4 compiled module header (.olean / .olean.private / .olean.server / .ir)."""
    if len(head) >= 8 and head[:5] == b"olean":
        return {"kind": "olean", "fails": [], "reviews": []}
    return {
        "kind": "olean",
        "fails": [{
            "rule": "OLEAN_MAGIC_MISMATCH",
            "member": member_name,
            "got_hex": head[:16].hex(),
            "detail": "File with Lean compiled-module extension does not begin with canonical 'olean' magic",
        }],
        "reviews": [],
    }


def scan_dangerous_bytes(data: bytes, member_name: str, base_offset: int = 0) -> list[dict]:
    """Deterministic byte-level check for EICAR, reverse shells, and shell/CI droppers."""
    fails: list[dict] = []
    for rule_name, rx in ALL_DANGEROUS_BYTE_PATTERNS:
        m = rx.search(data)
        if m:
            fails.append({
                "rule": rule_name,
                "member": member_name,
                "offset": base_offset + m.start(),
                "length": m.end() - m.start(),
                "excerpt": data[m.start() : min(len(data), m.start() + 100)].decode("utf-8", errors="replace"),
            })
    return fails


def inspect_source_text_bytes(data: bytes, member_name: str) -> tuple[list[dict], list[dict]]:
    """Inspect UTF-8 source/config/doc text for NUL polyglots, Trojan Source bidi, and droppers."""
    fails: list[dict] = []
    reviews: list[dict] = []

    if b"\x00" in data:
        fails.append({
            "rule": "TEXT_NUL_POLYGLOT",
            "member": member_name,
            "offset": data.index(b"\x00"),
            "detail": "NUL byte embedded in text/source file (possible binary polyglot)",
        })
        return fails, reviews

    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as e:
        reviews.append({
            "rule": "NON_UTF8_TEXT_FILE",
            "member": member_name,
            "detail": f"Invalid UTF-8 at byte {e.start}: {e.reason}",
        })
        return fails, reviews

    bidi_m = _TROJAN_SOURCE_BIDI_RX.search(text)
    if bidi_m:
        cp = ord(bidi_m.group(0))
        fails.append({
            "rule": "TROJAN_SOURCE_BIDI_UNICODE",
            "member": member_name,
            "codepoint": f"U+{cp:04X}",
            "char_offset": bidi_m.start(),
            "detail": "Bidirectional Unicode override/isolate control character (CVE-2021-42574)",
        })

    return fails, reviews


def inspect_member_structure(
    member_name: str,
    head: bytes,
    full_data: Optional[bytes],
    profile: ScanProfile,
    expected_arch: str = "any",
) -> tuple[str, Optional[str], list[dict], list[dict]]:
    """Classify and structurally inspect one file/archive member under `profile`.

    Returns `(format_kind, detected_arch, fails, reviews)`.
    """
    fails: list[dict] = []
    reviews: list[dict] = []

    # 1. Pickle / NumPy model artifacts remain audited even inside toolchains/repos
    if _is_pickle_member_name(member_name):
        if full_data is not None and len(full_data) <= MAX_PICKLE_MEMBER_BYTES:
            f2, r2 = _scan_pickle_bytes(full_data, member_name)
            fails.extend(f2)
            reviews.extend(r2)
        else:
            reviews.append({"rule": "OVERSIZED_PICKLE_MEMBER", "member": member_name})
        return "pickle", None, fails, reviews

    if _is_npy_member_name(member_name) or head[:6] == b"\x93NUMPY":
        if full_data is not None and len(full_data) <= MAX_PICKLE_MEMBER_BYTES:
            f2, r2 = _inspect_npy_bytes(full_data, member_name)
            fails.extend(f2)
            reviews.extend(r2)
        else:
            reviews.append({"rule": "OVERSIZED_NPY_MEMBER", "member": member_name})
        return "npy", None, fails, reviews

    # 2. Lean compiled modules (.olean, .olean.private, .olean.server, .ir)
    if _is_lean_compiled_name(member_name):
        ol = inspect_olean_head(head, member_name)
        fails.extend(ol["fails"])
        reviews.extend(ol["reviews"])
        if not profile.allow_compiled_modules:
            reviews.append({
                "rule": "UNEXPECTED_COMPILED_MODULE_IN_PROFILE",
                "member": member_name,
                "profile": profile.name,
            })
        return "olean", None, fails, reviews

    # 3. Binary executables / shared libraries / static archives (ELF, Mach-O, ar)
    bin_info = inspect_elf_macho_ar(head, member_name, expected_arch=expected_arch)
    if bin_info is not None:
        fails.extend(bin_info["fails"])
        reviews.extend(bin_info["reviews"])
        if not profile.allow_binary_executables:
            reviews.append({
                "rule": "UNEXPECTED_BINARY_IN_SOURCE_REPO",
                "member": member_name,
                "kind": bin_info["kind"],
                "arch": bin_info["arch"],
            })
        return bin_info["kind"], bin_info["arch"], fails, reviews

    # 4. Extension claims binary (.a, .so, .o, .dylib, .lld) but magic was NOT ELF/Mach-O/ar
    if _is_binary_ext_name(member_name):
        # Allow standard GNU ld text linker scripts (e.g. libc.so containing GROUP(...))
        if member_name.lower().endswith(".so") and _LD_SCRIPT_RX.search(head) and b"\x00" not in head:
            if full_data is not None:
                f_t, r_t = inspect_source_text_bytes(full_data, member_name)
                fails.extend(f_t)
                reviews.extend(r_t)
            return "ld_script", None, fails, reviews
        fails.append({
            "rule": "BINARY_MAGIC_MISMATCH",
            "member": member_name,
            "got_hex": head[:16].hex(),
            "detail": "File carries binary library/object extension without valid ELF, Mach-O, or ar magic",
        })
        return "binary_mismatch", None, fails, reviews

    # 5. Source, config, documentation, or shebang scripts under profiles permitting source text
    is_shebang = head.startswith(b"#!")
    if profile.allow_source_text and (_is_source_text_name(member_name) or is_shebang):
        check_bytes = full_data if full_data is not None else head
        f_t, r_t = inspect_source_text_bytes(check_bytes, member_name)
        fails.extend(f_t)
        reviews.extend(r_t)
        return ("script" if is_shebang else "source_text"), None, fails, reviews

    # 6. Empty 0-byte placeholder files (e.g. __init__.py, .gitkeep, stamp files)
    if full_data is not None and len(full_data) == 0:
        return "empty_file", None, fails, reviews

    # 7. Fail-closed on unrecognized binary formats
    reviews.append({
        "rule": "UNKNOWN_FORMAT_UNINSPECTED",
        "member": member_name,
        "detail": f"Unrecognized file format under profile '{profile.name}'",
    })
    return "unknown", None, fails, reviews


def _resolve_av_chunk_geometry(
    resolved_kind: str,
    window_bytes: int,
    overlap_bytes: int,
) -> tuple[int, int, list[dict]]:
    """Choose safe per-chunk streaming size for `clamd` so oversized members never hit StreamMaxLength."""
    backend_reviews: list[dict] = []
    if resolved_kind in ("clamd_unix", "clamd_tcp"):
        ok_lim, _msg = check_clamd_limits(window_bytes)
        if ok_lim:
            return window_bytes, overlap_bytes, backend_reviews
        # Fall back to safe <= 20 MiB overlapping zINSTREAM chunks (below stock 25 MiB clamd floor)
        chunk = min(window_bytes, SAFE_UNVERIFIED_CLAMD_CHUNK)
        ov = min(overlap_bytes, SAFE_UNVERIFIED_CLAMD_OVERLAP, chunk // 4)
        return chunk, ov, backend_reviews
    return window_bytes, overlap_bytes, backend_reviews


def _scan_member_bytes(
    member_name: str,
    data: bytes,
    profile: ScanProfile,
    expected_arch: str,
    resolved_kind: str,
    resolved_target: Optional[str],
    av_chunk_bytes: int,
    av_overlap_bytes: int,
    allow_builtin_pass: bool,
    custom_scanner: Optional[Callable[[bytes], tuple[str, str]]],
) -> dict:
    """Inspect a complete in-memory member (structural + dangerous bytes + AV backend)."""
    head = data[:512]
    fmt, arch, fails, reviews = inspect_member_structure(
        member_name=member_name,
        head=head,
        full_data=data,
        profile=profile,
        expected_arch=expected_arch,
    )
    fails.extend(scan_dangerous_bytes(data, member_name, base_offset=0))
    sha = hashlib.sha256(data).hexdigest()

    # Stream to AV backend (split into overlapping windows if member exceeds av_chunk_bytes)
    n = len(data)
    if n == 0:
        clam_status, clam_detail = ("CLEAN", "empty") if resolved_kind != "builtin" else (
            ("SKIPPED_BY_USER", "empty") if allow_builtin_pass else ("NOT_RUN", "builtin-only")
        )
    elif n <= av_chunk_bytes:
        try:
            clam_status, clam_detail = scan_bytes_backend(
                data,
                resolved_kind=resolved_kind,
                resolved_target=resolved_target,
                allow_builtin_pass=allow_builtin_pass,
                custom_scanner=custom_scanner,
            )
        except Exception as e:
            clam_status, clam_detail = "ERROR", f"{type(e).__name__}: {e}"[:180]
    else:
        step = max(1, av_chunk_bytes - av_overlap_bytes)
        clam_status, clam_detail = "CLEAN", "OK"
        off = 0
        while off < n:
            end = min(n, off + av_chunk_bytes)
            try:
                st, det = scan_bytes_backend(
                    data[off:end],
                    resolved_kind=resolved_kind,
                    resolved_target=resolved_target,
                    allow_builtin_pass=allow_builtin_pass,
                    custom_scanner=custom_scanner,
                )
            except Exception as e:
                st, det = "ERROR", f"{type(e).__name__}: {e}"[:180]
            if st == "INFECTED":
                clam_status, clam_detail = st, f"{det} (offset={off})"
                break
            if st == "ERROR" and clam_status != "INFECTED":
                clam_status, clam_detail = st, f"{det} (offset={off})"
            elif st in ("NOT_RUN", "SKIPPED_BY_USER") and clam_status == "CLEAN":
                clam_status, clam_detail = st, det
            if end >= n:
                break
            off += step

    if clam_status == "INFECTED":
        fails.append({
            "rule": "CLAMAV_SIGNATURE",
            "member": member_name,
            "excerpt": clam_detail,
        })
    elif clam_status == "ERROR":
        reviews.append({
            "rule": "CLAMAV_SCAN_ERROR",
            "member": member_name,
            "excerpt": clam_detail,
        })

    verdict = "FAIL" if fails else ("REVIEW_NEEDED" if reviews else "PASS")
    return {
        "member": member_name,
        "bytes": n,
        "sha256": sha,
        "format": fmt,
        "arch": arch,
        "clam_status": clam_status,
        "verdict": verdict,
        "fails": fails,
        "reviews": reviews,
    }


def _scan_large_stream_member(
    member_name: str,
    stream_obj,
    profile: ScanProfile,
    expected_arch: str,
    resolved_kind: str,
    resolved_target: Optional[str],
    av_chunk_bytes: int,
    av_overlap_bytes: int,
    allow_builtin_pass: bool,
    custom_scanner: Optional[Callable[[bytes], tuple[str, str]]],
) -> tuple[dict, int]:
    """Stream an oversized member (> av_chunk_bytes) in overlapping windows without holding the whole file in RAM."""
    hasher = hashlib.sha256()
    fails: list[dict] = []
    reviews: list[dict] = []
    total_read = 0
    head = b""
    tail_carry = b""
    step_read = max(1, av_chunk_bytes - av_overlap_bytes)
    clam_status, clam_detail = "CLEAN", "OK"
    oversized = False
    chunk_idx = 0

    while True:
        piece = stream_obj.read(step_read if chunk_idx > 0 else av_chunk_bytes)
        if not piece:
            break
        if total_read == 0:
            head = piece[:512]
        hasher.update(piece)
        chunk_start = max(0, total_read - len(tail_carry))
        total_read += len(piece)
        if total_read > profile.max_single_member_bytes:
            oversized = True
            fails.append({
                "rule": "ARCHIVE_OVERSIZED_MEMBER",
                "member": member_name,
                "bytes_read": total_read,
                "limit_bytes": profile.max_single_member_bytes,
            })
            break

        window = tail_carry + piece if tail_carry else piece
        fails.extend(scan_dangerous_bytes(window, member_name, base_offset=chunk_start))
        try:
            st, det = scan_bytes_backend(
                window,
                resolved_kind=resolved_kind,
                resolved_target=resolved_target,
                allow_builtin_pass=allow_builtin_pass,
                custom_scanner=custom_scanner,
            )
        except Exception as e:
            st, det = "ERROR", f"{type(e).__name__}: {e}"[:180]
        if st == "INFECTED":
            clam_status, clam_detail = st, f"{det} (offset={chunk_start})"
        elif st == "ERROR" and clam_status != "INFECTED":
            clam_status, clam_detail = st, f"{det} (offset={chunk_start})"
        elif st in ("NOT_RUN", "SKIPPED_BY_USER") and clam_status == "CLEAN":
            clam_status, clam_detail = st, det

        tail_carry = window[-av_overlap_bytes:] if av_overlap_bytes > 0 and len(window) >= av_overlap_bytes else window
        chunk_idx += 1

    fmt, arch, f_s, r_s = inspect_member_structure(
        member_name=member_name,
        head=head,
        full_data=None,
        profile=profile,
        expected_arch=expected_arch,
    )
    fails = f_s + fails
    reviews = r_s + reviews

    if clam_status == "INFECTED":
        fails.append({"rule": "CLAMAV_SIGNATURE", "member": member_name, "excerpt": clam_detail})
    elif clam_status == "ERROR":
        reviews.append({"rule": "CLAMAV_SCAN_ERROR", "member": member_name, "excerpt": clam_detail})

    verdict = "FAIL" if fails else ("REVIEW_NEEDED" if reviews else "PASS")
    return (
        {
            "member": member_name,
            "bytes": total_read,
            "sha256": hasher.hexdigest() if not oversized else "",
            "format": fmt,
            "arch": arch,
            "clam_status": clam_status,
            "verdict": verdict,
            "fails": fails,
            "reviews": reviews,
        },
        total_read,
    )


def _is_archive_path(path: str) -> str | None:
    """Detect whether `path` is a zip, tar, or tar.zst archive (extension + magic)."""
    if not os.path.isfile(path):
        return None
    low = path.lower()
    try:
        with open(path, "rb") as fh:
            head = fh.read(8)
    except OSError:
        return None
    if head[:4] == ZSTD_MAGIC or low.endswith((".tar.zst", ".tzst")):
        return "tar_zst"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06") or low.endswith(".zip"):
        try:
            if zipfile.is_zipfile(path):
                return "zip"
        except OSError:
            pass
    if low.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")):
        return "tar"
    try:
        if tarfile.is_tarfile(path):
            return "tar"
    except OSError:
        pass
    return None


def _open_zst_stream(path: str):
    """Open a .zst file stream using stdlib compression.zstd (Python 3.14+) or `zstd -dc` subprocess."""
    try:
        from compression import zstd as std_zstd  # type: ignore[import-not-found]

        fh = std_zstd.open(path, "rb")
        return fh, None
    except ImportError:
        pass
    zstd_bin = shutil.which("zstd")
    if not zstd_bin:
        raise RuntimeError(
            "Cannot decompress .tar.zst archive: neither Python 3.14+ compression.zstd nor 'zstd' binary is available"
        )
    proc = subprocess.Popen(
        [zstd_bin, "-dc", "--", path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.stdout, proc


def _clamscan_batch_directory(dirpath: str, clamscan_bin: str, timeout: float = 3600.0) -> tuple[str, list[dict]]:
    """Run one single recursive `clamscan` over a directory (1 AV DB load instead of N loads)."""
    proc = subprocess.Popen(
        [
            clamscan_bin,
            "--no-summary",
            "--infected",
            "--recursive",
            "--max-filesize=400M",
            "--max-scansize=400M",
            dirpath,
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
    out = (stdout or "").strip()
    err = (stderr or "").strip()
    if proc.returncode == 0:
        return "CLEAN", []
    if proc.returncode == 1:
        hits: list[dict] = []
        for ln in out.splitlines():
            if "FOUND" in ln:
                member_p = ln.split(":", 1)[0].strip()
                try:
                    rel = os.path.relpath(member_p, dirpath).replace(os.sep, "/")
                except Exception:
                    rel = member_p
                hits.append({
                    "rule": "CLAMAV_SIGNATURE",
                    "member": rel,
                    "excerpt": ln.strip()[:240],
                })
        if not hits:
            hits.append({"rule": "CLAMAV_SIGNATURE", "member": os.path.basename(dirpath), "excerpt": out[:240]})
        return "INFECTED", hits
    return "ERROR", [{
        "rule": "CLAMAV_SCAN_ERROR",
        "member": os.path.basename(dirpath),
        "excerpt": f"clamscan batch rc={proc.returncode}: {(out + ' ' + err).strip()[:220]}",
    }]


def scan_path_profiled(
    path: str,
    profile_name: str = "toolchain",
    expected_arch: str = "any",
    backend: str = "auto",
    procs: int = 1,
    window_bytes: int = DEFAULT_WINDOW_BYTES,
    overlap_bytes: int = DEFAULT_OVERLAP_BYTES,
    allow_builtin_pass: bool = False,
    progress: bool = False,
    custom_scanner: Optional[Callable[[bytes], tuple[str, str]]] = None,
    clamd_socket: Optional[str] = None,
    allow_slow_clamscan: bool = False,
) -> dict:
    """Scan an archive (.tar/.tar.gz/.tar.xz/.tar.bz2/.tar.zst/.zip), directory, or single file under `profile_name`."""
    t0 = time.perf_counter()
    profile = get_profile(profile_name)
    if expected_arch not in VALID_EXPECTED_ARCHES:
        raise ValueError(f"Invalid expected_arch {expected_arch!r}; expected one of {VALID_EXPECTED_ARCHES}")
    procs_int = max(1, int(procs))

    ap = os.path.abspath(path)
    if not os.path.exists(ap):
        raise FileNotFoundError(f"Path does not exist: {ap}")
    if os.path.isdir(ap) and not profile.allow_directory_scan:
        raise FileNotFoundError(f"Not a regular file (directory scanning requires --profile toolchain or source-repo): {ap}")

    # Resolve AV backend once
    resolved_kind, resolved_target = (
        ("custom", "callable")
        if custom_scanner
        else resolve_backend(
            backend,
            window_bytes=min(window_bytes, STOCK_CLAMD_SAFE_FLOOR),
            clamd_socket=clamd_socket,
        )
    )
    av_chunk_bytes, av_overlap_bytes, backend_reviews = _resolve_av_chunk_geometry(
        resolved_kind, window_bytes=window_bytes, overlap_bytes=overlap_bytes
    )
    if custom_scanner is None and resolved_kind == "builtin" and not allow_builtin_pass:
        backend_reviews.append({
            "rule": "CLAMAV_NOT_RUN",
            "detail": (
                "ClamAV (clamd/clamscan) did not run; only built-in structural and byte patterns were scanned. "
                "Install ClamAV or pass --allow-builtin-pass to acknowledge builtin-only mode."
            ),
        })

    # Shared accumulators
    counts = {"PASS": 0, "REVIEW_NEEDED": 0, "FAIL": 0}
    fmt_hist: collections.Counter[str] = collections.Counter()
    arch_hist: collections.Counter[str] = collections.Counter()
    global_fails: list[dict] = []
    global_reviews: list[dict] = []
    member_fails: list[dict] = []
    member_reviews: list[dict] = []
    non_pass_members: list[dict] = []
    truncated_fails = 0
    truncated_reviews = 0
    total_members = 0
    total_uncompressed = 0
    symlink_count = 0
    compressed_bytes = os.path.getsize(ap) if os.path.isfile(ap) else 0
    scan_mode = "directory" if os.path.isdir(ap) else (_is_archive_path(ap) or "single_file")

    if progress:
        sys.stderr.write(
            f"[clamcrawl] profile={profile.name} mode={scan_mode} target={os.path.basename(ap)} · "
            f"expected_arch={expected_arch} · procs={procs_int} · backend={resolved_kind}\n"
        )
        sys.stderr.flush()

    def _record_result(res: dict) -> None:
        nonlocal truncated_fails, truncated_reviews
        v = res["verdict"]
        counts[v] = counts.get(v, 0) + 1
        fmt_hist[res.get("format") or "unknown"] += 1
        if res.get("arch"):
            arch_hist[res["arch"]] += 1
        for f in res.get("fails") or []:
            if len(member_fails) < MAX_STORED_FINDINGS:
                member_fails.append(f)
            else:
                truncated_fails += 1
        for r in res.get("reviews") or []:
            if len(member_reviews) < MAX_STORED_FINDINGS:
                member_reviews.append(r)
            else:
                truncated_reviews += 1
        if v != "PASS" and len(non_pass_members) < MAX_STORED_FINDINGS:
            non_pass_members.append({
                "member": res["member"],
                "verdict": v,
                "format": res.get("format"),
                "bytes": res.get("bytes", 0),
                "clam_status": res.get("clam_status"),
                "fails": len(res.get("fails") or []),
                "reviews": len(res.get("reviews") or []),
            })
        done_n = counts["PASS"] + counts["REVIEW_NEEDED"] + counts["FAIL"]
        if progress and (done_n % 1000 == 0 or v == "FAIL"):
            sys.stderr.write(
                f"  [profile={profile.name}] scanned={done_n} "
                f"(PASS={counts['PASS']} REVIEW={counts['REVIEW_NEEDED']} FAIL={counts['FAIL']}) "
                f"last={res['member'][:70]}:{v}\n"
            )
            sys.stderr.flush()

    def _check_ratio_bomb() -> bool:
        if compressed_bytes > 0 and total_uncompressed > RATIO_BOMB_MIN_BYTES:
            ratio = total_uncompressed / max(1, compressed_bytes)
            if ratio > profile.max_compression_ratio:
                global_fails.append({
                    "rule": "ARCHIVE_COMPRESSION_BOMB",
                    "uncompressed_bytes": total_uncompressed,
                    "compressed_bytes": compressed_bytes,
                    "ratio": round(ratio, 2),
                    "limit_ratio": profile.max_compression_ratio,
                })
                return True
        return False

    # Bounded concurrency helper for archive member batches
    in_flight_limit = max(4, procs_int * 4)
    small_member_cap = min(av_chunk_bytes, 16 * 1024 * 1024)

    def _drain_one(futures: list[concurrent.futures.Future]) -> None:
        done_set, _ = concurrent.futures.wait(futures, return_when=concurrent.futures.FIRST_COMPLETED)
        for fut in done_set:
            futures.remove(fut)
            _record_result(fut.result())

    if scan_mode == "directory":
        root_real = os.path.realpath(ap)
        file_queue: list[tuple[str, str]] = []
        for dirpath, dirnames, filenames in os.walk(ap, followlinks=False):
            dirnames.sort()
            filenames.sort()
            for dname in list(dirnames):
                full_d = os.path.join(dirpath, dname)
                if os.path.islink(full_d):
                    symlink_count += 1
                    rel_d = os.path.relpath(full_d, ap).replace(os.sep, "/")
                    target_real = os.path.realpath(full_d)
                    if not (target_real == root_real or target_real.startswith(root_real + os.sep)):
                        global_fails.append({
                            "rule": "SYMLINK_ESCAPE",
                            "member": rel_d,
                            "target": os.readlink(full_d),
                            "detail": "directory symlink resolves outside scan root",
                        })
                    dirnames.remove(dname)
            for fname in filenames:
                full_f = os.path.join(dirpath, fname)
                rel_f = os.path.relpath(full_f, ap).replace(os.sep, "/")
                if os.path.islink(full_f):
                    symlink_count += 1
                    target_real = os.path.realpath(full_f)
                    if not (target_real == root_real or target_real.startswith(root_real + os.sep)):
                        global_fails.append({
                            "rule": "SYMLINK_ESCAPE",
                            "member": rel_f,
                            "target": os.readlink(full_f),
                            "detail": "file symlink resolves outside scan root",
                        })
                    continue
                if not os.path.isfile(full_f):
                    continue
                total_members += 1
                if total_members > profile.max_members:
                    global_fails.append({
                        "rule": "DIRECTORY_MEMBER_CAP_EXCEEDED",
                        "members": total_members,
                        "members_cap": profile.max_members,
                    })
                    break
                file_queue.append((rel_f, full_f))
            if total_members > profile.max_members:
                break

        # When using one-shot clamscan on a multi-file directory, run ONE recursive clamscan pass
        # (single AV DB load) instead of spawning clamscan per file (~4.5s x N files).
        batch_clamscan_dir = (resolved_kind == "clamscan" and len(file_queue) > 1)
        member_av_kind = "builtin" if batch_clamscan_dir else resolved_kind
        member_av_target = None if batch_clamscan_dir else resolved_target
        member_allow_builtin = True if batch_clamscan_dir else allow_builtin_pass

        if batch_clamscan_dir:
            b_status, b_items = _clamscan_batch_directory(ap, resolved_target or "clamscan")
            if b_status == "INFECTED":
                global_fails.extend(b_items)
            elif b_status == "ERROR":
                global_reviews.extend(b_items)

        def _scan_disk_file(item: tuple[str, str]) -> tuple[dict, int]:
            rel_f, full_f = item
            try:
                sz = os.path.getsize(full_f)
            except OSError as e:
                return ({
                    "member": rel_f,
                    "bytes": 0,
                    "sha256": "",
                    "format": "error",
                    "arch": None,
                    "clam_status": "ERROR",
                    "verdict": "FAIL",
                    "fails": [{"rule": "FILE_ACCESS_ERROR", "member": rel_f, "detail": str(e)[:180]}],
                    "reviews": [],
                }, 0)
            if sz > profile.max_single_member_bytes:
                return ({
                    "member": rel_f,
                    "bytes": sz,
                    "sha256": "",
                    "format": "oversized",
                    "arch": None,
                    "clam_status": "SKIPPED",
                    "verdict": "FAIL",
                    "fails": [{
                        "rule": "OVERSIZED_MEMBER",
                        "member": rel_f,
                        "bytes": sz,
                        "limit_bytes": profile.max_single_member_bytes,
                    }],
                    "reviews": [],
                }, sz)
            try:
                with open(full_f, "rb") as fh:
                    if sz <= av_chunk_bytes:
                        data = fh.read()
                        return (
                            _scan_member_bytes(
                                rel_f,
                                data,
                                profile=profile,
                                expected_arch=expected_arch,
                                resolved_kind=member_av_kind,
                                resolved_target=member_av_target,
                                av_chunk_bytes=av_chunk_bytes,
                                av_overlap_bytes=av_overlap_bytes,
                                allow_builtin_pass=member_allow_builtin,
                                custom_scanner=custom_scanner,
                            ),
                            len(data),
                        )
                    return _scan_large_stream_member(
                        rel_f,
                        fh,
                        profile=profile,
                        expected_arch=expected_arch,
                        resolved_kind=member_av_kind,
                        resolved_target=member_av_target,
                        av_chunk_bytes=av_chunk_bytes,
                        av_overlap_bytes=av_overlap_bytes,
                        allow_builtin_pass=member_allow_builtin,
                        custom_scanner=custom_scanner,
                    )
            except OSError as e:
                return ({
                    "member": rel_f,
                    "bytes": sz,
                    "sha256": "",
                    "format": "error",
                    "arch": None,
                    "clam_status": "ERROR",
                    "verdict": "FAIL",
                    "fails": [{"rule": "FILE_ACCESS_ERROR", "member": rel_f, "detail": str(e)[:180]}],
                    "reviews": [],
                }, 0)

        with concurrent.futures.ThreadPoolExecutor(max_workers=procs_int) as pool:
            for res, nbytes in pool.map(_scan_disk_file, file_queue):
                total_uncompressed += nbytes
                _record_result(res)

    elif scan_mode == "single_file":
        total_members = 1
        sz = os.path.getsize(ap)
        if sz > profile.max_single_member_bytes:
            global_fails.append({
                "rule": "OVERSIZED_MEMBER",
                "member": os.path.basename(ap),
                "bytes": sz,
                "limit_bytes": profile.max_single_member_bytes,
            })
        else:
            with open(ap, "rb") as fh:
                if sz <= av_chunk_bytes:
                    data = fh.read()
                    res = _scan_member_bytes(
                        os.path.basename(ap),
                        data,
                        profile=profile,
                        expected_arch=expected_arch,
                        resolved_kind=resolved_kind,
                        resolved_target=resolved_target,
                        av_chunk_bytes=av_chunk_bytes,
                        av_overlap_bytes=av_overlap_bytes,
                        allow_builtin_pass=allow_builtin_pass,
                        custom_scanner=custom_scanner,
                    )
                    total_uncompressed = len(data)
                else:
                    res, total_uncompressed = _scan_large_stream_member(
                        os.path.basename(ap),
                        fh,
                        profile=profile,
                        expected_arch=expected_arch,
                        resolved_kind=resolved_kind,
                        resolved_target=resolved_target,
                        av_chunk_bytes=av_chunk_bytes,
                        av_overlap_bytes=av_overlap_bytes,
                        allow_builtin_pass=allow_builtin_pass,
                        custom_scanner=custom_scanner,
                    )
            _record_result(res)

    elif scan_mode == "zip":
        pending: list[concurrent.futures.Future] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=procs_int) as pool:
            try:
                with zipfile.ZipFile(ap, "r") as zf:
                    infos = zf.infolist()
                    if len(infos) > profile.max_members:
                        global_fails.append({
                            "rule": "ARCHIVE_MEMBER_BOMB",
                            "members": len(infos),
                            "members_cap": profile.max_members,
                        })
                    for info in infos[: profile.max_members]:
                        p_fail = check_archive_member_path(info.filename)
                        if p_fail:
                            global_fails.append(p_fail)
                            continue
                        # Detect POSIX symlink bit (0o120000) in ZipInfo.external_attr
                        mode_bits = (info.external_attr >> 16) & 0o170000
                        if mode_bits == 0o120000:
                            symlink_count += 1
                            try:
                                link_target = zf.read(info).decode("utf-8", errors="replace").strip()
                            except Exception:
                                link_target = ""
                            l_fail = check_archive_link_escape(info.filename, link_target, is_hardlink=False)
                            if l_fail:
                                global_fails.append(l_fail)
                            continue
                        if info.is_dir():
                            continue
                        total_members += 1
                        if resolved_kind == "clamscan" and not allow_slow_clamscan and total_members > CLAMSCAN_ARCHIVE_MEMBER_GUARD:
                            raise ClamscanMultiMemberGuardError(
                                f"Refusing per-member clamscan on archive with > {CLAMSCAN_ARCHIVE_MEMBER_GUARD} files "
                                "(one-shot clamscan reloads the AV database for every member and can take hours). "
                                "Start clamd and run with --backend clamd --procs 8, or pass --allow-slow-clamscan."
                            )
                        if info.file_size > profile.max_single_member_bytes:
                            global_fails.append({
                                "rule": "ARCHIVE_OVERSIZED_MEMBER",
                                "member": info.filename,
                                "bytes": info.file_size,
                                "limit_bytes": profile.max_single_member_bytes,
                            })
                            continue
                        with zf.open(info, "r") as zfh:
                            if info.file_size <= small_member_cap:
                                data = zfh.read(small_member_cap + 1)
                                if len(data) > small_member_cap:
                                    # Spoofed header size -> continue streaming with ratio/cap guards
                                    rest = zfh.read(profile.max_single_member_bytes - len(data) + 1)
                                    data += rest
                                total_uncompressed += len(data)
                                if len(data) > profile.max_single_member_bytes:
                                    global_fails.append({
                                        "rule": "ARCHIVE_OVERSIZED_MEMBER",
                                        "member": info.filename,
                                        "bytes_read": len(data),
                                        "limit_bytes": profile.max_single_member_bytes,
                                    })
                                    break
                                if _check_ratio_bomb():
                                    break
                                pending.append(
                                    pool.submit(
                                        _scan_member_bytes,
                                        info.filename,
                                        data,
                                        profile,
                                        expected_arch,
                                        resolved_kind,
                                        resolved_target,
                                        av_chunk_bytes,
                                        av_overlap_bytes,
                                        allow_builtin_pass,
                                        custom_scanner,
                                    )
                                )
                                if len(pending) >= in_flight_limit:
                                    _drain_one(pending)
                            else:
                                res, nbytes = _scan_large_stream_member(
                                    info.filename,
                                    zfh,
                                    profile=profile,
                                    expected_arch=expected_arch,
                                    resolved_kind=resolved_kind,
                                    resolved_target=resolved_target,
                                    av_chunk_bytes=av_chunk_bytes,
                                    av_overlap_bytes=av_overlap_bytes,
                                    allow_builtin_pass=allow_builtin_pass,
                                    custom_scanner=custom_scanner,
                                )
                                total_uncompressed += nbytes
                                _record_result(res)
                                if _check_ratio_bomb():
                                    break
            except (zipfile.BadZipFile, struct.error, OSError, EOFError, RuntimeError) as e:
                global_fails.append({"rule": "MALFORMED_ZIP_ARCHIVE", "detail": f"{type(e).__name__}: {e}"[:180]})
            while pending:
                _drain_one(pending)

    elif scan_mode in ("tar", "tar_zst"):
        zst_proc = None
        zst_fh = None
        pending = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=procs_int) as pool:
            try:
                if scan_mode == "tar_zst":
                    zst_fh, zst_proc = _open_zst_stream(ap)
                    tf_ctx = tarfile.open(fileobj=zst_fh, mode="r|*")
                else:
                    tf_ctx = tarfile.open(ap, "r:*")
                with tf_ctx as tf:
                    seen_entries = 0
                    for m in tf:
                        seen_entries += 1
                        if seen_entries > profile.max_members:
                            global_fails.append({
                                "rule": "ARCHIVE_MEMBER_BOMB",
                                "members_seen": seen_entries,
                                "members_cap": profile.max_members,
                            })
                            break
                        p_fail = check_archive_member_path(m.name)
                        if p_fail:
                            global_fails.append(p_fail)
                            continue
                        if m.issym() or m.islnk():
                            symlink_count += 1
                            l_fail = check_archive_link_escape(m.name, m.linkname, is_hardlink=m.islnk())
                            if l_fail:
                                global_fails.append(l_fail)
                            continue
                        if not m.isfile():
                            continue
                        total_members += 1
                        if resolved_kind == "clamscan" and not allow_slow_clamscan and total_members > CLAMSCAN_ARCHIVE_MEMBER_GUARD:
                            raise ClamscanMultiMemberGuardError(
                                f"Refusing per-member clamscan on archive with > {CLAMSCAN_ARCHIVE_MEMBER_GUARD} files "
                                "(one-shot clamscan reloads the AV database for every member and can take hours). "
                                "Start clamd and run with --backend clamd --procs 8, or pass --allow-slow-clamscan."
                            )
                        if m.size > profile.max_single_member_bytes:
                            global_fails.append({
                                "rule": "ARCHIVE_OVERSIZED_MEMBER",
                                "member": m.name,
                                "bytes": m.size,
                                "limit_bytes": profile.max_single_member_bytes,
                            })
                            continue
                        fobj = tf.extractfile(m)
                        if fobj is None:
                            continue
                        try:
                            if m.size <= small_member_cap:
                                data = fobj.read(small_member_cap + 1)
                                total_uncompressed += len(data)
                                if len(data) > profile.max_single_member_bytes:
                                    global_fails.append({
                                        "rule": "ARCHIVE_OVERSIZED_MEMBER",
                                        "member": m.name,
                                        "bytes_read": len(data),
                                        "limit_bytes": profile.max_single_member_bytes,
                                    })
                                    break
                                if _check_ratio_bomb():
                                    break
                                pending.append(
                                    pool.submit(
                                        _scan_member_bytes,
                                        m.name,
                                        data,
                                        profile,
                                        expected_arch,
                                        resolved_kind,
                                        resolved_target,
                                        av_chunk_bytes,
                                        av_overlap_bytes,
                                        allow_builtin_pass,
                                        custom_scanner,
                                    )
                                )
                                if len(pending) >= in_flight_limit:
                                    _drain_one(pending)
                            else:
                                res, nbytes = _scan_large_stream_member(
                                    m.name,
                                    fobj,
                                    profile=profile,
                                    expected_arch=expected_arch,
                                    resolved_kind=resolved_kind,
                                    resolved_target=resolved_target,
                                    av_chunk_bytes=av_chunk_bytes,
                                    av_overlap_bytes=av_overlap_bytes,
                                    allow_builtin_pass=allow_builtin_pass,
                                    custom_scanner=custom_scanner,
                                )
                                total_uncompressed += nbytes
                                _record_result(res)
                                if _check_ratio_bomb():
                                    break
                        finally:
                            fobj.close()
            except (tarfile.TarError, EOFError, OSError, RuntimeError) as e:
                global_fails.append({"rule": "MALFORMED_TAR_ARCHIVE", "detail": f"{type(e).__name__}: {e}"[:180]})
            finally:
                if zst_fh is not None:
                    try:
                        zst_fh.close()
                    except Exception:
                        pass
                if zst_proc is not None:
                    if zst_proc.stderr is not None:
                        try:
                            zst_proc.stderr.close()
                        except Exception:
                            pass
                    if zst_proc.poll() is None:
                        try:
                            zst_proc.terminate()
                        except Exception:
                            pass
                    try:
                        zst_proc.wait(timeout=5)
                    except Exception:
                        try:
                            zst_proc.kill()
                            zst_proc.wait(timeout=2)
                        except Exception:
                            pass
            while pending:
                _drain_one(pending)

    all_fails = global_fails + member_fails
    all_reviews = global_reviews + backend_reviews + member_reviews
    if all_fails or counts["FAIL"] > 0:
        final_verdict = "FAIL"
    elif all_reviews or counts["REVIEW_NEEDED"] > 0:
        final_verdict = "REVIEW_NEEDED"
    else:
        final_verdict = "PASS"

    elapsed = round(time.perf_counter() - t0, 3)
    ratio = round(total_uncompressed / max(1, compressed_bytes), 2) if compressed_bytes > 0 else 1.0
    mb_per_s = round((total_uncompressed / (1024 * 1024)) / max(elapsed, 1e-6), 1)

    return {
        "file": ap,
        "profile": profile.to_dict(),
        "expected_arch": expected_arch,
        "scan_mode": scan_mode,
        "procs": procs_int,
        "backend": resolved_kind,
        "backend_target": resolved_target,
        "backend_reviews": backend_reviews,
        "av_chunk_bytes": av_chunk_bytes,
        "av_overlap_bytes": av_overlap_bytes,
        "compressed_bytes": compressed_bytes,
        "total_uncompressed_bytes": total_uncompressed,
        "compression_ratio": ratio,
        "members_scanned": counts["PASS"] + counts["REVIEW_NEEDED"] + counts["FAIL"],
        "symlinks_checked": symlink_count,
        "counts": counts,
        "format_histogram": dict(fmt_hist),
        "arch_histogram": dict(arch_hist),
        "final_verdict": final_verdict,
        "fails": all_fails,
        "reviews": all_reviews,
        "truncated_fails": truncated_fails,
        "truncated_reviews": truncated_reviews,
        "non_pass_members": non_pass_members,
        "elapsed_s": elapsed,
        "throughput_mib_s": mb_per_s,
    }
