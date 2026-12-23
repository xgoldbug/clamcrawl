"""model_inspect.py — Deterministic format-aware structural security hunter for AI models.

Inspects the real supply-chain attack surfaces in model weights & community/abliterated repacks
WITHOUT ever executing or unpickling untrusted data:
  1. GGUF (.gguf or GGUF magic):
       - Parses v2/v3 header, KV metadata, AND the full tensor-info table with EOF/alignment bounds.
       - Extracts tokenizer.chat_template and flags Jinja2 SSTI / code-execution gadgets (including
         hex/unicode/octal escapes and string concatenation obfuscations).
  2. Safetensors (.safetensors or JSON header magic):
       - Parses 8-byte header size + JSON tensor table with strict type & error bounds.
       - Verifies tensor offset bounds against EOF and flags hidden trailing polyglot bytes.
  3. Pickle / PyTorch / NumPy Archives (.pt, .pth, .bin, .ckpt, .pkl, .model, .zip, .tar, .npz, .npy
     or ZIP/TAR/pickle/NUMPY magic):
       - Loops pickletools.genops across ALL concatenated pickle streams until EOF (never executes).
       - Inspects .npy members (inside .npz or standalone) for object-dtype ('|O') pickle payloads.
       - Enforces stream-bounded member reads against spoofed ZIP-size / TOCTOU bombs.
  4. Unrecognized formats fail closed as REVIEW_NEEDED (never silent PASS).
"""
from __future__ import annotations

import io
import json
import os
import pickletools
import re
import struct
import tarfile
import zipfile

MAX_HEADER_BYTES = 100 * 1024 * 1024   # 100 MiB safety ceiling on JSON/metadata headers
MAX_ZIP_MEMBERS = 2000
MAX_PICKLE_MEMBER_BYTES = 64 * 1024 * 1024
MAX_GGUF_TENSORS = 10_000_000
MAX_GGUF_ARRAY_DEPTH = 8
MAX_GGUF_TOTAL_ARRAY_ELEMS = 5_000_000
MAX_GGUF_TENSOR_DIMS = 8

SAFE_PICKLE_GLOBALS = re.compile(
    r"^(torch\._utils\._rebuild_\w+|torch\.\w+Storage|torch\.storage\._load_from_bytes|"
    r"torch\._tensor\._rebuild_\w+|torch\.(?:float|half|bfloat16|int|long|bool|uint8|int8|int16|int32|int64|float16|float32|float64)|"
    r"torch\.Size|torch\.device|"
    r"torch\.nn\.(?:Parameter|parameter\.Parameter|modules\.(?:container\.(?:ModuleList|ModuleDict|Sequential)|linear\.Linear|normalization\.LayerNorm|activation\.\w+))|"
    r"collections\.OrderedDict|numpy\.core\.multiarray\._reconstruct|numpy\.dtype|numpy\.ndarray|"
    r"numpy\._core\.multiarray\._reconstruct|_codecs\.encode|"
    r"builtins\.(?:set|frozenset|slice|bytearray|complex|dict|list|tuple|str|int|float|bool))$",
)

DANGEROUS_PICKLE_MODULES = re.compile(
    r"^(?:os|posix|nt|subprocess|sys|shutil|socket|urllib|http|ftplib|ctypes|marshal|runpy|importlib|webbrowser|pty|commands)\b|"
    r"^(?:builtins|__builtin__)\.(?:eval|exec|__import__|open|compile|getattr)$|"
    r"^torch\.jit\.(?:script|trace|load)$",
)

JINJA_SSTI_FAIL = re.compile(
    r"(__subclasses__|__globals__|__builtins__|__import__|os\.system|subprocess\.|popen\s*\(|"
    r"cycler\.__init__|lipsum\.__globals__|joiner\.__init__|request\.application|"
    r"\{%\s*do\b)",
    re.IGNORECASE,
)

JINJA_REVIEW = re.compile(
    r"(__class__|__mro__|__base__|eval\s*\(|exec\s*\(|http://|https://|\bnamespace\b|\|attr\s*\(|\[['\"]__)",
    re.IGNORECASE,
)

_PICKLE_STRING_OPS = frozenset((
    "SHORT_BINUNICODE",
    "BINUNICODE",
    "BINUNICODE8",
    "UNICODE",
    "STRING",
    "BINSTRING",
    "SHORT_BINSTRING",
))

_NPY_OBJECT_DESCR_RX = re.compile(r"['\"][<>|=]?O['\"]")


def _normalize_jinja(text: str) -> str:
    """Decode hex/unicode/octal escapes, collapse string concatenations, and sanitize surrogates."""
    def _safe_chr(cp: int) -> str:
        if 0xD800 <= cp <= 0xDFFF or cp > 0x10FFFF:
            return "\uFFFD"
        return chr(cp)

    try:
        text = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: _safe_chr(int(m.group(1), 16)), text)
        text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: _safe_chr(int(m.group(1), 16)), text)
        text = re.sub(r"\\U([0-9a-fA-F]{8})", lambda m: _safe_chr(int(m.group(1), 16)), text)
        text = re.sub(r"\\([0-7]{1,3})", lambda m: _safe_chr(int(m.group(1), 8)), text)
        # Collapse adjacent string concatenations like '__cla' + 'ss__' or "__glo" ~ "bals__"
        for _ in range(6):
            new_t = re.sub(r"'([^'\\]{1,64})'\s*(?:\+|~|\s)?\s*'([^'\\]{1,64})'", r"'\1\2'", text)
            new_t = re.sub(r'"([^"\\]{1,64})"\s*(?:\+|~|\s)?\s*"([^"\\]{1,64})"', r'"\1\2"', new_t)
            if new_t == text:
                break
            text = new_t
    except Exception:
        pass
    return text


class OversizedGGUFHeaderError(ValueError):
    """Raised when GGUF metadata string, array, depth, tensor count, or seek violates safety ceilings."""
    pass


def _scan_pickle_bytes(data: bytes, source_label: str) -> tuple[list[dict], list[dict]]:
    """Opcode-only pickle inspection across ALL concatenated pickle streams until EOF (never executes)."""
    fails = []
    reviews = []
    if len(data) > MAX_PICKLE_MEMBER_BYTES:
        fails.append({
            "rule": "OVERSIZED_PICKLE_STREAM",
            "source": source_label,
            "bytes": len(data),
        })
        return fails, reviews
    if not data:
        return fails, reviews

    bio = io.BytesIO(data)
    total_len = len(data)
    stream_idx = 0

    while bio.tell() < total_len:
        stream_start = bio.tell()
        label = source_label if stream_idx == 0 else f"{source_label}#stream{stream_idx}"
        strs: list[str] = []
        memo: dict[int, str] = {}
        next_memo_idx = 0
        saw_stop = False
        try:
            for op, arg, pos in pickletools.genops(bio):
                name = op.name
                if name == "STOP":
                    saw_stop = True
                elif name in _PICKLE_STRING_OPS:
                    sval = arg.decode("latin-1") if isinstance(arg, (bytes, bytearray)) else str(arg)
                    strs.append(sval)
                    if len(strs) > 32:
                        strs.pop(0)
                elif name == "MEMOIZE":
                    if strs:
                        memo[next_memo_idx] = strs[-1]
                    next_memo_idx += 1
                elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                    if strs and isinstance(arg, int):
                        memo[arg] = strs[-1]
                elif name in ("GET", "BINGET", "LONG_BINGET"):
                    if isinstance(arg, int) and arg in memo:
                        strs.append(memo[arg])
                        if len(strs) > 32:
                            strs.pop(0)
                elif name in ("GLOBAL", "INST"):
                    target = str(arg).replace(" ", ".")
                    _classify_pickle_target(target, label, pos, fails, reviews)
                elif name == "STACK_GLOBAL":
                    if len(strs) >= 2:
                        target = f"{strs[-2]}.{strs[-1]}"
                        _classify_pickle_target(target, label, pos, fails, reviews)
                    else:
                        fails.append({
                            "rule": "STACK_GLOBAL_WITHOUT_STRINGS",
                            "source": label,
                            "offset": pos,
                        })
                elif name in ("EXT1", "EXT2", "EXT4"):
                    fails.append({
                        "rule": "DANGEROUS_PICKLE_EXTENSION_CODE",
                        "source": label,
                        "offset": pos,
                        "opcode": name,
                        "code": arg,
                    })
        except Exception as e:
            reviews.append({
                "rule": "PICKLE_PARSE_INCOMPLETE",
                "source": label,
                "offset": bio.tell(),
                "detail": f"{type(e).__name__}: {e}"[:180],
            })
            break

        if bio.tell() <= stream_start or not saw_stop:
            break
        stream_idx += 1
        if stream_idx > 256:
            reviews.append({
                "rule": "EXCESSIVE_CONCATENATED_PICKLE_STREAMS",
                "source": source_label,
                "streams_scanned": stream_idx,
            })
            break

    return fails, reviews


def _inspect_npy_bytes(data: bytes, source_label: str) -> tuple[list[dict], list[dict]]:
    """Inspect a NumPy .npy binary for object-dtype ('|O') arrays that invoke pickle on load."""
    fails: list[dict] = []
    reviews: list[dict] = []
    if len(data) < 10 or data[:6] != b"\x93NUMPY":
        reviews.append({"rule": "MALFORMED_NPY_HEADER", "source": source_label})
        return fails, reviews

    major, minor = data[6], data[7]
    if major == 1:
        hdr_len = struct.unpack("<H", data[8:10])[0]
        hdr_off = 10
    elif major in (2, 3):
        if len(data) < 12:
            reviews.append({"rule": "TRUNCATED_NPY_HEADER", "source": source_label})
            return fails, reviews
        hdr_len = struct.unpack("<I", data[8:12])[0]
        hdr_off = 12
    else:
        reviews.append({"rule": "UNSUPPORTED_NPY_VERSION", "source": source_label, "version": f"{major}.{minor}"})
        return fails, reviews

    if hdr_off + hdr_len > len(data):
        reviews.append({"rule": "TRUNCATED_NPY_HEADER", "source": source_label})
        return fails, reviews

    hdr_str = data[hdr_off : hdr_off + hdr_len].decode("latin-1", errors="replace")
    if _NPY_OBJECT_DESCR_RX.search(hdr_str):
        reviews.append({
            "rule": "NPY_OBJECT_ARRAY_PICKLE",
            "source": source_label,
            "detail": "NumPy object-dtype array uses pickle serialization (requires allow_pickle=True)",
        })
        payload = data[hdr_off + hdr_len :]
        f2, r2 = _scan_pickle_bytes(payload, f"{source_label}:npy_pickle")
        fails.extend(f2)
        reviews.extend(r2)
    return fails, reviews


def _classify_pickle_target(target: str, source_label: str, pos: int, fails: list, reviews: list) -> None:
    if DANGEROUS_PICKLE_MODULES.search(target):
        fails.append({
            "rule": "DANGEROUS_PICKLE_GLOBAL",
            "source": source_label,
            "offset": pos,
            "target": target,
        })
    elif not SAFE_PICKLE_GLOBALS.match(target):
        reviews.append({
            "rule": "UNLISTED_PICKLE_GLOBAL",
            "source": source_label,
            "offset": pos,
            "target": target,
        })


def inspect_npy_file(path: str) -> dict:
    fails, reviews = [], []
    try:
        with open(path, "rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            if size > MAX_PICKLE_MEMBER_BYTES:
                # Inspect header only to see if object-dtype is present
                head = fh.read(65_536)
                if len(head) >= 10 and head[:6] == b"\x93NUMPY":
                    major = head[6]
                    hdr_len = struct.unpack("<H", head[8:10])[0] if major == 1 else struct.unpack("<I", head[8:12])[0]
                    hdr_off = 10 if major == 1 else 12
                    hdr_str = head[hdr_off : hdr_off + hdr_len].decode("latin-1", errors="replace")
                    if _NPY_OBJECT_DESCR_RX.search(hdr_str):
                        reviews.append({"rule": "OVERSIZED_NPY_OBJECT_ARRAY", "bytes": size})
                else:
                    reviews.append({"rule": "MALFORMED_NPY_HEADER", "source": os.path.basename(path)})
            else:
                data = fh.read(MAX_PICKLE_MEMBER_BYTES + 1)
                f2, r2 = _inspect_npy_bytes(data, os.path.basename(path))
                fails.extend(f2)
                reviews.extend(r2)
    except OSError as e:
        fails.append({"rule": "FILE_ACCESS_ERROR", "detail": str(e)[:180]})

    verdict = "FAIL" if fails else ("REVIEW_NEEDED" if reviews else "PASS")
    return {
        "format": "npy",
        "verdict": verdict,
        "fails": fails,
        "reviews": reviews,
    }


def inspect_safetensors(path: str) -> dict:
    fails, reviews = [], []
    meta_summary = {}
    try:
        with open(path, "rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            raw_len = fh.read(8)
            if len(raw_len) < 8:
                return {"format": "safetensors", "verdict": "FAIL", "fails": [{"rule": "TRUNCATED_HEADER"}], "reviews": []}
            hdr_len = struct.unpack("<Q", raw_len)[0]
            if hdr_len == 0 or hdr_len > MAX_HEADER_BYTES or (8 + hdr_len) > size:
                return {
                    "format": "safetensors",
                    "verdict": "FAIL",
                    "fails": [{"rule": "INVALID_HEADER_LENGTH", "header_len": hdr_len, "file_size": size}],
                    "reviews": [],
                }
            raw_hdr = fh.read(hdr_len)
            if len(raw_hdr) < hdr_len:
                return {"format": "safetensors", "verdict": "FAIL", "fails": [{"rule": "TRUNCATED_HEADER"}], "reviews": []}
    except OSError as e:
        return {"format": "safetensors", "verdict": "FAIL", "fails": [{"rule": "FILE_ACCESS_ERROR", "detail": str(e)[:180]}], "reviews": []}

    try:
        hdr = json.loads(raw_hdr.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError, MemoryError, RecursionError) as e:
        return {
            "format": "safetensors",
            "verdict": "FAIL",
            "fails": [{"rule": "MALFORMED_SAFETENSORS_HEADER", "detail": f"{type(e).__name__}: {e}"[:180]}],
            "reviews": [],
        }

    if not isinstance(hdr, dict):
        return {
            "format": "safetensors",
            "verdict": "FAIL",
            "fails": [{"rule": "MALFORMED_SAFETENSORS_HEADER", "detail": "JSON header root is not an object"}],
            "reviews": [],
        }

    max_end = 0
    tensor_count = 0
    data_len = size - (8 + hdr_len)
    if data_len < 0:
        return {
            "format": "safetensors",
            "verdict": "FAIL",
            "fails": [{"rule": "INVALID_DATA_LENGTH", "data_len": data_len}],
            "reviews": [],
        }

    for k, v in hdr.items():
        if k == "__metadata__":
            if isinstance(v, dict):
                meta_summary = {str(mk): str(mv)[:160] for mk, mv in list(v.items())[:20]}
                blob = json.dumps(v)
                norm_blob = _normalize_jinja(blob)
                if JINJA_SSTI_FAIL.search(blob) or JINJA_SSTI_FAIL.search(norm_blob):
                    fails.append({"rule": "SAFETENSORS_META_SSTI", "excerpt": blob[:200]})
                elif JINJA_REVIEW.search(blob) or JINJA_REVIEW.search(norm_blob):
                    reviews.append({"rule": "SAFETENSORS_META_REVIEW", "excerpt": blob[:200]})
            continue
        if not isinstance(v, dict) or "data_offsets" not in v:
            fails.append({"rule": "MALFORMED_TENSOR_ENTRY", "tensor": str(k)[:120]})
            continue
        offsets = v["data_offsets"]
        if (
            not isinstance(offsets, (list, tuple))
            or len(offsets) != 2
            or not all(isinstance(x, int) and not isinstance(x, bool) for x in offsets)
        ):
            fails.append({"rule": "MALFORMED_TENSOR_OFFSETS", "tensor": str(k)[:120], "offsets": repr(offsets)[:120]})
            continue
        tensor_count += 1
        b0, b1 = offsets
        if b0 < 0 or b1 < b0 or b1 > data_len:
            fails.append({"rule": "TENSOR_OFFSET_OUT_OF_BOUNDS", "tensor": k, "offsets": [b0, b1], "data_len": data_len})
        if b1 > max_end:
            max_end = b1

    trailing_bytes = max(0, data_len - max_end)
    if trailing_bytes > 0:
        reviews.append({
            "rule": "SAFETENSORS_TRAILING_BYTES",
            "trailing_bytes": trailing_bytes,
            "offset": 8 + hdr_len + max_end,
            "detail": f"{trailing_bytes} unexpected bytes appended after last tensor (possible polyglot)",
        })

    verdict = "FAIL" if fails else ("REVIEW_NEEDED" if reviews else "PASS")
    return {
        "format": "safetensors",
        "header_bytes": hdr_len,
        "tensor_count": tensor_count,
        "trailing_bytes": trailing_bytes,
        "metadata": meta_summary,
        "verdict": verdict,
        "fails": fails,
        "reviews": reviews,
    }


def _read_gguf_string(fh, max_len: int = 2 * 1024 * 1024) -> str:
    raw = fh.read(8)
    if len(raw) < 8:
        raise EOFError("truncated GGUF string length")
    n = struct.unpack("<Q", raw)[0]
    if n > max_len:
        raise OversizedGGUFHeaderError(f"oversized GGUF string ({n} bytes)")
    buf = fh.read(n)
    if len(buf) < n:
        raise EOFError("truncated GGUF string body")
    return buf.decode("utf-8", errors="replace")


_GGUF_SCALAR_SIZES = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
_GGUF_INT_FMTS = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 10: "<Q", 11: "<q"}


def _read_gguf_value(fh, vtype: int, file_size: int, depth: int = 0, budget: list[int] | None = None, read_int: bool = False):
    if depth > MAX_GGUF_ARRAY_DEPTH:
        raise OversizedGGUFHeaderError(f"excessive GGUF nested array depth ({depth})")
    if vtype in _GGUF_SCALAR_SIZES:
        step = _GGUF_SCALAR_SIZES[vtype]
        if fh.tell() + step > file_size:
            raise EOFError("GGUF scalar value extends past EOF")
        if read_int and vtype in _GGUF_INT_FMTS:
            raw = fh.read(step)
            if len(raw) < step:
                raise EOFError("truncated GGUF scalar")
            return struct.unpack(_GGUF_INT_FMTS[vtype], raw)[0]
        fh.seek(step, os.SEEK_CUR)
        return None
    if vtype == 8:  # string
        return _read_gguf_string(fh)
    if vtype == 9:  # array
        hdr = fh.read(12)
        if len(hdr) < 12:
            raise EOFError("truncated GGUF array header")
        elem_type, count = struct.unpack("<IQ", hdr)
        if count > 2_000_000:
            raise OversizedGGUFHeaderError(f"excessive GGUF array count ({count})")
        if budget is not None:
            budget[0] -= count
            if budget[0] < 0:
                raise OversizedGGUFHeaderError("excessive cumulative GGUF array elements")
        if elem_type in _GGUF_SCALAR_SIZES:
            skip = _GGUF_SCALAR_SIZES[elem_type] * count
            if fh.tell() + skip > file_size:
                raise OversizedGGUFHeaderError(f"GGUF scalar array skip ({skip} B) extends past EOF")
            fh.seek(skip, os.SEEK_CUR)
        else:
            for _ in range(count):
                _read_gguf_value(fh, elem_type, file_size=file_size, depth=depth + 1, budget=budget)
        return f"<array type={elem_type} len={count}>"
    raise ValueError(f"unknown GGUF value type {vtype}")


def inspect_gguf(path: str) -> dict:
    fails, reviews = [], []
    chat_template = None
    kv_parsed = 0
    tensors_parsed = 0
    alignment = 32
    try:
        # Use a 4 MiB read buffer so 150k+ string tokenizer arrays over SMB/NFS parse in milliseconds
        with open(path, "rb", buffering=4 * 1024 * 1024) as fh:
            file_size = os.fstat(fh.fileno()).st_size
            magic = fh.read(4)
            if magic != b"GGUF":
                return {"format": "gguf", "verdict": "FAIL", "fails": [{"rule": "BAD_GGUF_MAGIC", "got": repr(magic)}], "reviews": []}
            hdr = fh.read(20)
            if len(hdr) < 20:
                return {"format": "gguf", "verdict": "FAIL", "fails": [{"rule": "TRUNCATED_GGUF_HEADER"}], "reviews": []}
            version, n_tensors, n_kv = struct.unpack("<IQQ", hdr)
            if version not in (2, 3):
                reviews.append({"rule": "UNUSUAL_GGUF_VERSION", "version": version})
            if n_tensors > MAX_GGUF_TENSORS:
                return {"format": "gguf", "verdict": "FAIL", "fails": [{"rule": "EXCESSIVE_GGUF_TENSOR_COUNT", "n_tensors": n_tensors}], "reviews": []}
            if n_kv > 50_000:
                return {"format": "gguf", "verdict": "FAIL", "fails": [{"rule": "EXCESSIVE_GGUF_KV_COUNT", "n_kv": n_kv}], "reviews": []}

            budget = [MAX_GGUF_TOTAL_ARRAY_ELEMS]
            kv_ok = True
            try:
                for _ in range(n_kv):
                    key = _read_gguf_string(fh)
                    raw_t = fh.read(4)
                    if len(raw_t) < 4:
                        raise EOFError("truncated KV type")
                    vtype = struct.unpack("<I", raw_t)[0]
                    want_int = key == "general.alignment"
                    val = _read_gguf_value(fh, vtype, file_size=file_size, depth=0, budget=budget, read_int=want_int)
                    kv_parsed += 1
                    if want_int and isinstance(val, int) and 1 <= val <= (1 << 20):
                        alignment = val
                    elif isinstance(val, str):
                        norm_val = _normalize_jinja(val)
                        if "chat_template" in key:
                            chat_template = val
                        if JINJA_SSTI_FAIL.search(val) or JINJA_SSTI_FAIL.search(norm_val):
                            fails.append({"rule": "GGUF_KV_SSTI_PAYLOAD", "key": key, "excerpt": val[:220]})
                        elif "chat_template" in key and (JINJA_REVIEW.search(val) or JINJA_REVIEW.search(norm_val)):
                            reviews.append({"rule": "GGUF_CHAT_TEMPLATE_REVIEW", "key": key, "excerpt": val[:260]})
            except OversizedGGUFHeaderError as e:
                kv_ok = False
                fails.append({"rule": "GGUF_OVERSIZED_STRING_HEADER", "detail": str(e)[:180]})
            except Exception as e:
                kv_ok = False
                reviews.append({"rule": "GGUF_KV_PARSE_STOPPED", "kv_parsed": kv_parsed, "detail": f"{type(e).__name__}: {e}"[:180]})

            # Inspect full tensor-info table and verify offsets against file_size
            if kv_ok and n_tensors > 0:
                tensor_entries: list[tuple[str, int, int]] = []
                try:
                    for t_idx in range(n_tensors):
                        t_name = _read_gguf_string(fh, max_len=65_536)
                        raw_nd = fh.read(4)
                        if len(raw_nd) < 4:
                            raise EOFError(f"truncated GGUF tensor n_dims at index {t_idx}")
                        n_dims = struct.unpack("<I", raw_nd)[0]
                        if n_dims > MAX_GGUF_TENSOR_DIMS:
                            raise OversizedGGUFHeaderError(f"excessive GGUF tensor n_dims ({n_dims}) at index {t_idx}")
                        dims_raw = fh.read(8 * n_dims)
                        if len(dims_raw) < 8 * n_dims:
                            raise EOFError(f"truncated GGUF tensor dims at index {t_idx}")
                        dims = struct.unpack(f"<{n_dims}Q", dims_raw) if n_dims else ()
                        tail_raw = fh.read(12)
                        if len(tail_raw) < 12:
                            raise EOFError(f"truncated GGUF tensor type/offset at index {t_idx}")
                        _ggml_type, t_off = struct.unpack("<IQ", tail_raw)
                        n_elems = 1
                        for d in dims:
                            n_elems *= d
                        tensor_entries.append((t_name, t_off, n_elems))
                        tensors_parsed += 1
                except OversizedGGUFHeaderError as e:
                    fails.append({"rule": "GGUF_MALFORMED_TENSOR_TABLE", "detail": str(e)[:180]})
                except EOFError as e:
                    fails.append({"rule": "TRUNCATED_GGUF_TENSOR_TABLE", "tensors_parsed": tensors_parsed, "detail": str(e)[:180]})
                else:
                    data_start = ((fh.tell() + alignment - 1) // alignment) * alignment
                    if data_start > file_size:
                        fails.append({
                            "rule": "TRUNCATED_GGUF_TENSOR_DATA",
                            "data_start": data_start,
                            "file_size": file_size,
                        })
                    else:
                        for t_name, t_off, n_elems in tensor_entries:
                            abs_off = data_start + t_off
                            if abs_off > file_size or (n_elems > 0 and abs_off >= file_size):
                                fails.append({
                                    "rule": "GGUF_TENSOR_OFFSET_OUT_OF_BOUNDS",
                                    "tensor": t_name[:120],
                                    "offset": abs_off,
                                    "file_size": file_size,
                                })
                                break
    except OSError as e:
        return {"format": "gguf", "verdict": "FAIL", "fails": [{"rule": "FILE_ACCESS_ERROR", "detail": str(e)[:180]}], "reviews": []}

    verdict = "FAIL" if fails else ("REVIEW_NEEDED" if reviews else "PASS")
    return {
        "format": "gguf",
        "gguf_version": version,
        "tensor_count": n_tensors,
        "tensors_parsed": tensors_parsed,
        "kv_count": n_kv,
        "kv_parsed": kv_parsed,
        "has_chat_template": chat_template is not None,
        "chat_template_chars": len(chat_template) if chat_template else 0,
        "verdict": verdict,
        "fails": fails,
        "reviews": reviews,
    }


def _is_pickle_member_name(name: str) -> bool:
    low = name.lower()
    return low.endswith((".pkl", ".pickle")) or os.path.basename(low) == "data.pkl"


def _is_npy_member_name(name: str) -> bool:
    return name.lower().endswith(".npy")


def _is_executable_member_name(name: str) -> bool:
    return name.lower().endswith((".py", ".sh", ".so", ".dll", ".exe"))


def inspect_pickle_or_archive(path: str) -> dict:
    fails, reviews = [], []
    scanned_streams = 0

    try:
        is_zip = zipfile.is_zipfile(path)
    except OSError as e:
        return {"format": "pickle_or_pytorch", "pickle_streams_scanned": 0, "verdict": "FAIL", "fails": [{"rule": "FILE_ACCESS_ERROR", "detail": str(e)[:180]}], "reviews": []}

    if is_zip:
        try:
            with zipfile.ZipFile(path, "r") as zf:
                infos = zf.infolist()
                if len(infos) > MAX_ZIP_MEMBERS:
                    fails.append({"rule": "ARCHIVE_MEMBER_BOMB", "members": len(infos)})
                for info in infos[:MAX_ZIP_MEMBERS]:
                    if _is_pickle_member_name(info.filename):
                        if info.file_size > MAX_PICKLE_MEMBER_BYTES:
                            reviews.append({"rule": "OVERSIZED_PICKLE_MEMBER", "member": info.filename, "bytes": info.file_size})
                            continue
                        try:
                            with zf.open(info, "r") as zfh:
                                data = zfh.read(MAX_PICKLE_MEMBER_BYTES + 1)
                        except (zipfile.BadZipFile, EOFError, OSError, RuntimeError, ValueError) as e:
                            fails.append({"rule": "CORRUPT_ZIP_MEMBER", "member": info.filename, "detail": f"{type(e).__name__}: {e}"[:180]})
                            continue
                        if len(data) > MAX_PICKLE_MEMBER_BYTES:
                            fails.append({"rule": "ZIP_DECOMPRESSED_BOMB", "member": info.filename, "limit_bytes": MAX_PICKLE_MEMBER_BYTES})
                            continue
                        f2, r2 = _scan_pickle_bytes(data, f"zip:{info.filename}")
                        fails.extend(f2)
                        reviews.extend(r2)
                        scanned_streams += 1
                    elif _is_npy_member_name(info.filename):
                        if info.file_size > MAX_PICKLE_MEMBER_BYTES:
                            try:
                                with zf.open(info, "r") as zfh:
                                    head = zfh.read(65_536)
                                if b"\x93NUMPY" in head[:8] and _NPY_OBJECT_DESCR_RX.search(head.decode("latin-1", errors="replace")):
                                    reviews.append({"rule": "OVERSIZED_NPY_OBJECT_ARRAY", "member": info.filename, "bytes": info.file_size})
                            except Exception:
                                reviews.append({"rule": "OVERSIZED_NPY_MEMBER", "member": info.filename, "bytes": info.file_size})
                            continue
                        try:
                            with zf.open(info, "r") as zfh:
                                data = zfh.read(MAX_PICKLE_MEMBER_BYTES + 1)
                        except (zipfile.BadZipFile, EOFError, OSError, RuntimeError, ValueError) as e:
                            fails.append({"rule": "CORRUPT_ZIP_MEMBER", "member": info.filename, "detail": f"{type(e).__name__}: {e}"[:180]})
                            continue
                        if len(data) > MAX_PICKLE_MEMBER_BYTES:
                            fails.append({"rule": "ZIP_DECOMPRESSED_BOMB", "member": info.filename, "limit_bytes": MAX_PICKLE_MEMBER_BYTES})
                            continue
                        f2, r2 = _inspect_npy_bytes(data, f"zip:{info.filename}")
                        fails.extend(f2)
                        reviews.extend(r2)
                        scanned_streams += 1
                    elif _is_executable_member_name(info.filename):
                        reviews.append({"rule": "EXECUTABLE_OR_CODE_IN_ARCHIVE", "member": info.filename})
        except (zipfile.BadZipFile, struct.error, OSError, EOFError, RuntimeError) as e:
            fails.append({"rule": "MALFORMED_ZIP_ARCHIVE", "detail": f"{type(e).__name__}: {e}"[:180]})
    else:
        try:
            is_tar = tarfile.is_tarfile(path)
        except OSError:
            is_tar = False
        if is_tar:
            try:
                with tarfile.open(path, "r:*") as tf:
                    for idx, m in enumerate(tf):
                        if idx >= MAX_ZIP_MEMBERS:
                            fails.append({"rule": "TAR_MEMBER_BOMB", "members_cap": MAX_ZIP_MEMBERS})
                            break
                        if m.isfile() and _is_pickle_member_name(m.name):
                            if m.size > MAX_PICKLE_MEMBER_BYTES:
                                reviews.append({"rule": "OVERSIZED_PICKLE_MEMBER", "member": m.name, "bytes": m.size})
                                continue
                            fobj = tf.extractfile(m)
                            if fobj:
                                try:
                                    data = fobj.read(MAX_PICKLE_MEMBER_BYTES + 1)
                                finally:
                                    fobj.close()
                                if len(data) > MAX_PICKLE_MEMBER_BYTES:
                                    fails.append({"rule": "TAR_DECOMPRESSED_BOMB", "member": m.name, "limit_bytes": MAX_PICKLE_MEMBER_BYTES})
                                    continue
                                f2, r2 = _scan_pickle_bytes(data, f"tar:{m.name}")
                                fails.extend(f2)
                                reviews.extend(r2)
                                scanned_streams += 1
                        elif m.isfile() and _is_npy_member_name(m.name):
                            if m.size > MAX_PICKLE_MEMBER_BYTES:
                                reviews.append({"rule": "OVERSIZED_NPY_MEMBER", "member": m.name, "bytes": m.size})
                                continue
                            fobj = tf.extractfile(m)
                            if fobj:
                                try:
                                    data = fobj.read(MAX_PICKLE_MEMBER_BYTES + 1)
                                finally:
                                    fobj.close()
                                if len(data) > MAX_PICKLE_MEMBER_BYTES:
                                    fails.append({"rule": "TAR_DECOMPRESSED_BOMB", "member": m.name, "limit_bytes": MAX_PICKLE_MEMBER_BYTES})
                                    continue
                                f2, r2 = _inspect_npy_bytes(data, f"tar:{m.name}")
                                fails.extend(f2)
                                reviews.extend(r2)
                                scanned_streams += 1
                        elif m.isfile() and _is_executable_member_name(m.name):
                            reviews.append({"rule": "EXECUTABLE_OR_CODE_IN_ARCHIVE", "member": m.name})
            except (tarfile.TarError, EOFError, OSError) as e:
                fails.append({"rule": "MALFORMED_TAR_ARCHIVE", "detail": f"{type(e).__name__}: {e}"[:180]})
        else:
            try:
                with open(path, "rb") as fh:
                    size = os.fstat(fh.fileno()).st_size
                    if size <= MAX_PICKLE_MEMBER_BYTES:
                        data = fh.read(MAX_PICKLE_MEMBER_BYTES + 1)
                        if len(data) > MAX_PICKLE_MEMBER_BYTES:
                            reviews.append({"rule": "RAW_PICKLE_EXCEEDS_INSPECT_LIMIT", "bytes": len(data)})
                        else:
                            f2, r2 = _scan_pickle_bytes(data, os.path.basename(path))
                            fails.extend(f2)
                            reviews.extend(r2)
                            scanned_streams += 1
                    else:
                        reviews.append({"rule": "RAW_PICKLE_EXCEEDS_INSPECT_LIMIT", "bytes": size})
            except OSError as e:
                fails.append({"rule": "FILE_ACCESS_ERROR", "detail": str(e)[:180]})

    verdict = "FAIL" if fails else ("REVIEW_NEEDED" if reviews else "PASS")
    return {
        "format": "pickle_or_pytorch",
        "pickle_streams_scanned": scanned_streams,
        "verdict": verdict,
        "fails": fails,
        "reviews": reviews,
    }


def _sniff_magic_format(path: str) -> str | None:
    """Detect disguised model containers via leading magic bytes / header structure regardless of extension."""
    try:
        with open(path, "rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            head = fh.read(16)
            if head[:4] == b"GGUF":
                return "gguf"
            if head[:6] == b"\x93NUMPY":
                return "npy"
            if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
                return "pickle_or_pytorch"
            if len(head) >= 2 and head[0] == 0x80 and head[1] in (2, 3, 4, 5):
                return "pickle_or_pytorch"
            # Safetensors structural sniff: 8-byte little-endian JSON header length followed by '{'
            if len(head) >= 9 and head[8:9] == b"{":
                hdr_len = struct.unpack("<Q", head[:8])[0]
                if 2 <= hdr_len <= min(MAX_HEADER_BYTES, size - 8):
                    fh.seek(8)
                    raw_hdr = fh.read(hdr_len)
                    try:
                        obj = json.loads(raw_hdr.decode("utf-8", errors="strict"))
                        if isinstance(obj, dict) and (
                            "__metadata__" in obj
                            or any(isinstance(v, dict) and "data_offsets" in v for v in obj.values())
                        ):
                            return "safetensors"
                    except Exception:
                        pass
    except OSError:
        return None
    try:
        if tarfile.is_tarfile(path):
            return "pickle_or_pytorch"
    except OSError:
        pass
    return None


def inspect_model_file(path: str) -> dict:
    """Auto-detect model container format (extension + magic bytes) and run deterministic checks."""
    low = path.lower()
    if low.endswith(".gguf"):
        return inspect_gguf(path)
    if low.endswith(".safetensors"):
        return inspect_safetensors(path)
    if low.endswith(".npy"):
        return inspect_npy_file(path)
    if low.endswith((".pt", ".pth", ".bin", ".ckpt", ".pkl", ".pickle", ".model", ".zip", ".tar", ".npz")):
        return inspect_pickle_or_archive(path)
    sniffed = _sniff_magic_format(path)
    if sniffed == "gguf":
        return inspect_gguf(path)
    if sniffed == "safetensors":
        return inspect_safetensors(path)
    if sniffed == "npy":
        return inspect_npy_file(path)
    if sniffed == "pickle_or_pytorch":
        return inspect_pickle_or_archive(path)
    return {
        "format": "generic_binary",
        "verdict": "REVIEW_NEEDED",
        "fails": [],
        "reviews": [{
            "rule": "UNKNOWN_FORMAT_UNINSPECTED",
            "detail": "Unrecognized file format; structural model inspection did not run",
        }],
    }
