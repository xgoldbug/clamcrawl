"""ClamCrawl — Dual-scanner overlapping sliding-window security scanner for large AI model files.

Defeats ClamAV's 400 MB filesize ceiling on multi-gigabyte GGUF, Safetensors, and PyTorch
checkpoints by crawling byte 0 -> EOF with two staggered parallel scanners (250 MiB windows,
4 MiB overlap on both edges) plus deterministic format-aware inspection.

Hard security invariant:
  Deterministic FAIL hits (ClamAV signatures, dangerous pickle opcodes, confirmed payloads)
  are NEVER downgradable by any optional AI triage helper.
"""
from .model_inspect import inspect_model_file
from .window_scan import crawl_file, make_windows

__version__ = "0.1.0"
__all__ = ["__version__", "crawl_file", "make_windows", "inspect_model_file"]
