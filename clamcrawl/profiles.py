"""profiles.py — Explicit opt-in scan profiles for ClamCrawl.

Hard security invariant:
  `checkpoint` is ALWAYS the default profile and preserves exact v0.1.0 behavior
  for AI model weights (.gguf, .safetensors, .pt, .bin, .npz). Higher member caps
  and compiler/source-repo inspectors are strictly opt-in via `--profile toolchain`
  or `--profile source-repo` and are recorded verbatim in every JSON report.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ScanProfile:
    name: str
    description: str
    max_members: int
    max_compression_ratio: float
    max_single_member_bytes: int
    allow_directory_scan: bool
    allow_binary_executables: bool
    allow_compiled_modules: bool
    allow_source_text: bool

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "max_members": self.max_members,
            "max_compression_ratio": self.max_compression_ratio,
            "max_single_member_bytes": self.max_single_member_bytes,
            "allow_directory_scan": self.allow_directory_scan,
            "allow_binary_executables": self.allow_binary_executables,
            "allow_compiled_modules": self.allow_compiled_modules,
            "allow_source_text": self.allow_source_text,
        }


PROFILES: dict[str, ScanProfile] = {
    "checkpoint": ScanProfile(
        name="checkpoint",
        description="Default strict AI model checkpoint profile (GGUF, Safetensors, PyTorch/Pickle, NumPy).",
        max_members=2_000,
        max_compression_ratio=50.0,
        max_single_member_bytes=50 * 1024 * 1024 * 1024,
        allow_directory_scan=False,
        allow_binary_executables=False,
        allow_compiled_modules=False,
        allow_source_text=False,
    ),
    "toolchain": ScanProfile(
        name="toolchain",
        description="Opt-in compiler/SDK archive & directory profile (ELF/Mach-O/ar, compiled modules, source/headers).",
        max_members=50_000,
        max_compression_ratio=100.0,
        max_single_member_bytes=2 * 1024 * 1024 * 1024,
        allow_directory_scan=True,
        allow_binary_executables=True,
        allow_compiled_modules=True,
        allow_source_text=True,
    ),
    "source-repo": ScanProfile(
        name="source-repo",
        description="Opt-in source repository archive & directory profile (strict UTF-8/Trojan-Source/CI dropper checks).",
        max_members=100_000,
        max_compression_ratio=100.0,
        max_single_member_bytes=256 * 1024 * 1024,
        allow_directory_scan=True,
        allow_binary_executables=False,
        allow_compiled_modules=False,
        allow_source_text=True,
    ),
}

DEFAULT_PROFILE_NAME = "checkpoint"
VALID_EXPECTED_ARCHES = ("any", "aarch64", "x86_64")


def get_profile(name: str = DEFAULT_PROFILE_NAME) -> ScanProfile:
    if name not in PROFILES:
        valid = ", ".join(sorted(PROFILES.keys()))
        raise ValueError(f"Unknown scan profile {name!r}; expected one of: {valid}")
    return PROFILES[name]
