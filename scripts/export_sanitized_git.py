#!/usr/bin/env python3
"""Export validated regular Git blobs byte-for-byte for an antivirus scan."""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path, PurePosixPath


SCANNER_PATH = Path(__file__).with_name("scan_skill.py")
SPEC = importlib.util.spec_from_file_location("scan_skill", SCANNER_PATH)
if not SPEC or not SPEC.loader:
    raise RuntimeError("could not load scan_skill.py")
SCAN = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = SCAN
SPEC.loader.exec_module(SCAN)

def portable_path(path: str) -> bool:
    return SCAN.nonportable_path_reason(path) is None


def parse_tree(
    git_dir: Path,
    commit: str,
    max_files: int,
    max_total_bytes: int,
    timeout_seconds: int,
) -> list[tuple[str, str, int, str]]:
    raw_tree = SCAN.git_command(
        git_dir,
        "ls-tree", "-r", "-z", "--full-tree", "--long", commit,
        max_output_bytes=SCAN.MAX_GIT_TREE_BYTES,
        timeout_seconds=timeout_seconds,
    )
    entries: list[tuple[str, str, int, str]] = []
    folded_paths: set[str] = set()
    total_bytes = 0
    for raw_entry in raw_tree.split(b"\x00"):
        if not raw_entry:
            continue
        match = re.match(rb"^(\d+) (\w+) ([0-9a-f]+) +(\d+|-)\t(.*)$", raw_entry, re.DOTALL)
        if not match:
            raise RuntimeError("could not parse a Git tree entry")
        mode_b, kind_b, object_b, size_b, path_b = match.groups()
        mode = mode_b.decode("ascii")
        kind = kind_b.decode("ascii")
        object_id = object_b.decode("ascii")
        size = 0 if size_b == b"-" else int(size_b)
        path = path_b.decode("utf-8", errors="strict")
        if kind != "blob" or mode not in {"100644", "100755"}:
            raise RuntimeError(f"refusing entry {path!r}: type={kind} mode={mode}")
        if not portable_path(path):
            raise RuntimeError(f"refusing unsafe or non-portable path {path!r}")
        folded = path.casefold()
        if folded in folded_paths:
            raise RuntimeError(f"refusing case-colliding path {path!r}")
        folded_paths.add(folded)
        entries.append((path, object_id, size, mode))
        total_bytes += size
        if len(entries) > max_files:
            raise RuntimeError(f"refusing export above the file limit of {max_files}")
        if total_bytes > max_total_bytes:
            raise RuntimeError(f"refusing export above the total-byte limit of {max_total_bytes}")
    return entries


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"scan-skill-security exporter {SCAN.SCANNER_VERSION}")
    parser.add_argument("--git-dir", required=True, help="Bare or no-checkout Git directory")
    parser.add_argument("--ref", required=True, help="Full immutable commit hash to export")
    parser.add_argument("--output", required=True, help="New directory to create")
    parser.add_argument("--max-files", type=int, default=SCAN.DEFAULT_MAX_FILES)
    parser.add_argument("--max-total-bytes", type=int, default=SCAN.DEFAULT_MAX_TOTAL_BYTES)
    parser.add_argument("--git-timeout-seconds", type=int, default=SCAN.DEFAULT_GIT_TIMEOUT_SECONDS)
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9a-fA-F]{40,64}", args.ref):
        parser.error("--ref must be a full 40-64 character hexadecimal commit hash")
    for name in ("max_files", "max_total_bytes", "git_timeout_seconds"):
        if getattr(args, name) < 1:
            parser.error(f"--{name.replace('_', '-')} must be positive")
    return args


def main() -> int:
    args = parse_arguments()
    requested_git_dir = Path(args.git_dir)
    if SCAN.is_link_like(requested_git_dir):
        print("export refused: --git-dir must not be a symlink or junction", file=sys.stderr)
        return 2
    git_dir = requested_git_dir.resolve(strict=True)
    output = Path(args.output).resolve(strict=False)
    if os.path.lexists(output):
        print("export refused: output path already exists", file=sys.stderr)
        return 2
    if SCAN.path_is_within(output, git_dir):
        print("export refused: output must be outside the Git directory", file=sys.stderr)
        return 2
    staging: Path | None = None
    try:
        preflight = SCAN.Scanner()
        if not SCAN.git_preflight(preflight, git_dir):
            raise RuntimeError("Git preflight rejected linked or alternate object metadata")
        commit = SCAN.git_command(
            git_dir,
            "rev-parse", "--verify", "--end-of-options", f"{args.ref}^{{commit}}",
            max_output_bytes=256,
            timeout_seconds=args.git_timeout_seconds,
        ).decode("ascii", errors="strict").strip()
        if commit.casefold() != args.ref.casefold():
            raise RuntimeError("resolved commit differs from the requested immutable hash")
        entries = parse_tree(
            git_dir, commit, args.max_files, args.max_total_bytes, args.git_timeout_seconds,
        )
        output.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=f".{output.name}.partial-", dir=output.parent))
        total = 0
        for relative, object_id, expected_size, _mode in entries:
            destination = staging.joinpath(*PurePosixPath(relative).parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            SCAN.git_copy_blob(
                git_dir, object_id, expected_size, destination, args.git_timeout_seconds,
            )
            total += expected_size
        os.rename(staging, output)
        staging = None
    except (OSError, RuntimeError, UnicodeError) as error:
        if staging is not None and staging.exists():
            try:
                shutil.rmtree(staging)
            except OSError:
                pass
        print(f"export failed: {error}", file=sys.stderr)
        return 3
    print(f"commit={commit} files={len(entries)} bytes={total} target_executed=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
