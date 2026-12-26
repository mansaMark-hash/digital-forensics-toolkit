"""Offline, read-only educational file integrity inventory."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

SCHEMA = "forensic-toolkit/v1"
MAX_BYTES = 100 * 1024 * 1024
MAX_FILES = 100
MAX_REPORT_BYTES = 1024 * 1024
BUFFER_SIZE = 64 * 1024
WINDOWS = os.name == "nt"


class ToolkitError(ValueError):
    """Invalid input or evidence could not be read safely."""


def utc_timestamp(ns):
    seconds, fractional = divmod(ns, 1_000_000_000)
    stamp = datetime.fromtimestamp(seconds, timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%S") + f".{fractional:09d}Z"


def valid_relative_path(name):
    """Accept explicitly listed, portable relative paths only."""
    if not isinstance(name, str) or not name or len(name) > 512:
        raise ToolkitError("Evidence path must be a non-empty string (512 characters max).")
    if (
        "\\" in name
        or any(c in name for c in '<>:"|?*')
        or any(ord(c) < 32 or ord(c) == 127 for c in name)
        or any(part in ("", ".", "..") for part in name.split("/"))
        or PurePosixPath(name).is_absolute()
        or any(part.endswith((" ", ".")) for part in name.split("/"))
        or any(re.fullmatch(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])", part.split(".")[0], re.I) for part in name.split("/"))
    ):
        raise ToolkitError("Use plain relative paths inside the evidence directory.")
    return name


def evidence_root(value):
    try:
        root = Path(value).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise ToolkitError(f"Cannot resolve evidence directory: {exc}") from exc
    if not root.is_dir():
        raise ToolkitError("Evidence root must be a directory.")
    return root


def resolve_evidence(root, name):
    """Reject symlinks at each level beneath the explicitly selected root."""
    path = root
    for part in valid_relative_path(name).split("/"):
        path = path / part
        if path.is_symlink() or getattr(path, "is_junction", lambda: False)():
            raise ToolkitError(f"Symbolic links and junctions are not accepted: {name}")
    try:
        path.resolve(strict=True).relative_to(root)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ToolkitError(f"File is missing or outside the evidence directory: {name}") from exc
    return path


def signature(info):
    return (
        stat.S_IFMT(info.st_mode), info.st_dev, info.st_ino,
        info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def matches_path_snapshot(path_info, descriptor_info):
    """Compare pathname and handle metadata only where the fields agree."""
    if WINDOWS:
        # Windows path stat and descriptor fstat can expose differing file IDs
        # and timestamp precision. Compare each source against itself below.
        return (
            stat.S_ISREG(path_info.st_mode)
            and stat.S_ISREG(descriptor_info.st_mode)
            and path_info.st_size == descriptor_info.st_size
        )
    return signature(path_info) == signature(descriptor_info)


def inspect_file(root, name):
    """Hash bytes in bounded chunks; never write or collect file contents."""
    path = resolve_evidence(root, name)
    before = path.stat(follow_symlinks=False)
    if not stat.S_ISREG(before.st_mode):
        raise ToolkitError(f"Only regular files are accepted: {name}")
    if before.st_size > MAX_BYTES:
        raise ToolkitError(f"File exceeds the 100 MiB limit: {name}")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        start = os.fstat(stream.fileno())
        if not stat.S_ISREG(start.st_mode) or not matches_path_snapshot(before, start):
            raise ToolkitError(f"File changed before reading: {name}")
        digest = hashlib.sha256()
        total = 0
        while chunk := stream.read(BUFFER_SIZE):
            total += len(chunk)
            if total > MAX_BYTES:
                raise ToolkitError(f"File exceeded the 100 MiB read limit: {name}")
            digest.update(chunk)
        end = os.fstat(stream.fileno())
    current = path.stat(follow_symlinks=False)
    if (
        signature(start) != signature(end)
        or signature(before) != signature(current)
        or not matches_path_snapshot(current, end)
        or total != start.st_size
    ):
        raise ToolkitError(f"File changed while reading: {name}. Retry on a stable copy.")
    return {
        "path": name,
        "size_bytes": total,
        "sha256": digest.hexdigest(),
        "modified_utc": utc_timestamp(before.st_mtime_ns),
    }


def collect(root, names):
    root = evidence_root(root)
    if not 1 <= len(names) <= MAX_FILES:
        raise ToolkitError(f"Select between 1 and {MAX_FILES} evidence files.")
    names = [valid_relative_path(name) for name in names]
    if len(set(names)) != len(names):
        raise ToolkitError("Do not list the same evidence path twice.")
    return {
        "schema": SCHEMA,
        "algorithm": "SHA-256",
        "files": [inspect_file(root, name) for name in sorted(names)],
    }


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ToolkitError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def load_report(path):
    report_path = Path(path)
    if not report_path.is_file() or report_path.is_symlink():
        raise ToolkitError("Report must be a regular, non-symlink file.")
    with report_path.open("rb") as stream:
        raw = stream.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ToolkitError("Report exceeds the 1 MiB limit.")
    report = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    if (
        not isinstance(report, dict)
        or set(report) != {"schema", "algorithm", "files"}
        or report["schema"] != SCHEMA
        or report["algorithm"] != "SHA-256"
        or not isinstance(report["files"], list)
        or not 1 <= len(report["files"]) <= MAX_FILES
    ):
        raise ToolkitError("Unsupported or invalid report structure.")
    names = set()
    for record in report["files"]:
        if not isinstance(record, dict) or set(record) != {"path", "sha256", "size_bytes", "modified_utc"}:
            raise ToolkitError("Invalid file record in report.")
        name = valid_relative_path(record["path"])
        if name in names:
            raise ToolkitError("Duplicate evidence path in report.")
        names.add(name)
        if (
            type(record["size_bytes"]) is not int
            or not 0 <= record["size_bytes"] <= MAX_BYTES
            or not isinstance(record["sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", record["sha256"])
            or not isinstance(record["modified_utc"], str)
            or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{9}Z", record["modified_utc"])
        ):
            raise ToolkitError("Invalid hash, size, or timestamp in report.")
    return report


def verify(root, report):
    root = evidence_root(root)
    results = []
    for expected in report["files"]:
        name = expected["path"]
        try:
            observed = inspect_file(root, name)
            content_matches = (
                observed["sha256"] == expected["sha256"]
                and observed["size_bytes"] == expected["size_bytes"]
            )
            timestamp_matches = observed["modified_utc"] == expected["modified_utc"]
            status = "MATCH" if content_matches and timestamp_matches else (
                "METADATA_CHANGED" if content_matches else "CONTENT_CHANGED"
            )
            results.append({"path": name, "status": status})
        except (OSError, ToolkitError) as exc:
            results.append({"path": name, "status": "UNREADABLE", "error": str(exc)})
    all_match = all(item["status"] == "MATCH" for item in results)
    return {"all_match": all_match, "files": results}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    collect_parser = commands.add_parser("collect", help="Print an inventory JSON report")
    collect_parser.add_argument("--root", required=True, help="Authorized evidence directory")
    collect_parser.add_argument("files", nargs="+", help="Explicit relative file paths")
    verify_parser = commands.add_parser("verify", help="Compare files with a saved inventory")
    verify_parser.add_argument("--root", required=True, help="Authorized evidence directory")
    verify_parser.add_argument("--report", required=True, help="Path to saved JSON inventory")
    args = parser.parse_args(argv)
    try:
        if args.command == "collect":
            output = collect(args.root, args.files)
            status = 0
        else:
            output = verify(args.root, load_report(args.report))
            status = 0 if output["all_match"] else 1
        print(json.dumps(output, indent=2, ensure_ascii=True))
        return status
    except (ToolkitError, OSError, UnicodeError, OverflowError, RecursionError, json.JSONDecodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
