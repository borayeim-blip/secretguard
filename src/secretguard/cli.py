"""Explicit-file, offline secret-hygiene checks. Findings never include values."""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import stat
import sys

from . import __version__

MAX_FILE = 1024 * 1024
MAX_FILES = 50
MAX_FINDINGS = 1000

# Limited dotenv/YAML/JSON assignment syntax. Only the key is captured.
ASSIGNMENT = re.compile(
    r"""^\s*(?:(?:export)\s+)?(?:["']([A-Za-z_][A-Za-z0-9_.-]*)["']|([A-Za-z_][A-Za-z0-9_.-]*))\s*[:=]\s*""",
    re.ASCII,
)
KEY_SUFFIXES = {
    "PASSWORD": "password-assignment",
    "PASSWD": "password-assignment",
    "API_KEY": "api-key-assignment",
    "APIKEY": "api-key-assignment",
    "ACCESS_KEY": "access-key-assignment",
    "ACCESS_TOKEN": "token-assignment",
    "AUTH_TOKEN": "token-assignment",
    "TOKEN": "token-assignment",
    "SECRET": "secret-assignment",
    "SECRET_KEY": "secret-assignment",
    "CLIENT_SECRET": "secret-assignment",
    "PRIVATE_KEY": "private-key-assignment",
}
# Ignore blank values and obvious references/placeholders; no extraction.
PLACEHOLDER = re.compile(
    r"""(?ix)(?:\s*(?:\#.*)?$|["']\s*["']\s*[,}]?\s*(?:\#.*)?$|(?:null|none|true|false)\s*[,}]?\s*(?:\#.*)?$|\$[A-Za-z_][A-Za-z0-9_]*\s*[,}]?\s*(?:\#.*)?$|\{\{|<[^<>\r\n]+>|["']?\$\{[^}]+\}["']?\s*[,}]?\s*(?:\#.*)?$|["']?(?:changeme|replace_me|your_api_key|example|dummy|placeholder|redacted|not_set|todo)["']?\s*[,}]?\s*(?:\#.*)?$)"""
)
PEM_HEADER = re.compile(r"-----BEGIN (?:ENCRYPTED |RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")
PORTABLE_PART = re.compile(r"[A-Za-z0-9_. -]+")


class ScanError(ValueError):
    pass


@dataclass(frozen=True)
class Finding:
    input: int
    line: int
    kind: str


def is_link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    )


def checked_path(root: Path, name: str) -> Path:
    # Reject all absolute/traversing paths; require portable slash delimiters.
    if len(name) > 1024:
        raise ScanError("unsafe-path")
    parts = name.split("/")
    path = root
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1,10)), *(f"LPT{i}" for i in range(1,10))}
    for part in parts:
        if (not PORTABLE_PART.fullmatch(part) or part in {".", ".."}
                or part.startswith(" ") or part.endswith((".", " ")) or len(part) > 255
                or part.split(".")[0].rstrip(" ").upper() in reserved):
            raise ScanError("unsafe-path")
    for index, part in enumerate(parts):
        path = path / part
        try:
            info = path.lstat()
        except OSError as exc:
            raise ScanError("unreadable-input") from exc
        if is_link(info):
            raise ScanError("unsafe-path")
        expected = stat.S_ISREG if index == len(parts)-1 else stat.S_ISDIR
        if not expected(info.st_mode):
            raise ScanError("not-regular-file")
    return path


def read_file(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        before = path.lstat()
        if is_link(before) or not stat.S_ISREG(before.st_mode):
            raise ScanError("unsafe-path")
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            after = os.fstat(stream.fileno())
            if not stat.S_ISREG(after.st_mode) or not os.path.samestat(before, after):
                raise ScanError("unsafe-path")
            payload = stream.read(MAX_FILE + 1)
    except OSError as exc:
        raise ScanError("unreadable-input") from exc
    if len(payload) > MAX_FILE:
        raise ScanError("input-too-large")
    try:
        text = payload.decode("utf-8-sig", errors="strict")
    except UnicodeError as exc:
        raise ScanError("unsupported-encoding") from exc
    if "\x00" in text:
        raise ScanError("unsupported-encoding")
    return text


def classify_key(key: str) -> str | None:
    # Longest suffix first: API_ACCESS_TOKEN is more specific than TOKEN.
    key = key.upper().replace(".", "_").replace("-", "_")
    for suffix in sorted(KEY_SUFFIXES, key=len, reverse=True):
        if key == suffix or key.endswith("_" + suffix):
            return KEY_SUFFIXES[suffix]
    return None


def scan_text(text: str, index: int):
    for number, line in enumerate(text.splitlines(), 1):
        if PEM_HEADER.search(line):
            yield Finding(index, number, "private-key-marker")
        assignment = ASSIGNMENT.match(line)
        if not assignment:
            continue
        category = classify_key(assignment[1] or assignment[2])
        if category and not PLACEHOLDER.match(line, assignment.end()):
            yield Finding(index, number, category)


def scan(root: Path, names: list[str]) -> dict:
    findings: list[Finding] = []
    errors = []
    total = 0
    scanned = 0
    seen: set[str] = set()
    for index, name in enumerate(names, 1):
        try:
            path = checked_path(root, name)
            normalized = name.casefold()
            if normalized in seen:
                raise ScanError("duplicate-input")
            seen.add(normalized)
            text = read_file(path)
        except ScanError as exc:
            errors.append({"input": index, "kind": str(exc)})
            continue
        scanned += 1
        for finding in scan_text(text, index):
            total += 1
            if len(findings) < MAX_FINDINGS:
                findings.append(finding)
        del text  # Do not retain inspected file contents in the returned report.
    return {
        "scanned": scanned,
        "finding_count": total,
        "findings_truncated": total > len(findings),
        "findings": [asdict(f) for f in findings],
        "errors": errors,
    }


class SafeParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "SecretGuard: invalid arguments. See --help.\n")


def main(argv: list[str] | None = None) -> int:
    parser = SafeParser(prog="secretguard", description="Offline redacted credential-hygiene check")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("files", nargs="+", help="Explicit relative files in the current project")
    args = parser.parse_args(argv)
    if len(args.files) > MAX_FILES:
        print("SecretGuard: supply at most 50 explicit files.", file=sys.stderr)
        return 2
    root = Path.cwd().resolve()
    # Prevent accidental invocation from the filesystem root or user home.
    if root == Path(root.anchor) or root == Path.home().resolve():
        print("SecretGuard: run from a project directory, not the filesystem root or home.", file=sys.stderr)
        return 2
    report = scan(root, args.files)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for finding in report["findings"]:
            print(f"Input {finding['input']}, line {finding['line']}: {finding['kind']}")
        for error in report["errors"]:
            print(f"Input {error['input']}: {error['kind']}")
        print(f"{report['scanned']} scanned; {report['finding_count']} potential finding(s).")
        if report["findings_truncated"]:
            print("Additional findings omitted.")
    return 2 if report["errors"] else int(bool(report["finding_count"]))
