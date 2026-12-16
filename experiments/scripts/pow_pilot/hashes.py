"""Self-excluding artifact hasher and promotion tool (plan sections 13.8, 23.2).

``sha256sums.json`` lists every artifact of a run directory except itself as a
sorted, duplicate-free list of ``{"path", "sha256", "bytes"}`` with relative
POSIX paths. The hasher never opens or lists its own output; the caller records
that file's hash externally (run-level ``manifest.json`` or a gate report).

``promote`` copies selected artifacts to a committed location after redaction
and refuses on any remaining sensitive content (section 23.2, V-22).
"""

import argparse
import hashlib
import json
import os
import pathlib
import re
import socket
import sys

SUMS_NAME = "sha256sums.json"
SUMS_SCHEMA_FAMILY = "pow-sha256sums"
SUMS_SCHEMA_VERSION = 1

# verification rejection classes (section 13.8)
MISSING_FILE = "MISSING_FILE"
HASH_CHANGED = "HASH_CHANGED"
UNLISTED_ARTIFACT = "UNLISTED_ARTIFACT"
DUPLICATE_PATH = "DUPLICATE_PATH"
SELF_LISTED = "SELF_LISTED"
NOT_SORTED = "NOT_SORTED"
MALFORMED = "MALFORMED"

# JSON keys removed from promoted copies (process ids, key paths, raw commands)
REDACTED_KEYS = frozenset({
    "pid", "pids", "process_id", "worker_pids", "server_pid", "client_pid",
    "master_key_file", "master_key_path", "launched_commands", "argv",
})
_SECRET_PATTERNS = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("master_key", re.compile(r"master\.key")),
    ("credential_assignment",
     re.compile(r"(?i)\b(?:password|passwd|secret_access_key|api[_-]?key)\b\s*[=:]\s*\S")),
)
_IPV4_RE = re.compile(r"(?<![\d.\w-])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]|-\w)")  # not a version string
_ALLOWED_IPS = frozenset({"127.0.0.1", "0.0.0.0"})


class PromotionRefused(Exception):
    """A promotion was refused; ``hits`` lists ``(file, rule, excerpt)``."""

    def __init__(self, message, hits=()):
        super().__init__(message)
        self.hits = list(hits)


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _artifact_paths(directory: pathlib.Path):
    """Relative POSIX paths of every regular file except the hasher's own output."""
    found = []
    for root, dirs, files in os.walk(directory):
        dirs.sort()
        for name in files:
            full = pathlib.Path(root) / name
            rel = full.relative_to(directory).as_posix()
            if rel == SUMS_NAME:
                continue  # never opened, never listed
            if full.is_symlink() or not full.is_file():
                continue
            found.append(rel)
    return sorted(found)


def build_sums(directory) -> dict:
    directory = pathlib.Path(directory)
    entries = []
    for rel in _artifact_paths(directory):
        full = directory / rel
        entries.append({"path": rel, "sha256": sha256_file(full), "bytes": full.stat().st_size})
    return {"schema_family": SUMS_SCHEMA_FAMILY, "schema_version": SUMS_SCHEMA_VERSION,
            "files": entries}


def write_sums(directory) -> str:
    """Write ``sha256sums.json`` last and return ITS OWN SHA-256 for external recording."""
    directory = pathlib.Path(directory)
    if not directory.is_dir():
        raise NotADirectoryError(str(directory))
    out = directory / SUMS_NAME
    with open(out, "x", encoding="utf-8") as fh:
        json.dump(build_sums(directory), fh, indent=2, sort_keys=True, allow_nan=False)
        fh.write("\n")
    return sha256_file(out)


def verify_sums(directory, *, required=None) -> list:
    """Return ``[(code, path), ...]``; empty means the directory verifies.

    ``required`` optionally names artifacts (relative POSIX paths) that must be
    listed; every file present in the directory must be listed in any case.
    """
    directory = pathlib.Path(directory)
    try:
        with open(directory / SUMS_NAME, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        files = doc["files"]
        if (doc.get("schema_family") != SUMS_SCHEMA_FAMILY
                or doc.get("schema_version") != SUMS_SCHEMA_VERSION
                or not isinstance(files, list)):
            raise ValueError("unexpected schema")
        paths = [entry["path"] for entry in files]
        for entry in files:
            if not (isinstance(entry["path"], str) and isinstance(entry["sha256"], str)
                    and isinstance(entry["bytes"], int)):
                raise ValueError("malformed entry")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return [(MALFORMED, f"{SUMS_NAME}: {exc}")]

    problems = []
    seen = set()
    for path in paths:
        if path in seen:
            problems.append((DUPLICATE_PATH, path))
        seen.add(path)
    if SUMS_NAME in seen:
        problems.append((SELF_LISTED, SUMS_NAME))
    if paths != sorted(paths):
        problems.append((NOT_SORTED, SUMS_NAME))
    for entry in files:
        full = directory / entry["path"]
        if not full.is_file():
            problems.append((MISSING_FILE, entry["path"]))
        elif sha256_file(full) != entry["sha256"] or full.stat().st_size != entry["bytes"]:
            problems.append((HASH_CHANGED, entry["path"]))
    present = set(_artifact_paths(directory))
    for rel in sorted((present | set(required or ())) - seen):
        problems.append((UNLISTED_ARTIFACT, rel))
    return problems


# -- promotion (section 23.2) ---------------------------------------------------

def _redact_json(obj, removed):
    if isinstance(obj, dict):
        out = {}
        for key, value in obj.items():
            if key in REDACTED_KEYS:
                removed.add(key)
                continue
            out[key] = _redact_json(value, removed)
        return out
    if isinstance(obj, list):
        return [_redact_json(item, removed) for item in obj]
    return obj


def scan_text(text, *, hostname=None, home=None) -> list:
    """Return ``[(rule, excerpt), ...]`` for sensitive content left in ``text``."""
    hits = []
    for rule, pattern in _SECRET_PATTERNS:
        match = pattern.search(text)
        if match:
            hits.append((rule, match.group(0)[:40]))
    for match in _IPV4_RE.finditer(text):
        octets = match.group(0).split(".")
        if all(int(o) <= 255 for o in octets) and match.group(0) not in _ALLOWED_IPS:
            hits.append(("ip_address", match.group(0)))
            break
    host = socket.gethostname() if hostname is None else hostname
    if host and len(host) >= 3 and host in text:
        hits.append(("hostname", host))
    home = os.path.expanduser("~") if home is None else home
    if home and home != "/" and home in text:
        hits.append(("home_path", home))
    if re.search(r"(?<![\w<])/(?:home|Users|root)/[^\s\"']+", text):
        hits.append(("absolute_personal_path", "/home|/Users|/root"))
    return hits


def promote(source_dir, dest_dir, files, *, repo_root=None, hostname=None, home=None) -> dict:
    """Copy ``files`` from a run directory to a committed location after redaction.

    JSON artifacts lose the keys of ``REDACTED_KEYS``; the repository root is
    rewritten to a relative path and the home directory to ``<HOME>``; any
    remaining hit of ``scan_text`` refuses the whole promotion (nothing is
    written). Dry-run roots are never promoted (section 17.3).
    """
    source_dir = pathlib.Path(source_dir)
    dest_dir = pathlib.Path(dest_dir)
    here = pathlib.Path(__file__).resolve()
    root = next(c for c in here.parents if (c / "src").is_dir() and (c / ".git").exists())
    if str(root) not in sys.path:  # run as a file rather than as a package module
        sys.path.insert(0, str(root))
    from src.pow.backends import ArchiveWriteRefused, refuse_archive_write
    try:
        refuse_archive_write(dest_dir)
    except ArchiveWriteRefused as exc:
        raise PromotionRefused(str(exc)) from exc
    if any(part.startswith("dryrun-") for part in source_dir.resolve().parts):
        raise PromotionRefused("dry-run roots are never promoted")
    home = os.path.expanduser("~") if home is None else home
    staged, hits, index = {}, [], []
    for rel in files:
        src = source_dir / rel
        raw = src.read_bytes()
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise PromotionRefused(f"{rel} is not UTF-8 text; binary artifacts are not promoted")
        removed = set()
        if rel.endswith(".json"):
            doc = _redact_json(json.loads(text), removed)
            text = json.dumps(doc, indent=2, sort_keys=True, allow_nan=False) + "\n"
        if repo_root is not None:
            text = text.replace(str(pathlib.Path(repo_root).resolve()) + "/", "")
        if home and home != "/":
            text = text.replace(home, "<HOME>")
        for rule, excerpt in scan_text(text, hostname=hostname, home=home):
            hits.append((rel, rule, excerpt))
        staged[rel] = text
        index.append({"path": rel, "source_sha256": hashlib.sha256(raw).hexdigest(),
                      "promoted_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                      "redacted_keys": sorted(removed)})
    if hits:
        raise PromotionRefused(f"promotion refused: {len(hits)} sensitive hit(s)", hits)
    dest_dir.mkdir(parents=True, exist_ok=True)
    for rel, text in staged.items():
        target = dest_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "x", encoding="utf-8") as fh:
            fh.write(text)
    report = {"schema_family": "pow-promotion", "schema_version": 1,
              "files": sorted(index, key=lambda e: e["path"])}
    with open(dest_dir / "PROMOTION.json", "x", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return report


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Artifact hasher (self-excluding) and promoter.")
    sub = parser.add_subparsers(dest="command", required=True)
    p_write = sub.add_parser("write", help="write sha256sums.json (last artifact of a run)")
    p_write.add_argument("directory")
    p_verify = sub.add_parser("verify", help="verify sha256sums.json")
    p_verify.add_argument("directory")
    p_verify.add_argument("--required", action="append", default=[])
    p_promote = sub.add_parser("promote", help="redact and copy artifacts for committing")
    p_promote.add_argument("source_dir")
    p_promote.add_argument("dest_dir")
    p_promote.add_argument("--promote", dest="files", action="append", required=True,
                           metavar="RELATIVE_PATH")
    p_promote.add_argument("--repo-root", default=None)
    args = parser.parse_args(argv)
    try:
        if args.command == "write":
            print(f"{SUMS_NAME} sha256={write_sums(args.directory)}")
            return 0
        if args.command == "verify":
            problems = verify_sums(args.directory, required=args.required)
            for code, path in problems:
                print(f"{code} {path}")
            return 1 if problems else 0
        promote(args.source_dir, args.dest_dir, args.files, repo_root=args.repo_root)
        return 0
    except PromotionRefused as exc:
        print(f"[!] {exc}", file=sys.stderr)
        for rel, rule, excerpt in exc.hits:
            print(f"    {rel}: {rule}: {excerpt}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
