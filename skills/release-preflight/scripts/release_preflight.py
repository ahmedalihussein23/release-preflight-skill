#!/usr/bin/env python3
"""Check common release evidence and scan for a few obvious secret patterns."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

REQUIRED_FILES = {"README.md": "README", "CHANGELOG.md": "changelog", "CONTRIBUTING.md": "contribution guide", "SECURITY.md": "security policy"}
LICENSE_NAMES = ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING")
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "private"}
SECRET_PATTERNS = {
    "AWS access key id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "GitHub personal access token": re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    "private key header": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
}


def inspect(root: Path, file_limit: int = 5000, byte_limit: int = 1_000_000) -> dict:
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("repository root is not a directory")
    checks = []
    for name, label in REQUIRED_FILES.items():
        checks.append({"check": f"{label} exists", "status": "pass" if (root / name).is_file() else "fail"})
    has_license = any((root / name).is_file() for name in LICENSE_NAMES)
    checks.append({"check": "license file exists", "status": "pass" if has_license else "fail"})
    workflows = root / ".github" / "workflows"
    checks.append({"check": "GitHub Actions workflow exists", "status": "pass" if workflows.is_dir() and any(workflows.glob("*.y*ml")) else "manual"})
    tests = root / "tests"
    checks.append({"check": "tests directory exists", "status": "pass" if tests.is_dir() and any(tests.iterdir()) else "fail"})

    sensitive_names = []
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or not path.is_file():
            continue
        if path.name == ".env" or path.name.startswith(".env.") or path.name in {"id_rsa", "id_ed25519"} or path.suffix.lower() in {".key", ".pem"}:
            sensitive_names.append(rel.as_posix())
    checks.append({"check": "credential-like files absent", "status": "fail" if sensitive_names else "pass"})

    scanned = 0
    truncated = False
    findings = []
    extensions = {".py", ".md", ".yml", ".yaml", ".toml", ".json", ".txt", ".js", ".ts", ".sh", ".cfg", ".ini"}
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        if any(part in SKIP_DIRS for part in rel.parts) or path.is_dir() or path.is_symlink() or path.suffix.lower() not in extensions:
            continue
        if scanned >= file_limit:
            truncated = True
            break
        if path.stat().st_size > byte_limit:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        scanned += 1
        for label, pattern in SECRET_PATTERNS.items():
            if pattern.search(text):
                findings.append({"file": rel.as_posix(), "pattern": label})
    checks.append({"check": "obvious credential patterns", "status": "fail" if findings else "pass"})
    if truncated:
        checks.append({"check": "scan coverage", "status": "manual"})
    return {
        "repository": root.name,
        "checks": checks,
        "files_scanned": scanned,
        "scan_truncated": truncated,
        "possible_secret_findings": findings,
        "credential_like_paths": sensitive_names,
        "security_certified": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--format", choices=("json", "markdown"), default="markdown")
    args = parser.parse_args()
    try:
        result = inspect(args.root)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    if args.format == "json":
        print(json.dumps(result, indent=2))
    else:
        print(f"# Release preflight: {result['repository']}\n")
        print(f"Files scanned: {result['files_scanned']} · Scan truncated: {result['scan_truncated']} · Security certified: no\n")
        for check in result["checks"]:
            print(f"- [{check['status'].upper()}] {check['check']}")
        for finding in result["possible_secret_findings"]:
            print(f"- [REVIEW] possible {finding['pattern']} in `{finding['file']}` (matched value withheld)")
        for path in result["credential_like_paths"]:
            print(f"- [REVIEW] credential-like file present: `{path}` (contents not read)")
    return 1 if any(check["status"] == "fail" for check in result["checks"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
