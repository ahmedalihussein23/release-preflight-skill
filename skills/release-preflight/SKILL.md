---
name: release-preflight
description: Check a repository for basic release evidence such as README, tests, changelog, license, CI, and a small set of obvious credential patterns. Use before preparing a software release; interpret results as a checklist, never as a security certification.
---

# Release preflight

Use `scripts/release_preflight.py REPOSITORY_ROOT` with Python 3.9+.

1. Confirm the repository root and that inspection is authorized.
2. Run the script without executing project code.
3. Resolve failed evidence checks and inspect every flagged file manually.
4. Treat secret-pattern matches as possible secrets, not proven credentials. Do not paste matching values into chat or logs.
5. Review licenses, dependency provenance, data rights, CI behavior, and release contents manually.
6. Record what was checked and what was not. Exit code zero means only that no hard check failed.

The scan recognizes a deliberately small set of common credential formats. It can miss secrets, produce false positives, and cannot establish that a release is safe.
