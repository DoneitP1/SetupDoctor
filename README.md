# SetupDoctor

[![SetupDoctor tests](https://github.com/DoneitP1/SetupDoctor/actions/workflows/ci.yml/badge.svg)](https://github.com/DoneitP1/SetupDoctor/actions/workflows/ci.yml)

**Find common setup blockers before you run someone else's code.**

A dependency-free, local-first preflight CLI for Python, Node.js and monorepo checkouts. Diagnose missing tools, incompatible Python versions, package-manager/lockfile mismatches, missing or circular local requirements includes and undocumented environment variables — without installing anything or executing the project.

```text
SetupDoctor 0.3.0 | local, read-only | Python + Node
No project commands executed. Environment names only.

[ERROR  ] Declared package manager conflicts with lockfile format.
          Evidence: package.json:packageManager; package-lock.json
          Next: Verify which manager is intended; align manifest and lockfile before installing.
[ERROR  ] Current SetupDoctor Python does not satisfy a supported version constraint.
          Evidence: pyproject.toml:project.requires-python
[ERROR  ] Included requirements file is missing or outside checkout.
          Evidence: requirements.txt:1

Summary: 3 error, 3 warning, 5 info
```

*Excerpt from the included intentionally broken fixture, run on Python 3.12.16. Counts may vary with your environment.*

## Quick start

Python 3.11+ is required. No third-party Python packages are required.

```sh
git clone https://github.com/DoneitP1/SetupDoctor.git
cd SetupDoctor
python -m setupdoctor examples/broken-app
```

To inspect an existing checkout:

```sh
python -m setupdoctor /path/to/project
python -m setupdoctor /path/to/project --json
python -m setupdoctor /path/to/monorepo --workspace
```

Optional local install: `python -m pip install .`, then use `setupdoctor PATH`.

Use `python -m setupdoctor --version` (or `setupdoctor --version` after installation) to identify the tool version without scanning a project. JSON reports include the SetupDoctor package version and Python interpreter version in both single-project and workspace modes.

The scanner makes no network requests, uses no telemetry, and does not run project commands. Cloning and installing SetupDoctor itself are separate setup operations.

## What it checks

| Checkout | Evidence SetupDoctor inspects |
| --- | --- |
| Python | `pyproject.toml`, `requirements.txt`, `setup.py`, `setup.cfg`; supported Python version constraints; uv/Poetry lockfiles; Pipenv `Pipfile` and `Pipfile.lock`; nested requirements/constraint includes (missing paths and cycles); declared console entry points |
| Node.js | `package.json`, npm/pnpm/Yarn/Bun lockfiles and declared manager; runtime discoverability on PATH; version declarations; dev/start/build/test script names |
| Monorepo | Nested Python and Node projects; recognized workspace membership; inherited root lockfiles; conflicting package managers |
| Environment | Names in local `.env` files, example files, inherited environment and static source references. No secret values are reported. |
| General | Docker availability on PATH when a Dockerfile or Compose file is detected; manifest syntax; evidence locations; suggested next steps |

## Monorepo mode

```sh
python -m setupdoctor examples/monorepo --workspace
python -m setupdoctor examples/monorepo --workspace --json
```

This fixture has a Python API under `apps/api` and a Node frontend under `apps/web`. On Python 3.12.16, the report identified an incompatible Python constraint and an undocumented environment key, while correctly recognizing the frontend's inherited npm lockfile.

Workspace mode discovers manifest directories up to four levels below the selected root, with at most 1,000 directories and 40 nested projects. Each gets a separate report; a parent scan skips discovered nested project source to avoid duplicate findings.

For npm/Yarn/Bun-style `package.json` declarations, simple single-segment globs such as `apps/*` and exact paths are recognized. If one root lockfile exists, matching members report it as inherited. An explicit conflicting member manager is an error. Relative requirements includes may point to another file within the workspace. Root `.env` values are never assumed inherited by children.

For pnpm, SetupDoctor recognizes a standalone `packages` list in `pnpm-workspace.yaml`. Each entry is an exact relative path or a pattern where wildcards match within a single path segment.

```yaml
packages:
  - 'apps/*'
  - 'tools/cli'
```

When `pnpm-lock.yaml` is the only root lockfile, this list determines which members can inherit it. Use quotes for patterns starting with a wildcard or a non-letter. Extra YAML keys, recursive globs, exclusions or malformed entries leave the entire list for manual review (`workspace-pnpm-unparsed`). A later exclusion could otherwise invalidate an earlier match.

## Recursive requirements checks

Starting at each project's `requirements.txt`, SetupDoctor follows simple local
`-r` / `--requirement` and `-c` / `--constraint` paths (including long-option
`=path` syntax). Simple single- or double-quoted filenames may contain literal
spaces, for example `-r "dev requirements.txt"`. Each path is relative to the
file containing it. Nested missing files and circular includes produce errors
with file-and-line evidence; shared files are scanned once. Workspace mode
permits references within the selected workspace root.

Traversal is limited to 100 files, 10 nested levels and the existing 512 KiB
file limit per file. URLs, complex paths and symlinked targets are not
read; the report identifies these as unverified instead of exposing include
contents or trying to download them. Absolute paths and paths outside the
selected checkout are unsupported.

## Exit codes and testing

By default only errors fail a scan. To also fail on warnings, use
`setupdoctor . --workspace --json --fail-on warning`. This changes only
the exit status, so the same threshold works with text and JSON reports.

- **0:** No findings at or above the selected threshold.
- **1:** A warning with `--fail-on warning`, or a concrete detected blocker, such as an invalid manifest, incompatible supported Python version, missing tool, manager mismatch, missing requirements include or include cycle.
- **2:** CLI argument error.

```sh
python -m unittest discover -s tests -v
```

The suite runs on Python 3.11, 3.12 and 3.13 in CI. Both bundled examples are intentionally broken and exit 1. The test suite includes regression checks for secret-value suppression, no execution of project code, symlink exclusions, workspace discovery, manifest/lockfile mismatches and recursive requirements checks.

## Safety and limitations

Nothing in the inspected repository is executed. The scanner has no default subprocess calls, package installs, automatic edits, network access or secret-value validation. PATH checks confirm discoverability, not executable authenticity.

Node version checking is manual. Python checks use SetupDoctor's own interpreter and a numeric subset of PEP 440 (up to three components). For example, `~=3.11` means `>=3.11,<4`, while `~=3.11.2` means `>=3.11.2,<3.12`. Use `==3.12.*` to match the 3.12 series or `~=3.11, !=3.12.*` to exclude it from the compatible releases. Unsupported clauses, including pre-release, post-release and local versions, make the whole requirement unknown. If `project.requires-python` is absent, the same version checker reads the legacy Poetry field `tool.poetry.dependencies.python`; unsupported constraints (such as caret or union syntax) are reported as unknown.

SetupDoctor does not install or validate dependency resolution, test service connectivity, interpret complex shell commands or guarantee setup success.

Each project scans up to 400 source files of at most 512 KiB each. Symlinked files/directories and common dependency/cache directories are skipped.

SetupDoctor parses Python with the standard `ast` module and ignores comments and docstrings.
It recognizes literal names in `os.getenv("KEY")`, `os.environ.get("KEY")`, `os.environ["KEY"]`
and bare `getenv("KEY")` when the file contains `from os import getenv`.
It does not resolve aliases, shadowing or dynamic keys. Files that the current interpreter cannot parse
are skipped with one `python-syntax` warning per project listing up to five paths.
JavaScript and TypeScript still use line-based matching, which can pick up comments.

Framework-specific loading and optional variables can cause incomplete or conservative warnings. Missing example variables are warnings, not proven runtime blockers. The scanner reads recognized local configuration to extract names, but does not report values. Review a report before sharing it since names and paths may themselves be sensitive.

## Contributing

Found a missed setup blocker or false positive? Open an issue with a **small synthetic fixture**, expected report and actual report (remove secrets first). For a fix, include a regression test. New stack support and further workspace handling are welcome.

## License

MIT.
