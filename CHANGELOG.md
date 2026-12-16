# Changelog

## 0.4.0 - 2026-12-16

- Select exact paths when building manifests from committed Git blobs.
- Add an opt-in live private-repository verification smoke test.
- Install and smoke-test the packaged CLI in CI.
- Document the new workflows and update the roadmap.

## 0.3.0 - 2026-12-16

- Verify private repositories through the GitHub Contents API with an environment-supplied token; credentials are not forwarded on redirects.
- Build manifests from committed Git blobs and executable modes with `manifest --git-commit`.
- Report authenticated HTTP 401/403 responses as `access_denied`; verification JSON counts include this new status.
- Document permissions, Git tree limitations and API behavior; add regression tests.

## 0.2.0 - 2026-12-16

- Verify against a full commit SHA, and use `--strict` to fail on deferred or empty checks.
- Report HTTP 404 as `not_found` and fail verification; private repositories may also return 404.
- Reject malformed manifests, missing selected files, and empty manifest selections rather than silently omitting them.
- Handle unusual Git filenames and document working-tree behavior, troubleshooting, and verification limits.
- Add regression tests and CI CLI smoke checks.

## 0.1.1 - 2026-11-28

- Local tools can now read the findings and tell which files were verified, differed, or could not be checked.
- Check which version is installed from the terminal.

## 0.1.0 — 2026-10-24

- Initial release.
- `check` subcommand: preflight rules for binary / non-UTF-8 files,
  JSON-encoded size over 105,000 bytes, base64-blob suspicion,
  `.github/workflows/*` paths, executable bits, line-ending classification,
  and empty files, with `--root` and `--files-from git|git-tree`.
- `manifest` subcommand: per-file path, size, SHA-256, Git blob SHA-1,
  line-ending type, and executable flag, with `--files-from git-tree`.
- `verify` subcommand: SHA-256 read-back comparison against
  `raw.githubusercontent.com`, with network failures reported as `deferred`.
- Test suite covering the size limit, binary and workflows refusals,
  base64 detection (positive and negative), the Git blob SHA formula,
  CRLF detection, manifest generation, and verify outcomes.
