# PublishPilot roadmap

[Latest release](https://github.com/SeanShaffer88/PublishPilot/releases/tag/v0.3.0) · [Usage and limits](README.md)

PublishPilot checks text files before a GitHub upload and compares the uploaded bytes against a local manifest. It does not publish files.

## Recently completed

- Verify against a fixed commit, with strict handling for incomplete checks.
- Distinguish HTTP 404, mismatches, and deferred checks in text and JSON.
- Validate manifests and selected files, and handle unusual Git filenames.
- Document recovery steps for line endings, large files, and deferred checks.
- Verify private repositories with an opt-in environment-supplied token.
- Build manifests directly from committed Git blobs and modes.
- Select exact committed paths without reading unrelated blobs.
- Provide an opt-in live private-repository smoke test with strict verification.
- Smoke-test package installation and the installed CLI in CI.
- Install and smoke-test the published v0.3.0 Git tag in an isolated environment.

## Next

- Run the opt-in smoke test with a suitable private fixture and read-only token.
- Repeat the published-release installation check for future releases.
- Evaluate Git symlink and submodule verification semantics before adding support.
