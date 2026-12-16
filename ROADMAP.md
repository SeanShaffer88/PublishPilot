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
