# PublishPilot roadmap

[Latest release](https://github.com/SeanShaffer88/PublishPilot/releases/tag/v0.2.0) · [Usage and limits](README.md)

PublishPilot checks text files before a GitHub upload and compares the uploaded bytes against a local manifest. It does not publish files.

## Recently completed

- Verify against a fixed commit, with strict handling for incomplete checks.
- Distinguish HTTP 404, mismatches, and deferred checks in text and JSON.
- Validate manifests and selected files, and handle unusual Git filenames.
- Document recovery steps for line endings, large files, and deferred checks.

## Next

- Consider authenticated verification for private repositories.
- Consider an option to build manifests from committed Git blobs rather than
  working-tree bytes.
