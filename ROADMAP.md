# PublishPilot roadmap

[Latest release](https://github.com/SeanShaffer88/PublishPilot/releases/tag/v0.1.1) · [Usage and limits](README.md)

PublishPilot checks text files before a GitHub upload and compares the uploaded bytes against a local manifest. It does not publish files.

## Next

1. Verify the same manifest against a fixed commit so changes to a branch tip cannot be mistaken for an upload error.
2. Test that missing files, mismatched bytes, and files that could not be checked remain distinct in text and JSON output.
3. Add a short example that shows what to do when line endings change, a file is too large, or a check is deferred. Keep binary files out of the text checks.
