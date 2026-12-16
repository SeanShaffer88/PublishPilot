#!/usr/bin/env python3
"""Opt-in real GitHub private-file verification; never accepts a token value."""
import argparse
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import publishpilot as pp


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--commit", required=True, type=pp.commit_sha)
    parser.add_argument("--path", required=True, help="repository-relative fixture path")
    parser.add_argument("--file", required=True, help="local file with expected fixture bytes")
    parser.add_argument("--token-env", required=True, help="name of environment variable containing the token")
    args = parser.parse_args(argv)
    try:
        data = Path(args.file).read_bytes()
        manifest = {"version": 1, "tool": "publishpilot", "files": [
            {"path": args.path, "sha256": pp.sha256_hex(data)}]}
        pp.validate_manifest(manifest)
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "manifest.json"
            path.write_text(json.dumps(manifest), encoding="utf-8")
            return pp.main(["verify", "--manifest", str(path), "--owner", args.owner,
                            "--repo", args.repo, "--commit", args.commit,
                            "--token-env", args.token_env, "--strict"])
    except (OSError, ValueError) as exc:
        print(f"error: cannot prepare smoke test: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
