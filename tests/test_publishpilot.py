import base64
import contextlib
import io
import os
import subprocess
import hashlib
import json
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import publishpilot as pp


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, rel, data: bytes):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p


class TestCheck(TempDirCase):
    def test_size_limit_refusal(self):
        # JSON encoding adds quotes/escapes; a file well over the limit
        # must be refused with split advice.
        p = self.write("big.py", ("x" * 120_000).encode())
        result = pp.check_file(p, "big.py")
        self.assertEqual(result["status"], "REFUSAL")
        msgs = " ".join(f.message for f in result["findings"])
        self.assertIn("split", msgs.lower())
        self.assertIn("105000", msgs)

    def test_size_under_limit_ok(self):
        p = self.write("small.py", b"print('hi')\n")
        result = pp.check_file(p, "small.py")
        self.assertEqual(result["status"], "OK")

    def test_binary_refusal_nul(self):
        p = self.write("blob.py", b"\x00\x01\x02binary")
        result = pp.check_file(p, "blob.py")
        self.assertEqual(result["status"], "REFUSAL")

    def test_binary_refusal_not_utf8(self):
        p = self.write("bad.py", b"\xff\xfe\xfa invalid utf8")
        result = pp.check_file(p, "bad.py")
        self.assertEqual(result["status"], "REFUSAL")

    def test_workflows_refusal(self):
        p = self.write(".github/workflows/ci.yml", b"name: ci\n")
        result = pp.check_file(p, ".github/workflows/ci.yml")
        self.assertEqual(result["status"], "REFUSAL")
        msgs = " ".join(f.message for f in result["findings"])
        self.assertIn("workflows", msgs.lower())

    def test_non_workflows_github_path_ok(self):
        p = self.write(".github/ISSUE_TEMPLATE.md", b"# hi\n")
        result = pp.check_file(p, ".github/ISSUE_TEMPLATE.md")
        self.assertNotEqual(result["status"], "REFUSAL")

    def test_base64_detection_positive(self):
        payload = ("The quick brown fox jumps over the lazy dog. " * 4).encode()
        blob = base64.b64encode(payload)
        p = self.write("suspicious.py", blob + b"\n")
        result = pp.check_file(p, "suspicious.py")
        self.assertEqual(result["status"], "WARNING")
        msgs = " ".join(f.message for f in result["findings"])
        self.assertIn("base64", msgs.lower())

    def test_base64_detection_negative_normal_code(self):
        code = (
            "import base64\n\n\n"
            "def encode(data: bytes) -> str:\n"
            "    return base64.b64encode(data).decode('ascii')\n\n"
            "print(encode(b'hello'))  # normal code, spaces & punctuation\n"
        )
        p = self.write("normal.py", code.encode())
        result = pp.check_file(p, "normal.py")
        self.assertEqual(result["status"], "OK")
        self.assertFalse(pp.looks_like_base64_blob(code))

    def test_base64_detection_negative_wrong_extension(self):
        # Same blob in a .bin-named file (not a known text extension)
        # must not produce the base64 warning path from extension gating;
        # the detector itself fires, but check only warns for text exts.
        payload = ("hello world, this is a test payload. " * 4).encode()
        blob = base64.b64encode(payload)
        p = self.write("data.bin", blob)
        result = pp.check_file(p, "data.bin")
        msgs = " ".join(f.message for f in result["findings"])
        self.assertNotIn("base64 blob", msgs.lower())

    def test_crlf_detection(self):
        p = self.write("win.txt", b"line one\r\nline two\r\n")
        result = pp.check_file(p, "win.txt")
        self.assertEqual(result["endings"], "CRLF")
        self.assertEqual(pp.classify_line_endings(b"a\r\nb\r\n"), "CRLF")

    def test_lf_detection(self):
        self.assertEqual(pp.classify_line_endings(b"a\nb\n"), "LF")

    def test_mixed_detection(self):
        self.assertEqual(pp.classify_line_endings(b"a\r\nb\n"), "mixed")

    def test_empty_file_warning(self):
        p = self.write("empty.py", b"")
        result = pp.check_file(p, "empty.py")
        self.assertEqual(result["status"], "WARNING")

    @unittest.skipIf(os.name == "nt", "Windows chmod does not set POSIX execute bits")
    def test_executable_warning(self):
        import os
        import stat
        p = self.write("run.sh", b"#!/bin/sh\necho hi\n")
        os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        result = pp.check_file(p, "run.sh")
        self.assertEqual(result["status"], "WARNING")
        msgs = " ".join(f.message for f in result["findings"])
        self.assertIn("sh ./", msgs)


class TestBlobSha(unittest.TestCase):
    def test_blob_sha_known_vector(self):
        data = b"hello\n"
        # Independent computation in the test, per the git formula.
        header = b"blob " + str(len(data)).encode() + b"\0"
        expected = hashlib.sha1(header + data).hexdigest()
        self.assertEqual(pp.git_blob_sha1(data), expected)
        # Also the well-known git blob hash for "hello\n".
        self.assertEqual(expected, "ce013625030ba8dba906f756967f9e9ca394464a")

    def test_blob_sha_empty(self):
        expected = hashlib.sha1(b"blob 0\0").hexdigest()
        self.assertEqual(pp.git_blob_sha1(b""), expected)


class TestManifest(TempDirCase):
    def test_manifest_generation(self):
        self.write("a.txt", b"hello\n")
        self.write("sub/b.py", b"print('x')\r\n")
        manifest = pp.build_manifest(self.root, pp.walk_files(self.root))
        self.assertEqual(manifest["tool"], "publishpilot")
        by_path = {e["path"]: e for e in manifest["files"]}
        self.assertIn("a.txt", by_path)
        self.assertIn("sub/b.py", by_path)
        a = by_path["a.txt"]
        self.assertEqual(a["size"], 6)
        self.assertEqual(a["sha256"], hashlib.sha256(b"hello\n").hexdigest())
        self.assertEqual(a["blob_sha1"], pp.git_blob_sha1(b"hello\n"))
        self.assertEqual(a["line_endings"], "LF")
        self.assertFalse(a["executable"])
        self.assertEqual(by_path["sub/b.py"]["line_endings"], "CRLF")
        # Manifest must be JSON-serializable.
        json.dumps(manifest)


class TestVerify(TempDirCase):
    def test_verify_match_and_mismatch_and_deferred(self):
        entry = {"path": "a.txt", "sha256": hashlib.sha256(b"hello\n").hexdigest()}

        def good_fetcher(url):
            return b"hello\n"

        def bad_fetcher(url):
            return b"different\n"

        def broken_fetcher(url):
            raise OSError("network down")

        self.assertEqual(
            pp.verify_entry(entry, "o", "r", "main", fetcher=good_fetcher), "match")
        self.assertEqual(
            pp.verify_entry(entry, "o", "r", "main", fetcher=bad_fetcher), "mismatch")
        # Network failures are deferred, never a crash.
        self.assertEqual(
            pp.verify_entry(entry, "o", "r", "main", fetcher=broken_fetcher), "deferred")


class TestJsonSize(unittest.TestCase):
    def test_json_encoded_size_counts_escapes(self):
        # A quote character expands in JSON encoding.
        self.assertGreater(pp.json_encoded_size('"'), len('"'))
        self.assertEqual(pp.json_encoded_size("abc"), len(json.dumps("abc").encode()))



class JsonCliTests(TempDirCase):
    def test_check_json_keeps_refusal_exit_code(self):
        p = self.write("binary.txt", b"fake\x00binary")
        proc = subprocess.run([sys.executable, pp.__file__, "check", "--json", str(p)],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["refusals"], 1)
        self.assertEqual(payload["files"][0]["status"], "REFUSAL")
        self.assertTrue(any(f["level"] == "refusal" for f in payload["files"][0]["findings"]))

    def test_verify_json_distinguishes_deferred_from_mismatch(self):
        p = self.write("manifest.json", json.dumps({"files": [{"path": "a", "sha256": "0" * 64}, {"path": "b", "sha256": "1" * 64}]}).encode())
        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch.object(pp, "verify_entry", side_effect=("mismatch", "deferred")):
            status = pp.main(["verify", "--json", "--manifest", str(p), "--owner", "owner", "--repo", "repo"])
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out.getvalue())["counts"], {"match": 0, "mismatch": 1, "not_found": 0, "deferred": 1})


class AuditRegressionTests(TempDirCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, pp.__file__, *map(str, args)],
                              capture_output=True, text=True)

    def test_manifest_missing_and_empty_selection_fail(self):
        proc = self.cli("manifest", "--root", self.root, "--files", "missing")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("not a regular file", proc.stderr)
        proc = self.cli("manifest", "--root", self.root)
        self.assertEqual(proc.returncode, 2)

    def test_invalid_manifests_fail_without_traceback(self):
        for value in ([], {}, {"files": [None]}, {"files": [{"path": "../x", "sha256": "0" * 64}]},
                      {"files": [{"path": "x", "sha256": "bad"}]}):
            p = self.write("manifest.json", json.dumps(value).encode())
            proc = self.cli("verify", "--manifest", p, "--owner", "o", "--repo", "r")
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertNotIn("Traceback", proc.stderr)

    def test_empty_strict_fails(self):
        p = self.write("manifest.json", b'{"files": []}')
        self.assertEqual(self.cli("verify", "--manifest", p, "--owner", "o", "--repo", "r").returncode, 0)
        self.assertEqual(self.cli("verify", "--manifest", p, "--owner", "o", "--repo", "r", "--strict").returncode, 1)

    def test_404_and_network_errors_are_distinct(self):
        entry = {"path": "a", "sha256": "0" * 64}
        def fail(code):
            def fetch(url):
                raise urllib.error.HTTPError(url, code, "error", {}, None)
            return fetch
        self.assertEqual(pp.verify_entry(entry, "o", "r", "main", fail(404)), "not_found")
        self.assertEqual(pp.verify_entry(entry, "o", "r", "main", fail(403)), "deferred")

    def test_verify_statuses_text_json_and_strict(self):
        entries = [{"path": str(i), "sha256": "0" * 64} for i in range(4)]
        p = self.write("manifest.json", json.dumps({"files": entries}).encode())
        base = ["verify", "--manifest", str(p), "--owner", "o", "--repo", "r"]
        for extra in ([], ["--json"]):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), patch.object(pp, "verify_entry", side_effect=["match", "mismatch", "not_found", "deferred"]):
                self.assertEqual(pp.main(base + extra), 1)
            for status in ("match", "mismatch", "not_found", "deferred"):
                self.assertIn(status, out.getvalue())
        p.write_text(json.dumps({"files": entries[:1]}))
        for strict, expected in ((False, 0), (True, 1)):
            with contextlib.redirect_stdout(io.StringIO()), patch.object(pp, "verify_entry", return_value="deferred"):
                self.assertEqual(pp.main(base + (["--strict"] if strict else [])), expected)

    def test_commit_pinned_url_and_validation(self):
        sha = "a" * 40
        p = self.write("manifest.json", json.dumps({"files": [{"path": "a b", "sha256": pp.sha256_hex(b"ok")}]}).encode())
        urls = []
        self.assertEqual(pp.verify_entry({"path": "a b", "sha256": pp.sha256_hex(b"ok")}, "o", "r", sha, lambda url: urls.append(url) or b"ok"), "match")
        self.assertIn("/" + sha + "/a%20b", urls[0])
        with contextlib.redirect_stdout(io.StringIO()), patch.object(pp, "verify_entry", return_value="match") as verify:
            self.assertEqual(pp.main(["verify", "--manifest", str(p), "--owner", "o", "--repo", "r", "--commit", sha]), 0)
            self.assertEqual(verify.call_args.args[3], sha)
        self.assertEqual(self.cli("verify", "--manifest", p, "--owner", "o", "--repo", "r", "--commit", "main").returncode, 2)

    def test_git_names_with_spaces_unicode_and_newlines(self):
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        names = [" leading.txt", "é.txt", "line\nbreak.txt"]
        for name in names:
            self.write(name, b"text")
        subprocess.run(["git", "-C", str(self.root), "add", "--", *names], check=True)
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-qm", "test"], check=True)
        for mode in ("git", "git-tree"):
            self.assertEqual({p.relative_to(self.root).as_posix() for p in pp.list_files_from_git(self.root, mode)}, set(names))
            proc = self.cli("check", "--root", self.root, "--files-from", mode, "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual({e["path"] for e in json.loads(proc.stdout)["files"]}, set(names))
        self.write(names[0], b"modified working tree")
        proc = self.cli("manifest", "--root", self.root, "--files-from", "git-tree")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        entries = {e["path"]: e for e in json.loads(proc.stdout)["files"]}
        self.assertEqual(set(entries), set(names))
        self.assertEqual(entries[names[0]]["sha256"], pp.sha256_hex(b"modified working tree"))
        (self.root / names[0]).unlink()
        self.assertEqual(self.cli("manifest", "--root", self.root, "--files-from", "git-tree").returncode, 2)


if __name__ == "__main__":
    unittest.main()
