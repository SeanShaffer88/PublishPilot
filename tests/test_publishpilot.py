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
        self.assertEqual(json.loads(out.getvalue())["counts"], {"match": 0, "mismatch": 1, "not_found": 0, "deferred": 1, "access_denied": 0})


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
        names = [" leading.txt", "é.txt"]
        if os.name != "nt":  # NTFS names cannot contain newline characters.
            names.append("line\nbreak.txt")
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


class PrivateVerifyTests(TempDirCase):
    def setUp(self):
        super().setUp()
        self.manifest = self.write("manifest.json", json.dumps({"files": [
            {"path": "dir/a b.txt", "sha256": pp.sha256_hex(b"hello")}]}).encode())
        self.args = ["verify", "--manifest", str(self.manifest), "--owner", "owner",
                     "--repo", "repo", "--commit", "a" * 40, "--token-env", "TEST_PP_TOKEN"]

    def test_authenticated_request_headers_url_and_redirect_policy(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self): return b"hello"
        with patch.object(pp.urllib.request, "build_opener") as build:
            build.return_value.open.return_value = Response()
            result = pp.fetch_private_file("owner", "repo", "feature/name", "dir/a b.txt", "secret_token")
            request = build.return_value.open.call_args.args[0]
            self.assertEqual(result, b"hello")
            self.assertEqual(request.full_url, "https://api.github.com/repos/owner/repo/contents/dir/a%20b.txt?ref=feature%2Fname")
            self.assertEqual(request.get_header("Authorization"), "Bearer secret_token")
            self.assertEqual(request.get_header("Accept"), "application/vnd.github.raw+json")
            self.assertIsInstance(build.call_args.args[0], pp.NoRedirect)
            self.assertIsNone(build.call_args.args[0].redirect_request(request, None, 302, "", {}, "https://evil.example/"))

    def test_authenticated_statuses_and_no_token_in_output(self):
        entry = {"path": "a", "sha256": pp.sha256_hex(b"hello")}
        for response, expected in [(b"hello", "match"), (b"wrong", "mismatch"),
                                   (urllib.error.HTTPError("url", 404, "", {}, None), "not_found"),
                                   (urllib.error.HTTPError("url", 401, "", {}, None), "access_denied"),
                                   (urllib.error.HTTPError("url", 403, "", {}, None), "access_denied"),
                                   (urllib.error.HTTPError("url", 302, "", {}, None), "deferred"),
                                   (OSError("network"), "deferred")]:
            with patch.object(pp, "fetch_private_file", side_effect=response if isinstance(response, Exception) else None, return_value=response):
                self.assertEqual(pp.verify_private_entry(entry, "owner", "repo", "main", "secret_token"), expected)
        for status in ("match", "mismatch", "not_found", "access_denied", "deferred"):
            out = io.StringIO()
            with patch.dict(os.environ, {"TEST_PP_TOKEN": "secret_token"}), patch.object(pp, "verify_private_entry", return_value=status) as call, contextlib.redirect_stdout(out):
                rc = pp.main(self.args + ["--json", "--strict"])
            self.assertEqual(rc, 0 if status == "match" else 1)
            self.assertEqual(json.loads(out.getvalue())["files"][0]["status"], status)
            self.assertNotIn("secret_token", out.getvalue())
            self.assertEqual(call.call_args.args[-1], "secret_token")

    def test_cli_authenticated_end_to_end_with_mocked_http(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def read(self): return b"hello"
        output = io.StringIO()
        with patch.dict(os.environ, {"TEST_PP_TOKEN": "secret_token"}), \
             patch.object(pp.urllib.request, "build_opener") as build, \
             contextlib.redirect_stdout(output):
            build.return_value.open.return_value = Response()
            self.assertEqual(pp.main(self.args + ["--json", "--strict"]), 0)
            request = build.return_value.open.call_args.args[0]
            self.assertEqual(request.get_header("Authorization"), "Bearer secret_token")
            self.assertIn("ref=" + "a" * 40, request.full_url)
            self.assertEqual(json.loads(output.getvalue())["files"][0]["status"], "match")
            self.assertNotIn("secret_token", output.getvalue())

    def test_token_required_when_requested_and_public_default_unchanged(self):
        for token in ("", "bad\ntoken"):
            with patch.dict(os.environ, {"TEST_PP_TOKEN": token}), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertEqual(pp.main(self.args), 2)
                self.assertNotIn(token or "secret_token", err.getvalue())
        with patch.dict(os.environ, {"TEST_PP_TOKEN": "secret_token"}), patch.object(pp, "verify_entry", return_value="match") as public, patch.object(pp, "verify_private_entry") as private, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(pp.main(self.args[:-2]), 0)
            public.assert_called_once()
            private.assert_not_called()


class CommitManifestTests(TempDirCase):
    def setUp(self):
        super().setUp()
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)

    def cli(self, *args):
        return subprocess.run([sys.executable, pp.__file__, *map(str, args)], capture_output=True, text=True)

    def git(self, *args):
        return subprocess.run(["git", "-C", str(self.root), *args], check=True, capture_output=True).stdout

    def commit(self, message):
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.com", "commit", "-qm", message)
        return self.git("rev-parse", "HEAD").decode().strip()


    def git_bytes(self, args, data):
        return subprocess.run(["git", "-C", str(self.root), *args], input=data,
                              check=True, capture_output=True).stdout.strip()

    def test_commit_blob_data_modes_and_historical_refs(self):
        # Build the tree without checking the newline path out to NTFS.
        path_with_newline = "dir/é line\n.txt"
        odd_blob = self.git_bytes(["hash-object", "-w", "--stdin"], b"original\r\n")
        directory = self.git_bytes(["mktree", "-z"],
                                   b"100644 blob " + odd_blob + b"\t" + "é line\n.txt".encode("utf-8") + b"\0")

        def commit_with_script(data, message, parent=None):
            script = self.git_bytes(["hash-object", "-w", "--stdin"], data)
            tree = self.git_bytes(["mktree", "-z"],
                                  b"040000 tree " + directory + b"\tdir\0"
                                  + b"100755 blob " + script + b"\tscript.sh\0")
            parents = ["-p", parent] if parent else []
            return self.git("-c", "user.name=Test", "-c", "user.email=test@example.com",
                            "commit-tree", tree.decode("ascii"), *parents, "-m", message).decode("ascii").strip()

        first = commit_with_script(b"first\n", "first")
        second = commit_with_script(b"second\n", "second", parent=first)
        self.git("update-ref", "HEAD", second)
        self.write("script.sh", b"dirty\n")
        proc = self.cli("manifest", "--root", self.root, "--git-commit", first)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        manifest = json.loads(proc.stdout)
        self.assertEqual(manifest["commit"], first)
        files = {e["path"]: e for e in manifest["files"]}
        self.assertEqual(files["script.sh"]["sha256"], pp.sha256_hex(b"first\n"))
        self.assertTrue(files["script.sh"]["executable"])
        self.assertEqual(files[path_with_newline]["line_endings"], "CRLF")
        self.assertEqual(files["script.sh"]["blob_sha1"], pp.git_blob_sha1(b"first\n"))
        latest = self.cli("manifest", "--root", self.root, "--git-commit", "HEAD")
        self.assertEqual(json.loads(latest.stdout)["files"][1]["sha256"], pp.sha256_hex(b"second\n"))

    def test_invalid_revision_root_and_selection(self):
        self.write("a", b"x")
        self.git("add", "a")
        self.commit("first")
        for args in (("--git-commit", "bad-ref"), ("--files-from", "git-tree", "--files", "a")):
            proc = self.cli("manifest", "--root", self.root, *args)
            self.assertEqual(proc.returncode, 2)
            self.assertNotIn("Traceback", proc.stderr)
        (self.root / "sub").mkdir()
        proc = self.cli("manifest", "--root", self.root / "sub", "--git-commit", "HEAD")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("repository root", proc.stderr)

    def test_selected_commit_paths_are_exact_and_fail_closed(self):
        self.write("dir/a space.txt", b"a\n")
        self.write("dir/b.txt", b"b\n")
        self.git("add", "--all")
        commit = self.commit("first")
        self.write("dir/a space.txt", b"changed")
        proc = self.cli("manifest", "--root", self.root, "--git-commit", commit,
                        "--files", "dir/a space.txt")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        entries = json.loads(proc.stdout)["files"]
        self.assertEqual([e["path"] for e in entries], ["dir/a space.txt"])
        self.assertEqual(entries[0]["sha256"], pp.sha256_hex(b"a\n"))
        for paths in (("missing",), ("dir",), ("../dir/b.txt",),
                      ("dir/b.txt", "dir/b.txt"), ("dir/b.txt", "missing")):
            proc = self.cli("manifest", "--root", self.root, "--git-commit", commit,
                            "--files", *paths)
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertEqual(proc.stdout, "")

    def test_selecting_regular_files_skips_unselected_special_entries(self):
        self.write("a", b"x")
        self.git("add", "a")
        blob = self.git("hash-object", "-w", "a").decode().strip()
        self.git("update-index", "--add", "--cacheinfo", "120000", blob, "link")
        self.commit("special")
        proc = self.cli("manifest", "--root", self.root, "--git-commit", "HEAD", "--files", "a")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual([e["path"] for e in json.loads(proc.stdout)["files"]], ["a"])
        proc = self.cli("manifest", "--root", self.root, "--git-commit", "HEAD", "--files", "link")
        self.assertEqual(proc.returncode, 2)
        self.assertIn("unsupported Git tree entry", proc.stderr)

    def test_symlink_and_submodule_are_refused(self):
        self.write("a", b"x")
        self.git("add", "a")
        self.commit("first")
        blob = self.git("hash-object", "-w", "a").decode().strip()
        for mode, obj in (("120000", blob), ("160000", self.git("rev-parse", "HEAD").decode().strip())):
            self.git("update-index", "--add", "--cacheinfo", mode, obj, "special")
            self.commit("special")
            proc = self.cli("manifest", "--root", self.root, "--git-commit", "HEAD")
            self.assertEqual(proc.returncode, 2)
            self.assertIn("unsupported Git tree entry", proc.stderr)
            self.git("update-index", "--force-remove", "special")
            self.commit("remove special")


class PrivateSmokeTests(TempDirCase):
    def test_smoke_builds_expected_manifest_and_uses_strict_commit(self):
        from scripts import private_smoke
        fixture = self.write("fixture", b"expected bytes\r\n")
        seen = {}
        def fake_main(args):
            seen["args"] = args
            manifest = json.loads(Path(args[args.index("--manifest") + 1]).read_text())
            seen["manifest"] = manifest
            return 0
        with patch.object(pp, "main", side_effect=fake_main):
            status = private_smoke.main(["--owner", "o", "--repo", "r", "--commit", "a" * 40,
                                         "--path", "sub/fixture", "--file", str(fixture),
                                         "--token-env", "TOKEN_NAME"])
        self.assertEqual(status, 0)
        self.assertEqual(seen["manifest"]["files"][0]["sha256"], pp.sha256_hex(b"expected bytes\r\n"))
        self.assertEqual(seen["manifest"]["files"][0]["path"], "sub/fixture")
        self.assertIn("--strict", seen["args"])
        self.assertIn("TOKEN_NAME", seen["args"])
        self.assertFalse(Path(seen["args"][seen["args"].index("--manifest") + 1]).exists())

    def test_smoke_rejects_bad_path_without_network(self):
        from scripts import private_smoke
        fixture = self.write("fixture", b"hello")
        with patch.object(pp, "main") as verify, contextlib.redirect_stderr(io.StringIO()):
            status = private_smoke.main(["--owner", "o", "--repo", "r", "--commit", "a" * 40,
                                         "--path", "../bad", "--file", str(fixture), "--token-env", "TOKEN_NAME"])
        self.assertEqual(status, 2)
        verify.assert_not_called()


if __name__ == "__main__":
    unittest.main()
