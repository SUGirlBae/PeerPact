"""Offline synthetic tests only. Do not build Rust or run QA05."""
import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import candidate_preflight as w3


def raw(obj):
    return json.dumps(obj, sort_keys=True).encode()


def run_git(root, *args):
    return subprocess.run(
        ["git", "-C", str(root), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def init(root):
    root.mkdir()
    run_git(root, "init", "-q", "-b", "synthetic")
    run_git(root, "config", "user.name", "Synthetic fixture")
    run_git(root, "config", "user.email", "synthetic@example.invalid")


def commit(root, message):
    run_git(root, "add", ".")
    run_git(root, "commit", "-qm", message)
    return run_git(root, "rev-parse", "HEAD")


def libtest_result():
    return (
        "running 4 tests\n"
        + "".join(f"test {name} ... ok\n" for name in sorted(w3.TESTS))
        + "test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 441 filtered out\n"
    ).encode()


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.repo = self.root / "candidate"
        self.harness = self.root / "harness"
        self.art = self.root / "artifacts"
        self.art.mkdir()
        init(self.repo)
        (self.repo / "Cargo.lock").write_bytes(b"synthetic locked bytes")
        base = commit(self.repo, "base")
        w1 = self.repo / w3.W1_FILE
        w1.parent.mkdir(parents=True)
        w1.write_bytes(b"synthetic test-only module")
        baseline = self.repo / w3.BASELINE_FILE
        baseline.parent.mkdir(parents=True)
        baseline.write_bytes(b"synthetic baseline evidence")
        donor = commit(self.repo, "donor")
        (self.repo / "candidate.txt").write_text("synthetic change")
        self.sha = commit(self.repo, "candidate")
        self.tree = run_git(self.repo, "rev-parse", "HEAD^{tree}")
        init(self.harness)
        (self.harness / "placeholder").write_text("synthetic harness")
        harness_sha = commit(self.harness, "harness")
        # Only synthetic local Git objects, no remote network.
        run_git(self.harness, "fetch", "-q", str(self.repo), self.sha)
        run_git(self.harness, "update-ref", w3.INTEGRATION, self.sha)
        pins = patch.multiple(
            w3, BASE=base, DONOR=donor, HARNESS=harness_sha,
            LOCK=w3.file_sha(self.repo / "Cargo.lock"), W1_SHA=w3.file_sha(w1),
            BASELINE_SHA=w3.file_sha(baseline),
        )
        pins.start()
        self.addCleanup(pins.stop)
        self.manifest = {
            "schema": w3.SCHEMA, "commit_sha": self.sha, "tree_sha": self.tree,
            "cargo_lock_sha256": w3.LOCK, "os": "linux", "arch": w3.local_arch(),
            "artifacts": {},
        }
        for name in ("peerpact-node", "peerpact-relay"):
            f = self.art / name
            f.write_bytes(("synthetic binary " + name).encode())
            self.manifest["artifacts"][name] = {
                "path": name, "sha256": w3.file_sha(f), "size": f.stat().st_size,
            }
        self.m = self.root / "manifest.json"
        self.m.write_bytes(raw(self.manifest))
        self.ci = {"commit_sha": self.sha, "jobs": [
            {"platform": name, "head_sha": self.sha, "conclusion": "success", "run_id": 1}
            for name in sorted(w3.CI_PLATFORMS)
        ]}
        self.c = self.root / "ci.json"
        self.c.write_bytes(raw(self.ci))

    def args(self, out, *extra):
        return [
            "--candidate-repo", str(self.repo), "--commit", self.sha, "--tree", self.tree,
            "--manifest", str(self.m), "--manifest-sha256", w3.file_sha(self.m),
            "--artifacts-dir", str(self.art), "--harness-repo", str(self.harness),
            "--output", str(out), "--ci-summary", str(self.c),
            "--ci-summary-sha256", w3.file_sha(self.c), *extra,
        ]

    def test_metadata_cli_and_no_execution(self):
        out = self.root / "result"
        with patch.object(w3, "run_w1", side_effect=AssertionError("must not build")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(w3.main(self.args(out, "--verify-only")), 0)
        report = json.loads((out / "preflight.json").read_text())
        self.assertEqual(report["status"], "METADATA_PASS_W1_NOT_RUN")
        self.assertEqual(report["w1"]["status"], "NOT_RUN")
        self.assertEqual(report["qa05"], "NOT_RUN")
        self.assertEqual(report["ci_fields"], "REPORTED_PASS_REQUIRES_LIVE_VERIFICATION")
        self.assertEqual(report["qa05_prerequisite_fields"], "NOT_READY")
        with self.assertRaises(w3.CheckError):
            w3.main(self.args(out, "--verify-only"))

    def test_source_pin_and_archive(self):
        w3.validate_source(self.repo, self.sha, self.tree)
        w3.safe_extract(self.repo, self.sha, self.root / "source.tar", self.root / "source")
        for commit_pin, tree_pin in [(self.sha, "1" * 40), ("2" * 40, self.tree),
                                     (w3.BASE, self.tree), (w3.DONOR, self.tree)]:
            with self.subTest(pin=commit_pin), self.assertRaises(w3.CheckError):
                w3.validate_source(self.repo, commit_pin, tree_pin)
        (self.repo / "candidate.txt").write_text("dirty")
        with self.assertRaises(w3.CheckError):
            w3.validate_source(self.repo, self.sha, self.tree)

    def test_preserved_baseline_copy(self):
        path = self.repo / w3.BASELINE_FILE
        path.write_bytes(b"rewritten history")
        new_sha = commit(self.repo, "synthetic rewritten evidence")
        new_tree = run_git(self.repo, "rev-parse", "HEAD^{tree}")
        with self.assertRaisesRegex(w3.CheckError, "candidate_w1_baseline_copy_changed"):
            w3.validate_source(self.repo, new_sha, new_tree)

    def test_manifest_and_artifact_negatives(self):
        self.assertEqual(len(w3.validate_manifest(self.manifest, self.sha, self.tree, self.art)), 2)
        with self.assertRaises(w3.CheckError):
            w3.checked_json(self.m, "1" * 64)
        for data in [b'{"commit_sha":"a","commit_sha":"b"}', b'{"size":NaN}', b'{']:
            with self.subTest(data=data), self.assertRaises(w3.CheckError):
                w3.unique_json(data)
        for field, val in [("commit_sha", "4"*40), ("tree_sha", "4"*40),
                           ("cargo_lock_sha256", "5"*64), ("arch", "wrong"), ("schema", "wrong")]:
            m = json.loads(raw(self.manifest)); m[field] = val
            with self.subTest(field=field), self.assertRaises(w3.CheckError):
                w3.validate_manifest(m, self.sha, self.tree, self.art)
        for field, val in [("path", "../manifest.json"), ("path", "/etc/hosts"), ("size", True),
                           ("sha256", "6"*64), ("size", 1)]:
            m = json.loads(raw(self.manifest)); m["artifacts"]["peerpact-node"][field] = val
            with self.subTest(field=field), self.assertRaises(w3.CheckError):
                w3.validate_manifest(m, self.sha, self.tree, self.art)
        m = json.loads(raw(self.manifest)); del m["artifacts"]["peerpact-relay"]
        with self.assertRaises(w3.CheckError):
            w3.validate_manifest(m, self.sha, self.tree, self.art)
        f = self.art / "peerpact-node"
        backup = self.art / "other"
        f.rename(backup); f.symlink_to(backup)
        with self.assertRaises(w3.CheckError):
            w3.validate_manifest(self.manifest, self.sha, self.tree, self.art)
        f.unlink(); backup.rename(f)
        f.write_bytes(b"tampered")
        with self.assertRaises(w3.CheckError):
            w3.validate_manifest(self.manifest, self.sha, self.tree, self.art)

    def test_native_qa05_manifest_shape(self):
        adapter = self.art / "wake-wait-mcp.mjs"
        adapter.write_bytes(b"synthetic adapter")
        native = {
            "schema": 1, "kind": "source-candidate", "os": "linux", "arch": w3.local_arch(),
            "source": {"commit": self.sha, "tree": self.tree, "cargo_lock": w3.LOCK,
                       "m2_merge": "7"*40, "archive": "8"*64, "adapter": w3.file_sha(adapter)},
            "node": self.manifest["artifacts"]["peerpact-node"],
            "relay": self.manifest["artifacts"]["peerpact-relay"],
            "wake_wait": {"path": adapter.name, "size": adapter.stat().st_size,
                          "sha256": w3.file_sha(adapter)},
        }
        self.assertEqual(len(w3.validate_manifest(native, self.sha, self.tree, self.art)), 3)
        with patch.object(w3, "git", return_value=adapter.read_bytes()):
            w3.validate_manifest_source_adapter(native, self.repo, self.sha)
        with patch.object(w3, "git", return_value=b"tampered source"):
            with self.assertRaises(w3.CheckError):
                w3.validate_manifest_source_adapter(native, self.repo, self.sha)
        native["source"]["adapter"] = "9"*64
        with self.assertRaises(w3.CheckError):
            w3.validate_manifest(native, self.sha, self.tree, self.art)

    def test_ci_and_harness(self):
        self.assertTrue(w3.validate_harness(self.harness, self.sha, self.tree))
        self.assertFalse(w3.validate_harness(self.harness, "1"*40, self.tree))
        w3.ci_fields(self.ci, self.sha)
        for field, val in [("head_sha", "4"*40), ("conclusion", "failure"),
                           ("run_id", True), ("platform", self.ci["jobs"][1]["platform"])]:
            c = json.loads(raw(self.ci)); c["jobs"][0][field] = val
            with self.subTest(field=field), self.assertRaises(w3.CheckError):
                w3.ci_fields(c, self.sha)
        c = json.loads(raw(self.ci)); c["jobs"].pop()
        with self.assertRaises(w3.CheckError):
            w3.ci_fields(c, self.sha)

    def test_w1_exact_parser(self):
        good = libtest_result()
        self.assertEqual(w3.w1_result(good, 0)["status"], "PASS")
        lines = good.splitlines(keepends=True)
        negatives = [
            (good, 101), (b"running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored;", 0),
            (b"".join(lines[:1]+lines[2:]), 0), (good + lines[1], 0),
            (good.replace(b" ... ok", b" ... ignored", 1), 0),
            (good.replace(b"4 passed", b"5 passed"), 0),
            (good + lines[-1], 0), (good.replace(lines[1], b"test unrelated ... ok\n"), 0),
        ]
        for i, (data, code) in enumerate(negatives):
            with self.subTest(i=i):
                self.assertEqual(w3.w1_result(data, code)["status"], "FAIL")

    def test_synthetic_subprocess_archive_path(self):
        # Only synthetic fake tool executables, in private temp. Exercise the
        # real orchestration path without building or claiming a Rust result.
        cargo = self.root / "fake-cargo"
        rustc = self.root / "fake-rustc"
        cache = self.root / "cache"; cache.mkdir()
        out = self.root / "subprocess-result"; out.mkdir()
        cargo.write_text(
            "#!/usr/bin/env python3\n"
            "import os,sys,pathlib\n"
            "if sys.argv[1:] == ['--version']:\n"
            "    print('cargo 1.100.1 synthetic'); raise SystemExit(0)\n"
            f"assert sys.argv[1:] == {w3.W1_COMMAND!r}\n"
            "assert os.environ['CARGO_NET_OFFLINE']=='true'\n"
            "assert pathlib.Path('Cargo.lock').read_bytes()==b'synthetic locked bytes'\n"
            f"assert pathlib.Path({w3.W1_FILE!r}).read_bytes()==b'synthetic test-only module'\n"
            f"sys.stdout.buffer.write({libtest_result()!r})\n"
        )
        rustc.write_text("#!/usr/bin/env python3\nprint('rustc 1.100.1 synthetic')\n")
        cargo.chmod(0o700); rustc.chmod(0o700)
        result = w3.run_w1(self.repo, self.sha, out, cargo, rustc, cache)
        self.assertEqual(result["status"], "PASS")
        self.assertTrue((out / "w1.private.log").is_file())
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["w1.private.log"])

    def test_gate_only_with_exact_w1_and_live_ci_reminder(self):
        out = self.root / "full-result"
        # Synthetic stub deliberately cannot be used from the CLI; verifies
        # orchestration/report fields only, never claims real execution.
        with patch.object(w3, "run_w1", return_value=w3.w1_result(libtest_result(), 0)) as runner, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(w3.main(self.args(
                out, "--cargo", "/synthetic/cargo", "--rustc", "/synthetic/rustc",
                "--cargo-home", "/synthetic/cache",
            )), 0)
        self.assertEqual(runner.call_count, 1)
        report = json.loads((out / "preflight.json").read_text())
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["qa05"], "NOT_RUN")
        self.assertEqual(report["qa05_prerequisite_fields"],
                         "READY_FOR_LEAD_AND_LIVE_CI_VERIFICATION")
        self.assertFalse(report["release_approved"])
        out2 = self.root / "failed-result"
        with patch.object(w3, "run_w1", return_value=w3.w1_result(b"", 101)), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(w3.main(self.args(
                out2, "--cargo", "/synthetic/cargo", "--rustc", "/synthetic/rustc",
                "--cargo-home", "/synthetic/cache",
            )), 1)
        fail = json.loads((out2 / "preflight.json").read_text())
        self.assertEqual(fail["status"], "FAIL")
        self.assertEqual(fail["qa05"], "NOT_RUN")
        self.assertNotIn("qa05_prerequisite_fields", fail)


if __name__ == "__main__":
    unittest.main()
