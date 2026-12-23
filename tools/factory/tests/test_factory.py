from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# The core pytest environment need not install the independent factory project.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zero_dev_factory.cli import main
from zero_dev_factory.documentation import check_docs, docs_impact
from zero_dev_factory.repository import changed_paths, find_repo, snapshot
from zero_dev_factory.verification import (
    Check,
    execute_check,
    load_blind_report,
    plan,
    run_verification,
)


def html(body: str = "", title: str = "Guide") -> str:
    return (
        '<!doctype html><html lang="en"><head><title>'
        + title
        + '</title></head><body><nav><a href="index.html">Index</a></nav>'
        + "<main><h1>Guide</h1>"
        + body
        + "</main></body></html>"
    )


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="factory-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.repo = self.root / "repo"
        self.repo.mkdir()
        (self.repo / "src").mkdir()
        (self.repo / "src/app.py").write_text("answer = 42\n")
        (self.repo / ".gitignore").write_text("__pycache__/\n")
        self.git("init", "-q")
        self.git("add", ".")
        self.git(
            "-c",
            "user.name=Factory Test",
            "-c",
            "user.email=factory@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "-qm",
            "baseline",
        )
        self.docs = self.root / "docs"
        self.docs.mkdir()
        self.write_doc("index.html", html())
        self.map([{"id": "app", "page": "index.html", "sources": ["src"]}])

    def git(self, *args):
        return (
            subprocess.run(["git", "-C", str(self.repo), *args], check=True, capture_output=True)
            .stdout.decode()
            .strip()
        )

    def write_doc(self, name, content):
        target = self.docs / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def map(self, components):
        (self.docs / "components.json").write_text(
            json.dumps({"version": 1, "components": components})
        )

    def check(self):
        return check_docs(self.repo, self.docs)

    def fake_check(
        self, output, xml="<testsuite><testcase name='works'/></testsuite>", returncode=0, extra=""
    ):
        code = (
            "from pathlib import Path; import sys; print('actual check output'); "
            f"Path({str(output / 'case.xml')!r}).write_text({xml!r}); "
            + extra
            + f"sys.exit({returncode})"
        )
        return Check("case", (sys.executable, "-c", code), ("src",), "case.xml")

    def blind(self):
        target = self.root / "observations.json"
        target.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "model": "external-model",
                    "configuration": {"mode": "test"},
                    "budget": {"turns": 1},
                    "source_revision": "external-revision",
                    "results": [
                        {
                            "name": "external-case",
                            "status": "failed",
                            "observation": "Observed failure | inconclusive cause",
                        }
                    ],
                }
            )
        )
        return load_blind_report(target)


class DocumentationTests(Fixture):
    def test_valid_semantic_page(self):
        self.assertEqual(self.check()["status"], "passed")

    def test_local_and_encoded_anchors(self):
        self.write_doc(
            "index.html", html('<a href="#section%20one">Read</a><h2 id="section one">Details</h2>')
        )
        self.assertEqual(self.check()["errors"], [])
        self.write_doc("index.html", html('<a href="#missing">Broken</a>'))
        self.assertTrue(any("Missing anchor" in e for e in self.check()["errors"]))

    def test_cross_page_and_root_relative_links(self):
        self.write_doc("index.html", html('<a href="part/">Part</a>'))
        self.write_doc("part/index.html", html('<a href="/index.html">Home</a>'))
        self.assertEqual(self.check()["errors"], [])

    def test_broken_link(self):
        self.write_doc("index.html", html('<a href="missing.html">Missing</a>'))
        self.assertTrue(any("Missing link target" in e for e in self.check()["errors"]))

    def test_duplicate_anchor_and_bad_structure(self):
        self.write_doc("index.html", html('<p id="same"></p><p id="same"></p><b>'))
        errors = self.check()["errors"]
        self.assertTrue(any("Duplicate id" in e for e in errors))
        self.assertTrue(any("Mismatched" in e or "Unclosed" in e for e in errors))

    def test_orphan_and_missing_component_index(self):
        self.write_doc("part/orphan.html", html())
        errors = self.check()["errors"]
        self.assertTrue(any("Unreachable" in e for e in errors))
        self.assertTrue(any("parent directory" in e for e in errors))

    def test_encoded_traversal_and_file_scheme(self):
        (self.root / "outside.html").write_text("outside")
        self.write_doc(
            "index.html",
            html('<a href="%2e%2e/outside.html">Outside</a><a href="file:///etc/passwd">File</a>'),
        )
        errors = self.check()["errors"]
        self.assertTrue(any("escapes" in e for e in errors))
        self.assertTrue(any("Unsupported URL scheme" in e for e in errors))

    def test_external_links_not_fetched(self):
        self.write_doc(
            "index.html", html('<a href="https://does-not-exist.invalid/#missing">Web</a>')
        )
        self.assertEqual(self.check()["errors"], [])

    def test_symlink_outside_docs_rejected(self):
        external = self.root / "outside.html"
        external.write_text(html())
        (self.docs / "link.html").symlink_to(external)
        self.assertTrue(any("escapes" in e for e in self.check()["errors"]))

    def test_missing_source_reference(self):
        self.write_doc("index.html", html('<code data-source="src/missing.py">Missing</code>'))
        self.assertTrue(any("missing source reference" in e for e in self.check()["errors"]))

    def test_component_page_and_related_validation(self):
        self.map([{"id": "app", "page": "missing.html", "sources": ["src"]}])
        self.assertEqual(self.check()["status"], "failed")
        self.map([{"id": "app", "page": "index.html", "sources": ["src"], "related": ["unknown"]}])
        self.assertTrue(any("Unknown related" in e for e in self.check()["errors"]))

    def test_impact_prefix_boundary_and_related_cycle(self):
        self.map(
            [
                {"id": "app", "page": "index.html", "sources": ["src"], "related": ["other"]},
                {"id": "other", "page": "index.html", "sources": ["other"], "related": ["app"]},
            ]
        )
        result = docs_impact(self.repo, self.docs, ["src/app.py", "src-not-app/file.py"], "HEAD")
        self.assertEqual([x["component"] for x in result["affected"]], ["app", "other"])
        self.assertEqual(result["unmapped_paths"], ["src-not-app/file.py"])
        self.assertEqual(result["affected"][1]["reason"], "related component")


class RepositoryTests(Fixture):
    def test_comparison_ref_cannot_inject_git_options(self):
        target = self.root / "should-not-be-written"
        with self.assertRaises(ValueError):
            changed_paths(self.repo, f"--output={target}")
        self.assertFalse(target.exists())

    def test_find_root_from_nested_directory(self):
        self.assertEqual(find_repo(self.repo / "src"), self.repo)

    def test_dirty_content_and_untracked_change_fingerprint(self):
        baseline = snapshot(self.repo)
        (self.repo / "src/app.py").write_text("answer = 43\n")
        dirty = snapshot(self.repo)
        self.assertNotEqual(baseline["sha256"], dirty["sha256"])
        self.assertEqual(dirty["changed_paths"], ["src/app.py"])
        (self.repo / "new.txt").write_text("new")
        self.assertNotEqual(dirty["sha256"], snapshot(self.repo)["sha256"])

    def test_staged_deleted_and_untracked_impact(self):
        (self.repo / "src/app.py").unlink()
        (self.repo / "new.txt").write_text("new")
        self.git("add", "src/app.py")
        self.assertEqual(changed_paths(self.repo), ["new.txt", "src/app.py"])

    def test_rename_retains_old_and_new_source_paths(self):
        (self.repo / "src/app.py").rename(self.repo / "src/renamed.py")
        self.git("add", ".")
        self.assertEqual(changed_paths(self.repo), ["src/app.py", "src/renamed.py"])


class VerificationTests(Fixture):
    def test_all_profile_explicitly_excludes_live(self):
        checks = plan(["all"], self.root / "output")
        self.assertEqual(len(checks), 8)
        self.assertTrue(all("test_docker_workers.py" not in " ".join(c.argv)
                            for c in checks))
        self.assertTrue(all("regression" not in " ".join(c.argv) for c in checks))
        for check in checks:
            if "pytest" in check.argv:
                self.assertIn("not live", check.argv[check.argv.index("-m") + 1])
                self.assertIn("--no-sync", check.argv)

    def test_actual_success_creates_source_bound_pr_report(self):
        output = self.root / "output"
        with patch("zero_dev_factory.verification.plan", return_value=[self.fake_check(output)]):
            result = run_verification(self.repo, ["unit"], output, 10)
        self.assertEqual(result["status"], "passed")
        self.assertEqual(result["checks"][0]["counts"]["passed"], 1)
        self.assertIn("actual check output", (output / "case.log").read_text())
        saved = json.loads((output / "result.json").read_text())
        self.assertEqual(saved["source_before"], saved["source_after"])
        self.assertIn("CLI journey: not executed", (output / "report.md").read_text())

    def test_junit_failure_cannot_hide_behind_zero_exit(self):
        output = self.root / "output"
        output.mkdir()
        check = self.fake_check(output, "<testsuite><testcase><failure/></testcase></testsuite>")
        self.assertEqual(execute_check(check, self.repo, output, 10)["status"], "failed")

    def test_required_skips_are_inconclusive(self):
        output = self.root / "output"
        with patch(
            "zero_dev_factory.verification.plan",
            return_value=[
                self.fake_check(output, "<testsuite><testcase><skipped/></testcase></testsuite>")
            ],
        ):
            result = run_verification(self.repo, ["e2e"], output, 10)
        self.assertEqual(result["status"], "incomplete")
        self.assertEqual(result["checks"][0]["status"], "inconclusive")

    def test_missing_junit_is_not_success(self):
        output = self.root / "output"
        output.mkdir()
        check = Check("missing", (sys.executable, "-c", "print('no report')"), (), "missing.xml")
        self.assertEqual(execute_check(check, self.repo, output, 10)["status"], "inconclusive")

    def test_zero_cases_is_not_success(self):
        output = self.root / "output"
        output.mkdir()
        check = self.fake_check(output, "<testsuite/>")
        self.assertEqual(execute_check(check, self.repo, output, 10)["status"], "inconclusive")

    def test_missing_prerequisite_is_blocked_with_log(self):
        output = self.root / "output"
        output.mkdir()
        check = Check("missing", (sys.executable, "-c", "raise AssertionError"), ("absent",))
        result = execute_check(check, self.repo, output, 10)
        self.assertEqual(result["status"], "blocked")
        self.assertIn("absent", Path(result["log"]).read_text())

    def test_timeout_preserves_report(self):
        output = self.root / "output"
        check = Check("slow", (sys.executable, "-c", "import time; time.sleep(30)"), ())
        with patch("zero_dev_factory.verification.plan", return_value=[check]):
            result = run_verification(self.repo, ["unit"], output, 1)
        self.assertEqual(result["checks"][0]["status"], "inconclusive")
        self.assertTrue((output / "report.md").exists())

    def test_source_mutation_makes_result_stale(self):
        output = self.root / "output"
        code = f"Path({str(self.repo / 'src/app.py')!r}).write_text('changed'); "
        with patch(
            "zero_dev_factory.verification.plan", return_value=[self.fake_check(output, extra=code)]
        ):
            result = run_verification(self.repo, ["unit"], output, 10)
        self.assertEqual(result["status"], "stale")

    def test_failed_blind_observation_is_informational(self):
        output = self.root / "output"
        with patch("zero_dev_factory.verification.plan", return_value=[self.fake_check(output)]):
            result = run_verification(self.repo, ["unit"], output, 10, self.blind())
        self.assertEqual(result["status"], "passed")
        self.assertTrue(result["blind_evaluation"]["non_deterministic"])
        self.assertTrue((output / "blind.json").exists())
        report = (output / "report.md").read_text()
        self.assertIn("informational and non-deterministic", report)
        self.assertIn("not executed or independently verified", report)

    def test_previous_output_cannot_be_reused(self):
        output = self.root / "output"
        output.mkdir()
        with self.assertRaises(FileExistsError):
            run_verification(self.repo, ["unit"], output, 10)

    def test_malformed_blind_input_rejected(self):
        file = self.root / "invalid.json"
        file.write_text('{"schema_version": 1, "results": []}')
        with self.assertRaises(ValueError):
            load_blind_report(file)


class CliTests(Fixture):
    def invoke(self, args):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            code = main(["--repo", str(self.repo), "--json", *args])
        return code, json.loads(stream.getvalue())

    def test_dry_run_does_not_create_artifacts_or_execute(self):
        output = self.root / "not-created"
        with patch("zero_dev_factory.cli.run_verification", side_effect=AssertionError):
            code, result = self.invoke(["verify", "--dry-run", "--output", str(output)])
        self.assertEqual(code, 0)
        self.assertEqual(result["status"], "planned")
        self.assertFalse(output.exists())

    def test_output_inside_checkout_rejected(self):
        code, result = self.invoke(["verify", "--output", str(self.repo / "output")])
        self.assertEqual(code, 2)
        self.assertIn("outside", result["errors"][0])

    def test_docs_failure_exit_code_and_explicit_root(self):
        self.write_doc("index.html", html('<a href="absent.html">Broken</a>'))
        code, result = self.invoke(["--docs-root", str(self.docs), "docs", "check"])
        self.assertEqual(code, 1)
        self.assertEqual(result["status"], "failed")

    def test_docs_impact_supports_explicit_paths(self):
        code, result = self.invoke(
            ["--docs-root", str(self.docs), "docs", "impact", "--paths", "src/app.py"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(result["affected"][0]["component"], "app")


if __name__ == "__main__":
    unittest.main()
