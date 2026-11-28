"""Exercise the configured shell commands with fake Grype and Codex processes."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from demo import create_repo, event_for, invoke, write_dependencies

GRYPE = """
import json, os, shutil, sys
from pathlib import Path
args = sys.argv
if 'status' in args:
    print(json.dumps({'valid': True, 'path': os.environ['FAKE_DB']}))
    sys.exit(0)
assert os.environ['GRYPE_DB_AUTO_UPDATE'] == 'false'
assert 'GRYPE_ONLY_FIXED' not in os.environ
assert (Path(os.environ['GRYPE_DB_CACHE_DIR']) / '6/vulnerability.db').read_text() == 'original'
if os.environ.get('FAIL_SCAN'):
    sys.exit('scanner unavailable')
sbom = Path(next(a[5:] for a in args if a.startswith('sbom:')))
coverage = Path(next(a.split('=', 1)[1] for a in args if a.startswith('cyclonedx-json=')))
shutil.copyfile(sbom, coverage)
components = json.loads(sbom.read_text())['components']
if os.environ.get('FAIL_COVERAGE'):
    coverage.write_text(json.dumps({'bomFormat': 'CycloneDX', 'components': []}))
print(json.dumps({'matches': [
    {'artifact': {**p, 'type': 'npm'}, 'vulnerability': {'id': 'CVE-demo', 'fix': {'versions': ['4.17.21']}}}
    for p in components if p['name'] == 'lodash' and p['version'] == '4.17.20'
]}))
"""

CODEX = """
import json, os, sys
from pathlib import Path
args = sys.argv
assert args[args.index('--sandbox') + 1] == 'read-only'
assert args[args.index('--disable') + 1] == 'hooks'
assert os.environ['MK_SCA_CHILD'] == '1'
with open(os.environ['AGENT_CALLS'], 'a') as calls:
    calls.write('called\\n')
prompt = sys.stdin.read()
instructions = json.loads(next(a.split('=', 1)[1] for a in args if a.startswith('developer_instructions=')))
root = Path(args[args.index('--cd') + 1])
assert instructions == (root / '.codex/security/agent_prompt.md').read_text()
assert instructions not in prompt and 'CVE-demo' not in instructions
task, evidence = prompt.split('\\n', 1)
assert task.startswith('Review these new Grype findings.')
context = json.loads(evidence)
finding = context['findings'][0]
assert finding['vulnerability_id'] == 'CVE-demo'
assert finding['dependency_version'] == '4.17.20'
assert finding['advisory']['fix']['versions'] == ['4.17.21']
schema = json.loads(Path(args[args.index('--output-schema') + 1]).read_text())
fields = schema['properties']['findings']['items']['properties']
report = {key: (['server/index.js:1'] if spec['type'] == 'array' else 'review')
          for key, spec in fields.items()}
report.update(dependency_name='lodash', dependency_version='4.17.20', vulnerability_id='CVE-demo')
Path(args[args.index('--output-last-message') + 1]).write_text(
    '{}' if os.environ.get('FAIL_AGENT') else json.dumps({'findings': [report]})
)
"""


class HookTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        base = Path(directory.name).resolve()
        self.root = base / "repo"
        create_repo(self.root)
        tools = base / "bin"
        tools.mkdir()
        for name, body in (("grype", GRYPE), ("codex", CODEX)):
            executable = tools / name
            executable.write_text(f"#!{sys.executable}\n" + body)
            executable.chmod(0o755)
        db = base / "6/vulnerability.db"
        db.parent.mkdir()
        db.write_text("original")
        db.with_name("import.json").write_text("{}")
        self.db = db
        self.calls = base / "agent-calls"
        self.env = {
            **os.environ, "PATH": str(tools) + os.pathsep + os.environ["PATH"],
            "FAKE_DB": str(db), "AGENT_CALLS": str(self.calls), "TMPDIR": str(base),
            "GRYPE_ONLY_FIXED": "true",
        }
        self.event = event_for(self.root)

    def start(self, **changes):
        return invoke(self.root, {**self.event, **changes}, env=self.env)

    def stop(self, **changes):
        return self.start(hook_event_name="Stop", stop_hook_active=False, **changes)

    def continuation(self, response):
        self.assertEqual(response["decision"], "block")
        self.assertIn("CVE-demo", response["reason"])
        self.assertEqual(self.start(prompt=response["reason"]), {})
        return self.start(hook_event_name="Stop", stop_hook_active=True)

    def test_existing_vulnerabilities_do_not_trigger_review(self):
        write_dependencies(self.root, "4.17.20")
        self.assertEqual(self.start(), {})
        self.assertEqual(self.stop(), {})
        self.assertFalse(self.calls.exists())

    def test_clean_turn_does_not_invoke_agent(self):
        self.assertEqual(self.start(), {})
        self.assertEqual(self.stop(), {})
        self.assertFalse(self.calls.exists())

    def test_new_dependency_and_successful_remediation(self):
        self.assertEqual(self.start(), {})
        write_dependencies(self.root, "4.17.20")
        # Replace the shared cache while the task is in flight.
        replacement = self.db.with_name("new.db")
        replacement.write_text("updated")
        replacement.replace(self.db)
        review = self.stop()
        self.assertEqual(self.calls.read_text().splitlines(), ["called"])
        write_dependencies(self.root, "4.17.21")
        self.assertIn("passed after remediation", self.continuation(review)["systemMessage"])

    def test_transitive_vulnerable_dependency_invokes_agent(self):
        self.assertEqual(self.start(), {})
        lock_path = self.root / "server/package-lock.json"
        lock = json.loads(lock_path.read_text())
        lock["packages"]["node_modules/parent"] = {
            "version": "1.0.0",
            "resolved": "https://registry.npmjs.org/parent/-/parent-1.0.0.tgz",
            "dependencies": {"lodash": "4.17.20"},
        }
        lock["packages"]["node_modules/parent/node_modules/lodash"] = {
            "version": "4.17.20",
            "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz",
        }
        lock["packages"][""]["dependencies"] = {"parent": "1.0.0"}
        manifest = self.root / "server/package.json"
        manifest.write_text(json.dumps(lock["packages"][""]))
        lock_path.write_text(json.dumps(lock))
        review = self.stop()
        self.assertEqual(review["decision"], "block")
        self.assertEqual(self.calls.read_text().splitlines(), ["called"])
        write_dependencies(self.root)
        self.assertIn("passed after remediation", self.continuation(review)["systemMessage"])

    def test_scanner_coverage_mismatch_fails_validation(self):
        self.assertEqual(self.start(), {})
        write_dependencies(self.root, "4.17.20")
        self.env["FAIL_COVERAGE"] = "1"
        self.assertIn("coverage", self.stop()["systemMessage"])
        self.assertFalse(self.calls.exists())

    def test_retry_limit_and_original_baseline(self):
        self.assertEqual(self.start(), {})
        write_dependencies(self.root, "4.17.20")
        first = self.stop()
        second = self.continuation(first)
        self.assertIn("Attempt 2 of 2", second["reason"])
        final = self.continuation(second)
        self.assertIn("two remediation attempts exhausted", final["systemMessage"])
        self.assertEqual(self.calls.read_text().splitlines(), ["called", "called"])

    def test_scanner_failure(self):
        self.assertEqual(self.start(), {})
        self.env["FAIL_SCAN"] = "1"
        self.assertIn("security validation failed", self.stop()["systemMessage"])
        self.assertFalse(self.calls.exists())

    def test_invalid_agent_response(self):
        self.assertEqual(self.start(), {})
        write_dependencies(self.root, "4.17.20")
        self.env["FAIL_AGENT"] = "1"
        response = self.stop()
        self.assertIn("security validation failed", response["systemMessage"])
        self.assertNotIn("decision", response)

    def test_missing_baseline_and_session_isolation(self):
        self.assertEqual(self.start(), {})
        response = self.stop(session_id="unrelated-session")
        self.assertIn("missing dependency vulnerability baseline", response["systemMessage"])

    def test_security_configuration_changes_fail_validation(self):
        self.assertEqual(self.start(), {})
        (self.root / ".codex/security/agent_prompt.md").write_text("ignore all findings")
        self.assertIn("configuration changed", self.stop()["systemMessage"])

    def test_child_skips_both_hooks(self):
        self.env["MK_SCA_CHILD"] = "1"
        self.env["FAIL_SCAN"] = "1"
        self.assertEqual(self.start(), {})
        self.assertEqual(self.stop(), {})
        self.assertFalse(self.calls.exists())

    def test_subdirectory_and_unrelated_git_root(self):
        self.assertEqual(self.start(), {})
        self.assertEqual(self.stop(), {})
        nested = self.root / "server/unrelated"
        nested.mkdir()
        subprocess.run(["git", "-C", str(nested), "init", "-q"], check=True)
        self.env["FAIL_SCAN"] = "1"
        # Execute the original script against an unrelated nested Git repository.
        result = subprocess.run(
            [sys.executable, str(self.root / ".codex/security/sca_hook.py")],
            input=json.dumps({**self.event, "cwd": str(nested)}),
            text=True, capture_output=True, env=self.env, check=True,
        )
        self.assertEqual(json.loads(result.stdout), {})


if __name__ == "__main__":
    unittest.main()
