"""Run a disposable SCA demonstration with real Grype and a real Codex review."""

import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent


def create_repo(root):
    security = root / ".codex/security"
    security.mkdir(parents=True)
    shutil.copyfile(HERE.parent / "hooks.json", security.parent / "hooks.json")
    for name in ("sca_hook.py", "agent_prompt.md"):
        shutil.copyfile(HERE / name, security / name)
    (root / "server").mkdir()
    (root / "server/index.js").write_text("exports.health = () => 'ok';\n")
    write_dependencies(root)
    git = ["git", "-C", str(root)]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "server"], check=True)


def write_dependencies(root, lodash=None):
    manifest = {"name": "sca-demo", "version": "1.0.0"}
    packages = {"": manifest}
    if lodash:
        manifest["dependencies"] = {"lodash": lodash}
        packages["node_modules/lodash"] = {
            "version": lodash,
            "resolved": f"https://registry.npmjs.org/lodash/-/lodash-{lodash}.tgz",
        }
    for name, obj in (
        ("package.json", manifest),
        ("package-lock.json", {"lockfileVersion": 3, **manifest, "packages": packages}),
    ):
        (root / "server" / name).write_text(json.dumps(obj, indent=2) + "\n")


def invoke(root, event, *, env=None):
    config = json.loads((root / ".codex/hooks.json").read_text())
    command = config["hooks"][event["hook_event_name"]][0]["hooks"][0]["command"]
    result = subprocess.run(
        command, shell=True, cwd=event["cwd"], input=json.dumps(event),
        text=True, stdout=subprocess.PIPE, env=env, check=True,
    )
    return json.loads(result.stdout)


def event_for(root):
    return {
        "session_id": str(uuid.uuid4()), "turn_id": str(uuid.uuid4()),
        "cwd": str(root / "server"), "hook_event_name": "UserPromptSubmit",
        "prompt": "Add the requested feature while preserving the health response.",
    }


def main():
    if len(sys.argv) == 2:
        root = Path(sys.argv[1]).resolve()
        root.mkdir()
        create_repo(root)
        print(root)
        return

    with tempfile.TemporaryDirectory(prefix="mk-sca-demo-") as directory:
        root = Path(directory)
        create_repo(root)
        event = event_for(root)
        baseline = invoke(root, event)
        if baseline:
            raise SystemExit(baseline)
        write_dependencies(root, "4.17.20")
        stop = {**event, "hook_event_name": "Stop", "stop_hook_active": False}
        review = invoke(root, stop)
        print(json.dumps(review, indent=2), flush=True)
        if review.get("decision") != "block":
            raise SystemExit("Expected a remediation recommendation for lodash 4.17.20.")
        continuation = invoke(root, {**event, "prompt": review["reason"]})
        if continuation:
            raise SystemExit(continuation)
        # The fixture never uses lodash, so remove it from both dependency files.
        write_dependencies(root)
        final = invoke(root, {**stop, "stop_hook_active": True})
        print(json.dumps(final, indent=2))
        if final.get("systemMessage") != "SCA validation passed after remediation.":
            raise SystemExit("Expected the independent rescan to pass.")


if __name__ == "__main__":
    main()
