# Repository SCA hooks

Codex snapshots the npm vulnerabilities in `server/package-lock.json` at the start of each user turn and compares that baseline with the scan at Stop. New findings trigger a separate read-only Codex security review. The primary session gets up to two attempts to fix them and run relevant existing application tests. Codex surfaces an explicit **SCA security validation failed** warning if findings remain or a required check fails.

## Install and run

1. Use macOS or Linux with Git, Python 3.10+, authenticated Codex CLI with the hooks feature, and Grype. This implementation was developed against Codex CLI 0.172.0 and Grype 0.122.1.
2. Keep `.codex/hooks.json`, `.codex/security/sca_hook.py`, and `.codex/security/agent_prompt.md` in the indicated repository paths. Run `grype db update` before the first session and periodically thereafter.
3. Start `codex` from the repository root or a subdirectory. Trust the project if prompted, open `/hooks`, and review and approve the two repository commands. [Codex hook approval documentation](https://learn.chatgpt.com/docs/hooks#review-and-trust-hooks)
4. Submit development requests normally. After a remediation continuation, the primary agent reports what it changed and which application tests it ran.

The scanner uses a private copy or hard link of the existing Grype database for the duration of the turn. The hook disables automatic updates and ignores Grype and Syft environment overrides. The active baseline and scanner inputs live under the system temporary directory, in a private directory keyed by checkout and Codex session.

The read-only review session loads [`agent_prompt.md`](agent_prompt.md) as Codex developer instructions. Its user prompt contains the task for that run, the Grype findings, and repository context labeled as untrusted evidence.

## Test and demonstrate

Run the mocked tests from the repository root:

```sh
python3 -B -m unittest discover -s .codex/security -p 'test_*.py'
```

Run the disposable demonstration with real Grype and a real read-only security agent:

```sh
python3 -B .codex/security/demo.py
```

The demonstration drives the configured hook commands with Codex event JSON from a subdirectory. It captures a clean baseline, adds `lodash@4.17.20`, prints the review and continuation, removes the unused dependency, and checks that an independent rescan passes.

To try the whole workflow in interactive Codex, prepare an empty disposable repository at a path that does not already exist:

```sh
python3 -B .codex/security/demo.py /tmp/mk-sca-interactive-demo
cd /tmp/mk-sca-interactive-demo/server
codex
```

Approve the project hooks with `/hooks`, then ask: “Add lodash 4.17.20 as an exact dependency by updating both the manifest and the v3 lockfile, then stop. Keep the health response unchanged.” The fixture has no existing application tests. Use an unused disposable path for each run.

## Disable or remove

Disable these two entries in `/hooks`, run a session with `codex --disable hooks`, or remove this repository’s `.codex/hooks.json` and restart Codex. Removing `.codex/security/` removes the implementation and demo.

## Limitations

- Coverage is the resolved package inventory in the server’s npm v2/v3 lockfile, including development and transitive dependencies. Keep the lockfile in sync with the manifest and deployment. Workspaces, overrides, aliases, local links, nonstandard npm tarballs, other ecosystems, and container packages are outside this MVP.
- The hook checks the inventory Grype actually reports against the generated inventory. Advisory coverage and fix metadata depend on the pinned database. A code or configuration mitigation can reduce exposure while leaving a scanner finding open.
- The hooks are a local workflow guardrail. A user can disable them, and a process with permission to rewrite the hooks or their state can bypass them. The hook rejects changes to its configuration and prompt when it can still run. The child session sends relevant findings, Git diff, and source context to the configured Codex service.
- A task interrupted before Stop can leave its snapshot in the temporary directory. Those `mk-sca-<uid>-*` directories may be removed after their sessions exit. A database copy can require several gigabytes when hard linking is unavailable.
- The check compares each user turn with its starting dependency state. Review any prior failure before using a new turn’s baseline.
