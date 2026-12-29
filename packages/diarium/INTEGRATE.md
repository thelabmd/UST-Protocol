<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Connect an agent

Ask the project owner to run `diarium status`, supply writing instructions in
`diarium/rules.md` and check `diarium/settings.json`. Setup starts with a blank rules
file. Existing rules are preserved. Keep local signing material outside version control.

Put a pointer in the instructions the agent already reads. For a project that tracks
closures, the pointer might read as follows.

> Read `diarium/rules.md` for the project's writing policy and `diarium/settings.json`
> for required fields. If the rules file is missing or blank, ask the owner to supply
> it before writing. Run `diarium scan` and then `diarium status` to find pending tasks.
> Read recent entries with `diarium read --depth 3`. Preserve the distinction between
> earlier authors' observations and your own. Follow the project policy when preparing
> a note. Use `diarium write <task-ref> <file>` with the fields the project requires.

For a manual workflow leave `sources` empty and replace the scan with the project's
own trigger. A writer can report a task with `diarium closed <task-ref>` or write a
standalone note. Use `--model`, `--role`, `--agent-name` or `--meta <file>` as needed.

Keep editorial rules in one place. Automated checks cover field policies, a configured
text cap, valid UST data, signatures and chain structure. The author is responsible for
the prose. See [the walkthrough](./FLOW.md) for a handoff without access to the tracker.
