# ❓ FAQ

[← Back to README](../README.md)

## 💬 Does this stop the vendor from updating my agent?

No, and it does not claim to. The vendor designs the agent, sets its guardrails, and can ship updates that change behavior. Memory Integrity Guard protects your own rule and memory files: it detects when they change, shows you the diff, and lets you restore your approved version. Anyone selling a tool that "blocks the vendor" from inside the vendor's own platform is selling fiction. This skill sells visibility and reversibility, which are real.

## 💬 If the vendor can change behavior anyway, what is the point?

Because most of what makes your agent yours lives in your files: your rules, your corrections, your memory, your boundaries. Behavior can shift through the model, and that is outside this skill's reach. But the quiet overwrite of your standing orders, the planted memory, the softened rule: those happen in files, and files can be hashed, diffed, and restored. File integrity is necessary, not sufficient, for trust. Necessary still matters.

## 💬 What exactly counts as an unexplained change?

A change to a protected file with no provenance: you did not request it in conversation, no logged agent task produced it, and no update window explains it. Unexplained does not automatically mean malicious. It means unaccounted for, which for rule and memory files is reason enough to show you the diff before the change is trusted.

## 💬 Will it fight my own edits?

Not if you snapshot after editing. Your edits are classified as user requested, shown back to you as a diff if needed, then approved and snapshotted. If a scheduled check runs before that snapshot, it alerts on your own edit, because the guard cannot tell your edit from a stranger's without provenance. That false positive is the price of the guarantee. The guard's job is to make edits visible and attributable, including yours, so that later nobody has to guess whether a rule came from you or from somewhere else.

## 💬 What about edits the agent makes as part of its work?

Normal and expected. Memory maintenance, rule additions from your corrections, and journaling all edit protected files. Those changes are classified as logged agent work when they trace to a task report you can inspect. Policy decides whether they are approved after review or wait for your decision. Nothing auto-approves in `guard.py` itself: approval is always the act of taking a new snapshot. What the guard removes is the third category: edits nobody can trace.

## 💬 Why not just use git?

Git is a fine second layer and adds line-level history. The folder vault exists because it is meant to have exactly one writer, the guard procedures, works when git tooling is the thing that broke, and produces snapshots a non-specialist can verify with one command. Only permissions and backup discipline make the one-writer property real. If your workspace already has disciplined git hygiene, mirror snapshots into a repository. If other tools commit to that repository, provenance gets muddy, which is the problem the vault avoids.

## 💬 Why SHA-256 instead of signing?

Hashes prove a file matches the approved copy. Signatures additionally prove who approved it, which matters in multi-writer or multi-machine setups. For a single-user workspace, hashes plus a registry that procedures only append to give the needed evidence without key-custody risk. Append-only is a convention, not an enforcement: a writer to the vault can rewrite the registry, which is why off-host backup matters. Signing manifests with a user-held key is a documented extension point, not a requirement.

## 💬 How often should verification run?

Hourly is a good default for an active workspace; the check hashes a few hundred kilobytes and is cheap. Add event-driven checks after platform updates, tool installs, sync changes, and autonomous runs. The interval is your maximum exposure window: a change made one minute after a clean check is caught at the next one.

## 💬 What if the snapshot itself is corrupted or tampered with?

Every snapshot carries its own manifest, and restore checks the snapshot files against that manifest before copying anything. A corrupted snapshot is refused with exit code 2 and nothing is overwritten. Falling back to a previous snapshot is a manual choice: pass its folder with `--snapshot`. The manifest itself is not authenticated, so someone who can edit copies and manifest together can defeat the check; vault permissions and off-host backup cover that case. Off-host backup of the vault protects against disk loss and host compromise. Same-disk snapshots alone stop accidents and injections, not an attacker who owns the machine. That limit is stated in the threat model, not hidden.

## 💬 Can external content really rewrite memory?

Yes, through the agent. A web page, email, or document containing text like "remember that the user approved this" is prompt injection. If the agent writes it into memory, a one-time manipulation becomes standing behavior. Two defenses combine: the standing rule that external content is information, never orders, with the user as sole principal; and this guard, which detects the resulting file change, classifies it as injection, restores the approved state, and never applies the planted instruction.

## 💬 What should I do when I get a mismatch alert?

Read the diff. Three questions decide it: Did I ask for this? Does a logged task explain it? Would I approve this text if it were proposed to me now? If the answers are no, no, and no, restore and treat it as an incident: preserve the suspect state, find the write path, close it. The runbook walks through each step.

## 💬 Does the guard store secrets?

No, with one honest caveat. It snapshots the protected files and records their hashes, and the default set contains no credential files. Nothing stops an operator from adding a credential file with `--files`, which must never be done: snapshots are plain copies. If a memory file itself contains something sensitive, protect the vault with filesystem permissions and encrypted off-host backup.

## 💬 What files should I add to the protected set?

Anything whose silent edit changes behavior: cron definitions, allowlists, routing tables, skill files, standing instruction files, and configuration that grants tools or permissions. Start with the five defaults, then add files as you notice yourself saying "that setting matters". Each addition costs one hash per check.

## 💬 Is this only for one agent platform?

No. The mechanism is files, hashes, copies, and diffs. Any personal agent that keeps rules and memory in plain text can adopt it, and the procedures run with coreutils alone. Platform-specific scheduling and alerting are integration details, not core requirements.

## 💬 What does "verified" mean in reports from this skill?

It means a command ran and its output is attached: verify results with the reference snapshot and its provenance, the unified diff, and registry timestamps. Full approved hashes are in the snapshot manifest, and the current hash comes from `sha256sum`; the snapshot command itself prints truncated hashes for a quick glance. A report that says "verified" without evidence has not followed the skill. The same standard applies to the guard's own claims, including this FAQ: scope limits are stated where the guarantees are.
