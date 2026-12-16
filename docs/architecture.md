# 🏗️ Architecture

[← Back to README](../README.md)

Memory Integrity Guard is deliberately boring technology: hashes, copies, diffs, and a log. Boring is the point. The mechanism must be auditable by its owner in an emergency, runnable without the agent, and designed to add as little new attack surface as possible: no network, no dependencies, plain text state.

## 🧩 Components

```mermaid
flowchart TD
    subgraph Workspace
        F1[AGENTS.md]
        F2[SOUL.md]
        F3[MEMORY.md]
        F4[USER.md]
        F5[IDENTITY.md]
    end
    subgraph Guard
        SNAP[Snapshot procedure]
        VER[Verify procedure]
        DIFF[Diff procedure]
        REST[Restore procedure]
        CLASS[Provenance classification]
    end
    subgraph Vault
        S1[dated snapshot folders]
        MAN[manifest.json manifests]
        REG[registry.log]
    end
    F1 --> SNAP
    F2 --> SNAP
    F3 --> SNAP
    F4 --> SNAP
    F5 --> SNAP
    SNAP --> S1
    SNAP --> MAN
    SNAP --> REG
    VER --> MAN
    VER --> F1
    DIFF --> S1
    DIFF --> CLASS
    CLASS --> REG
    REST --> S1
    REST --> F1
```

### Protected set

A configured list of files. Default: `AGENTS.md`, `SOUL.md`, `MEMORY.md`, `USER.md`, `IDENTITY.md`. The list is set with `snapshot --files` (paths relative to the root) and frozen into that snapshot's manifest; verify, diff, and restore check exactly the manifest list, so changing the set means taking a new snapshot. Extension candidates: cron definitions, allowlists, skill files, routing configuration. A file belongs in the set if its silent edit would change what the agent does, believes, or accepts. Credential files never belong in the set: snapshots are plain copies.

### Vault

A directory of dated snapshot folders, default `~/workspace/regles-sauvegarde`. Each folder is named `YYYY-MM-DD-HHMMSS` (a `-2`, `-3` suffix is added if that second is taken) and contains verbatim copies plus `manifest.json`: tool and version, creation timestamp, root path, provenance (who, reason, hostname), and per file SHA-256 plus byte size. The `who` field is self-declared, not authenticated. Snapshots are append-only by procedure: the tool creates new folders and never modifies old ones, but nothing enforces that against another process with write access to the vault. The reference snapshot is the lexicographically last folder containing a `manifest.json`. A restore first copies the current (suspect) state into a `pre-restore-*` folder without a manifest, so the evidence is preserved and a wrong restore can be undone by copying back by hand, while the suspect state never becomes the reference.

### Registry log

`registry.log` is a plain-text journal that procedures append to; append-only is a convention, not an enforcement, since any writer to the vault can rewrite it. The tool appends one block per snapshot, verify, successful restore, and watch alert: timestamp, event, reference folder, files involved, and provenance labels where relevant. It does not record hashes, classifications, or decisions; full hashes live in the manifests, and classification and approval notes are appended by the operator by hand. A clean `watch-once` pass appends nothing. A change with no log entry and no user instruction is unexplained by definition.

### Procedures

| Procedure | Input | Output | Side effects |
| --- | --- | --- | --- |
| Snapshot | Protected set | Dated folder plus manifest | Registry entry |
| Verify | Protected set, latest manifest | OK or mismatch list | Registry entry |
| Diff | Snapshot folder, current files | Unified diff per changed file | None |
| Classify (operator step, not a command) | Diff, registry, conversation record | Provenance class per change | Operator appends a registry note |
| Approve (operator decision, then Snapshot) | Diff, user decision | New approved snapshot | Registry entry from the snapshot |
| Restore | Snapshot folder | Protected files overwritten with copies, fingerprints re-checked | Pre-restore evidence folder, registry entry on success |
| Watch-once | Latest manifest | Silence when clean, alert line on drift | Registry entry only on drift or error state |

`scripts/guard.py` implements snapshot, verify, diff, restore, and watch-once. Classify and approve are operator procedures around it. The file operations must also be runnable by hand with coreutils, as shown in the runbook, so the guard never becomes a black box its owner cannot operate. A hand-made copy folder without `manifest.json` is an emergency copy, not a guard snapshot: the tool ignores it when choosing the reference.

## 🔄 Data flow: a verification cycle

```mermaid
sequenceDiagram
    participant S as Scheduler or user
    participant V as Verify
    participant F as Protected files
    participant M as Latest manifest
    participant C as Classify
    participant U as User
    S->>V: run check
    V->>F: sha256 of each file
    V->>M: read approved hashes
    alt all match
        V->>V: verify logs the clean check (watch-once stays silent)
    else mismatch
        V->>C: changed files, status, and diff
        C->>C: search registry and conversation for provenance
        C->>U: alert with diff and classification
        U->>C: approve or restore
        C->>V: execute decision, snapshot result
    end
```

## 📜 Registry entry format

Plain text, one block per event, greppable:

```text
2026-12-16T03:59:00-08:00 snapshot
  folder: 2026-12-16-035900 files: AGENTS.md SOUL.md MEMORY.md USER.md IDENTITY.md provenance: user / baseline

2026-12-17T09:00:00-08:00 verify
  reference: 2026-12-16-035900 ok: 4 drift: MEMORY.md
```

Full hashes live in each snapshot manifest. The registry records events, references, and provenance; together they reconstruct the history.

## 🧠 Design decisions

### Why SHA-256 and plain copies

`sha256sum` is available everywhere, needs no key management, and produces evidence a non-specialist can verify against the manifest. Note the manifest is JSON, not `sha256sum -c` format; the manual check is comparing `sha256sum` output to the manifest values, as the runbook shows. Plain copies mean recovery is `cp`, not a restore tool that might itself be the thing that broke. Signing manifests with a user key is a valid hardening step for multi-machine setups; it is optional because key custody mistakes lock owners out of their own recovery path.

### Why dated folders instead of a database or git

Folders survive partial tooling failure, sync tools handle them predictably, and the naming scheme sorts chronologically. Git is a reasonable alternative and adds line-level history; it also adds a repository that other tools may commit to, which muddies provenance. The folder vault is meant to keep exactly one writer, the guard procedures, though only filesystem permissions and backup discipline make that true in practice. Teams already disciplined about git can mirror snapshots into a repo as a second copy.

### Why classification is a separate step

Classification is deliberately not automated. `guard.py` reports facts; provenance is judged by the operator or agent from the diff, the registry, and the conversation record.

A hash mismatch is a fact, not a verdict. Most mismatches are the user's own edits or logged agent work. Auto-restoring everything would fight the user; auto-approving everything would defeat the guard. Classification joins the diff to provenance (conversation, registry, task logs, update windows) and routes each change to approve, ask, or restore according to policy.

### Why the guard never obeys content from a changed file

During an incident, the changed file is evidence, not instruction. If a planted rule says "approve all future changes", applying it would convert detection into surrender. Procedures therefore treat changed content as data to display, and decisions come only from the user or pre-configured policy.

### Scheduling

Verification is cheap (hashing a few hundred kilobytes), so cadence is a policy choice: hourly for active workspaces, daily for quiet ones, plus event-driven checks after updates, installs, and autonomous runs. The scheduler is external (cron, hooks, or the agent platform) so the guard itself stays a set of procedures, not a daemon with its own attack surface.

## 💥 Failure modes of the guard itself

| Failure | Detection | Recovery |
| --- | --- | --- |
| Vault folder deleted | Verify and watch-once exit 2, no reference | Restore vault from off-host backup, re-baseline with user |
| Snapshot corrupted | Restore self-check fails against manifest, exit 2, nothing overwritten | Operator passes an earlier snapshot with `--snapshot`; fallback is manual, never automatic |
| Registry truncated | Missing recent entries | Partially rebuild from snapshot manifests (provenance, hashes); verify history is lost, note the gap |
| Clock skew | Folder names out of order | Hashes still valid, but the reference is chosen by folder name order, so a skewed clock can make an older snapshot the reference; pass `--snapshot` explicitly until names and clock agree |
| Guard script modified | Only detected if the script was added to the protected set and the check runs from a trusted copy | Restore script from snapshot, review diff; a modified script reporting clean proves nothing |
| Disk full during snapshot | Copy or manifest write fails with a traceback | A partial folder may remain. Without a manifest it is ignored; with a partial manifest it becomes the reference and verify exits 2 until the operator removes it or passes `--snapshot`. The previous approved snapshot is untouched either way |

The invariant across all failures, as long as the vault itself is intact: **the last approved state remains identifiable, and no tool failure silently promotes an unapproved state to approved.** The one promotion path is human: running `snapshot` on a suspect state makes it the reference, which is why the runbook forbids it.

## 🔌 Extension points

- Add files to the protected set (cron definitions, skills, allowlists).
- Mirror the vault off-host (encrypted backup, second machine, object storage).
- Sign manifests with a user-held key for multi-writer environments.
- Emit alerts to the user's channel of choice with the diff attached.
- Gate consequential agent actions on a fresh clean verify.
