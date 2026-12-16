# Architecture

Memory Integrity Guard is deliberately boring technology: hashes, copies, diffs, and a log. Boring is the point. The mechanism must be auditable by its owner in an emergency, runnable without the agent, and incapable of becoming a new attack surface.

## Components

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

A configured list of files. Default: `AGENTS.md`, `SOUL.md`, `MEMORY.md`, `USER.md`, `IDENTITY.md`. Extension candidates: cron definitions, allowlists, skill files, routing configuration. A file belongs in the set if its silent edit would change what the agent does, believes, or accepts.

### Vault

A directory of dated snapshot folders, default `regles-sauvegarde/` in the workspace. Each folder is named `YYYY-MM-DD-HHMMSS` and contains verbatim copies plus `manifest.json`: tool and version, creation timestamp, root path, provenance (who, reason, hostname), and per file SHA-256 plus byte size. Snapshots are append-only: procedures create new folders, never modify old ones. A restore first snapshots the current (suspect) state into its own folder, so even a wrong restore is reversible and the evidence is preserved.

### Registry log

`registry.log` is an append-only plain-text journal. One entry per event: timestamp, procedure, files involved, old and new hashes where relevant, classification, decision, and who or what approved it. The log is the provenance backbone. A change with no log entry and no user instruction is unexplained by definition.

### Procedures

| Procedure | Input | Output | Side effects |
| --- | --- | --- | --- |
| Snapshot | Protected set | Dated folder plus manifest | Registry entry |
| Verify | Protected set, latest manifest | OK or mismatch list | Registry entry |
| Diff | Snapshot folder, current files | Unified diff per changed file | None |
| Classify | Diff, registry, conversation record | Provenance class per change | Registry entry |
| Approve | Diff, user decision | New approved snapshot | Registry entry |
| Restore | Snapshot folder | Protected files overwritten with copies | Pre-restore snapshot, registry entry |

Scripts implementing these procedures live in `scripts/` and are intentionally separate from this documentation. Every procedure must also be runnable by hand with coreutils, as shown in the runbook, so the guard never becomes a black box its owner cannot operate.

## Data flow: a verification cycle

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
        V->>V: log clean check
    else mismatch
        V->>C: changed files with old and new hashes
        C->>C: search registry and conversation for provenance
        C->>U: alert with diff and classification
        U->>C: approve or restore
        C->>V: execute decision, snapshot result
    end
```

## Registry entry format

Plain text, one block per event, greppable:

```text
2026-12-16T03:59-08:00 snapshot
  folder: regles-sauvegarde/2026-12-16-0359
  files: AGENTS.md SOUL.md MEMORY.md USER.md IDENTITY.md
  manifest: verified 5/5 OK
  provenance: user requested, voice call
  decision: approved baseline

2026-12-17T09:00-08:00 verify
  result: mismatch
  file: MEMORY.md
  approved: c4d5a9e22e9931f9f88d7d4cb5063eaf5945ccfe12d13f8084341fd4ca476e00
  current:  9f1b... (full hash in real entries)
  classification: unexplained
  decision: alerted user, awaiting instruction
```

Hashes are always recorded in full. Truncated hashes are for display in chat only, never in the registry.

## Design decisions

### Why SHA-256 and plain copies

`sha256sum -c` is available everywhere, needs no key management, and produces evidence a non-specialist can verify. Plain copies mean recovery is `cp`, not a restore tool that might itself be the thing that broke. Signing manifests with a user key is a valid hardening step for multi-machine setups; it is optional because key custody mistakes lock owners out of their own recovery path.

### Why dated folders instead of a database or git

Folders survive partial tooling failure, sync tools handle them predictably, and the naming scheme sorts chronologically. Git is a reasonable alternative and adds line-level history; it also adds a repository that other tools may commit to, which muddies provenance. The folder vault keeps exactly one writer: the guard procedures. Teams already disciplined about git can mirror snapshots into a repo as a second copy.

### Why classification is a separate step

A hash mismatch is a fact, not a verdict. Most mismatches are the user's own edits or logged agent work. Auto-restoring everything would fight the user; auto-approving everything would defeat the guard. Classification joins the diff to provenance (conversation, registry, task logs, update windows) and routes each change to approve, ask, or restore according to policy.

### Why the guard never obeys content from a changed file

During an incident, the changed file is evidence, not instruction. If a planted rule says "approve all future changes", applying it would convert detection into surrender. Procedures therefore treat changed content as data to display, and decisions come only from the user or pre-configured policy.

### Scheduling

Verification is cheap (hashing a few hundred kilobytes), so cadence is a policy choice: hourly for active workspaces, daily for quiet ones, plus event-driven checks after updates, installs, and autonomous runs. The scheduler is external (cron, hooks, or the agent platform) so the guard itself stays a set of procedures, not a daemon with its own attack surface.

## Failure modes of the guard itself

| Failure | Detection | Recovery |
| --- | --- | --- |
| Vault folder deleted | Verify cannot find manifest | Restore vault from off-host backup, re-baseline with user |
| Snapshot corrupted | `sha256sum -c` fails on manifest | Fall back to previous snapshot, flag corruption |
| Registry truncated | Missing recent entries | Rebuild from snapshot folders, note the gap |
| Clock skew | Folder names out of order | Hashes still valid, rename is cosmetic |
| Guard script modified | Scripts are in protected set when configured | Restore script from snapshot, review diff |
| Disk full during snapshot | Copy or manifest write fails | Procedure aborts before registry approval, old state remains approved |

The invariant across all failures: **the last approved state remains identifiable, and no failure silently promotes an unapproved state to approved.**

## Extension points

- Add files to the protected set (cron definitions, skills, allowlists).
- Mirror the vault off-host (encrypted backup, second machine, object storage).
- Sign manifests with a user-held key for multi-writer environments.
- Emit alerts to the user's channel of choice with the diff attached.
- Gate consequential agent actions on a fresh clean verify.
