# Google Drive Curator & Hygiene Guide (10-Pillar Expert Engine Reference)

A systematic, 10-pillar methodology for auditing, securing, deduplicating,
compressing, and curating Google Drive environments across personal, shared
household, and work accounts. Runs natively on macOS, Windows, and Linux
(standard-library Python 3.10+ plus the bare `gdrive` CLI).

--------------------------------------------------------------------------------

## 1. Reference Router (Load On Demand)

Read the relevant reference file before executing deep work in that pillar:

Topic                                                                       | Reference
:-------------------------------------------------------------------------- | :--------
Pillars 1 to 5 (Security, `Shared with me`, Orphans, Dedup, Pointers, Junk) | [references/pillars_1_to_5.md](references/pillars_1_to_5.md)
Pillars 6 to 10 (Structure/PARA, Hygiene, Lossless Media, Photos, Families) | [references/pillars_6_to_10.md](references/pillars_6_to_10.md)
macOS / Windows Antigravity Setup, Auth Modes, and Multi-Agent Sync         | [references/setup_and_sync.md](references/setup_and_sync.md)

--------------------------------------------------------------------------------

## 2. Core Operating Principles

1.  **Verify Before Mutating**:
    -   Always inspect live metadata (`id`, `owners`, `parents`, `mimeType`,
        `permissions`, `shortcutDetails`, and when available `md5Checksum`,
        `spaces`, `quotaBytesUsed`) before moving, renaming, or trashing.
    -   Use bare `gdrive` (never raw `plugin_data/gdrive/bin/` paths) so
        Antigravity's managed auth shim injects credentials automatically.
2.  **In-Place Updates Over Re-Upload (Preserve File IDs)**:
    -   To rename, move, or update file contents while preserving shared links,
        shortcuts, permissions, and NotebookLM references, always use in-place
        `gdrive mutate rename`, `gdrive mutate mv`, or
        `gdrive mutate update <ID> <path>`.
    -   Never duplicate (`cp`) and delete unless migrating across domain
        ownership boundaries.
3.  **Zero-Byte Shortcuts Over Duplicate Copies**:
    -   Keep one canonical file and create `0 B` Drive shortcuts wherever a
        document or folder belongs in multiple domains:

        ```bash
        gdrive mutate create-shortcut <TARGET_ID> <FOLDER_ID>
        ```

    -   Whenever renaming a canonical file that already has incoming shortcuts,
        rename those shortcuts to match in the same batch (except aliases tagged
        `#shortcut-alias` in `description` or `YYYY Form ...` shortcuts under
        `Taxes/`).
4.  **Bit-Exact Verification for Media Compression and Stream Deduplication**:

    -   Verify decoded raw PCM SHA-256 (`.wav` to `.flac`), demuxed ADTS AAC
        SHA-256 (audio-only vs. muxed `.mp4`), or decoded pixel SHA-256 across
        composite `[0]` and internal layers `[1..N]` (`.tif`/`.bmp`/`.psd`)
        before updating in-place or trashing redundant derivatives.
5.  **Cross-Domain and Same-Domain Ownership Awareness**:

    -   **Cross-Domain (`@work.example.com` vs. `@gmail.com`)**: Direct
        `transferOwnership: true` is blocked across domains. Re-create or copy
        under the target account's OAuth session, verify the new copy, update
        any shortcuts/index docs, then trash the source original.
    -   **Same-Domain Pending Transfers (`pendingOwner: true`)**: Accept via
        `PATCH
        /drive/v3/files/{fileId}/permissions/{permId}?transferOwnership=true`
        with body `{"role": "owner"}`.
6.  **Clean Container Root Enforcement**:
    -   Enforce `0` unorganized loose files in `My Drive` (`root`) and major
        domain containers, while keeping pinned root trackers, `README` docs,
        and Active Wallet identity cards intact.
7.  **Shared-Container and Co-Owner Safety (6 Guardrails)**:

    -   **Guardrail 1 (Preserve Partner Top-Level Structure and Pinned Root
        Sheets)**: Never rename, flatten, or move a collaborator's active
        top-level folders or pinned root tracking spreadsheets without explicit
        opt-in.
    -   **Guardrail 2 (Co-Owner Deletion Protection)**: When an exact MD5
        duplicate exists between a user-owned file and a collaborator-owned
        file, always keep the collaborator-owned file and trash only the
        user-owned redundant copy.
    -   **Guardrail 3 (Byte-Level Content Inspection Before Deduplicating)**:
        Never assume same-folder files with `(1)`/`[1]` suffixes or matching
        sizes are duplicates when MD5s differ. Inspect PDF/Office text first.
    -   **Guardrail 4 (3-Tier Progressive Opt-In Roadmap)**: Separate shared
        container cleanups into Tier 1 (zero-disruption hygiene and verified
        duplicates), Tier 2 (low-touch internal folder polish), and Tier 3
        (optional heavy working-file recompression and micro-folder merges).
    -   **Guardrail 5 (Cross-Container Privacy Isolation and One-Way
        Shortcuts)**: Keep personal journals, raw LLM prompt archives, and
        private health/financial notes in a private folder (`0` collaborator
        permissions). Link outward with a one-way `0 B` shortcut from private to
        shared, never the reverse.
    -   **Guardrail 6 (Shared-Container Shortcut Target Access Verification)**:
        Placing a `0 B` shortcut in a shared folder does **not** grant
        collaborators access to `shortcutDetails.targetId`. Always verify every
        shared-folder collaborator has at least `reader` access on the target
        file before or immediately after creating the shortcut.
8.  **Industry-Standard PIM and Preservation Frameworks**:

    -   **Johnny.Decimal and JDex**: Cap folder depth at <=3 levels, prefix
        chronological records with `YYYY-MM-DD`, and maintain a pinned `README`
        index.
    -   **PARA Active Wallet vs. Archive**: Keep current IDs, insurance cards,
        and active projects at root; tuck historical policies and superseded
        drafts into `Archive/` or `Superseded_Drafts_&_Prior_Quotes/`.
    -   **Library of Congress RFS (2025-2026)**: De-obsolete unpreviewable
        legacy formats (`.mht`, `.lwp`, `.pages`, `.key`, `.mts`) and eliminate
        password-locked `.zip` traps once unencrypted copies are verified.
    -   **Virtual Tagging on Personal Drive**: Combine `0 B` shortcuts,
        `#hashtag` descriptions, `folderColorRgb`, and Drive `properties`.

--------------------------------------------------------------------------------

## 3. The 10-Pillar Overview

```mermaid
flowchart TD
    Scan["Google Drive Audit (audit_drive.py)"] --> P1["P1: Security & Privacy"]
    Scan --> P2["P2: Hidden Orphans"]
    Scan --> P3["P3: Binary, Stream & PSD Dedup"]
    Scan --> P4["P4: Shortcuts, README & Transfers"]
    Scan --> P5["P5: OS, Camera & Backup Junk"]
    Scan --> P6["P6: Hierarchy, PARA & Shortcuts"]
    Scan --> P7["P7: Naming, Extensions & PDF Images"]
    Scan --> P8["P8: Lossless Media, TIFF & RFS"]
    Scan --> P9["P9: Drive <-> Photos & EXIF"]
    Scan --> P10["P10: Evolutionary Doc Families"]
```

Pillar | `--mode` Value             | Core Scope
:----- | :------------------------- | :---------
**1**  | `public`, `shared-with-me` | Public/world-writable links, collaborator public shares, cross-domain owned items (full ancestor walk), `Shared with me` Buckets A/B/C/D1/D2
**2**  | `orphans`                  | Unparented owned files (`parents=None`), external tree traps, legacy Photos bridge orphans
**3**  | `duplicates`               | Exact MD5 collisions, co-owner protection, AAC stream dedup, PSD layer/sibling twins, unpacked/locked `.zip` verification
**4**  | `pointers`                 | Circular, broken, empty-target, drifted-name, and inaccessible shared shortcuts + `README` sync + `pendingOwner` transfers
**5**  | `junk`                     | OS caches (`Thumbs.db`, `.DS_Store`, `~$*`), Canon `.CTG` (preserving GPS `.LOG`), `.cxf` (preserving `<collage>`), `.skb`, `*_files` (exempting `-model_files`), `SMS Backup*`, Apple Notes IMAP
**6**  | `structure`                | Catch-all `Misc`/`Varios`, `Autos/Patentes` homonyms, Active Wallet traps, secret sprawl, employer operational leaks, mixed folder roots
**7**  | `empty`, `hygiene`         | Empty owned folders, missing/double extensions, DocuSign truncation, URL `+`, `.zip origi`, whitespace, invalid `YYYY-MM`, embedded PDF image extraction
**8**  | `media`                    | Lossless `.wav` to `.flac`, Deflate+Pred2 `.tif`, `Tag 37724` layered `.tif`, `keepForever` revision bloat (`headRevisionId`), LoC RFS formats, invisible `3 Tr` OCR
**9**  | `photos`                   | 4-tier Drive-Photos quota audit (protecting `0 B` Tier 1 bridge files and unpaired RAWs), EXIF twins, corrupted/dateless JPEG `APP1` repair
**10** | `families`                 | 9 evolutionary archetypes (`iteration_burst`, `living_doc_fork`, `ai_synthesis`, `vendor_quote_revision`, `frozen_packet`, etc.) + false-positive guards

--------------------------------------------------------------------------------

## 4. Automated Drive Scanner (`scripts/audit_drive.py`)

`audit_drive.py` lives alongside `drive_helper.py` in `<skill_dir>/scripts/`.
It automatically uses paginated Drive v3 REST API calls when
`GCLI_ACCESS_TOKEN` or `token.json` (`GDRIVE_TOKEN_PATH` /
`~/.gemini/antigravity/plugin_data/gdrive/token.json`) is present, and falls
back seamlessly to Antigravity's bare `gdrive` shim (`gdrive readonly ls --json`
and `gdrive readonly stream info -i - -c 10`) with exponential backoff when
Antigravity manages sign-in.

```bash
# Run full scan across all 10 pillars:
python3 <skill_dir>/scripts/audit_drive.py --mode full

# Scan only owned personal folders (skipping shared folders) and cache inventory:
python3 <skill_dir>/scripts/audit_drive.py --mode full --owned-only --exclude-shared-folders --cache-json inventory_cache.json

# Run a single pillar (public | shared-with-me | orphans | duplicates | pointers | junk | structure | empty | hygiene | media | photos | families):
python3 <skill_dir>/scripts/audit_drive.py --mode pointers --json

# Audit an offline JSON inventory with owner, self-alias, and household emails:
python3 <skill_dir>/scripts/audit_drive.py --mode full --input-json drive_inventory.json \
  --owner-email user@gmail.com --self-aliases user@work.example.com \
  --household-emails partner@gmail.com --json

# Run unit and regression test suite:
python3 -B <skill_dir>/scripts/audit_drive_test.py
```

--------------------------------------------------------------------------------

## 5. Multi-Agent Coordination Checklist

Before and after modifying shared Drive trees when multiple agents share the
same account (see [references/setup_and_sync.md](references/setup_and_sync.md)):

1.  Read the Drive's shared conventions and sync log (if present) before making
    structural or shortcut changes.
2.  Always do a fresh **read-modify-write** immediately before updating
    `GDRIVE_SYNC_LOG.md` so concurrent entries from other agents are never
    overwritten.
3.  Preserve File IDs on every rename/move/update, and log created/moved/trashed
    IDs concisely.
