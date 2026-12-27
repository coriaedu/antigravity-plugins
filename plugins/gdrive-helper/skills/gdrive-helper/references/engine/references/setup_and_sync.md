# Cross-Platform Setup (macOS / Windows) and Multi-Agent Sync Protocol

This guide covers running the `gdrive-helper` plugin (and its bundled 10-pillar
Expert Mode engine) natively inside Antigravity on macOS or Windows with a
personal Google account, plus how multiple personal agents stay synchronized on
shared Google Drive conventions.

--------------------------------------------------------------------------------

## 1. Installing the Plugin in Antigravity (macOS and Windows)

The plugin requires **Python 3.10+ (standard library only, zero `pip`
dependencies)** and the official Antigravity `gdrive` plugin.

Install it either from the Antigravity Marketplace or by copy-syncing the
plugin folder into your global Antigravity plugins directory:

-   **macOS / Linux:** `~/.gemini/config/plugins/gdrive-helper/`
-   **Windows:** `C:\Users\<Username>\.gemini\config\plugins\gdrive-helper\`

```text
~/.gemini/config/plugins/gdrive-helper/
├── plugin.json
├── README.md
├── assets/
│   └── logo.svg
└── skills/
    └── gdrive-helper/
        ├── SKILL.md
        ├── references/
        │   ├── edge_cases_and_safety.md
        │   ├── windows_setup.md
        │   └── engine/
        │       ├── ENGINE_REFERENCE.md
        │       └── references/
        │           ├── pillars_1_to_5.md
        │           ├── pillars_6_to_10.md
        │           └── setup_and_sync.md
        └── scripts/
            ├── audit_drive.py
            ├── audit_drive_test.py
            ├── drive_helper.py
            └── drive_helper_test.py
```

Verify both Python test suites locally after installing:

```bash
python3 -B ~/.gemini/config/plugins/gdrive-helper/skills/gdrive-helper/scripts/audit_drive_test.py
python3 -B ~/.gemini/config/plugins/gdrive-helper/skills/gdrive-helper/scripts/drive_helper_test.py
```

--------------------------------------------------------------------------------

## 2. Authentication Modes in Antigravity

Always invoke bare `gdrive` (never raw `plugin_data/gdrive/bin/gdrive*` paths),
because Antigravity's managed auth shim injects credentials only when `gdrive`
is invoked via `PATH`.

### Mode A: Antigravity-Managed Sign-In (Zero Extra Setup, Default)

1.  Install/enable the official `gdrive` plugin in Antigravity and sign in via
    the **Sign in** button on the plugin card.
    -   Do **not** run `gdrive auth login` when Antigravity manages sign-in.
    -   If multiple Google accounts are connected, prefix commands with
        `AGY_ACCOUNT=me@gmail.com gdrive ...` (macOS/Linux) or
        `$env:AGY_ACCOUNT = "me@gmail.com"; gdrive ...` (PowerShell).
2.  Verify readiness:

    ```bash
    python3 ~/.gemini/config/plugins/gdrive-helper/skills/gdrive-helper/scripts/drive_helper.py doctor --json
    ```

    `doctor` probes `gdrive readonly quota --json` and reports
    `"ready": true, "auth_mode": "antigravity_managed"`.
3.  In this mode, `audit_drive.py` and `drive_helper.py` automatically fall back
    to paginated `gdrive readonly ls --json` + concurrent
    `gdrive readonly stream info -i - -c 10` (no 100-item cap; full `parents`,
    `owners`, `permissions`, `shortcutDetails`, `properties`, `shared`,
    `trashed`, `size`, `createdTime`, and `modifiedTime`).

### Mode B: Full 10-Pillar REST Metadata Mode (Optional Upgrade)

Antigravity's `gdrive` CLI `info` field mask omits 5 optional Drive v3 fields:
`md5Checksum` (Pillar 3 binary deduplication), `spaces` and `quotaBytesUsed`
(Pillar 8E revision bloat and Pillar 9 Drive-Photos bridge protection),
`description` (`#shortcut-alias` tags), and `imageMediaMetadata` (Pillar 9 EXIF
curation).

To unlock 100% of all 10 pillars on macOS/Windows:

-   Either run with a valid OAuth `token.json` at
    `~/.gemini/antigravity/plugin_data/gdrive/token.json` (or
    `GDRIVE_TOKEN_PATH`), created via standalone `gdrive auth login` (when using
    CLI-managed auth),
-   Or export `GCLI_ACCESS_TOKEN` in the environment when calling
    `audit_drive.py` / `drive_helper.py`.

When either is present, `audit_drive.py` pages through Drive v3 `files.list`
directly with `REQUIRED_FILE_FIELDS`, and `doctor` reports
`"full_metadata_available": true`.

--------------------------------------------------------------------------------

## 3. Multi-Agent Coordination Protocol (Preventing Concurrent Overwrites)

When multiple agents or conversations (for example, home renovation, personal
finances, vehicle records, and general Drive organizer agents) operate on the
same Google Drive:

1.  **Check Conventions First**: Before moving folders, creating shortcuts, or
    renaming hubs, read the Drive's shared conventions and sync log docs (if
    present in Drive, e.g., `DRIVE_CONVENTIONS.md` and `GDRIVE_SYNC_LOG.md`).
2.  **Strict Read-Modify-Write on Sync Logs**: Never overwrite a shared sync log
    from a stale local copy. Immediately before updating `GDRIVE_SYNC_LOG.md`:
    1.  Download the latest live copy
        (`gdrive readonly download <SYNC_LOG_ID> --out /tmp/sync_log.md`).
    2.  Append your new dated entry (including exact File/Folder IDs and agent
        name) without dropping entries added by other agents.
    3.  Upload in-place (`gdrive mutate update <SYNC_LOG_ID> /tmp/sync_log.md`).
3.  **Preserve Existing File IDs**: Always use in-place `rename`, `mv`,
    `update`, and `create-shortcut` (never `cp` + delete) so external links,
    shortcuts, and NotebookLM source references never break.
4.  **Keep Shortcuts Synchronized**: Whenever renaming a canonical file, check
    for existing incoming shortcuts and rename them in the same batch (unless
    intentionally tagged `#shortcut-alias` or a `YYYY Form ...` shortcut under
    `Taxes/`).
5.  **Use Native Account Ownership**: Run personal Drive organization from the
    personal account (`@gmail.com`) so every created folder, doc, and shortcut
    is natively owned by the personal account without cross-domain ownership
    cleanup.
