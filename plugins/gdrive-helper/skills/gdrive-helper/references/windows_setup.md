# Cross-Platform Setup and Sign-In Guide (macOS and Windows)

This guide explains how to set up the self-contained `gdrive-helper` plugin
inside Antigravity on macOS or Windows, and how to guide the user through Google
sign-in if `doctor` reports that Google Drive is not connected yet.

--------------------------------------------------------------------------------

## 1. One-Time Setup (macOS and Windows)

1.  **Install Python 3.10+ (Standard Library Only)**:
    -   Verify `python3 --version` (macOS/Linux) or `python --version`
        (Windows). `gdrive-helper` requires zero `pip install` packages.
2.  **Install the `gdrive-helper` Plugin**:
    -   **Antigravity Marketplace (Recommended):** Search for **Google Drive
        Helper** (`gdrive-helper`) in the Antigravity Plugins Manager and click
        **Install**.
    -   **Local Copy-Sync Install (From Source):** Run `./install.sh`
        (macOS/Linux) or `.\install.ps1` (Windows PowerShell) to install the
        self-contained plugin directory into:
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

3.  **Enable the Official `gdrive` Plugin in Antigravity**:

    -   Install/enable the official `gdrive` plugin and let it register bare
        `gdrive` on the agent's `PATH`.
    -   `drive_helper.py` and `audit_drive.py` prefer bare `gdrive` on `PATH`
        first so Antigravity's managed auth shim injects credentials
        automatically, falling back to `~/.gemini/antigravity/bin/gdrive*` and
        `plugin_data/gdrive/bin/gdrive*` only when `gdrive` is not on `PATH`.

--------------------------------------------------------------------------------

## 2. How to Guide the User Through Sign-In

Run:

```bash
python3 <skill_dir>/scripts/drive_helper.py doctor --json
```

Check `ready` and `auth_mode`:

1.  **If `ready` is `true`**:
    -   `auth_mode: "antigravity_managed"` means Antigravity's built-in sign-in
        is active and ready (no `token.json` file needed!). Proceed immediately
        to `summary`.
    -   `auth_mode: "token_file"` or `"env_access_token"` means full Drive v3
        REST metadata (including binary MD5 duplicates, Google Photos bridge
        checks, and EXIF metadata) is also active. Proceed immediately to
        `summary`.
    -   If multiple Google accounts are connected in Antigravity, prefix
        commands with `AGY_ACCOUNT=me@gmail.com` (macOS/Linux) or
        `$env:AGY_ACCOUNT = "me@gmail.com";` (PowerShell).
2.  **If `auth_mode` is `"antigravity_signin_required"` (Antigravity-Managed
    Auth)**:

    -   Do **not** run `gdrive auth login`.
    -   Trigger a simple `gdrive readonly quota --json` command if needed so
        Antigravity surfaces the Google Drive **Sign in** plugin card, and
        explain warmly:

        > *"Before we can look at your folders, Google needs your permission to
        > connect. Click **Sign in** on the Google Drive card, pick your Google
        > account, and let me know as soon as you're signed in!"*

3.  **If `auth_mode` is `"cli_login_required"` (Standalone CLI Auth)**:

    -   Only when `doctor` reports `no credentials found`, start
        `gdrive auth login` in the background, hand the authorization URL to the
        user, and wait for them to finish approving access.

4.  **Verify Connection After Sign-In**:

    -   Re-run `python3 <skill_dir>/scripts/drive_helper.py doctor --json`. Once
        `"ready": true` returns, proceed directly to `summary`!

--------------------------------------------------------------------------------

## 3. Optional: Unlocking Full Binary MD5 / EXIF / Quota Scans

In `antigravity_managed` mode (`full_metadata_available: false`), `drive_helper`
covers paginated folder listings, parents, owners, sharing/privacy checks,
confusing names, loose files, empty folders, broken shortcuts, and draft
families automatically.

If the user also wants exact binary MD5 duplicate detection, Google Photos
zero-quota bridge inspection, or EXIF checks, provide either:

-   A local OAuth `token.json` at
    `~/.gemini/antigravity/plugin_data/gdrive/token.json` (or
    `GDRIVE_TOKEN_PATH`), or
-   An active `GCLI_ACCESS_TOKEN` environment variable.
