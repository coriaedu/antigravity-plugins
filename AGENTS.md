# Repository Guidelines (`coriaedu/antigravity-plugins`)

This is a **public**, shareable Antigravity plugins repository (currently hosting `plugins/gdrive-helper`).

## Before Making Edits or Releases

1. Read the core repo and plugin files first:
   - `README.md`
   - `plugins/gdrive-helper/plugin.json`
   - `plugins/gdrive-helper/skills/gdrive-helper/SKILL.md`
2. Protect privacy (public repository):
   - Never copy real filenames, emails, Google Drive IDs, contractor or bank names, personal details, or private/employer-specific references into code, docs, or tests.
   - Always use synthetic fixtures.

## Release Checklist

For every release:

1. Run both unit test suites:
   ```bash
   python3 -B plugins/gdrive-helper/skills/gdrive-helper/scripts/audit_drive_test.py
   python3 -B plugins/gdrive-helper/skills/gdrive-helper/scripts/drive_helper_test.py
   ```
2. Scan modified and staged files for PII, secrets, or private/employer leaks (`.githooks/pre-commit` runs automatically on commit).
3. Bump `version` in `plugins/gdrive-helper/plugin.json` (and any other affected plugin's `plugin.json`).
4. Sync locally with `./install.sh` and check drift with `./install.sh --status`.
5. Push a normal commit and a matching `vX.Y.Z` tag. Never force-push `main` or move existing tags.
