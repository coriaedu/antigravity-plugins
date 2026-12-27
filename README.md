# Antigravity Plugins (`coriaedu/antigravity-plugins`)

Shareable, Marketplace-ready plugins for Google Antigravity.

## Plugins

- **`plugins/gdrive-helper/` (`Google Drive Helper`):** Friendly, step-by-step Google Drive decluttering and organization assistant with 5-at-a-time reversible Trash approvals, mystery-file peeks, and an optional 10-pillar Expert Mode audit engine (`audit_drive.py`).

## Installing

### Option 1: Antigravity Marketplace (Zero Git / Auto-Updates)

Once published to the Antigravity Plugin Marketplace, search for **Google Drive Helper** (`gdrive-helper`) in Antigravity's Plugins Manager and click **Install**.

### Option 2: Local Copy-Sync Install (macOS / Linux / Windows)

Copies each plugin under `plugins/` into `~/.gemini/config/plugins/<name>` as real files (no symlinks) tracked via `~/.gemini/config/.antigravity-plugins-manifest` so other installed plugins and `agent-config` are never touched.

**macOS / Linux:**
```bash
git clone https://github.com/coriaedu/antigravity-plugins.git ~/PersonalProjects/antigravity-plugins
~/PersonalProjects/antigravity-plugins/install.sh
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/coriaedu/antigravity-plugins.git "$HOME\PersonalProjects\antigravity-plugins"
& "$HOME\PersonalProjects\antigravity-plugins\install.ps1"
```

Run `./install.sh --status` (or `.\install.ps1 -Status`) to check drift.

## Running Tests

```bash
python3 -B plugins/gdrive-helper/skills/gdrive-helper/scripts/audit_drive_test.py
python3 -B plugins/gdrive-helper/skills/gdrive-helper/scripts/drive_helper_test.py
```
