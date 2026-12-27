#!/usr/bin/env bash
# Copy-Sync installer for shareable Antigravity plugins (macOS / Linux).
# Installs plugins/<name> into ~/.gemini/config/plugins/<name> as real files
# (never symlinks) and tracks ownership in ~/.gemini/config/.antigravity-plugins-manifest
# so agent-config and Marketplace plugins are never touched.

set -euo pipefail

REPO_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
TARGET_DIR="${HOME}/.gemini/config"
MANIFEST_FILE="${TARGET_DIR}/.antigravity-plugins-manifest"
STATUS_ONLY=0
FORCE=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --status) STATUS_ONLY=1; shift ;;
    --force|-f) FORCE=1; shift ;;
    --target) TARGET_DIR="$2"; MANIFEST_FILE="${TARGET_DIR}/.antigravity-plugins-manifest"; shift 2 ;;
    --help|-h)
      echo "Usage: ./install.sh [--status] [--force] [--target <dir>]"
      exit 0
      ;;
    *) echo "[ERROR] Unknown option: $1" >&2; exit 1 ;;
  esac
done

sync_dir() {
  local src="$1" dst="$2"
  if command -v rsync >/dev/null 2>&1; then
    mkdir -p -- "$dst"
    rsync -a --delete \
      --exclude='__pycache__/' --exclude='*.pyc' --exclude='.DS_Store' \
      --exclude='._*' --exclude='Thumbs.db' --exclude='.git/' \
      -- "$src/" "$dst/"
  else
    rm -rf -- "$dst"
    mkdir -p -- "$dst"
    cp -Rp -- "$src/." "$dst/"
  fi
}

dir_in_sync() {
  diff -rq -x '__pycache__' -x '*.pyc' -x '.DS_Store' -x '._*' -x 'Thumbs.db' -x '.git' \
    -- "$1" "$2" >/dev/null 2>&1
}

MANIFEST_ENTRIES=()
if [ -f "$MANIFEST_FILE" ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    case "$line" in ""|\#*) continue ;; esac
    MANIFEST_ENTRIES+=("$line")
  done < "$MANIFEST_FILE"
fi

in_manifest() {
  local needle="$1" item
  if [ "${#MANIFEST_ENTRIES[@]}" -gt 0 ]; then
    for item in "${MANIFEST_ENTRIES[@]}"; do
      [ "$item" = "$needle" ] && return 0
    done
  fi
  return 1
}

DESIRED=()
for d in "$REPO_DIR/plugins"/*; do
  [ -d "$d" ] || continue
  [ -f "$d/plugin.json" ] || continue
  DESIRED+=("plugins/$(basename -- "$d")")
done

if [ "$STATUS_ONLY" -eq 1 ]; then
  echo "Repo:     $REPO_DIR"
  echo "Target:   $TARGET_DIR"
  echo "Manifest: $MANIFEST_FILE"
  echo ""
  for entry in "${DESIRED[@]}"; do
    src="$REPO_DIR/$entry"
    dst="$TARGET_DIR/$entry"
    if [ ! -e "$dst" ]; then
      echo "  [MISSING]               $entry"
    elif ! in_manifest "$entry"; then
      echo "  [COLLISION (unmanaged)] $entry"
    elif dir_in_sync "$src" "$dst"; then
      echo "  [IN SYNC]               $entry"
    else
      echo "  [DRIFTED]               $entry"
    fi
  done
  exit 0
fi

if [ -e "$REPO_DIR/.git" ] && [ -f "$REPO_DIR/.githooks/pre-commit" ] && command -v git >/dev/null 2>&1; then
  git -C "$REPO_DIR" config core.hooksPath .githooks || true
  chmod +x "$REPO_DIR/.githooks/pre-commit" || true
fi

mkdir -p -- "$TARGET_DIR/plugins"
for entry in "${DESIRED[@]}"; do
  dst="$TARGET_DIR/$entry"
  if [ -e "$dst" ] && ! in_manifest "$entry" && [ "$FORCE" -ne 1 ]; then
    echo "[ERROR] Unmanaged collision at $dst (pass --force to overwrite)." >&2
    exit 1
  fi
done

for entry in "${DESIRED[@]}"; do
  echo "[sync] $entry"
  sync_dir "$REPO_DIR/$entry" "$TARGET_DIR/$entry"
done

# Prune removed entries previously tracked in this manifest only
if [ "${#MANIFEST_ENTRIES[@]}" -gt 0 ]; then
  for old in "${MANIFEST_ENTRIES[@]}"; do
    keep=0
    for entry in "${DESIRED[@]}"; do
      [ "$old" = "$entry" ] && keep=1 && break
    done
    if [ "$keep" -eq 0 ] && [ -e "$TARGET_DIR/$old" ]; then
      echo "[prune] $old"
      rm -rf -- "$TARGET_DIR/$old"
    fi
  done
fi

tmp_manifest="${MANIFEST_FILE}.tmp.$$"
{
  printf '# Managed by antigravity-plugins Copy-Sync (do not edit manually)\n'
  printf '%s\n' "${DESIRED[@]}" | LC_ALL=C sort -u
} > "$tmp_manifest"
mv -f -- "$tmp_manifest" "$MANIFEST_FILE"

echo "Done. Synced ${#DESIRED[@]} plugin(s) to $TARGET_DIR."
