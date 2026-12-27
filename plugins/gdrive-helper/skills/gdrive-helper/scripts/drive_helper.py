#!/usr/bin/env python3
"""Friendly Personal Google Drive Helper CLI (`drive_helper.py`).

Wraps the bundled `audit_drive.py` engine and the official `gdrive` CLI to
provide:
- `doctor`: Checks `gdrive` binary and OAuth token readiness across
Windows/macOS/Linux.
- `summary`: Runs a personal-only Drive scan (skipping shared folders by
default)
  and groups findings into 5 plain-English missions.
- `plan`: Generates a 5-item-at-a-time preview table and batch plan JSON.
- `verify-plan`: Enforces hard safety guardrails before any mutation.
- `apply`: Logs an Undo checkpoint to `undo_log.jsonl` and executes approved
changes.
- `undo`: Reverses the last applied batch (`untrash`, `rename`, `move`).
- `peek`: Downloads/exports a mystery file and extracts a plain-text preview.

Standard library only; requires no external Python packages.
"""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Optional
import uuid
import xml.etree.ElementTree as ET
import zipfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
  sys.path.insert(0, SCRIPT_DIR)
ORGANIZER_SCRIPTS_DIR = os.path.abspath(
    os.path.join(SCRIPT_DIR, "..", "..", "gdrive-organizer", "scripts")
)
if (
    os.path.isdir(ORGANIZER_SCRIPTS_DIR)
    and ORGANIZER_SCRIPTS_DIR not in sys.path
):
  sys.path.append(ORGANIZER_SCRIPTS_DIR)

# pylint: disable=g-import-not-at-top,protected-access
import audit_drive

# pylint: enable=g-import-not-at-top

MISSION_METADATA: dict[str, dict[str, str]] = {
    "clutter": {
        "title": "🧹 Easy Space Savers & Clutter",
        "description": (
            "100% identical duplicate copies, hidden computer junk (Thumbs.db,"
            " .DS_Store, temp lock files), broken shortcuts, and empty folders"
        ),
    },
    "names": {
        "title": "🏷️ Confusing File & Folder Names",
        "description": (
            "Double extensions (.pdf.pdf), missing extensions, web '+' signs,"
            " extra spaces, and mystery 'Untitled' or 'scan' files"
        ),
    },
    "drafts": {
        "title": "📝 Multiple Drafts of the Same Document",
        "description": (
            "Folders with v1, v2, Draft, or FINAL copies of the same document"
            " (keeps the newest version front-and-center and tucks older drafts"
            " into 'Superseded_Drafts_&_Prior_Quotes' or 'Older Drafts')"
        ),
    },
    "loose": {
        "title": "📂 Loose & Unfiled Items",
        "description": (
            "Floating files that lost their folder and loose files sitting"
            " unorganized at the top of category folders"
        ),
    },
    "privacy": {
        "title": "🔒 Privacy & Shared Link Check",
        "description": (
            "Personal files where 'Anyone with the link' is still turned on"
        ),
    },
}

ALLOWED_PLAN_ACTIONS = frozenset({
    "trash",
    "rename",
    "move",
    "move_to_subfolder",
    "move_to_root_subfolder",
    "remove_permission",
})

_DRAFT_ARCHIVE_PREFERRED_SUBFOLDER = "Superseded_Drafts_&_Prior_Quotes"
_DRAFT_ARCHIVE_PREFERRED_NAMES = frozenset({
    "superseded_drafts_&_prior_quotes",
    "superseded drafts & prior quotes",
})
_DRAFT_ARCHIVE_EXISTING_FALLBACKS = frozenset({
    "older drafts",
    "older_drafts",
    "prior_drafts",
    "prior drafts",
})

_SOFTWARE_BUNDLE_PATH_RE = re.compile(
    r"/(?:bin|x86|x64|win32|win64|amd64|arm64|lib|lib64|node_modules|\.git|"
    r"Contents/MacOS|Contents/Resources|Contents/Frameworks)(?:/|$)",
    re.IGNORECASE,
)
_HTML_ASSET_BUNDLE_PATH_RE = re.compile(
    r"/(?:ROOT_DATA|HTML)(?:/|$)",
    re.IGNORECASE,
)
_SOFTWARE_RUNTIME_EXTS = frozenset({
    ".dll",
    ".exe",
    ".so",
    ".dylib",
    ".sys",
    ".ocx",
    ".cjstyles",
    ".jar",
    ".class",
    ".pyc",
    ".wasm",
})
_SHARED_LIBRARY_EXTS = frozenset({".dll", ".so", ".dylib"})


def _collect_software_bundle_folder_ids(
    items: list[dict[str, Any]],
) -> set[str]:
  """Finds folder IDs that host native software/viewer binary bundles."""
  runtime_counts: dict[str, int] = {}
  bundle_folders: set[str] = set()
  for it in items:
    if it.get("trashed", False):
      continue
    name = (it.get("name") or "").strip().lower()
    _, ext = os.path.splitext(name)
    if ext not in _SHARED_LIBRARY_EXTS and ext != ".exe":
      continue
    for pid in it.get("parents") or []:
      if not pid:
        continue
      if ext in _SHARED_LIBRARY_EXTS:
        bundle_folders.add(pid)
      else:
        runtime_counts[pid] = runtime_counts.get(pid, 0) + 1
        if runtime_counts[pid] >= 2:
          bundle_folders.add(pid)
  return bundle_folders


def _is_protected_asset_item(
    item: dict[str, Any],
    all_by_id: Mapping[str, dict[str, Any]],
    software_bundle_folder_ids: set[str],
) -> bool:
  """Returns True if item belongs to a frozen packet, software bundle, or HTML gallery."""
  name = (item.get("name") or "").strip().lower()
  _, ext = os.path.splitext(name)
  if ext in _SOFTWARE_RUNTIME_EXTS:
    return True

  folder_path = _folder_display_path(item, all_by_id)
  norm_path = "/" + folder_path.strip("/") + "/"
  if audit_drive._FAMILY_FROZEN_PATH_RE.search(norm_path):
    return True
  if _SOFTWARE_BUNDLE_PATH_RE.search(norm_path):
    return True
  if _HTML_ASSET_BUNDLE_PATH_RE.search(norm_path):
    return True

  for pid in item.get("parents") or []:
    if pid in software_bundle_folder_ids:
      return True
  for anc in audit_drive._get_ancestor_items(item, all_by_id):
    aid = anc.get("id")
    if aid and aid in software_bundle_folder_ids:
      return True
  return False


def _choose_draft_archive_subfolder(
    family: Mapping[str, Any], all_by_id: Mapping[str, Mapping[str, Any]]
) -> str:
  """Selects the archive subfolder for superseded drafts or prior quotes."""
  folder_id = family.get("folder_id")
  existing_subfolders: list[str] = []
  if folder_id:
    for item in all_by_id.values():
      if item.get("trashed", False):
        continue
      if item.get("mimeType") != "application/vnd.google-apps.folder":
        continue
      if folder_id in (item.get("parents") or []):
        name = (item.get("name") or "").strip()
        if name:
          existing_subfolders.append(name)
  existing_subfolders.sort(key=str.lower)

  for name in existing_subfolders:
    if name.lower() in _DRAFT_ARCHIVE_PREFERRED_NAMES:
      return name

  if family.get("family_type") == "vendor_quote_revision":
    return _DRAFT_ARCHIVE_PREFERRED_SUBFOLDER

  for name in existing_subfolders:
    if name.lower() in _DRAFT_ARCHIVE_EXISTING_FALLBACKS:
      return name

  return "Older Drafts"


def default_state_dir() -> str:
  """Returns the default local state directory for cache and undo logs."""
  env_dir = os.environ.get("GDRIVE_HELPER_STATE_DIR")
  if env_dir:
    return env_dir
  base = os.environ.get("ANTIGRAVITY_APP_DATA_DIR") or os.path.expanduser(
      "~/.gemini/antigravity"
  )
  preferred = os.path.join(base, "plugin_data", "gdrive_helper")
  try:
    os.makedirs(preferred, exist_ok=True)
    probe = os.path.join(preferred, f".write_probe_{os.getpid()}")
    with open(probe, "w", encoding="utf-8") as f:
      f.write("")
    os.unlink(probe)
    return preferred
  except OSError:
    return os.path.join(tempfile.gettempdir(), "gdrive_helper_state")


def _format_bytes(num_bytes: int) -> str:
  """Formats a byte count into a human-friendly string (KB, MB, GB)."""
  if num_bytes < 1024:
    return f"{num_bytes} B"
  if num_bytes < 1024 * 1024:
    return f"{num_bytes / 1024:.1f} KB"
  if num_bytes < 1024 * 1024 * 1024:
    return f"{num_bytes / (1024 * 1024):.1f} MB"
  return f"{num_bytes / (1024 * 1024 * 1024):.2f} GB"


def _folder_display_path(
    item: dict[str, Any], by_id: dict[str, dict[str, Any]]
) -> str:
  """Returns a friendly slash-delimited parent folder path for display."""
  parents = item.get("parents") or []
  if not parents:
    return "Unfiled (No Folder)"
  raw_path = audit_drive._build_folder_path(parents[0], by_id).lstrip("/")
  if not raw_path or raw_path == parents[0]:
    parent_item = by_id.get(parents[0])
    if parent_item and parent_item.get("name"):
      return str(parent_item["name"])
    return "My Drive"
  return raw_path


def _is_tier1_photos_bridge_file(item: dict[str, Any]) -> bool:
  """Returns True if item is a 0-byte-quota Google Photos bridge file (Pillar 9 Tier 1)."""
  spaces = item.get("spaces") or []
  quota_used = int(item.get("quotaBytesUsed") or 0)
  return "photos" in spaces and quota_used == 0


def _repair_filename_defect(item: dict[str, Any]) -> Optional[tuple[str, str]]:
  """Computes a repaired filename and plain-English reason for Pillar 7B/7C defects."""
  raw_name = item.get("name") or ""
  if not raw_name:
    return None
  stripped = re.sub(
      r"\s+(\.[A-Za-z][A-Za-z0-9]{1,6})$", r"\1", raw_name.strip()
  )
  lower = stripped.lower()
  mime = (item.get("mimeType") or "").lower()

  # 1. Corrupted archive extensions (.zip a, .rar 1, .7z x)
  corrupted_arch_m = re.search(
      r"\.(zip|rar|7z)\s+[a-z0-9]+$", stripped, flags=re.IGNORECASE
  )
  if corrupted_arch_m:
    ext = corrupted_arch_m.group(1).lower()
    new_name = stripped[: corrupted_arch_m.start()] + f".{ext}"
    if new_name and new_name != raw_name:
      return (
          new_name,
          (
              f"**Rename to `{new_name}`** — Fixes corrupted `.{ext}` archive"
              " extension so it opens properly"
          ),
      )

  # 2. Double-pasted filenames (e.g. Invoice.pdfInvoice.pdf)
  double_paste_m = re.match(
      r"^(.+\.(?:pdf|jpg|jpeg|png|docx|xlsx))[\s_-]*\1$",
      stripped,
      flags=re.IGNORECASE,
  )
  if double_paste_m:
    new_name = double_paste_m.group(1).strip()
    if new_name and new_name != raw_name:
      return (
          new_name,
          (
              f"**Rename to `{new_name}`** — Fixes filename that was"
              " accidentally pasted twice"
          ),
      )

  # 3. DocuSign truncated wrapper names
  if re.search(
      r"^(complete_with_docusign_|completed"
      r" docusign_)|(_for|_-_s|__signature_rp)\.pdf$",
      stripped,
      flags=re.IGNORECASE,
  ):
    new_name = re.sub(
        r"^(complete_with_docusign_|completed docusign_)",
        "",
        stripped,
        flags=re.IGNORECASE,
    )
    new_name = re.sub(
        r"(_for|_-_s|__signature_rp)(\.pdf)$",
        r"\2",
        new_name,
        flags=re.IGNORECASE,
    ).strip(" _-")
    if new_name and not new_name.lower().endswith(".pdf"):
      new_name += ".pdf"
    if new_name and new_name != raw_name:
      return (
          new_name,
          (
              f"**Rename to `{new_name}`** — Cleans up automatic DocuSign"
              " prefix/suffix"
          ),
      )

  # 4. Double extensions (.pdf.pdf, .docx.pdf, .pdf.en, ..pdf)
  for suffix in audit_drive.DOUBLE_EXTENSION_SUFFIXES:
    if lower.endswith(suffix):
      if suffix in (".pdf.en", ".pdf.es"):
        new_name = stripped[: -len(suffix)] + ".pdf"
      elif suffix in (".doc.en", ".docx.en"):
        ext = ".docx" if suffix.startswith(".docx") else ".doc"
        new_name = stripped[: -len(suffix)] + ext
      elif suffix.startswith(".."):
        new_name = stripped[: -len(suffix)] + suffix[1:]
      else:
        last_dot = suffix.rfind(".")
        final_ext = suffix[last_dot:]
        new_name = stripped[: -len(suffix)] + final_ext
      new_name = re.sub(r"\s+(\.[A-Za-z0-9]+)$", r"\1", new_name).strip()
      if re.search(r"[A-Za-z0-9]\+[A-Za-z0-9.]*?\+[A-Za-z0-9]", new_name):
        new_name = re.sub(r"\s*\+\s*", " ", new_name)
        new_name = re.sub(r"\s{2,}", " ", new_name).strip()
      if new_name and new_name != raw_name:
        return (
            new_name,
            f"**Rename to `{new_name}`** — Fixes repeated file extension",
        )

  # 5. URL '+' encoded filenames (2+ plus signs between words)
  if re.search(r"[A-Za-z0-9]\+[A-Za-z0-9.]*?\+[A-Za-z0-9]", stripped):
    new_name = re.sub(r"\s*\+\s*", " ", stripped)
    new_name = re.sub(r"\s{2,}", " ", new_name).strip()
    if new_name and new_name != raw_name:
      return (
          new_name,
          (
              f"**Rename to `{new_name}`** — Replaces web `+` signs with normal"
              " spaces"
          ),
      )

  # 6. Missing extension on binary files
  mime_to_ext = {
      "application/pdf": ".pdf",
      "image/jpeg": ".jpg",
      "image/png": ".png",
      "image/webp": ".webp",
      "image/gif": ".gif",
      "image/tiff": ".tif",
      "video/mp4": ".mp4",
  }
  if mime in mime_to_ext and not re.search(
      r"\.[A-Za-z][A-Za-z0-9]{1,6}$", stripped
  ):
    ext = mime_to_ext[mime]
    new_name = f"{stripped}{ext}"
    return (
        new_name,
        (
            f"**Rename to `{new_name}`** — Adds missing `{ext}` extension so it"
            " opens properly"
        ),
    )

  # 7. Opaque or 'Untitled' names
  if (
      lower in audit_drive.OPAQUE_FILENAMES
      or lower == "untitled"
      or lower.startswith("untitled ")
  ):
    ts = (item.get("createdTime") or item.get("modifiedTime") or "")[:10]
    date_prefix = ts if re.match(r"^\d{4}-\d{2}-\d{2}$", ts) else "Undated"
    _, ext = os.path.splitext(stripped)
    if not ext and mime in mime_to_ext:
      ext = mime_to_ext[mime]
    kind = "Document"
    if "spreadsheet" in mime or ext in (".xlsx", ".xls", ".csv"):
      kind = "Spreadsheet"
    elif "presentation" in mime or ext in (".pptx", ".ppt"):
      kind = "Presentation"
    elif mime == "application/vnd.google-apps.folder":
      kind = "Folder"
    suggested = f"{date_prefix} {kind}{ext}"
    return (
        suggested,
        (
            f"**Rename to `{suggested}`** — Replaces generic `{raw_name}` name"
            " (ask me to peek inside first if you want a more specific title!)"
        ),
    )

  # 8. Leading/trailing spaces or space immediately before extension
  if stripped and stripped != raw_name:
    return (
        stripped,
        f"**Rename to `{stripped}`** — Removes extra spaces in the filename",
    )

  return None


def load_inventory(
    state_dir: str,
    input_json: Optional[str] = None,
    token_path: Optional[str] = None,
    gdrive_bin: Optional[str] = None,
    refresh_cache: bool = False,
) -> list[dict[str, Any]]:
  """Loads the raw Drive inventory from --input-json, local cache, or live Drive API."""
  if input_json:
    with open(input_json, "r", encoding="utf-8") as f:
      data = json.load(f)
    return (
        data
        if isinstance(data, list)
        else (data.get("files") or data.get("items") or [])
    )

  os.makedirs(state_dir, exist_ok=True)
  cache_path = os.path.join(state_dir, "inventory_cache.json")
  if os.path.exists(cache_path) and not refresh_cache:
    with open(cache_path, "r", encoding="utf-8") as f:
      data = json.load(f)
    return (
        data
        if isinstance(data, list)
        else (data.get("files") or data.get("items") or [])
    )

  resolved_token = audit_drive.discover_token_path(token_path)
  resolved_bin = audit_drive.discover_gdrive_bin(gdrive_bin)
  items = audit_drive.fetch_drive_api_files(
      "trashed = false", token_path=resolved_token
  )
  if items is None:
    items = audit_drive.fetch_drive_cli_inventory(gdrive_bin=resolved_bin)
  with open(cache_path, "w", encoding="utf-8") as f:
    json.dump(items, f, indent=2)
  return items


def build_mission_candidates(
    raw_items: list[dict[str, Any]],
    mission: str,
    owner_email: Optional[str] = None,
    self_aliases: Optional[list[str]] = None,
    include_shared: bool = False,
    folder_id: Optional[str] = None,
) -> list[dict[str, Any]]:
  """Builds the ordered list of safe, human-friendly candidate actions for a mission."""
  all_by_id: dict[str, dict[str, Any]] = {
      it["id"]: it
      for it in raw_items
      if isinstance(it, dict) and it.get("id") and not it.get("trashed", False)
  }
  shared_folder_ids: set[str] = {
      fid
      for fid, it in all_by_id.items()
      if audit_drive.is_shared_folder(
          it, owner_email=owner_email, self_aliases=self_aliases
      )
  }

  tree_scoped_items = audit_drive.filter_items_by_scope(
      raw_items,
      owner_email=owner_email,
      self_aliases=self_aliases,
      owned_only=False,
      exclude_shared_folders=not include_shared,
      root_folder_id=folder_id,
  )
  scoped_items = audit_drive.filter_items_by_scope(
      raw_items,
      owner_email=owner_email,
      self_aliases=self_aliases,
      owned_only=True,
      exclude_shared_folders=not include_shared,
      root_folder_id=folder_id,
  )
  scoped_ids = {it.get("id") for it in scoped_items if it.get("id")}

  def _in_shared_tree(item: dict[str, Any]) -> bool:
    fid = item.get("id")
    if fid and fid in shared_folder_ids:
      return True
    ancs = audit_drive._get_ancestor_items(item, all_by_id)
    return any(anc.get("id") in shared_folder_ids for anc in ancs)

  def _make_base_entry(
      item: dict[str, Any],
      action: str,
      what_and_why: str,
      pillar: int,
      **extra: Any,
  ) -> dict[str, Any]:
    parents = item.get("parents") or []
    owned = audit_drive._is_owned_by_me(item, owner_email)
    entry: dict[str, Any] = {
        "file_id": item.get("id"),
        "name": item.get("name") or "(Untitled)",
        "mimeType": item.get("mimeType") or "",
        "size": int(item.get("size") or 0),
        "quotaBytesUsed": int(item.get("quotaBytesUsed") or 0),
        "spaces": item.get("spaces") or [],
        "parents": parents,
        "old_parent_id": parents[0] if parents else None,
        "folder_path": _folder_display_path(item, all_by_id),
        "ownedByMe": True if owned is None else bool(owned),
        "in_shared_folder": _in_shared_tree(item),
        "action": action,
        "what_and_why": what_and_why,
        "pillar": pillar,
    }
    entry.update(extra)
    return entry

  candidates: list[dict[str, Any]] = []
  seen_file_ids: set[str] = set()

  if mission == "clutter":
    # 1. Exact MD5 duplicates (Pillar 3) — uses tree_scoped_items so that if an
    # identical duplicate exists between a collaborator-owned file and a
    # user-owned file inside a shared folder tree, the collaborator's file is
    # kept (Pillar 3B), while external unfiled "Shared with me" items never act
    # as keepers to trash the user's personal copies.
    software_bundle_folder_ids = _collect_software_bundle_folder_ids(raw_items)
    dup_res = audit_drive.audit_duplicates(
        tree_scoped_items, owner_email=owner_email
    )
    copy_markers = (" copy", " (1)", " (2)", " [1]", " [2]", "obsolete")
    for _, group in dup_res.get("duplicates", {}).items():
      active_group = [it for it in group if not it.get("trashed", False)]
      if len(active_group) < 2:
        continue
      owned_members = [
          it
          for it in active_group
          if audit_drive._is_owned_by_me(it, owner_email) is not False
      ]
      if not owned_members:
        continue

      owned_parent_ids: set[str] = set()
      owned_shared_ancestors: set[str] = set()
      for it in owned_members:
        for pid in it.get("parents") or []:
          if pid:
            owned_parent_ids.add(pid)
        for anc in audit_drive._get_ancestor_items(it, all_by_id):
          aid = anc.get("id")
          if aid and aid in shared_folder_ids:
            owned_shared_ancestors.add(aid)

      eligible_group: list[dict[str, Any]] = list(owned_members)
      for it in active_group:
        if audit_drive._is_owned_by_me(it, owner_email) is not False:
          continue
        collab_parents = [p for p in (it.get("parents") or []) if p]
        if not collab_parents:
          continue
        collab_shared_ancs = {
            anc.get("id")
            for anc in audit_drive._get_ancestor_items(it, all_by_id)
            if anc.get("id") and anc.get("id") in shared_folder_ids
        }
        if (set(collab_parents) & owned_parent_ids) or (
            collab_shared_ancs & owned_shared_ancestors
        ):
          eligible_group.append(it)

      if len(eligible_group) < 2:
        continue

      # Sort eligible co-owner copies first, then filed copies over unfiled
      # orphans, then clean/unsuffixed earlier files.
      sorted_group = sorted(
          eligible_group,
          key=lambda it: (
              0 if audit_drive._is_owned_by_me(it, owner_email) == False else 1,  # pylint: disable=singleton-comparison
              0 if (it.get("parents") or []) else 1,
              1
              if any(m in (it.get("name") or "").lower() for m in copy_markers)
              else 0,
              len(it.get("name") or ""),
              it.get("createdTime") or "",
              it.get("id") or "",
          ),
      )
      keeper = sorted_group[0]
      keeper_name = keeper.get("name") or keeper.get("id")
      keeper_folder = _folder_display_path(keeper, all_by_id)
      for dup_item in sorted_group[1:]:
        fid = dup_item.get("id")
        if not fid or fid not in scoped_ids or fid in seen_file_ids:
          continue
        if _is_tier1_photos_bridge_file(dup_item):
          continue
        owned = audit_drive._is_owned_by_me(dup_item, owner_email)
        if owned is not None and not owned:
          continue
        if _is_protected_asset_item(
            dup_item, all_by_id, software_bundle_folder_ids
        ):
          continue
        seen_file_ids.add(fid)
        size_str = _format_bytes(int(dup_item.get("size") or 0))
        candidates.append(
            _make_base_entry(
                dup_item,
                action="trash",
                what_and_why=(
                    "**Move to Trash** — 100% identical copy of"
                    f" `{keeper_name}` in `{keeper_folder}` (saves {size_str})"
                ),
                pillar=3,
                keeper_id=keeper.get("id"),
                keeper_name=keeper_name,
            )
        )

    # 2. OS & cache junk (Pillar 5)
    junk_res = audit_drive.audit_cache_junk(scoped_items)
    junk_reasons = {
        "thumbs_db": (
            "**Move to Trash** — Hidden Windows thumbnail cache file (not a"
            " real photo)"
        ),
        "ds_store": (
            "**Move to Trash** — Hidden Mac Finder folder settings file"
        ),
        "desktop_ini": (
            "**Move to Trash** — Hidden Windows folder configuration file"
        ),
        "office_locks": (
            "**Move to Trash** — Temporary Word/Excel lock file left behind"
            " after closing a document"
        ),
        "shell_links_and_clippings": (
            "**Move to Trash** — Old desktop shortcut link that only worked on"
            " a previous computer"
        ),
        "picasa_and_wmp_meta": (
            "**Move to Trash** — Old Picasa / Windows Media Player auto-created"
            " thumbnail file"
        ),
        "camera_and_album_stubs": (
            "**Move to Trash** — Old camera memory card catalog file (not a"
            " photo)"
        ),
        "orphaned_web_and_app_caches": (
            "**Move to Trash** — Leftover app or web browser cache file"
        ),
    }
    for cat, reason in junk_reasons.items():
      for item in (junk_res.get(cat) or {}).get("items", []):
        fid = item.get("id")
        if not fid or fid in seen_file_ids:
          continue
        if _is_tier1_photos_bridge_file(item):
          continue
        seen_file_ids.add(fid)
        candidates.append(
            _make_base_entry(
                item, action="trash", what_and_why=reason, pillar=5
            )
        )

    # 3. Broken, circular, or empty-folder shortcuts (Pillar 4) — checked
    # against full raw_items so folders containing collaborator-owned children
    # are never misclassified as empty, while emitting only in-scope shortcuts.
    ptr_res = audit_drive.audit_pointers_and_transfers(
        raw_items, owner_email=owner_email, self_aliases=self_aliases
    )
    for sc in ptr_res.get("broken_shortcuts", []):
      fid = sc.get("id")
      if fid and fid in scoped_ids and fid not in seen_file_ids:
        seen_file_ids.add(fid)
        candidates.append(
            _make_base_entry(
                sc,
                action="trash",
                what_and_why=(
                    "**Move to Trash** — Broken shortcut whose original file"
                    " was already deleted"
                ),
                pillar=4,
            )
        )
    for sc in ptr_res.get("circular_shortcuts", []):
      fid = sc.get("id")
      if fid and fid in scoped_ids and fid not in seen_file_ids:
        seen_file_ids.add(fid)
        candidates.append(
            _make_base_entry(
                sc,
                action="trash",
                what_and_why=(
                    "**Move to Trash** — Shortcut that loops back to its own"
                    " parent folder"
                ),
                pillar=4,
            )
        )
    for sc in ptr_res.get("empty_folder_shortcuts", []):
      fid = sc.get("id")
      if fid and fid in scoped_ids and fid not in seen_file_ids:
        seen_file_ids.add(fid)
        candidates.append(
            _make_base_entry(
                sc,
                action="trash",
                what_and_why=(
                    "**Move to Trash** — Shortcut pointing to an empty folder"
                ),
                pillar=4,
            )
        )

    # 4. Empty folders (Pillar 7A) — checked against full raw_items so folders
    # containing collaborator files are never misclassified as empty.
    empty_res = audit_drive.audit_empty_folders(
        raw_items, owner_email=owner_email
    )
    for folder in empty_res.get("folders", []):
      fid = folder.get("id")
      if not fid or fid not in scoped_ids or fid in seen_file_ids:
        continue
      seen_file_ids.add(fid)
      candidates.append(
          _make_base_entry(
              folder,
              action="trash",
              what_and_why=(
                  "**Move to Trash** — Empty folder with 0 files inside"
              ),
              pillar=7,
          )
      )

  elif mission == "names":
    software_bundle_folder_ids = _collect_software_bundle_folder_ids(raw_items)
    hyg_res = audit_drive.audit_naming_hygiene(
        scoped_items, owner_email=owner_email
    )
    ordered_hygiene_lists = [
        hyg_res.get("corrupted_archive_extensions", []),
        hyg_res.get("double_pasted_names", []),
        hyg_res.get("docusign_truncated_names", []),
        hyg_res.get("double_extensions", []),
        hyg_res.get("missing_extension_binaries", []),
        hyg_res.get("url_plus_encoded_names", []),
        hyg_res.get("whitespace_names", []),
        hyg_res.get("opaque_names", []),
        hyg_res.get("untitled_items", []),
    ]
    for item_list in ordered_hygiene_lists:
      for item in item_list:
        fid = item.get("id")
        if not fid or fid in seen_file_ids:
          continue
        if _is_protected_asset_item(
            item, all_by_id, software_bundle_folder_ids
        ):
          continue
        repaired = _repair_filename_defect(item)
        if not repaired:
          continue
        new_name, reason = repaired
        seen_file_ids.add(fid)
        candidates.append(
            _make_base_entry(
                item,
                action="rename",
                what_and_why=reason,
                pillar=7,
                old_name=item.get("name") or "",
                new_name=new_name,
            )
        )

    # Also include drifted shortcut names (Pillar 4A): run against raw_items
    # so cross-folder targets and ancestor folders (e.g. Taxes/ above 2026/)
    # resolve even under --folder-id or --exclude-shared-folders, while
    # emitting candidates only for shortcuts inside scoped_ids.
    ptr_res = audit_drive.audit_pointers_and_transfers(
        raw_items, owner_email=owner_email, self_aliases=self_aliases
    )
    for sc in ptr_res.get("drifted_shortcut_names", []):
      fid = sc.get("id")
      target_id = (sc.get("shortcutDetails") or {}).get("targetId")
      target_item = all_by_id.get(target_id) if target_id else None
      if (
          not fid
          or fid not in scoped_ids
          or fid in seen_file_ids
          or not target_item
      ):
        continue
      target_name = (target_item.get("name") or "").strip()
      if not target_name:
        continue
      seen_file_ids.add(fid)
      candidates.append(
          _make_base_entry(
              sc,
              action="rename",
              what_and_why=(
                  f"**Rename shortcut to `{target_name}`** — Updates shortcut"
                  " name to match the original file"
              ),
              pillar=4,
              old_name=sc.get("name") or "",
              new_name=target_name,
          )
      )

  elif mission == "drafts":
    fam_res = audit_drive.audit_document_families(scoped_items)
    for fam in fam_res.get("families", []):
      ftype = fam.get("family_type")
      canonical = fam.get("canonical_candidate")
      if (
          ftype
          in ("frozen_packet", "ai_synthesis", "audience_or_length_variant")
          or not canonical
      ):
        continue
      canonical_id = canonical.get("id")
      canonical_name = canonical.get("name") or canonical_id
      canonical_stem = (
          audit_drive._FAMILY_EXT_RE.sub("", canonical_name).strip().lower()
      )
      folder_id_val = fam.get("folder_id")
      target_subfolder = _choose_draft_archive_subfolder(fam, all_by_id)
      for member in fam.get("members", []):
        mid = member.get("id")
        if not mid or mid == canonical_id or mid in seen_file_ids:
          continue
        # Pillar 3D: Keep editable source (.docx / Google Doc) alongside .pdf
        member_stem = (
            audit_drive._FAMILY_EXT_RE.sub("", member.get("name") or "")
            .strip()
            .lower()
        )
        if member_stem == canonical_stem and audit_drive._member_format_token(
            member
        ) != audit_drive._member_format_token(canonical):
          continue
        owned = audit_drive._is_owned_by_me(member, owner_email)
        if owned is not None and not owned:
          continue
        seen_file_ids.add(mid)
        folder_label = _folder_display_path(member, all_by_id)
        candidates.append(
            _make_base_entry(
                member,
                action="move_to_subfolder",
                what_and_why=(
                    f"**Move to `{folder_label}/{target_subfolder}`** — Keeps"
                    f" newest version (`{canonical_name}`) in the main folder"
                    " while saving this earlier draft"
                ),
                pillar=10,
                target_parent_id=folder_id_val,
                target_subfolder_name=target_subfolder,
                canonical_id=canonical_id,
                canonical_name=canonical_name,
            )
        )

  elif mission == "loose":
    # 1. Unparented orphans (Pillar 2)
    orph_res = audit_drive.audit_orphans(scoped_items, owner_email=owner_email)
    for item in orph_res.get("items", []):
      fid = item.get("id")
      if not fid or fid in seen_file_ids:
        continue
      seen_file_ids.add(fid)
      candidates.append(
          _make_base_entry(
              item,
              action="move_to_root_subfolder",
              what_and_why=(
                  "**Move to `My Drive/Rescued Files`** — Puts this floating"
                  " file back into a visible folder so you don't lose track"
                  " of it"
              ),
              pillar=2,
              target_parent_id="root",
              target_subfolder_name="Rescued Files",
          )
      )

    # 2. Mixed category folder roots with loose unpinned files (Pillar 6) —
    # skip dated leaf project/event folders (YYYY-MM / YYYY-MM-DD), archives,
    # frozen legal packets, software bundles, and offline HTML galleries.
    st_res = audit_drive.audit_structure(scoped_items)
    for root_info in st_res.get("mixed_category_roots", []):
      folder = root_info.get("folder") or {}
      parent_fid = folder.get("id")
      folder_name = (folder.get("name") or "Folder").strip()
      if re.match(r"^(?:19|20)\d{2}[-_ ]", folder_name):
        continue
      folder_rel_path = _folder_display_path(folder, all_by_id)
      full_folder_path = (
          "/" + f"{folder_rel_path}/{folder_name}".strip("/") + "/"
      )
      if (
          audit_drive._FAMILY_FROZEN_PATH_RE.search(full_folder_path)
          or audit_drive._FAMILY_SKIP_PATH_RE.search(full_folder_path)
          or _SOFTWARE_BUNDLE_PATH_RE.search(full_folder_path)
          or _HTML_ASSET_BUNDLE_PATH_RE.search(full_folder_path)
      ):
        continue
      for loose_item in root_info.get("unpinned_loose_files", []):
        fid = loose_item.get("id")
        if not fid or fid in seen_file_ids:
          continue
        seen_file_ids.add(fid)
        candidates.append(
            _make_base_entry(
                loose_item,
                action="move_to_subfolder",
                what_and_why=(
                    f"**Move to `{folder_name}/Unsorted Items`** — Tidies loose"
                    f" file sitting at the top of `{folder_name}`"
                ),
                pillar=6,
                target_parent_id=parent_fid,
                target_subfolder_name="Unsorted Items",
            )
        )

  elif mission == "privacy":
    pub_items = tree_scoped_items if include_shared else scoped_items
    pub_res = audit_drive.audit_public_shares(
        pub_items, owner_email=owner_email, self_aliases=self_aliases
    )
    tier_lists = [
        (
            pub_res.get("tier1b_world_writable", []),
            (
                "**Turn off public link** — Currently ANYONE with the link can"
                " edit or change this file; makes it private to you"
            ),
        ),
        (
            pub_res.get("tier1a_pii_and_legal", []),
            (
                "**Turn off public link** — Personal ID, tax, or vehicle record"
                " with a public link turned on; makes it private to you"
            ),
        ),
        (
            pub_res.get("tier1c_private_records", []),
            (
                "**Turn off public link** — Private health, resume, or"
                " financial file with a public link turned on; makes it"
                " private to you"
            ),
        ),
        (
            pub_res.get("tier2_web_discoverable", []),
            (
                "**Turn off public link** — File is currently searchable by"
                " anyone with the link; makes it private to you"
            ),
        ),
        (
            pub_res.get("tier1d_past_events", []),
            (
                "**Turn off public link** — Past event file that still has an"
                " old public link active; makes it private to you"
            ),
        ),
        (
            pub_res.get("other_public", []),
            (
                "**Turn off public link** — Turns off 'Anyone with the link' so"
                " only you (and people you specifically invite) can open it"
            ),
        ),
    ]
    if include_shared:
      own_aliases, own_perm_ids = audit_drive._infer_self_identity(
          pub_items, owner_email=owner_email, self_aliases=self_aliases
      )
      safe_collab_pub = [
          it
          for it in pub_res.get("collaborator_public_shares", [])
          if bool(it.get("parents"))
          and audit_drive._find_my_user_permission(
              it, own_aliases, own_perm_ids
          )
          is not None
      ]
      tier_lists.append((
          safe_collab_pub,
          (
              "**Turn off public link**: Shared collaborator file where you"
              " have permission to turn off 'Anyone with the link' so only"
              " invited people can open it"
          ),
      ))
    for item_list, reason in tier_lists:
      for item in item_list:
        fid = item.get("id")
        if not fid or fid in seen_file_ids:
          continue
        perms = item.get("permissions") or []
        perm_id = "anyoneWithLink"
        for p in perms:
          if isinstance(p, dict) and p.get("type") in (
              "anyone",
              "anyoneWithLink",
          ):
            perm_id = p.get("id") or p.get("type") or "anyoneWithLink"
            break
        seen_file_ids.add(fid)
        candidates.append(
            _make_base_entry(
                item,
                action="remove_permission",
                what_and_why=reason,
                pillar=1,
                permission_id=perm_id,
                canShare=True,
            )
        )

  return candidates


def format_markdown_preview_table(items: list[dict[str, Any]]) -> str:
  """Formats a 5-item batch into a 3-column Markdown preview table."""
  if not items:
    return "_No more items in this category!_"
  lines = [
      "| # | File | Folder | What We'll Do & Why |",
      "| :--- | :--- | :--- | :--- |",
  ]
  for idx, it in enumerate(items, start=1):
    name = (it.get("name") or "(Untitled)").replace("|", "\\|")
    folder = (it.get("folder_path") or "My Drive").replace("|", "\\|")
    why = (it.get("what_and_why") or "").replace("|", "\\|")
    lines.append(f"| {idx} | `{name}` | `{folder}` | {why} |")
  return "\n".join(lines)


def verify_plan(plan: dict[str, Any]) -> dict[str, Any]:
  """Verifies that a batch plan obeys all 5 hard safety invariants."""
  violations: list[str] = []
  allow_shared = bool(plan.get("allow_shared_folders", False))
  mission = plan.get("mission") or ""
  items = plan.get("items") or []

  for idx, item in enumerate(items, start=1):
    fid = item.get("file_id") or f"item_{idx}"
    name = item.get("name") or fid
    action = item.get("action") or ""
    pillar = int(item.get("pillar") or 0)

    # 1. Action allowlist (never delete or empty-trash)
    if action not in ALLOWED_PLAN_ACTIONS:
      violations.append(
          f"Item #{idx} ({name}): Disallowed action '{action}' (permanent"
          " deletion is never permitted)."
      )

    # 2. Personal ownership check (collaborator-owned items are never trashed,
    # renamed, or moved; only turning off a public link when
    # allow_shared_folders and canShare are enabled is permitted)
    can_harden_collab_link = (
        allow_shared
        and action == "remove_permission"
        and bool(item.get("canShare", False))
    )
    if not bool(item.get("ownedByMe", False)) and not can_harden_collab_link:
      violations.append(
          f"Item #{idx} ({name}): File is owned by someone else"
          " (ownedByMe=False)."
      )

    # 3. Shared folder isolation
    if bool(item.get("in_shared_folder", False)) and not allow_shared:
      violations.append(
          f"Item #{idx} ({name}): Item is inside a shared folder, which is"
          " skipped by default."
      )

    # 4. Pillar 9 Tier 1 Google Photos 0 B bridge protection
    if action == "trash" and _is_tier1_photos_bridge_file(item):
      violations.append(
          f"Item #{idx} ({name}): Cannot trash a 0-byte Google Photos bridge"
          " file (Pillar 9 Tier 1)."
      )

    # 5. Pillar 10 document families & frozen legal packets protection
    is_family_item = pillar == 10 or (mission == "drafts" and pillar == 0)
    if is_family_item and action == "trash":
      violations.append(
          f"Item #{idx} ({name}): Document family drafts must never be trashed"
          " (move to 'Older Drafts' instead)."
      )
    folder_path = "/" + (item.get("folder_path") or "").strip("/")
    if (is_family_item or action == "trash") and (
        audit_drive._FAMILY_FROZEN_PATH_RE.search(folder_path)
    ):
      violations.append(
          f"Item #{idx} ({name}): Frozen legal/application packet"
          f" '{folder_path}' must never be modified."
      )

  return {
      "valid": not violations,
      "checked_count": len(items),
      "violations": violations,
  }


def _ensure_subfolder(
    parent_id: str,
    subfolder_name: str,
    state_dir: str,
    gdrive_bin: str,
    dry_run: bool = False,
) -> str:
  """Finds or creates a named subfolder inside `parent_id` and returns its folder ID."""
  cache_path = os.path.join(state_dir, "inventory_cache.json")
  cached_items: list[dict[str, Any]] = []
  if os.path.exists(cache_path):
    try:
      with open(cache_path, "r", encoding="utf-8") as f:
        data = json.load(f)
      cached_items = (
          data
          if isinstance(data, list)
          else (data.get("files") or data.get("items") or [])
      )
    except (OSError, ValueError):
      cached_items = []

  for it in cached_items:
    if (
        not it.get("trashed", False)
        and it.get("mimeType") == "application/vnd.google-apps.folder"
        and (it.get("name") or "").strip().lower()
        == subfolder_name.strip().lower()
        and parent_id in (it.get("parents") or [])
        and it.get("id")
    ):
      return str(it["id"])

  if dry_run:
    return f"dry_run_folder_{subfolder_name.lower().replace(' ', '_')}"

  cmd = [gdrive_bin, "mutate", "mkdir", subfolder_name]
  if parent_id and parent_id != "root":
    cmd.extend(["--parent", parent_id])
  cmd.append("--json")
  res = audit_drive.run_gdrive_cli_with_retry(
      cmd,
      check=True,
      max_retries=3,
      base_delay=5.0,
      rate_limit_only=True,
  )
  out = res.stdout.strip()
  new_id = None
  if out:
    try:
      parsed = json.loads(out)
      if isinstance(parsed, dict):
        new_id = parsed.get("id")
    except ValueError:
      pass
  if not new_id:
    id_match = re.search(r"\(ID:\s*([A-Za-z0-9_-]+)\)", out)
    if id_match:
      new_id = id_match.group(1)
  if not new_id:
    m = re.search(r"([A-Za-z0-9_-]{15,})", out)
    new_id = m.group(1) if m else f"created_{uuid.uuid4().hex[:8]}"

  if cached_items:
    cached_items.append({
        "id": new_id,
        "name": subfolder_name,
        "mimeType": "application/vnd.google-apps.folder",
        "parents": [parent_id],
        "ownedByMe": True,
        "trashed": False,
    })
    try:
      with open(cache_path, "w", encoding="utf-8") as f:
        json.dump(cached_items, f, indent=2)
    except OSError:
      pass
  return str(new_id)


def _update_cached_inventory_after_ops(
    state_dir: str, executed_ops: list[dict[str, Any]]
) -> None:
  """Updates inventory_cache.json in-place so subsequent plans reflect applied changes."""
  cache_path = os.path.join(state_dir, "inventory_cache.json")
  if not os.path.exists(cache_path):
    return
  try:
    with open(cache_path, "r", encoding="utf-8") as f:
      data = json.load(f)
    items = (
        data
        if isinstance(data, list)
        else (data.get("files") or data.get("items") or [])
    )
    by_id = {
        it.get("id"): it
        for it in items
        if isinstance(it, dict) and it.get("id")
    }
    for op in executed_ops:
      fid = op.get("file_id")
      target = by_id.get(fid)
      if not target:
        continue
      op_type = op.get("op")
      if op_type == "trash":
        target["trashed"] = True
      elif op_type == "untrash":
        target["trashed"] = False
      elif op_type == "rename" and op.get("new_name"):
        target["name"] = op["new_name"]
      elif op_type == "move" and op.get("new_parent_id"):
        target["parents"] = [op["new_parent_id"]]
      elif op_type == "remove_permission":
        target["visibility"] = "limited"
        target["permissions"] = [
            p
            for p in target.get("permissions") or []
            if isinstance(p, dict)
            and p.get("type") not in ("anyone", "anyoneWithLink")
        ]
    with open(cache_path, "w", encoding="utf-8") as f:
      json.dump(items, f, indent=2)
  except (OSError, ValueError):
    pass


def _to_gdrive_batch_ops(ops: list[dict[str, Any]]) -> list[dict[str, Any]]:
  """Serializes internal ops into the JSON array schema for `gdrive mutate batch`.

  The `gdrive` CLI unmarshals a top-level JSON array of objects with camelCase
  fields: `op`, `fileId`, `dest` (for move/copy), and `name` (for rename/copy).

  Args:
    ops: List of internal operation dicts (accepts snake_case or camelCase).

  Returns:
    List of camelCase operation dicts matching `gdrive mutate batch -f`.
  """
  cli_ops: list[dict[str, Any]] = []
  for op in ops:
    op_type = op.get("op")
    file_id = op.get("fileId") or op.get("file_id")
    if not op_type or not file_id:
      continue
    entry: dict[str, Any] = {"op": op_type, "fileId": file_id}
    if op_type in ("rename", "copy"):
      name = op.get("name") or op.get("new_name")
      if name:
        entry["name"] = name
    if op_type in ("move", "copy"):
      dest = op.get("dest") or op.get("new_parent_id")
      if dest:
        entry["dest"] = dest
    cli_ops.append(entry)
  return cli_ops


def apply_plan(
    plan: dict[str, Any],
    state_dir: str,
    gdrive_bin: str,
    exclude_indices: Optional[set[int]] = None,
    dry_run: bool = False,
) -> dict[str, Any]:
  """Verifies a batch plan, records an undo log entry, and executes via gdrive CLI."""
  exclude_set = exclude_indices or set()
  raw_items = plan.get("items") or []
  selected_items = [
      it for idx, it in enumerate(raw_items, start=1) if idx not in exclude_set
  ]
  filtered_plan = dict(plan)
  filtered_plan["items"] = selected_items

  verification = verify_plan(filtered_plan)
  if not verification["valid"]:
    return {
        "applied": False,
        "error": "Plan failed safety verification",
        "violations": verification["violations"],
    }

  if not selected_items:
    return {
        "applied": False,
        "applied_count": 0,
        "message": "All items in this batch were skipped—nothing was changed.",
    }

  batch_ops: list[dict[str, Any]] = []
  permission_ops: list[dict[str, Any]] = []
  executed_records: list[dict[str, Any]] = []
  reverse_ops: list[dict[str, Any]] = []

  for item in selected_items:
    fid = item["file_id"]
    action = item["action"]
    if action == "trash":
      batch_ops.append({"op": "trash", "file_id": fid})
      executed_records.append(
          {"op": "trash", "file_id": fid, "name": item.get("name")}
      )
      reverse_ops.append({"op": "untrash", "file_id": fid})
    elif action == "rename":
      new_name = item["new_name"]
      old_name = item.get("old_name") or item.get("name") or ""
      batch_ops.append({"op": "rename", "file_id": fid, "new_name": new_name})
      executed_records.append({
          "op": "rename",
          "file_id": fid,
          "old_name": old_name,
          "new_name": new_name,
      })
      reverse_ops.append({"op": "rename", "file_id": fid, "new_name": old_name})
    elif action in ("move", "move_to_subfolder", "move_to_root_subfolder"):
      old_parent = item.get("old_parent_id")
      if action in ("move_to_subfolder", "move_to_root_subfolder"):
        parent_container = item.get("target_parent_id") or "root"
        subfolder_name = item.get("target_subfolder_name") or "Older Drafts"
        dest_folder_id = _ensure_subfolder(
            parent_container,
            subfolder_name,
            state_dir=state_dir,
            gdrive_bin=gdrive_bin,
            dry_run=dry_run,
        )
      else:
        dest_folder_id = item["new_parent_id"]
      batch_ops.append({
          "op": "move",
          "file_id": fid,
          "new_parent_id": dest_folder_id,
      })
      executed_records.append({
          "op": "move",
          "file_id": fid,
          "old_parent_id": old_parent,
          "new_parent_id": dest_folder_id,
      })
      if old_parent:
        reverse_ops.append({
            "op": "move",
            "file_id": fid,
            "new_parent_id": old_parent,
        })
    elif action == "remove_permission":
      perm_id = item.get("permission_id") or "anyoneWithLink"
      permission_ops.append({"file_id": fid, "permission_id": perm_id})
      executed_records.append({
          "op": "remove_permission",
          "file_id": fid,
          "permission_id": perm_id,
      })

  os.makedirs(state_dir, exist_ok=True)
  batch_id = f"batch_{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"

  if not dry_run:
    if batch_ops:
      with tempfile.NamedTemporaryFile(
          "w", suffix=".json", encoding="utf-8", delete=False
      ) as bf:
        json.dump(_to_gdrive_batch_ops(batch_ops), bf, indent=2)
        batch_file_path = bf.name
      try:
        audit_drive.run_gdrive_cli_with_retry(
            [gdrive_bin, "mutate", "batch", "-f", batch_file_path],
            check=True,
            max_retries=3,
            base_delay=5.0,
            rate_limit_only=True,
        )
      finally:
        try:
          os.unlink(batch_file_path)
        except OSError:
          pass

    for p_op in permission_ops:
      audit_drive.run_gdrive_cli_with_retry(
          [
              gdrive_bin,
              "mutate",
              "remove-permission",
              p_op["file_id"],
              p_op["permission_id"],
          ],
          check=True,
          max_retries=3,
          base_delay=5.0,
          rate_limit_only=True,
      )

  undo_entry = {
      "batch_id": batch_id,
      "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
      "mission": plan.get("mission") or "custom",
      "dry_run": dry_run,
      "undone": False,
      "operations": executed_records,
      "reverse_operations": list(reversed(reverse_ops)),
  }
  undo_log_path = os.path.join(state_dir, "undo_log.jsonl")
  with open(undo_log_path, "a", encoding="utf-8") as uf:
    uf.write(json.dumps(undo_entry) + "\n")

  if not dry_run:
    _update_cached_inventory_after_ops(state_dir, executed_records)

  return {
      "applied": True,
      "batch_id": batch_id,
      "applied_count": len(selected_items),
      "dry_run": dry_run,
      "operations": executed_records,
      "undo_log_path": undo_log_path,
  }


def undo_batch(
    state_dir: str,
    gdrive_bin: str,
    batch_id: Optional[str] = None,
    dry_run: bool = False,
) -> dict[str, Any]:
  """Reverses the most recent (or specified) batch from undo_log.jsonl."""
  undo_log_path = os.path.join(state_dir, "undo_log.jsonl")
  if not os.path.exists(undo_log_path):
    return {"undone": False, "error": "No undo history found yet."}

  entries: list[dict[str, Any]] = []
  with open(undo_log_path, "r", encoding="utf-8") as uf:
    for line in uf:
      line = line.strip()
      if line:
        entries.append(json.loads(line))

  target_idx: Optional[int] = None
  for idx in range(len(entries) - 1, -1, -1):
    entry = entries[idx]
    if entry.get("undone", False):
      continue
    if batch_id is None or entry.get("batch_id") == batch_id:
      target_idx = idx
      break

  if target_idx is None:
    return {
        "undone": False,
        "error": "No matching active batch found to undo.",
    }

  target_entry = entries[target_idx]
  rev_ops = target_entry.get("reverse_operations") or []

  if rev_ops and not dry_run and not target_entry.get("dry_run", False):
    with tempfile.NamedTemporaryFile(
        "w", suffix=".json", encoding="utf-8", delete=False
    ) as bf:
      json.dump(_to_gdrive_batch_ops(rev_ops), bf, indent=2)
      batch_file_path = bf.name
    try:
      audit_drive.run_gdrive_cli_with_retry(
          [gdrive_bin, "mutate", "batch", "-f", batch_file_path],
          check=True,
          max_retries=3,
          base_delay=5.0,
          rate_limit_only=True,
      )
    finally:
      try:
        os.unlink(batch_file_path)
      except OSError:
        pass

  entries[target_idx]["undone"] = True
  entries[target_idx]["undone_at"] = datetime.datetime.now(
      datetime.timezone.utc
  ).isoformat()
  with open(undo_log_path, "w", encoding="utf-8") as uf:
    for entry in entries:
      uf.write(json.dumps(entry) + "\n")

  if not dry_run:
    _update_cached_inventory_after_ops(state_dir, rev_ops)

  return {
      "undone": True,
      "batch_id": target_entry.get("batch_id"),
      "restored_count": len(rev_ops),
      "reverse_operations": rev_ops,
  }


def extract_local_file_preview(
    file_path: str, max_chars: int = 600
) -> dict[str, Any]:
  """Extracts a human-readable text preview from a local file (.txt, .docx, .xlsx, .pdf)."""
  ext = os.path.splitext(file_path)[1].lower()
  text_preview = ""
  note = ""

  try:
    if ext in (".txt", ".md", ".csv", ".json", ".log"):
      with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        text_preview = f.read(max_chars * 2).strip()[:max_chars]
    elif ext == ".docx":
      with zipfile.ZipFile(file_path, "r") as zf:
        if "word/document.xml" in zf.namelist():
          xml_bytes = zf.read("word/document.xml")
          root = ET.fromstring(xml_bytes)
          paragraphs: list[str] = []
          for elem in root.iter():
            if elem.tag.endswith("}t") and elem.text:
              paragraphs.append(elem.text)
          text_preview = " ".join(paragraphs).strip()[:max_chars]
    elif ext == ".xlsx":
      with zipfile.ZipFile(file_path, "r") as zf:
        if "xl/sharedStrings.xml" in zf.namelist():
          xml_bytes = zf.read("xl/sharedStrings.xml")
          root = ET.fromstring(xml_bytes)
          cells: list[str] = []
          for elem in root.iter():
            if elem.tag.endswith("}t") and elem.text:
              cells.append(elem.text.strip())
          text_preview = " | ".join(c for c in cells if c)[:max_chars]
    elif ext == ".pdf":
      pdftotext_bin = shutil.which("pdftotext")
      if pdftotext_bin:
        res = subprocess.run(
            [pdftotext_bin, "-f", "1", "-l", "2", file_path, "-"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        text_preview = (res.stdout or "").strip()[:max_chars]
      if not text_preview:
        note = (
            "PDF has no embedded text layer (or is a scanned image); use"
            f" view_file on '{file_path}' to inspect it visually."
        )
    else:
      note = (
          f"Binary/media file downloaded to '{file_path}'; use view_file to"
          " inspect it visually."
      )
  except (OSError, zipfile.BadZipFile, ET.ParseError) as e:
    note = f"Could not extract text automatically ({e}); inspect '{file_path}'."

  return {
      "local_path": file_path,
      "text_preview": re.sub(r"\s+", " ", text_preview).strip(),
      "note": note,
  }


def peek_drive_file(
    file_id: str,
    gdrive_bin: str,
    max_chars: int = 600,
) -> dict[str, Any]:
  """Downloads or exports a mystery Drive file to a temp dir and previews its content."""
  info_res = audit_drive.run_gdrive_cli_with_retry(
      [gdrive_bin, "readonly", "info", file_id, "--json"],
      check=False,
  )
  meta: dict[str, Any] = {"id": file_id}
  if info_res.returncode == 0 and info_res.stdout.strip():
    try:
      meta = json.loads(info_res.stdout)
    except ValueError:
      pass

  mime = (meta.get("mimeType") or "").lower()
  name = meta.get("name") or file_id
  temp_dir = tempfile.mkdtemp(prefix="gdrive_helper_peek_")

  if mime in (
      "application/vnd.google-apps.document",
      "application/vnd.google-apps.presentation",
  ):
    out_path = os.path.join(temp_dir, f"{file_id}.txt")
    audit_drive.run_gdrive_cli_with_retry(
        [
            gdrive_bin,
            "readonly",
            "export",
            file_id,
            out_path,
            "--format",
            "txt",
        ],
        check=False,
    )
    preview = extract_local_file_preview(out_path, max_chars=max_chars)
  elif mime == "application/vnd.google-apps.spreadsheet":
    out_path = os.path.join(temp_dir, f"{file_id}.csv")
    audit_drive.run_gdrive_cli_with_retry(
        [
            gdrive_bin,
            "readonly",
            "export",
            file_id,
            out_path,
            "--format",
            "csv",
        ],
        check=False,
    )
    preview = extract_local_file_preview(out_path, max_chars=max_chars)
  else:
    mime_ext_map = {
        "text/plain": ".txt",
        "text/markdown": ".md",
        "text/csv": ".csv",
        "application/json": ".json",
        "application/pdf": ".pdf",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document": (
            ".docx"
        ),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": (
            ".xlsx"
        ),
    }
    inferred_ext = mime_ext_map.get(mime, "")
    safe_name = re.sub(
        r'[<>:"/\\|?*\x00-\x1f]', "_", os.path.basename(name)
    ).strip()
    if not safe_name or safe_name in (".", ".."):
      safe_name = f"{file_id}{inferred_ext or '.bin'}"
    elif not os.path.splitext(safe_name)[1] and inferred_ext:
      safe_name = f"{safe_name}{inferred_ext}"
    out_path = os.path.join(temp_dir, safe_name)
    audit_drive.run_gdrive_cli_with_retry(
        [gdrive_bin, "readonly", "download", file_id, "--out", out_path],
        check=False,
    )
    if os.path.isfile(out_path):
      preview = extract_local_file_preview(out_path, max_chars=max_chars)
    else:
      downloaded_files = [
          os.path.join(temp_dir, f) for f in os.listdir(temp_dir)
      ]
      local_path = downloaded_files[0] if downloaded_files else out_path
      if os.path.isfile(local_path):
        preview = extract_local_file_preview(local_path, max_chars=max_chars)
      else:
        preview = {
            "local_path": local_path,
            "text_preview": "",
            "note": "Could not download file preview.",
        }

  return {
      "file_id": file_id,
      "name": name,
      "mimeType": mime,
      "local_path": preview["local_path"],
      "text_preview": preview["text_preview"],
      "note": preview["note"],
  }


def run_doctor(
    gdrive_bin: Optional[str] = None,
    token_path: Optional[str] = None,
    state_dir: Optional[str] = None,
) -> dict[str, Any]:
  """Checks gdrive binary and OAuth readiness across Antigravity and standalone installs."""
  resolved_bin = audit_drive.discover_gdrive_bin(gdrive_bin)
  resolved_tok = audit_drive.discover_token_path(token_path)
  resolved_state = state_dir or default_state_dir()
  bin_exists = audit_drive._bin_is_available(resolved_bin)
  tok_exists = os.path.exists(resolved_tok)

  env_token = (os.environ.get("GCLI_ACCESS_TOKEN") or "").strip()
  has_env_token = bool(env_token and env_token.lower() != "placeholder")
  has_token_file_creds = False
  if tok_exists:
    try:
      with open(resolved_tok, "r", encoding="utf-8") as f:
        tok_data = json.load(f)
      has_token_file_creds = bool(
          (tok_data.get("token") or {}).get("access_token")
          or tok_data.get("access_token")
          or tok_data.get("refresh_token")
      )
    except (OSError, ValueError):
      has_token_file_creds = False

  auth_mode = "none"
  has_credentials = False
  full_metadata_available = False
  ready = False
  probe_detail = ""

  if not bin_exists:
    msg = (
        f"Could not find the gdrive CLI binary ('{resolved_bin}'). Ensure the"
        " Google Drive plugin is installed and initialized (see"
        " references/windows_setup.md)."
    )
  elif has_env_token:
    ready = True
    has_credentials = True
    full_metadata_available = True
    auth_mode = "env_access_token"
    msg = "Google Drive Helper is connected via GCLI_ACCESS_TOKEN and ready!"
  elif has_token_file_creds:
    ready = True
    has_credentials = True
    full_metadata_available = True
    auth_mode = "token_file"
    msg = "Google Drive Helper is connected and ready!"
  else:
    # External Antigravity injects credentials into the bare `gdrive` shim on
    # PATH without writing a local token.json file; probe with `readonly quota`.
    try:
      probe = audit_drive.run_gdrive_cli_with_retry(
          [resolved_bin, "readonly", "quota", "--json"],
          timeout=20,
          check=False,
          max_retries=2,
          base_delay=1.0,
      )
      combined_err = f"{probe.stderr}\n{probe.stdout}".strip()
      if probe.returncode == 0:
        ready = True
        has_credentials = True
        full_metadata_available = False
        auth_mode = "antigravity_managed"
        msg = (
            "Google Drive Helper is connected via Antigravity sign-in and"
            " ready! (Optional: add token.json or GCLI_ACCESS_TOKEN for full"
            " binary MD5/EXIF/quota metadata scans.)"
        )
      elif "no credentials found" in combined_err.lower():
        auth_mode = "cli_login_required"
        probe_detail = combined_err[:300]
        msg = (
            "Google Drive is not signed in yet. Run"
            f' `"{resolved_bin}" auth login` to sign in with your Google'
            " account."
        )
      else:
        auth_mode = "antigravity_signin_required"
        probe_detail = combined_err[:300]
        msg = (
            "Google Drive needs sign-in through Antigravity. Click Sign in on"
            " the Google Drive plugin card (do not run `gdrive auth login`),"
            " then retry."
        )
    except (OSError, subprocess.SubprocessError) as err:
      auth_mode = "probe_error"
      probe_detail = str(err)
      msg = (
          f"Could not verify Google Drive sign-in using '{resolved_bin}': {err}"
      )

  result: dict[str, Any] = {
      "ready": ready,
      "auth_mode": auth_mode,
      "full_metadata_available": full_metadata_available,
      "gdrive_bin": resolved_bin,
      "gdrive_bin_exists": bin_exists,
      "token_path": resolved_tok,
      "token_exists": tok_exists,
      "has_credentials": has_credentials,
      "state_dir": resolved_state,
      "message": msg,
  }
  if probe_detail:
    result["probe_detail"] = probe_detail
  return result


def run_summary(
    raw_items: list[dict[str, Any]],
    owner_email: Optional[str] = None,
    self_aliases: Optional[list[str]] = None,
    include_shared: bool = False,
    folder_id: Optional[str] = None,
) -> dict[str, Any]:
  """Computes the 5 friendly mission counts and overview statistics."""
  all_active = [
      it
      for it in raw_items
      if isinstance(it, dict) and not it.get("trashed", False)
  ]
  shared_folders = [
      it
      for it in all_active
      if audit_drive.is_shared_folder(
          it, owner_email=owner_email, self_aliases=self_aliases
      )
  ]
  scoped_items = audit_drive.filter_items_by_scope(
      all_active,
      owner_email=owner_email,
      self_aliases=self_aliases,
      owned_only=True,
      exclude_shared_folders=not include_shared,
      root_folder_id=folder_id,
  )

  missions_summary: dict[str, Any] = {}
  for mission_key, meta in MISSION_METADATA.items():
    cands = build_mission_candidates(
        raw_items,
        mission=mission_key,
        owner_email=owner_email,
        self_aliases=self_aliases,
        include_shared=include_shared,
        folder_id=folder_id,
    )
    reclaimable_bytes = 0
    if mission_key == "clutter":
      reclaimable_bytes = sum(
          int(c.get("size") or 0) for c in cands if c.get("action") == "trash"
      )
    missions_summary[mission_key] = {
        "title": meta["title"],
        "description": meta["description"],
        "count": len(cands),
        "reclaimable_bytes": reclaimable_bytes,
        "reclaimable_human": _format_bytes(reclaimable_bytes),
    }

  owned_with_shared = audit_drive.filter_items_by_scope(
      all_active,
      owner_email=owner_email,
      self_aliases=self_aliases,
      owned_only=True,
      exclude_shared_folders=False,
      root_folder_id=folder_id,
  )
  shared_items_skipped = (
      0 if include_shared else max(0, len(owned_with_shared) - len(scoped_items))
  )
  mostly_shared_drive = (
      not include_shared
      and shared_items_skipped > 0
      and bool(owned_with_shared)
      and (len(scoped_items) / len(owned_with_shared)) < 0.2
  )

  return {
      "total_active_items": len(all_active),
      "personal_scoped_items": len(scoped_items),
      "shared_folders_skipped": 0 if include_shared else len(shared_folders),
      "shared_items_skipped": shared_items_skipped,
      "mostly_shared_drive": mostly_shared_drive,
      "include_shared": include_shared,
      "missions": missions_summary,
  }


def main() -> None:
  audit_drive._configure_utf8_stdio()
  parser = argparse.ArgumentParser(
      description="Friendly Personal Google Drive Helper CLI"
  )
  parser.add_argument(
      "--state-dir",
      type=str,
      default=default_state_dir(),
      help="Directory for inventory cache and undo_log.jsonl",
  )
  parser.add_argument(
      "--gdrive-bin",
      type=str,
      default=None,
      help="Optional path to gdrive binary",
  )
  parser.add_argument(
      "--token-path",
      type=str,
      default=None,
      help="Optional path to OAuth token.json",
  )
  parser.add_argument(
      "--input-json",
      type=str,
      default=None,
      help="Optional offline Drive inventory JSON for testing",
  )
  parser.add_argument(
      "--owner-email",
      type=str,
      default=None,
      help="Optional owner email address",
  )
  parser.add_argument(
      "--self-aliases",
      type=str,
      default="",
      help="Comma-separated list of user's own secondary email aliases",
  )
  parser.add_argument(
      "--include-shared",
      action="store_true",
      help="Include shared folders (default: skip shared folders)",
  )
  parser.add_argument(
      "--folder-id",
      type=str,
      default=None,
      help="Optional folder ID to scope the scan/plan to a single folder tree",
  )
  parser.add_argument(
      "--refresh-cache",
      action="store_true",
      help="Force refreshing the cached Drive inventory",
  )
  parser.add_argument(
      "--json",
      action="store_true",
      help="Emit JSON output",
  )

  common_flags = argparse.ArgumentParser(add_help=False)
  common_flags.add_argument(
      "--state-dir",
      type=str,
      default=argparse.SUPPRESS,
      help="Directory for inventory cache and undo_log.jsonl",
  )
  common_flags.add_argument(
      "--gdrive-bin",
      type=str,
      default=argparse.SUPPRESS,
      help="Optional path to gdrive binary",
  )
  common_flags.add_argument(
      "--token-path",
      type=str,
      default=argparse.SUPPRESS,
      help="Optional path to OAuth token.json",
  )
  common_flags.add_argument(
      "--input-json",
      type=str,
      default=argparse.SUPPRESS,
      help="Optional offline Drive inventory JSON for testing",
  )
  common_flags.add_argument(
      "--owner-email",
      type=str,
      default=argparse.SUPPRESS,
      help="Optional owner email address",
  )
  common_flags.add_argument(
      "--self-aliases",
      type=str,
      default=argparse.SUPPRESS,
      help="Comma-separated list of user's own secondary email aliases",
  )
  common_flags.add_argument(
      "--include-shared",
      action="store_true",
      default=argparse.SUPPRESS,
      help="Include shared folders (default: skip shared folders)",
  )
  common_flags.add_argument(
      "--folder-id",
      type=str,
      default=argparse.SUPPRESS,
      help="Optional folder ID to scope the scan/plan to a single folder tree",
  )
  common_flags.add_argument(
      "--refresh-cache",
      action="store_true",
      default=argparse.SUPPRESS,
      help="Force refreshing the cached Drive inventory",
  )
  common_flags.add_argument(
      "--json",
      action="store_true",
      default=argparse.SUPPRESS,
      help="Emit JSON output",
  )

  subparsers = parser.add_subparsers(dest="subcommand", required=True)

  # doctor
  subparsers.add_parser(
      "doctor",
      parents=[common_flags],
      help="Check gdrive binary and OAuth readiness",
  )

  # summary
  subparsers.add_parser(
      "summary",
      parents=[common_flags],
      help="Scan personal Drive folders and summarize the 5 missions",
  )

  # plan
  plan_parser = subparsers.add_parser(
      "plan",
      parents=[common_flags],
      help="Generate a 5-item-at-a-time batch preview plan",
  )
  plan_parser.add_argument(
      "--mission",
      choices=list(MISSION_METADATA.keys()),
      required=True,
      help="Which cleanup mission to plan",
  )
  plan_parser.add_argument(
      "--limit",
      type=int,
      default=5,
      help="Max items per batch (default: 5)",
  )
  plan_parser.add_argument(
      "--offset",
      type=int,
      default=0,
      help="Starting offset in candidate list (default: 0)",
  )
  plan_parser.add_argument(
      "--plan-file",
      type=str,
      default=None,
      help="Path to write the generated plan JSON",
  )

  # verify-plan
  vp_parser = subparsers.add_parser(
      "verify-plan",
      parents=[common_flags],
      help="Verify safety invariants on a plan JSON file",
  )
  vp_parser.add_argument(
      "--plan-file",
      type=str,
      required=True,
      help="Path to plan JSON file",
  )

  # apply
  apply_parser = subparsers.add_parser(
      "apply",
      parents=[common_flags],
      help="Verify, log Undo checkpoint, and apply a plan JSON file",
  )
  apply_parser.add_argument(
      "--plan-file",
      type=str,
      required=True,
      help="Path to plan JSON file",
  )
  apply_parser.add_argument(
      "--exclude-indices",
      type=str,
      default="",
      help=(
          "Comma-separated 1-based item numbers from the preview table to skip"
      ),
  )
  apply_parser.add_argument(
      "--dry-run",
      action="store_true",
      help="Record and validate without calling gdrive mutate",
  )

  # undo
  undo_parser = subparsers.add_parser(
      "undo",
      parents=[common_flags],
      help="Undo the last applied batch (or a specific batch ID)",
  )
  undo_parser.add_argument(
      "--last",
      action="store_true",
      help="Undo the most recent active batch",
  )
  undo_parser.add_argument(
      "--batch-id",
      type=str,
      default=None,
      help="Specific batch_id to undo",
  )
  undo_parser.add_argument(
      "--dry-run",
      action="store_true",
      help="Simulate undo without calling gdrive mutate",
  )

  # peek
  peek_parser = subparsers.add_parser(
      "peek",
      parents=[common_flags],
      help="Download/export a mystery file and preview its text",
  )
  peek_parser.add_argument(
      "--file-id",
      type=str,
      required=True,
      help="Drive File ID to peek inside",
  )
  peek_parser.add_argument(
      "--max-chars",
      type=int,
      default=600,
      help="Maximum characters of text preview to return",
  )

  args = parser.parse_args()
  alias_list = [
      a.strip().lower()
      for a in (args.self_aliases or "").split(",")
      if a.strip()
  ]
  resolved_bin = audit_drive.discover_gdrive_bin(args.gdrive_bin)

  if args.subcommand == "doctor":
    res = run_doctor(
        gdrive_bin=args.gdrive_bin,
        token_path=args.token_path,
        state_dir=args.state_dir,
    )
    print(json.dumps(res, indent=2))
    return

  if args.subcommand == "summary":
    raw_items = load_inventory(
        state_dir=args.state_dir,
        input_json=args.input_json,
        token_path=args.token_path,
        gdrive_bin=resolved_bin,
        refresh_cache=args.refresh_cache,
    )
    res = run_summary(
        raw_items,
        owner_email=args.owner_email,
        self_aliases=alias_list,
        include_shared=args.include_shared,
        folder_id=args.folder_id,
    )
    print(json.dumps(res, indent=2))
    return

  if args.subcommand == "plan":
    raw_items = load_inventory(
        state_dir=args.state_dir,
        input_json=args.input_json,
        token_path=args.token_path,
        gdrive_bin=resolved_bin,
        refresh_cache=args.refresh_cache,
    )
    all_candidates = build_mission_candidates(
        raw_items,
        mission=args.mission,
        owner_email=args.owner_email,
        self_aliases=alias_list,
        include_shared=args.include_shared,
        folder_id=args.folder_id,
    )
    batch_slice = all_candidates[args.offset : args.offset + args.limit]
    for idx, item in enumerate(batch_slice, start=1):
      item["index"] = idx

    plan_obj = {
        "mission": args.mission,
        "mission_title": MISSION_METADATA[args.mission]["title"],
        "total_candidates": len(all_candidates),
        "offset": args.offset,
        "limit": args.limit,
        "batch_count": len(batch_slice),
        "remaining_after_batch": max(
            0, len(all_candidates) - (args.offset + len(batch_slice))
        ),
        "allow_shared_folders": bool(args.include_shared or args.folder_id),
        "items": batch_slice,
        "markdown_table": format_markdown_preview_table(batch_slice),
    }
    os.makedirs(args.state_dir, exist_ok=True)
    plan_out_path = args.plan_file or os.path.join(
        args.state_dir, "last_plan.json"
    )
    parent_dir = os.path.dirname(os.path.abspath(plan_out_path))
    if parent_dir:
      os.makedirs(parent_dir, exist_ok=True)
    with open(plan_out_path, "w", encoding="utf-8") as pf:
      json.dump(plan_obj, pf, indent=2)
    plan_obj["plan_file"] = plan_out_path
    print(json.dumps(plan_obj, indent=2))
    return

  if args.subcommand == "verify-plan":
    with open(args.plan_file, "r", encoding="utf-8") as pf:
      plan_obj = json.load(pf)
    res = verify_plan(plan_obj)
    print(json.dumps(res, indent=2))
    if not res["valid"]:
      sys.exit(1)
    return

  if args.subcommand == "apply":
    with open(args.plan_file, "r", encoding="utf-8") as pf:
      plan_obj = json.load(pf)
    exclude_set = {
        int(x.strip())
        for x in (args.exclude_indices or "").split(",")
        if x.strip().isdigit()
    }
    res = apply_plan(
        plan_obj,
        state_dir=args.state_dir,
        gdrive_bin=resolved_bin,
        exclude_indices=exclude_set,
        dry_run=args.dry_run,
    )
    print(json.dumps(res, indent=2))
    if not res.get("applied", False) and res.get("violations"):
      sys.exit(1)
    return

  if args.subcommand == "undo":
    res = undo_batch(
        state_dir=args.state_dir,
        gdrive_bin=resolved_bin,
        batch_id=args.batch_id,
        dry_run=args.dry_run,
    )
    print(json.dumps(res, indent=2))
    if not res.get("undone", False):
      sys.exit(1)
    return

  if args.subcommand == "peek":
    res = peek_drive_file(
        file_id=args.file_id,
        gdrive_bin=resolved_bin,
        max_chars=args.max_chars,
    )
    print(json.dumps(res, indent=2))
    return


if __name__ == "__main__":
  main()
