#!/usr/bin/env python3
"""Google Drive Auditor & Hygiene Scanner (`audit_drive.py`).

Automated scanner for auditing Google Drive environments across 10 pillars:
- Pillar 1: Public Link Shares & World-Writable Files
- Pillar 2: Hidden Unparented Orphans
- Pillar 3: Exact MD5 Binary Duplicates, Co-Owner Protection & PSD Sibling Twins
- Pillar 4: Circular Shortcuts, Broken Pointers & Pending Ownership Transfers
- Pillar 5: OS Thumbnail Caches, Shell Links & Office Lock Files
- Pillar 6: Structural Hierarchy, Catch-All Misc/Varios Folders, Homonym
Mismatches & Mixed Folder Roots
- Pillar 7A: Empty Directory Trees
- Pillar 7B/7C: Naming Hygiene (Whitespace, Double Extensions, Untitled Files)
- Pillar 8: Lossless Media Compression Candidates (.wav, .bmp, large .tif,
layered .psd)
- Pillar 9: Google Drive <-> Google Photos 4-Tier Overlap & EXIF Duplicates
- Pillar 10: Evolutionary Document Families & Canonical Masters

Standard library only; requires no external Python packages.
"""

from __future__ import annotations

import argparse
import collections
from collections.abc import Mapping, Sequence
import datetime
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Optional
import urllib.error
import urllib.parse
import urllib.request


def _configure_utf8_stdio() -> None:
  """Configures stdout and stderr to UTF-8 with replacement on Windows consoles."""
  for stream in (sys.stdout, sys.stderr):
    reconfigure = getattr(stream, "reconfigure", None)
    if callable(reconfigure):
      try:
        reconfigure(encoding="utf-8", errors="replace")
      except (OSError, ValueError):
        pass


def discover_gdrive_bin(explicit_bin: Optional[str] = None) -> str:
  """Discovers the gdrive CLI binary across macOS, Windows, and Linux installs.

  Prefers bare `gdrive` on PATH so Antigravity's managed auth shim injects
  credentials automatically, falling back to Antigravity app-data shims and
  plugin binaries only when `gdrive` is not on PATH.

  Args:
    explicit_bin: Optional explicit binary path or command name override.

  Returns:
    Resolved gdrive CLI path or `"gdrive"` command name.
  """
  if explicit_bin:
    return explicit_bin
  env_bin = os.environ.get("GDRIVE_BIN")
  if env_bin:
    return env_bin
  for cmd_name in ("gdrive", "gdrive.cmd", "gdrive.exe"):
    which_path = shutil.which(cmd_name)
    if which_path:
      return which_path

  app_dirs: list[str] = []
  env_app_dir = os.environ.get("ANTIGRAVITY_APP_DATA_DIR")
  if env_app_dir:
    app_dirs.append(env_app_dir)
  app_dirs.append(os.path.expanduser("~/.gemini/antigravity"))
  for app_dir in app_dirs:
    for rel_candidate in (
        os.path.join("bin", "gdrive.cmd"),
        os.path.join("bin", "gdrive.exe"),
        os.path.join("bin", "gdrive"),
    ):
      candidate = os.path.join(app_dir, rel_candidate)
      if os.path.exists(candidate):
        return candidate
  for app_dir in app_dirs:
    plugin_glob = os.path.join(
        app_dir, "plugin_data", "gdrive", "bin", "gdrive*"
    )
    for match in sorted(glob.glob(plugin_glob), reverse=True):
      if os.path.isfile(match) and not match.endswith(
          (".sum", ".sha256", ".txt")
      ):
        return match

  return "gdrive"


def discover_token_path(explicit_path: Optional[str] = None) -> str:
  """Discovers an optional gdrive OAuth token.json path."""
  if explicit_path:
    return explicit_path
  env_tok = os.environ.get("GDRIVE_TOKEN_PATH")
  if env_tok:
    return env_tok
  app_dirs: list[str] = []
  env_app_dir = os.environ.get("ANTIGRAVITY_APP_DATA_DIR")
  if env_app_dir:
    app_dirs.append(env_app_dir)
  app_dirs.append(os.path.expanduser("~/.gemini/antigravity"))
  for app_dir in app_dirs:
    candidate = os.path.join(app_dir, "plugin_data", "gdrive", "token.json")
    if os.path.exists(candidate):
      return candidate
  return os.path.expanduser(
      "~/.gemini/antigravity/plugin_data/gdrive/token.json"
  )


DEFAULT_GDRIVE_BIN = discover_gdrive_bin()
DEFAULT_TOKEN_PATH = discover_token_path()
REQUIRED_FILE_FIELDS = (
    "id,name,mimeType,trashed,size,quotaBytesUsed,md5Checksum,parents,spaces,"
    "createdTime,modifiedTime,description,shared,sharedWithMeTime,"
    "ownedByMe,owners(emailAddress,me,permissionId),capabilities(canShare),"
    "permissions(id,type,role,emailAddress,domain,allowFileDiscovery,"
    "pendingOwner,deleted),"
    "shortcutDetails(targetId,targetMimeType),"
    "imageMediaMetadata(time,cameraMake,cameraModel,focalLength)"
)

DOUBLE_EXTENSION_SUFFIXES = (
    ".pdf.pdf",
    ".xls.xls",
    ".xlsx.xlsx",
    ".doc.doc",
    ".docx.docx",
    ".ppt.ppt",
    ".pptx.pptx",
    ".jpg.jpg",
    ".jpeg.jpeg",
    ".png.png",
    ".csv.csv",
    ".txt.txt",
    ".docx.pdf",
    ".doc.pdf",
    ".xlsx.pdf",
    ".xls.pdf",
    ".pptx.pdf",
    ".jpg.pdf",
    ".jpeg.pdf",
    ".png.pdf",
    ".jpg.webp",
    ".jpeg.webp",
    ".png.webp",
    ".jpg.png",
    ".pdf.en",
    ".pdf.es",
    ".doc.en",
    ".docx.en",
    "..pdf",
    "..jpg",
)

BINARY_EXTENSION_MIMES = (
    "application/pdf",
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/gif",
    "image/tiff",
    "video/mp4",
)

OPAQUE_FILENAMES = (
    "downloadfile.pdf",
    "documents & statements.pdf",
    "book1.xlsx",
    "document.pdf",
    "scan.pdf",
)

SMARTPHONE_KEYWORDS = (
    "lge",
    "nexus",
    "pixel",
    "motorola",
    "moto",
    "xt1032",
    "apple",
    "iphone",
    "samsung",
    "gt-i9300",
    "nokia",
)

SMARTPHONE_NAME_PREFIXES = (
    "img_20",
    "vid_20",
    "pxl_",
    "image0000",
)

WORKING_MASTER_EXTENSIONS = (
    ".psd",
    ".tif",
    ".tiff",
    ".nef",
    ".cr2",
    ".arw",
    ".dng",
    ".toprint",
)

CATCH_ALL_FOLDER_NAMES = (
    "misc",
    "miscellaneous",
    "varios",
    "otros",
    "other",
    "others",
    "temp",
    "tmp",
    "stuff",
    "random",
)

AUTO_FOLDER_KEYWORDS = (
    "autos",
    "auto",
    "cars",
    "car",
    "vehiculos",
    "vehículos",
)

HOMONYM_PATENTES_NAMES = (
    "patentes",
    "patente",
)

IP_PATENT_KEYWORDS = (
    "patent",
    "invention",
    "assignment",
    "firstdraftapplication",
    "uspto",
    "provisional",
)

CORPORATE_INTERNAL_LEAK_RE = re.compile(
    r"\b(?:postmortem|on-?duty|runbook|incident\s+review|pagerduty|"
    r"triage\s+handoff|sev[0-2]\s+incident)\b|"
    r"\b(?:corp|swe|eng|team)\s+onboarding\b|"
    r"\bonboarding\s+(?:plan|doc|guide|checklist)\b|"
    r"\bsnippets\s+20\d{2}\b",
    re.IGNORECASE,
)


def _get_corp_leak_regex() -> re.Pattern[str]:
  """Returns CORPORATE_INTERNAL_LEAK_RE optionally extended by GDRIVE_CORP_LEAK_REGEX."""
  extra = (os.environ.get("GDRIVE_CORP_LEAK_REGEX") or "").strip()
  if not extra:
    return CORPORATE_INTERNAL_LEAK_RE
  try:
    return re.compile(
        f"{CORPORATE_INTERNAL_LEAK_RE.pattern}|{extra}", re.IGNORECASE
    )
  except re.error:
    return CORPORATE_INTERNAL_LEAK_RE


LEGACY_SMS_CALL_BACKUP_RE = re.compile(
    r"^(?:sms|calls)-\d{8,14}(?:[._-].*)?\.xml$",
    re.IGNORECASE,
)

PINNED_ROOT_FILE_KEYWORDS = (
    "readme",
    "todo",
    "to-do",
    "tracker",
    "tracking",
    "planning",
    "pagos mensuales",
    "lista de viaje",
    "index",
)

SHORTCUT_ALIAS_TAG = "#shortcut-alias"
_SHORTCUT_ALIAS_TAG_RE = re.compile(
    r"(?:^|[\s(\[,;])#shortcut-alias(?=$|[\s)\],;.:])", re.IGNORECASE
)
_TAX_FORM_SHORTCUT_RE = re.compile(
    r"^(?:19|20)\d{2}[\s_-]+form(?:$|[\W_])", re.IGNORECASE
)
_TAX_FOLDER_RE = re.compile(r"(?:^|[\W_])tax(?:es)?(?:$|[\W_])", re.IGNORECASE)

AUXILIARY_PROJECT_SUBFOLDER_NAMES = frozenset({
    "superseded_drafts_&_prior_quotes",
    "superseded drafts & prior quotes",
    "older drafts",
    "older_drafts",
    "prior_drafts",
    "prior drafts",
    "drafts & templates",
    "prior_trips_archive",
    "90_ai_workspace_archive",
    "quotes",
    "prior quotes",
    "diagrams",
    "photos",
    "fotos",
    "archive",
})
_AUXILIARY_LOAN_SUBFOLDER_RE = re.compile(
    r"^loan(?:\s*\([^)]*\))?$", re.IGNORECASE
)
_AUXILIARY_PHOTOS_SUBFOLDER_RE = re.compile(
    r"(?:^|[\s_-])(?:photos|fotos)$", re.IGNORECASE
)

IDENTITY_WALLET_FOLDER_NAMES = (
    "ids",
    "id",
    "identity",
    "passports",
    "pasaportes",
)

WALLET_EXPORT_WRAPPER_PREFIXES = (
    "photos-",
    "takeout",
    "camera uploads",
)

RAW_CAMERA_SCAN_PREFIXES = (
    "pxl_",
    "img_",
    "scan",
)

SECRET_KEYRING_EXTENSIONS = (
    ".pkr",
    ".skr",
    ".asc",
    ".gpg",
    ".pem",
    ".keychain",
)

HARDENED_SECURITY_FOLDER_NAMES = (
    "ids",
    "identity",
    "security",
    "vault",
    "credentials",
    "keys",
)

LEGACY_OBSOLETE_EXTENSIONS = (
    ".mht",
    ".mhtml",
    ".lwp",
    ".pages",
    ".key",
    ".mts",
)

OPEN_COMPANION_EXTENSIONS = (
    ".pdf",
    ".odt",
    ".docx",
    ".html",
    ".htm",
    ".mp4",
)


def _parse_query_to_flag_sets(query: str) -> list[list[str]]:
  """Translates a Drive API search query string into list of flag sets for gdrive CLI."""
  or_match = re.search(r"\((.*?)\)", query)
  if or_match and " or " in or_match.group(1):
    inner = or_match.group(1)
    sub_conditions = [c.strip() for c in inner.split(" or ")]
    flag_sets = []
    for cond in sub_conditions:
      sub_query = query[: or_match.start()] + cond + query[or_match.end() :]
      flag_sets.extend(_parse_query_to_flag_sets(sub_query))
    return flag_sets

  flags: list[str] = []
  name_exact = re.search(r"name\s*=\s*'([^']+)'", query)
  if name_exact:
    flags.extend(["--name-exact", name_exact.group(1)])

  name_contains = re.search(r"name\s+contains\s+'([^']+)'", query)
  if name_contains:
    flags.extend(["--name-contains", name_contains.group(1)])

  if "mimeType = 'application/vnd.google-apps.folder'" in query:
    flags.extend(["--type", "folder"])

  parent_match = re.search(r"'([^']+)'\s+in\s+parents", query)
  if parent_match:
    flags.extend(["--parent-id", parent_match.group(1)])

  if "'me' in owners" in query:
    flags.extend(["--owner", "me"])

  if "trashed = true" in query:
    flags.append("--include-trashed")

  if not flags:
    flags = ["--owner", "me"]

  flags.extend(["--max", "1000"])
  return [flags]


def _refresh_oauth_access_token(
    token_data: dict[str, Any], token_path: str
) -> Optional[str]:
  """Refreshes an expired OAuth2 access token using refresh_token if available."""
  tok_obj = token_data.get("token")
  refresh_token = (
      tok_obj.get("refresh_token") if isinstance(tok_obj, dict) else None
  ) or token_data.get("refresh_token")
  client_id = token_data.get("client_id")
  client_secret = token_data.get("client_secret")
  if not (refresh_token and client_id and client_secret):
    return None
  try:
    body = urllib.parse.urlencode({
        "client_id": client_id,
        "client_secret": client_secret,
        "refresh_token": refresh_token,
        "grant_type": "refresh_token",
    }).encode("utf-8")
    req = urllib.request.Request(
        "https://oauth2.googleapis.com/token", data=body, method="POST"
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
      refreshed = json.loads(resp.read().decode("utf-8"))
    new_token = refreshed.get("access_token")
    if new_token:
      if isinstance(tok_obj, dict):
        tok_obj["access_token"] = new_token
      else:
        token_data["access_token"] = new_token
      try:
        with open(token_path, "w", encoding="utf-8") as f:
          json.dump(token_data, f, indent=2)
      except OSError:
        pass
    return new_token
  except (OSError, ValueError, urllib.error.URLError):
    return None


def _resolve_bearer_token(
    token_path: Optional[str] = None,
) -> tuple[Optional[str], Optional[dict[str, Any]], Optional[str]]:
  """Resolves a Drive API bearer token from GCLI_ACCESS_TOKEN or token.json.

  Args:
    token_path: Optional filesystem path to an OAuth token.json file.

  Returns:
    Tuple of (access_token, token_data_dict_or_none, token_path_or_none).
  """
  env_token = (os.environ.get("GCLI_ACCESS_TOKEN") or "").strip()
  if env_token and env_token.lower() != "placeholder":
    return env_token, None, None
  if not token_path or not os.path.exists(token_path):
    return None, None, None
  try:
    with open(token_path, "r", encoding="utf-8") as f:
      token_data = json.load(f)
    tok_obj = token_data.get("token")
    access_token = (
        tok_obj.get("access_token") if isinstance(tok_obj, dict) else None
    ) or token_data.get("access_token")
    if not access_token:
      return None, None, None
    return str(access_token), token_data, token_path
  except (OSError, ValueError):
    return None, None, None


_RETRYABLE_403_REASONS = (
    "ratelimitexceeded",
    "userratelimitexceeded",
    "quotaexceeded",
    "backenderror",
)


def _is_retryable_drive_http_error(exc: urllib.error.HTTPError) -> bool:
  """Returns True if an HTTPError from Drive API is transient/retryable."""
  if exc.code in (429, 500, 502, 503, 504):
    return True
  if exc.code == 403:
    try:
      body = exc.read().decode("utf-8", errors="ignore").lower()
    except (OSError, AttributeError):
      body = ""
    return any(reason in body for reason in _RETRYABLE_403_REASONS)
  return False


def _retry_delay_seconds(
    exc: urllib.error.HTTPError, attempt: int, base_delay: float
) -> float:
  """Computes exponential backoff delay, honoring numeric Retry-After."""
  headers = getattr(exc, "headers", None)
  if headers is not None:
    retry_after = headers.get("Retry-After")
    if retry_after:
      try:
        parsed = float(str(retry_after).strip())
        if parsed >= 0:
          return min(parsed, 60.0)
      except ValueError:
        pass
  return min(base_delay * (2**attempt), 60.0)


def _drive_api_get_json(
    url: str,
    access_token: str,
    token_data: Optional[dict[str, Any]],
    resolved_token_path: Optional[str],
    refreshed_state: list[bool],
    max_retries: int = 5,
    base_delay: float = 1.0,
    sleep_fn: Any = time.sleep,
) -> tuple[dict[str, Any], str]:
  """Executes a Drive v3 GET JSON request with 401 refresh and backoff."""
  attempt = 0
  while True:
    req = urllib.request.Request(
        url, headers={"Authorization": f"Bearer {access_token}"}
    )
    try:
      with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8")), access_token
    except urllib.error.HTTPError as e:
      if (
          e.code == 401
          and not refreshed_state[0]
          and token_data is not None
          and resolved_token_path is not None
      ):
        e.close()
        refreshed_state[0] = True
        new_token = _refresh_oauth_access_token(token_data, resolved_token_path)
        if new_token:
          access_token = new_token
          continue
      if attempt < max_retries and _is_retryable_drive_http_error(e):
        delay = _retry_delay_seconds(e, attempt, base_delay)
        e.close()
        sleep_fn(delay)
        attempt += 1
        continue
      raise


def _normalize_drive_api_item(item: dict[str, Any]) -> dict[str, Any]:
  """Normalizes Drive API file objects where owners are omitted."""
  if item.get("ownedByMe") is None and not item.get("owners"):
    item["ownedByMe"] = False
  return item


def fetch_drive_api_files(
    query: str,
    token_path: str = DEFAULT_TOKEN_PATH,
    fields: str = REQUIRED_FILE_FIELDS,
    max_retries: int = 5,
    base_delay: float = 1.0,
    sleep_fn: Any = time.sleep,
) -> Optional[list[dict[str, Any]]]:
  """Pages through Drive v3 files.list with full metadata and retry backoff."""
  access_token, token_data, resolved_token_path = _resolve_bearer_token(
      token_path
  )
  if not access_token:
    return None
  try:
    all_files: list[dict[str, Any]] = []
    page_token: Optional[str] = None
    refreshed_state = [False]
    while True:
      params = {
          "q": query,
          "pageSize": "1000",
          "supportsAllDrives": "true",
          "includeItemsFromAllDrives": "true",
          "fields": f"nextPageToken,files({fields})",
      }
      if page_token:
        params["pageToken"] = page_token
      url = (
          "https://www.googleapis.com/drive/v3/files?"
          + urllib.parse.urlencode(params)
      )
      payload, access_token = _drive_api_get_json(
          url,
          access_token,
          token_data,
          resolved_token_path,
          refreshed_state,
          max_retries=max_retries,
          base_delay=base_delay,
          sleep_fn=sleep_fn,
      )
      for item in payload.get("files") or []:
        if isinstance(item, dict):
          all_files.append(_normalize_drive_api_item(item))
      page_token = payload.get("nextPageToken")
      if not page_token:
        break
    return all_files
  except urllib.error.HTTPError as e:
    e.close()
    return None
  except (OSError, ValueError, urllib.error.URLError):
    return None


def fetch_drive_api_subtree(
    folder_id: str,
    token_path: str = DEFAULT_TOKEN_PATH,
    fields: str = REQUIRED_FILE_FIELDS,
    include_ancestors: bool = True,
    max_retries: int = 5,
    base_delay: float = 1.0,
    sleep_fn: Any = time.sleep,
    parent_batch_size: int = 20,
) -> Optional[list[dict[str, Any]]]:
  """Fetches a folder subtree via scoped Drive v3 BFS instead of a full scan."""
  access_token, token_data, resolved_token_path = _resolve_bearer_token(
      token_path
  )
  if not access_token or not folder_id:
    return None
  try:
    refreshed_state = [False]
    by_id: dict[str, dict[str, Any]] = {}

    def _get_item(fid: str) -> Optional[dict[str, Any]]:
      nonlocal access_token
      params = {
          "supportsAllDrives": "true",
          "fields": fields,
      }
      url = (
          "https://www.googleapis.com/drive/v3/files/"
          + urllib.parse.quote(fid, safe="")
          + "?"
          + urllib.parse.urlencode(params)
      )
      item, access_token = _drive_api_get_json(
          url,
          access_token,
          token_data,
          resolved_token_path,
          refreshed_state,
          max_retries=max_retries,
          base_delay=base_delay,
          sleep_fn=sleep_fn,
      )
      if isinstance(item, dict) and item.get("id"):
        return _normalize_drive_api_item(item)
      return None

    root_item = _get_item(folder_id)
    if root_item is None:
      return None
    by_id[root_item["id"]] = root_item

    if include_ancestors:
      cur = root_item
      for _ in range(25):
        parents = cur.get("parents") or []
        if not parents:
          break
        pid = parents[0]
        if not pid or pid in by_id:
          break
        try:
          anc = _get_item(pid)
        except urllib.error.HTTPError:
          break
        if anc is None:
          break
        by_id[anc["id"]] = anc
        cur = anc

    queue: collections.deque[str] = collections.deque([root_item["id"]])
    visited_folders: set[str] = {root_item["id"]}
    batch_limit = max(1, parent_batch_size)

    while queue:
      batch: list[str] = []
      while queue and len(batch) < batch_limit:
        batch.append(queue.popleft())
      clauses = [
          "'" + pid.replace("\\", "\\\\").replace("'", "\\'") + "' in parents"
          for pid in batch
      ]
      query = f"({' or '.join(clauses)}) and trashed = false"
      page_token: Optional[str] = None
      while True:
        params = {
            "q": query,
            "pageSize": "1000",
            "supportsAllDrives": "true",
            "includeItemsFromAllDrives": "true",
            "fields": f"nextPageToken,files({fields})",
        }
        if page_token:
          params["pageToken"] = page_token
        url = (
            "https://www.googleapis.com/drive/v3/files?"
            + urllib.parse.urlencode(params)
        )
        payload, access_token = _drive_api_get_json(
            url,
            access_token,
            token_data,
            resolved_token_path,
            refreshed_state,
            max_retries=max_retries,
            base_delay=base_delay,
            sleep_fn=sleep_fn,
        )
        for child in payload.get("files") or []:
          if not isinstance(child, dict) or not child.get("id"):
            continue
          norm_child = _normalize_drive_api_item(child)
          cid = norm_child["id"]
          by_id[cid] = norm_child
          if (
              norm_child.get("mimeType") == "application/vnd.google-apps.folder"
              and cid not in visited_folders
          ):
            visited_folders.add(cid)
            queue.append(cid)
        page_token = payload.get("nextPageToken")
        if not page_token:
          break

    return list(by_id.values())
  except urllib.error.HTTPError as e:
    e.close()
    return None
  except (OSError, ValueError, urllib.error.URLError):
    return None


def _bin_is_available(gdrive_bin: str) -> bool:
  """Returns True if gdrive_bin exists on disk or resolves via PATH."""
  if not gdrive_bin:
    return False
  return os.path.exists(gdrive_bin) or shutil.which(gdrive_bin) is not None


_CLI_NON_RETRYABLE_REASONS = (
    "violates the current security policy",
    "no credentials found",
    "needs authentication",
    "permissiondenied",
    "permission denied",
    "insufficientpermissions",
    "insufficient permissions",
)

_CLI_RATE_LIMIT_REASONS = (
    "rate_limit_exceeded",
    "ratelimitexceeded",
    "rate limit exceeded",
    "userratelimitexceeded",
    "user rate limit exceeded",
    "quotaexceeded",
    "quota exceeded",
    "resource_exhausted",
    "too many requests",
    "http 429",
    "status 429",
    "error 429",
    " 429 ",
)

_CLI_BACKEND_RETRY_REASONS = (
    "backenderror",
    "backend error",
    "internalerror",
    "internal error",
    "service unavailable",
    "http 502",
    "http 503",
    "http 504",
    "error 502",
    "error 503",
    "error 504",
)

_CLI_RETRY_AFTER_RE = re.compile(
    r"retry[-_\s]?after\s*[:=]\s*(\d+(?:\.\d+)?)", re.IGNORECASE
)


def _is_retryable_gdrive_cli_error(
    output_text: str, rate_limit_only: bool = False
) -> bool:
  """Returns True when gdrive CLI stderr/stdout indicates a retryable error."""
  lowered = f" {(output_text or '').lower()} "
  if any(reason in lowered for reason in _CLI_NON_RETRYABLE_REASONS):
    return False
  if any(reason in lowered for reason in _CLI_RATE_LIMIT_REASONS):
    return True
  if rate_limit_only:
    return False
  return any(reason in lowered for reason in _CLI_BACKEND_RETRY_REASONS)


def _cli_retry_delay_seconds(
    output_text: str, attempt: int, base_delay: float
) -> float:
  """Computes exponential backoff delay for gdrive CLI retries."""
  match = _CLI_RETRY_AFTER_RE.search(output_text or "")
  if match:
    try:
      parsed = float(match.group(1))
      if parsed >= 0:
        return min(parsed, 60.0)
    except ValueError:
      pass
  return min(base_delay * (2**attempt), 60.0)


def run_gdrive_cli_with_retry(
    cmd: Sequence[str],
    *,
    input_text: Optional[str] = None,
    timeout: Optional[float] = None,
    check: bool = True,
    max_retries: int = 4,
    base_delay: float = 2.0,
    rate_limit_only: bool = False,
    sleep_fn: Any = None,
) -> subprocess.CompletedProcess[str]:
  """Runs a gdrive CLI subprocess with exponential backoff on rate limits."""
  sleep = sleep_fn if sleep_fn is not None else time.sleep
  attempt = 0
  run_kwargs: dict[str, Any] = {
      "stdout": subprocess.PIPE,
      "stderr": subprocess.PIPE,
      "text": True,
      "check": False,
  }
  if input_text is not None:
    run_kwargs["input"] = input_text
  if timeout is not None:
    run_kwargs["timeout"] = timeout

  while True:
    try:
      res = subprocess.run(list(cmd), **run_kwargs)
    except subprocess.CalledProcessError as exc:
      combined = f"{exc.stderr or ''}\n{exc.output or ''}"
      if attempt < max_retries and _is_retryable_gdrive_cli_error(
          combined, rate_limit_only=rate_limit_only
      ):
        delay = _cli_retry_delay_seconds(combined, attempt, base_delay)
        sys.stderr.write(
            f"Note: gdrive CLI rate-limited (attempt {attempt + 1}/"
            f"{max_retries + 1}); retrying in {delay:.1f}s...\n"
        )
        sleep(delay)
        attempt += 1
        continue
      raise

    if res.returncode == 0:
      return res

    combined = f"{res.stderr or ''}\n{res.stdout or ''}"
    if attempt < max_retries and _is_retryable_gdrive_cli_error(
        combined, rate_limit_only=rate_limit_only
    ):
      delay = _cli_retry_delay_seconds(combined, attempt, base_delay)
      sys.stderr.write(
          f"Note: gdrive CLI rate-limited (attempt {attempt + 1}/"
          f"{max_retries + 1}); retrying in {delay:.1f}s...\n"
      )
      sleep(delay)
      attempt += 1
      continue

    if check:
      raise subprocess.CalledProcessError(
          res.returncode, list(cmd), output=res.stdout, stderr=res.stderr
      )
    return res


def fetch_drive_cli_inventory(
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
    folder_id: Optional[str] = None,
    concurrency: int = 10,
    max_retries: int = 4,
    base_delay: float = 2.0,
    sleep_fn: Any = None,
) -> list[dict[str, Any]]:
  """Fetches paginated Drive inventory via `gdrive readonly ls` + `stream info`.

  Works seamlessly under Antigravity-managed OAuth (where credentials are
  injected into the `gdrive` shim without writing a local `token.json`).

  Args:
    gdrive_bin: Path or command name for the `gdrive` CLI binary.
    folder_id: Optional folder ID to list direct children instead of all Drive.
    concurrency: Number of concurrent `stream info` workers.
    max_retries: Max retry attempts on transient Drive API rate-limit errors.
    base_delay: Base exponential backoff delay in seconds.
    sleep_fn: Sleep function (injectable for unit tests).

  Returns:
    List of Drive item metadata dictionaries enriched with `info` fields.

  Raises:
    FileNotFoundError: If `gdrive_bin` does not exist on disk or PATH.
  """
  if not _bin_is_available(gdrive_bin):
    raise FileNotFoundError(f"gdrive CLI binary not found at '{gdrive_bin}'")

  sys.stderr.write(
      "Note: using Antigravity gdrive CLI mode (`readonly ls` + `stream"
      " info`). Full pagination, parents, owners, permissions, and shortcuts"
      " are active; optional metadata fields (md5Checksum, spaces,"
      " quotaBytesUsed, description, imageMediaMetadata) require"
      " GCLI_ACCESS_TOKEN or token.json.\n"
  )

  ls_cmd = [gdrive_bin, "readonly", "ls"]
  if folder_id:
    ls_cmd.append(folder_id)
  ls_cmd.extend(["--max", "0", "--json"])
  ls_res = run_gdrive_cli_with_retry(
      ls_cmd,
      check=True,
      max_retries=max_retries,
      base_delay=base_delay,
      sleep_fn=sleep_fn,
  )
  raw_list = json.loads(ls_res.stdout) if ls_res.stdout.strip() else []
  listed_items: list[dict[str, Any]] = (
      raw_list
      if isinstance(raw_list, list)
      else (raw_list.get("files") or raw_list.get("items") or [])
  )
  if not listed_items:
    return []

  # Enrich listed items concurrently with parents, owners, permissions, etc.,
  # retrying only rate-limited failures with exponential backoff and reduced
  # concurrency so already-enriched items are never discarded.
  ids = [
      str(it["id"])
      for it in listed_items
      if isinstance(it, dict) and it.get("id")
  ]
  enriched_by_id: dict[str, dict[str, Any]] = {}
  if ids:
    pending_ids = list(ids)
    cur_concurrency = max(1, concurrency)
    last_returncode = 0
    for stream_attempt in range(max_retries + 1):
      jsonl_in = "\n".join(json.dumps({"id": fid}) for fid in pending_ids) + "\n"
      stream_cmd = [
          gdrive_bin,
          "readonly",
          "stream",
          "info",
          "-i",
          "-",
          "-c",
          str(cur_concurrency),
      ]
      stream_res = subprocess.run(
          stream_cmd,
          input=jsonl_in,
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
          check=False,
      )
      last_returncode = stream_res.returncode
      retryable_failed_ids: list[str] = []
      non_retryable_failed_ids: set[str] = set()
      retry_hint_text = stream_res.stderr or ""

      if stream_res.stdout.strip():
        for line in stream_res.stdout.splitlines():
          line = line.strip()
          if not line:
            continue
          try:
            row = json.loads(line)
          except ValueError:
            continue
          if not isinstance(row, dict):
            continue
          if not row.get("_ok", True):
            row_id = str(row.get("id") or "")
            err_text = str(row.get("error") or "")
            if row_id and _is_retryable_gdrive_cli_error(err_text):
              retryable_failed_ids.append(row_id)
              if not retry_hint_text:
                retry_hint_text = err_text
            elif row_id:
              non_retryable_failed_ids.add(row_id)
            continue
          data = row.get("data")
          if isinstance(data, dict) and data.get("id"):
            enriched_by_id[str(data["id"])] = data

      if stream_res.returncode != 0 and _is_retryable_gdrive_cli_error(
          f"{stream_res.stderr or ''}\n{stream_res.stdout or ''}"
      ):
        seen_retry = set(retryable_failed_ids)
        for fid in pending_ids:
          if (
              fid not in enriched_by_id
              and fid not in non_retryable_failed_ids
              and fid not in seen_retry
          ):
            retryable_failed_ids.append(fid)
            seen_retry.add(fid)

      if not retryable_failed_ids or stream_attempt >= max_retries:
        break

      delay = _cli_retry_delay_seconds(
          retry_hint_text, stream_attempt, base_delay
      )
      cur_concurrency = max(1, cur_concurrency // 2)
      sys.stderr.write(
          f"Note: `gdrive readonly stream info` hit rate limits on"
          f" {len(retryable_failed_ids)} item(s); retrying in {delay:.1f}s"
          f" with -c {cur_concurrency}...\n"
      )
      sleep = sleep_fn if sleep_fn is not None else time.sleep
      sleep(delay)
      pending_ids = retryable_failed_ids

    if last_returncode != 0:
      sys.stderr.write(
          "Warning: `gdrive readonly stream info` exited with code"
          f" {last_returncode} (enriched"
          f" {len(enriched_by_id)}/{len(ids)} items).\n"
      )

  merged_items: list[dict[str, Any]] = []
  for base in listed_items:
    if not isinstance(base, dict) or not base.get("id"):
      continue
    fid = str(base["id"])
    item = dict(base)
    if fid in enriched_by_id:
      item.update(enriched_by_id[fid])
    if item.get("ownedByMe") is None:
      owners = item.get("owners")
      if isinstance(owners, list) and owners:
        if any(isinstance(o, dict) and bool(o.get("me")) for o in owners):
          item["ownedByMe"] = True
        elif any(
            isinstance(o, dict)
            and (
                (o.get("me") is not None and not o.get("me"))
                or bool(o.get("emailAddress"))
                or bool(o.get("permissionId"))
                or bool(o.get("displayName"))
            )
            for o in owners
        ):
          # Go's drive.User serializes `Me` with `omitempty`, omitting `"me"`
          # completely on collaborator-owned files while setting `"me": true`
          # for the authenticated owner.
          item["ownedByMe"] = False
    merged_items.append(item)
  return merged_items


def run_gdrive_search(
    query: str,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
    token_path: Optional[str] = None,
) -> list[dict[str, Any]]:
  """Runs a read-only search via paginated Drive v3 API or gdrive CLI fallback."""
  resolved_token = token_path if token_path is not None else DEFAULT_TOKEN_PATH
  api_results = fetch_drive_api_files(query, token_path=resolved_token)
  if api_results is not None:
    return api_results

  if not _bin_is_available(gdrive_bin):
    raise FileNotFoundError(f"gdrive CLI binary not found at '{gdrive_bin}'")

  normalized_q = re.sub(r"\s+", " ", query.strip().lower())
  if normalized_q in ("trashed = false", "trashed=false"):
    return fetch_drive_cli_inventory(gdrive_bin=gdrive_bin)
  if normalized_q in (
      "trashed = false and 'me' in owners",
      "trashed=false and 'me' in owners",
  ):
    all_items = fetch_drive_cli_inventory(gdrive_bin=gdrive_bin)
    return [
        it
        for it in all_items
        if _is_owned_by_me(it) is None or bool(_is_owned_by_me(it))
    ]

  sys.stderr.write(
      "Warning: falling back to gdrive CLI search (partial metadata fields);"
      " configure GCLI_ACCESS_TOKEN, token.json, or pass --input-json for"
      " full-inventory accuracy.\n"
  )

  flag_sets = _parse_query_to_flag_sets(query)
  combined_items: list[dict[str, Any]] = []
  seen_ids: set[str] = set()

  for flag_set in flag_sets:
    fallback_cmd = [gdrive_bin, "readonly", "search", *flag_set, "--json"]
    try:
      fb_res = run_gdrive_cli_with_retry(fallback_cmd, check=True)
      if not fb_res.stdout.strip():
        continue
      data = json.loads(fb_res.stdout)
      items = (
          data
          if isinstance(data, list)
          else (data.get("files") or data.get("items") or [])
      )
      for item in items:
        item_id = item.get("id")
        if item_id and item_id in seen_ids:
          continue
        if item_id:
          seen_ids.add(item_id)
        combined_items.append(item)
    except (subprocess.CalledProcessError, json.JSONDecodeError) as e:
      sys.stderr.write(
          f"Error running fallback search with flags {flag_set}: {e}\n"
      )
      continue

  return combined_items


def _get_owner_email(item: dict[str, Any]) -> Optional[str]:
  """Returns the primary owner's normalized email address, or None if unavailable."""
  owners = item.get("owners")
  if isinstance(owners, list):
    for owner in owners:
      if isinstance(owner, dict):
        email = (owner.get("emailAddress") or "").strip().lower()
        if email:
          return email
  return None


def _is_owned_by_me(
    item: dict[str, Any], owner_email: Optional[str] = None
) -> Optional[bool]:
  """Returns True if item is owned by 'me'/owner_email, False if collaborator-owned, or None if unknown."""
  if owner_email:
    norm_target = owner_email.strip().lower()
    item_owner = _get_owner_email(item)
    if item_owner:
      return item_owner == norm_target
  if item.get("ownedByMe") is not None:
    return bool(item.get("ownedByMe"))
  owners = item.get("owners")
  if isinstance(owners, list) and owners:
    for owner in owners:
      if isinstance(owner, dict) and owner.get("me") is not None:
        return bool(owner.get("me"))
  return None


def _normalize_alias_set(
    owner_email: Optional[str] = None,
    self_aliases: Optional[set[str] | list[str]] = None,
) -> set[str]:
  """Returns a normalized lowercase set of the user's own email addresses/aliases."""
  aliases: set[str] = set()
  if owner_email:
    aliases.add(owner_email.strip().lower())
  if self_aliases:
    for alias in self_aliases:
      if alias and alias.strip():
        aliases.add(alias.strip().lower())
  return aliases


def _get_ancestor_items(
    item: dict[str, Any], by_id: dict[str, dict[str, Any]]
) -> list[dict[str, Any]]:
  """Walks parent pointers and returns all ancestor items without cycles."""
  ancestors: list[dict[str, Any]] = []
  item_id = item.get("id")
  seen_anc_ids: set[str] = {item_id} if item_id else set()
  frontier = list(item.get("parents") or [])
  while frontier:
    pid = frontier.pop()
    if not pid or pid in seen_anc_ids:
      continue
    seen_anc_ids.add(pid)
    parent_item = by_id.get(pid)
    if parent_item:
      ancestors.append(parent_item)
      for gp in parent_item.get("parents") or []:
        if gp and gp not in seen_anc_ids:
          frontier.append(gp)
  return ancestors


def _infer_self_identity(
    items: list[dict[str, Any]],
    owner_email: Optional[str] = None,
    self_aliases: Optional[set[str] | list[str]] = None,
) -> tuple[set[str], set[str]]:
  """Infers the user's own email addresses and Drive permissionIds from owned items."""
  own_emails = _normalize_alias_set(owner_email, self_aliases)
  own_perm_ids: set[str] = set()
  for it in items:
    if not isinstance(it, dict) or it.get("trashed", False):
      continue
    owned = _is_owned_by_me(it, owner_email)
    if owned:
      for owner in it.get("owners") or []:
        if isinstance(owner, dict) and (owner.get("me") or not owner_email):
          em = (owner.get("emailAddress") or "").strip().lower()
          if em:
            own_emails.add(em)
          pid = (owner.get("permissionId") or "").strip()
          if pid:
            own_perm_ids.add(pid)
      for perm in it.get("permissions") or []:
        if not isinstance(perm, dict) or perm.get("deleted", False):
          continue
        if perm.get("me") or (perm.get("role") or "").lower() == "owner":
          em = (perm.get("emailAddress") or "").strip().lower()
          if em and (perm.get("me") or not owner_email or em in own_emails):
            own_emails.add(em)
          pid = (perm.get("id") or "").strip()
          if pid and (
              perm.get("me")
              or not owner_email
              or (perm.get("emailAddress") or "").strip().lower() in own_emails
          ):
            own_perm_ids.add(pid)
  for it in items:
    if not isinstance(it, dict) or it.get("trashed", False):
      continue
    for perm in it.get("permissions") or []:
      if not isinstance(perm, dict) or perm.get("deleted", False):
        continue
      em = (perm.get("emailAddress") or "").strip().lower()
      pid = (perm.get("id") or "").strip()
      if perm.get("me") or (em and em in own_emails):
        if em:
          own_emails.add(em)
        if pid and (perm.get("type") or "").lower() == "user":
          own_perm_ids.add(pid)
  return own_emails, own_perm_ids


def _find_my_user_permission(
    item: dict[str, Any],
    own_emails: set[str],
    own_perm_ids: set[str],
) -> Optional[dict[str, Any]]:
  """Returns the current user's direct type='user' permission dict on `item`, if any."""
  for perm in item.get("permissions") or []:
    if not isinstance(perm, dict) or perm.get("deleted", False):
      continue
    if (perm.get("type") or "").lower() != "user":
      continue
    pid = (perm.get("id") or "").strip()
    em = (perm.get("emailAddress") or "").strip().lower()
    if (
        perm.get("me")
        or (pid and pid in own_perm_ids)
        or (em and em in own_emails)
    ):
      return perm
  return None


def _build_organized_drive_sets(
    items: list[dict[str, Any]],
    by_id: dict[str, dict[str, Any]],
    owner_email: Optional[str] = None,
    household_emails: Optional[set[str] | list[str]] = None,
) -> tuple[set[str], set[str], set[str]]:
  """Returns (shortcut_target_ids, organized_item_ids, trusted_collaborator_emails)."""
  shortcut_target_ids: set[str] = set()
  children_by_parent: dict[str, list[dict[str, Any]]] = collections.defaultdict(
      list
  )
  for it in items:
    if not isinstance(it, dict) or it.get("trashed", False):
      continue
    for pid in it.get("parents") or []:
      if pid:
        children_by_parent[pid].append(it)
    if (it.get("mimeType") or "") == "application/vnd.google-apps.shortcut":
      tid = ((it.get("shortcutDetails") or {}).get("targetId") or "").strip()
      if tid:
        shortcut_target_ids.add(tid)

  organized_item_ids: set[str] = set(shortcut_target_ids)
  for fid, it in by_id.items():
    if _is_owned_by_me(it, owner_email):
      organized_item_ids.add(fid)
      continue
    if fid in shortcut_target_ids:
      organized_item_ids.add(fid)
      continue
    ancestors = _get_ancestor_items(it, by_id)
    if any(
        _is_owned_by_me(anc, owner_email)
        or (anc.get("id") in shortcut_target_ids)
        for anc in ancestors
    ):
      organized_item_ids.add(fid)

  # Mark non-owned folders as organized when all of their active children in the
  # inventory are already organized (e.g., an ID folder whose child scan is
  # linked via a 0 B shortcut).
  for fid, it in by_id.items():
    if (it.get("mimeType") or "") == "application/vnd.google-apps.folder":
      kids = children_by_parent.get(fid, [])
      if kids and all(k.get("id") in organized_item_ids for k in kids):
        organized_item_ids.add(fid)

  trusted_collab_emails: set[str] = {
      e.strip().lower() for e in household_emails or [] if e and e.strip()
  }
  for fid, it in by_id.items():
    owned = _is_owned_by_me(it, owner_email)
    if owned is None or owned:
      continue
    em = _get_owner_email(it)
    if not em:
      continue
    parents = it.get("parents") or []
    in_owned_parent = any(
        pid in by_id and bool(_is_owned_by_me(by_id[pid], owner_email))
        for pid in parents
    )
    is_shortcut_folder = (
        fid in shortcut_target_ids
        and (it.get("mimeType") or "") == "application/vnd.google-apps.folder"
    )
    if in_owned_parent or is_shortcut_folder:
      trusted_collab_emails.add(em)

  return shortcut_target_ids, organized_item_ids, trusted_collab_emails


def audit_public_shares(
    items: Optional[list[dict[str, Any]]] = None,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
    owner_email: Optional[str] = None,
    self_aliases: Optional[set[str] | list[str]] = None,
    household_emails: Optional[set[str] | list[str]] = None,
) -> dict[str, Any]:
  """Pillar 1: Scans for public link sharing, collaborator public shares, named collaborator shares, and cross-domain owned items."""
  if items is None:
    query = (
        "trashed = false and 'me' in owners and (visibility = 'anyoneWithLink'"
        " or visibility = 'anyoneCanFind')"
    )
    items = run_gdrive_search(query, gdrive_bin)

  own_aliases, own_perm_ids = _infer_self_identity(
      items, owner_email=owner_email, self_aliases=self_aliases
  )
  by_id: dict[str, dict[str, Any]] = {
      it["id"]: it
      for it in items
      if isinstance(it, dict) and it.get("id") and not it.get("trashed", False)
  }
  _, _, trusted_collab_emails = _build_organized_drive_sets(
      items, by_id, owner_email=owner_email, household_emails=household_emails
  )

  findings: dict[str, Any] = {
      "tier1a_pii_and_legal": [],
      "tier1b_world_writable": [],
      "tier1c_private_records": [],
      "tier1d_past_events": [],
      "tier2_web_discoverable": [],
      "other_public": [],
      "total_count": 0,
      "collaborator_public_share_count": 0,
      "collaborator_public_shares": [],
      "collaborator_world_writable_count": 0,
      "collaborator_world_writable_shares": [],
      "named_collaborator_share_count": 0,
      "named_collaborator_shares": [],
      "cross_domain_owned_count": 0,
      "cross_domain_owned_items": [],
  }

  primary_owner_emails: set[str] = set()
  if owner_email and owner_email.strip():
    primary_owner_emails.add(owner_email.strip().lower())
  else:
    for it in items:
      if _is_owned_by_me(it):
        em = _get_owner_email(it)
        if em:
          primary_owner_emails.add(em)
  secondary_self_aliases = own_aliases - primary_owner_emails

  for item in items:
    if item.get("trashed", False):
      continue

    owned = _is_owned_by_me(item, owner_email)
    item_owner_email = _get_owner_email(item)

    # Check if item is owned by a different email domain inside any owned
    # ancestor folder (including nested subfolders), or owned by a secondary
    # self-alias inside a trusted household/collaborator ancestor folder.
    if item_owner_email and "@" in item_owner_email and not owned:
      item_domain = item_owner_email.split("@", 1)[1]
      is_secondary_self = item_owner_email in secondary_self_aliases
      for anc_item in _get_ancestor_items(item, by_id):
        anc_owned = _is_owned_by_me(anc_item, owner_email)
        anc_owner_email = _get_owner_email(anc_item) or (
            owner_email.strip().lower() if owner_email and anc_owned else None
        )
        if not anc_owner_email or "@" not in anc_owner_email:
          continue
        anc_domain = anc_owner_email.split("@", 1)[1]
        if item_domain == anc_domain:
          continue
        if bool(anc_owned) or (
            is_secondary_self and anc_owner_email in trusted_collab_emails
        ):
          findings["cross_domain_owned_items"].append(item)
          break

    perms = item.get("permissions") or []
    visibility = item.get("visibility") or ""
    is_public = visibility in ("anyoneWithLink", "anyoneCanFind") or any(
        (p or {}).get("type") in ("anyone", "anyoneWithLink") for p in perms
    )
    is_writable = any(
        (p or {}).get("role") in ("writer", "owner")
        and (p or {}).get("type") in ("anyone", "anyoneWithLink")
        for p in perms
    )

    # Check collaborator-owned public link shares that the user can harden
    if owned is not None and not owned:
      if is_public:
        my_perm = _find_my_user_permission(item, own_aliases, own_perm_ids)
        has_direct_user_writer = bool(
            my_perm
            and (my_perm.get("role") or "").lower()
            in ("writer", "organizer", "fileorganizer", "owner")
        )
        caps = item.get("capabilities")
        if isinstance(caps, dict) and "canShare" in caps:
          can_share = bool(caps.get("canShare"))
        else:
          can_share = has_direct_user_writer or is_writable
        is_relevant_collab = (
            item_owner_email in trusted_collab_emails
        ) or has_direct_user_writer
        if can_share and is_relevant_collab:
          findings["collaborator_public_shares"].append(item)
          if is_writable:
            findings["collaborator_world_writable_shares"].append(item)
      continue

    # Track named collaborator shares on owned items
    ext_collabs = [
        p
        for p in perms
        if isinstance(p, dict)
        and not p.get("deleted", False)
        and p.get("type") == "user"
        and not p.get("me", False)
        and (p.get("role") or "").lower() != "owner"
        and (p.get("emailAddress") or "").strip().lower() not in own_aliases
    ]
    if ext_collabs:
      findings["named_collaborator_shares"].append(item)

    if not is_public:
      continue

    findings["total_count"] += 1
    name = (item.get("name") or "").lower()

    # Check for world writable (Tier 1B)
    if is_writable:
      findings["tier1b_world_writable"].append(item)
      continue

    # Check for web discoverable (Tier 2) via visibility or allowFileDiscovery
    is_discoverable = visibility == "anyoneCanFind" or any(
        (p or {}).get("type") in ("anyone", "anyoneWithLink")
        and bool((p or {}).get("allowFileDiscovery"))
        for p in perms
    )
    if is_discoverable:
      findings["tier2_web_discoverable"].append(item)
      continue

    # Classify by keyword sensitivity
    pii_keywords = [
        "title",
        "license",
        "dmv",
        "passport",
        "tax",
        "w-2",
        "1040",
        "insurance",
        "vehicle",
        "registration",
        "car",
    ]
    private_keywords = [
        "debt",
        "medical",
        "cigna",
        "aetna",
        "resume",
        "cv",
        "salary",
    ]
    event_keywords = [
        "birthday",
        "hunt",
        "party",
        "scavenger",
        "potluck",
        "pet",
        "cat",
    ]

    if any(k in name for k in pii_keywords):
      findings["tier1a_pii_and_legal"].append(item)
    elif any(k in name for k in private_keywords):
      findings["tier1c_private_records"].append(item)
    elif any(k in name for k in event_keywords):
      findings["tier1d_past_events"].append(item)
    else:
      findings["other_public"].append(item)

  findings["collaborator_public_share_count"] = len(
      findings["collaborator_public_shares"]
  )
  findings["collaborator_world_writable_count"] = len(
      findings["collaborator_world_writable_shares"]
  )
  findings["named_collaborator_share_count"] = len(
      findings["named_collaborator_shares"]
  )
  findings["cross_domain_owned_count"] = len(
      findings["cross_domain_owned_items"]
  )
  return findings


def audit_shared_with_me(
    items: Optional[list[dict[str, Any]]] = None,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
    owner_email: Optional[str] = None,
    self_aliases: Optional[set[str] | list[str]] = None,
    household_emails: Optional[set[str] | list[str]] = None,
) -> dict[str, Any]:
  """Audits Shared-with-me inventory across Buckets A, B, C, D1, and D2."""
  if items is None:
    items = run_gdrive_search("trashed = false", gdrive_bin)

  own_aliases, own_perm_ids = _infer_self_identity(
      items, owner_email=owner_email, self_aliases=self_aliases
  )
  by_id: dict[str, dict[str, Any]] = {
      it["id"]: it
      for it in items
      if isinstance(it, dict) and it.get("id") and not it.get("trashed", False)
  }
  _, organized_item_ids, trusted_collab_emails = _build_organized_drive_sets(
      items, by_id, owner_email=owner_email, household_emails=household_emails
  )

  already_organized_in_drive: list[dict[str, Any]] = []
  collaborator_public_link_exposures: list[dict[str, Any]] = []
  missing_named_acl_on_world_writable: list[dict[str, Any]] = []
  unlinked_collaborator_items: list[dict[str, Any]] = []
  removable_via_api_direct_acl: list[dict[str, Any]] = []
  link_opened_web_ui_only: list[dict[str, Any]] = []
  owned_with_historical_shared_time: list[dict[str, Any]] = []
  unsubscribed_lingering_direct_acl: list[dict[str, Any]] = []
  active_non_owned_count = 0

  for item in items:
    if not isinstance(item, dict) or item.get("trashed", False):
      continue
    fid = item.get("id")
    owned = _is_owned_by_me(item, owner_email)
    in_shared_view = bool(item.get("sharedWithMeTime")) or bool(
        item.get("sharedWithMe")
    )

    if owned:
      if in_shared_view:
        owned_with_historical_shared_time.append(item)
      continue

    if owned is None:
      continue

    item_owner_email = _get_owner_email(item)
    is_organized = bool(fid and fid in organized_item_ids)
    my_perm = _find_my_user_permission(item, own_aliases, own_perm_ids)
    my_perm_id = (my_perm.get("id") or "").strip() if my_perm else None
    my_role = (my_perm.get("role") or "").strip() if my_perm else None

    if not in_shared_view:
      has_visible_parent = any(
          pid in by_id for pid in item.get("parents") or []
      )
      if (
          not is_organized
          and not has_visible_parent
          and my_perm_id
          and item_owner_email not in trusted_collab_emails
      ):
        unsubscribed_lingering_direct_acl.append({
            **item,
            "my_permission_id": my_perm_id,
            "my_role": my_role,
        })
      continue

    active_non_owned_count += 1
    perms = item.get("permissions") or []
    visibility = item.get("visibility") or ""
    is_public = visibility in ("anyoneWithLink", "anyoneCanFind") or any(
        (p or {}).get("type") in ("anyone", "anyoneWithLink") for p in perms
    )
    is_writable = any(
        (p or {}).get("role") in ("writer", "owner")
        and (p or {}).get("type") in ("anyone", "anyoneWithLink")
        for p in perms
    )
    has_direct_user_writer = bool(
        my_perm
        and (my_role or "").lower()
        in ("writer", "organizer", "fileorganizer", "owner")
    )
    caps = item.get("capabilities")
    if isinstance(caps, dict) and "canShare" in caps:
      can_share = bool(caps.get("canShare"))
    else:
      can_share = has_direct_user_writer or is_writable
    is_relevant_collab = (
        item_owner_email in trusted_collab_emails
    ) or has_direct_user_writer
    if is_public and can_share and is_relevant_collab:
      collaborator_public_link_exposures.append(item)
      if is_writable and not my_perm_id:
        missing_named_acl_on_world_writable.append(item)

    if is_organized:
      already_organized_in_drive.append(item)
    elif item_owner_email in trusted_collab_emails:
      unlinked_collaborator_items.append(item)
    elif my_perm_id:
      removable_via_api_direct_acl.append({
          **item,
          "my_permission_id": my_perm_id,
          "my_role": my_role,
      })
    else:
      link_opened_web_ui_only.append(item)

  return {
      "active_shared_with_me_count": active_non_owned_count,
      "already_organized_count": len(already_organized_in_drive),
      "already_organized_in_drive": already_organized_in_drive,
      "collaborator_public_exposure_count": len(
          collaborator_public_link_exposures
      ),
      "collaborator_public_link_exposures": collaborator_public_link_exposures,
      "missing_named_acl_world_writable_count": len(
          missing_named_acl_on_world_writable
      ),
      "missing_named_acl_on_world_writable": (
          missing_named_acl_on_world_writable
      ),
      "unlinked_collaborator_count": len(unlinked_collaborator_items),
      "unlinked_collaborator_items": unlinked_collaborator_items,
      "removable_via_api_direct_acl_count": len(removable_via_api_direct_acl),
      "removable_via_api_direct_acl": removable_via_api_direct_acl,
      "link_opened_web_ui_only_count": len(link_opened_web_ui_only),
      "link_opened_web_ui_only": link_opened_web_ui_only,
      "owned_with_historical_shared_time_count": len(
          owned_with_historical_shared_time
      ),
      "owned_with_historical_shared_time": owned_with_historical_shared_time,
      "unsubscribed_lingering_direct_acl_count": len(
          unsubscribed_lingering_direct_acl
      ),
      "unsubscribed_lingering_direct_acl": unsubscribed_lingering_direct_acl,
  }


def audit_orphans(
    items: Optional[list[dict[str, Any]]] = None,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
    owner_email: Optional[str] = None,
) -> dict[str, Any]:
  """Pillar 2: Scans for unparented owned files consuming quota."""
  if items is None:
    query = "trashed = false and 'me' in owners"
    items = run_gdrive_search(query, gdrive_bin)

  orphans = []
  for item in items:
    if item.get("trashed", False):
      continue
    owned = _is_owned_by_me(item, owner_email)
    if owned is not None and not owned:
      continue
    parents = item.get("parents") or []
    if not parents:
      orphans.append(item)

  return {
      "orphan_count": len(orphans),
      "items": orphans,
  }


def _normalize_collision_stem(name: str) -> str:
  """Normalizes a filename stem to detect near-duplicate spacing/bracket collisions."""
  stem = os.path.splitext(name.strip().lower())[0]
  stem = re.sub(r"^copy\s+of\s+", "", stem)
  stem = re.sub(r"(\s*\[\d+\]|\s*\(\d+\)|\s+copy)+$", "", stem)
  stem = re.sub(r"\.sliced$", "", stem)
  return re.sub(r"[\s#_.-]+", "", stem)


def _has_shared_stem_prefix(stems: list[str], prefix_len: int = 6) -> bool:
  """Returns True if at least two stems share a prefix of length `prefix_len`."""
  seen_prefixes: set[str] = set()
  for stem in stems:
    if len(stem) >= prefix_len:
      prefix = stem[:prefix_len]
      if prefix in seen_prefixes:
        return True
      seen_prefixes.add(prefix)
  return False


def audit_duplicates(
    items: Optional[list[dict[str, Any]]] = None,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
    household_emails: Optional[set[str] | list[str]] = None,
    owner_email: Optional[str] = None,
) -> dict[str, Any]:
  """Pillar 3: Scans for binary MD5 duplicates, co-owner protection, PSD sibling twins & size/stem collisions."""
  if items is None:
    query = "trashed = false and 'me' in owners"
    items = run_gdrive_search(query, gdrive_bin)

  household_set = {
      e.strip().lower() for e in household_emails or [] if e and e.strip()
  }
  by_md5 = collections.defaultdict(list)
  by_parent_and_stem = collections.defaultdict(list)
  by_parent_and_size = collections.defaultdict(list)
  same_folder_copies = []
  copy_patterns = (
      " copy",
      " (1)",
      " (2)",
      " [1]",
      " [2]",
      " [3]",
      " [4]",
      "[1]",
      "[2]",
      "[3]",
      "[4]",
      "OBSOLETE",
  )

  for item in items:
    if item.get("trashed", False):
      continue
    md5 = item.get("md5Checksum")
    if md5:
      by_md5[md5].append(item)

    name = item.get("name") or ""
    if any(pattern in name for pattern in copy_patterns):
      same_folder_copies.append(item)

    parents = item.get("parents") or []
    if name and parents:
      norm_stem = _normalize_collision_stem(name)
      size = int(item.get("size") or 0)
      for parent_id in parents:
        if norm_stem:
          by_parent_and_stem[f"{parent_id}|{norm_stem}"].append(item)
        if md5 and size > 0:
          by_parent_and_size[f"{parent_id}|{size}"].append(item)

  md5_duplicates = {md5: lst for md5, lst in by_md5.items() if len(lst) > 1}

  co_owner_protected_duplicates: dict[str, dict[str, list[dict[str, Any]]]] = {}
  for md5, lst in md5_duplicates.items():
    user_owned = [
        it
        for it in lst
        if _is_owned_by_me(it, owner_email) is not None
        and _is_owned_by_me(it, owner_email)
    ]
    user_parents: set[str] = set()
    for it in user_owned:
      for pid in it.get("parents") or []:
        if pid:
          user_parents.add(pid)
    collab_owned = [
        it
        for it in lst
        if _is_owned_by_me(it, owner_email) is not None
        and not _is_owned_by_me(it, owner_email)
        and (
            (_get_owner_email(it) in household_set)
            if household_set
            else bool(set(it.get("parents") or []) & user_parents)
        )
    ]
    if user_owned and collab_owned:
      co_owner_protected_duplicates[md5] = {
          "collaborator_canonical": collab_owned,
          "user_redundant": user_owned,
      }

  near_duplicate_size_collisions: dict[str, list[dict[str, Any]]] = {}
  psd_sibling_export_twins: dict[str, dict[str, list[dict[str, Any]]]] = {}
  sibling_export_exts = (
      ".jpg",
      ".jpeg",
      ".png",
      ".tif",
      ".tiff",
      ".pdf",
      ".webp",
      ".avif",
  )

  for key, lst in by_parent_and_stem.items():
    distinct_md5s = {
        it.get("md5Checksum") for it in lst if it.get("md5Checksum")
    }
    if len(lst) > 1 and len(distinct_md5s) > 1:
      near_duplicate_size_collisions[f"stem:{key}"] = lst

    psds = [
        it
        for it in lst
        if it.get("mimeType") != "application/vnd.google-apps.shortcut"
        and int(it.get("size") or 0) > 0
        and (
            (it.get("name") or "").lower().endswith(".psd")
            or (it.get("mimeType") or "").lower()
            in (
                "image/vnd.adobe.photoshop",
                "image/x-photoshop",
                "application/x-photoshop",
            )
        )
    ]
    exports = [
        it
        for it in lst
        if it not in psds
        and it.get("mimeType") != "application/vnd.google-apps.shortcut"
        and int(it.get("size") or 0) > 0
        and (it.get("name") or "").lower().endswith(sibling_export_exts)
    ]
    if psds and exports:
      psd_sibling_export_twins[key] = {
          "psd_masters": psds,
          "sibling_exports": exports,
      }

  for key, lst in by_parent_and_size.items():
    distinct_md5s = {
        it.get("md5Checksum") for it in lst if it.get("md5Checksum")
    }
    if len(lst) > 1 and len(distinct_md5s) > 1:
      stems = [_normalize_collision_stem(it.get("name") or "") for it in lst]
      if _has_shared_stem_prefix(stems):
        already_captured = any(
            {it.get("id") for it in existing} == {it.get("id") for it in lst}
            for existing in near_duplicate_size_collisions.values()
        )
        if not already_captured:
          near_duplicate_size_collisions[f"size:{key}"] = lst

  # Pillar 3G: Detect .zip/.rar/.7z archives sitting beside an unpacked folder
  # in the same parent folder.
  folder_stems_by_parent: dict[str, list[dict[str, Any]]] = (
      collections.defaultdict(list)
  )
  for item in items:
    if item.get("trashed", False):
      continue
    if item.get("mimeType") == "application/vnd.google-apps.folder":
      raw_fname = (item.get("name") or "").strip().lower()
      cleaned_fname = re.sub(
          r"(\.(zip|rar|7z))?\s*\(unzipped files\)$", "", raw_fname
      )
      f_stem = _normalize_collision_stem(cleaned_fname)
      for pid in item.get("parents") or []:
        if pid and f_stem:
          folder_stems_by_parent[f"{pid}|{f_stem}"].append(item)

  unpacked_archive_candidates: list[dict[str, Any]] = []
  archive_exts = (".zip", ".rar", ".7z")
  archive_mimes = (
      "application/zip",
      "application/x-zip-compressed",
      "application/x-rar-compressed",
      "application/vnd.rar",
      "application/x-7z-compressed",
  )
  for item in items:
    if item.get("trashed", False):
      continue
    name_lower = (item.get("name") or "").strip().lower()
    mime_lower = (item.get("mimeType") or "").strip().lower()
    if mime_lower in (
        "application/vnd.google-apps.folder",
        "application/vnd.google-apps.shortcut",
    ):
      continue
    if not (name_lower.endswith(archive_exts) or mime_lower in archive_mimes):
      continue
    arch_stem = _normalize_collision_stem(name_lower)
    if not arch_stem:
      continue
    for pid in item.get("parents") or []:
      if f"{pid}|{arch_stem}" in folder_stems_by_parent:
        unpacked_archive_candidates.append(item)
        break

  total_wasted_bytes = 0
  for lst in md5_duplicates.values():
    size = int(lst[0].get("size") or 0)
    total_wasted_bytes += size * (len(lst) - 1)

  return {
      "md5_duplicate_groups": len(md5_duplicates),
      "wasted_bytes": total_wasted_bytes,
      "wasted_mb": round(total_wasted_bytes / (1024 * 1024), 2),
      "duplicates": md5_duplicates,
      "same_folder_copy_patterns": same_folder_copies,
      "co_owner_protected_count": len(co_owner_protected_duplicates),
      "co_owner_protected_duplicates": co_owner_protected_duplicates,
      "near_duplicate_collision_count": len(near_duplicate_size_collisions),
      "near_duplicate_size_collisions": near_duplicate_size_collisions,
      "psd_sibling_export_twin_count": len(psd_sibling_export_twins),
      "psd_sibling_export_twins": psd_sibling_export_twins,
      "unpacked_archive_candidate_count": len(unpacked_archive_candidates),
      "unpacked_archive_candidates": unpacked_archive_candidates,
  }


def _extract_collaborator_emails(item: dict[str, Any]) -> set[str]:
  """Extracts non-owner collaborator email addresses from an item's permissions."""
  emails: set[str] = set()
  for p in item.get("permissions") or []:
    if not isinstance(p, dict):
      continue
    if p.get("deleted", False):
      continue
    if p.get("type") == "user" and not p.get("me", False):
      role = (p.get("role") or "").lower()
      email = (p.get("emailAddress") or "").strip().lower()
      if email and role in ("reader", "commenter", "writer", "organizer"):
        emails.add(email)
  return emails


def _is_intentional_shortcut_alias(
    item: Mapping[str, Any], ancestor_names: Sequence[str]
) -> bool:
  """Returns True if a file shortcut intentionally aliases its target name."""
  description = (item.get("description") or "").strip()
  if _SHORTCUT_ALIAS_TAG_RE.search(description):
    return True
  name = (item.get("name") or "").strip()
  return bool(
      _TAX_FORM_SHORTCUT_RE.match(name)
      and any(_TAX_FOLDER_RE.search(aname) for aname in ancestor_names)
  )


def audit_pointers_and_transfers(
    items: Optional[list[dict[str, Any]]] = None,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
    owner_email: Optional[str] = None,
    self_aliases: Optional[set[str] | list[str]] = None,
) -> dict[str, Any]:
  """Pillar 4: Scans for circular/broken/empty-folder/drifted/inaccessible shortcuts and pending transfers."""
  if items is None:
    query = "trashed = false"
    items = run_gdrive_search(query, gdrive_bin)

  own_aliases = _normalize_alias_set(owner_email, self_aliases)
  by_id: dict[str, dict[str, Any]] = {}
  active_parent_ids: set[str] = set()
  for item in items:
    item_id = item.get("id")
    if item_id:
      by_id[item_id] = item
    if not item.get("trashed", False):
      for p in item.get("parents") or []:
        if p:
          active_parent_ids.add(p)

  circular_shortcuts = []
  broken_shortcuts = []
  empty_folder_shortcuts = []
  drifted_shortcut_names = []
  inaccessible_shared_shortcut_targets = []
  pending_transfers = []
  incoming_pending_transfers = []
  outgoing_pending_transfers = []

  for item in items:
    if item.get("trashed", False):
      continue

    # Check pending ownership transfers (Pillar 4C)
    perms = item.get("permissions") or []
    has_pending_owner = bool(item.get("pendingOwner")) or any(
        bool((p or {}).get("pendingOwner")) for p in perms
    )
    if has_pending_owner:
      pending_transfers.append(item)
      owned = _is_owned_by_me(item, owner_email)
      has_outgoing_perm = any(
          isinstance(p, dict)
          and bool(p.get("pendingOwner"))
          and not p.get("me", False)
          and ((p.get("emailAddress") or "").strip().lower() not in own_aliases)
          for p in perms
      )
      if bool(owned) and has_outgoing_perm:
        outgoing_pending_transfers.append(item)
      else:
        incoming_pending_transfers.append(item)

    # Check shortcuts (Pillar 4A)
    if item.get("mimeType") != "application/vnd.google-apps.shortcut":
      continue

    details = item.get("shortcutDetails") or {}
    target_id = details.get("targetId")
    if not target_id:
      broken_shortcuts.append(item)
      continue

    target_item = by_id.get(target_id)
    if target_item is not None and target_item.get("trashed", False):
      broken_shortcuts.append(item)
      continue

    # Walk ancestor chain to detect circular folder shortcut loops
    ancestors: set[str] = set()
    frontier = list(item.get("parents") or [])
    while frontier:
      parent_id = frontier.pop()
      if not parent_id or parent_id in ancestors:
        continue
      ancestors.add(parent_id)
      parent_item = by_id.get(parent_id)
      if parent_item:
        for gp in parent_item.get("parents") or []:
          if gp not in ancestors:
            frontier.append(gp)

    if target_id in ancestors or target_id == item.get("id"):
      circular_shortcuts.append(item)
      continue

    # Check if shortcut points to an active folder with 0 active children
    if (
        target_item is not None
        and target_item.get("mimeType") == "application/vnd.google-apps.folder"
        and target_id not in active_parent_ids
    ):
      empty_folder_shortcuts.append(item)

    if target_item is not None:
      # Check for drifted file shortcut names (shortcut.name != target.name)
      if target_item.get("mimeType") != "application/vnd.google-apps.folder":
        s_name = (item.get("name") or "").strip()
        t_name = (target_item.get("name") or "").strip()
        if s_name and t_name and s_name != t_name:
          anc_names = [
              (by_id[anc_id].get("name") or "").strip().lower()
              for anc_id in ancestors
              if anc_id in by_id
          ]
          if not _is_intentional_shortcut_alias(item, anc_names):
            drifted_shortcut_names.append(item)

      # Check for inaccessible shared-container shortcut targets (Guardrail 6)
      collab_emails = _extract_collaborator_emails(item)
      for anc_id in ancestors:
        anc_item = by_id.get(anc_id)
        if anc_item:
          collab_emails.update(_extract_collaborator_emails(anc_item))
      collab_emails -= own_aliases

      target_perms = target_item.get("permissions") or []
      if collab_emails and target_perms:
        target_is_public = any(
            isinstance(tp, dict)
            and tp.get("type") in ("anyone", "anyoneWithLink")
            for tp in target_perms
        )
        if not target_is_public:
          target_emails = {
              (tp.get("emailAddress") or "").strip().lower()
              for tp in target_perms
              if isinstance(tp, dict) and not tp.get("deleted", False)
          }
          if collab_emails - target_emails:
            inaccessible_shared_shortcut_targets.append(item)

  return {
      "circular_count": len(circular_shortcuts),
      "broken_count": len(broken_shortcuts),
      "empty_folder_shortcut_count": len(empty_folder_shortcuts),
      "drifted_shortcut_count": len(drifted_shortcut_names),
      "inaccessible_shared_shortcut_count": len(
          inaccessible_shared_shortcut_targets
      ),
      "pending_transfer_count": len(pending_transfers),
      "incoming_pending_transfer_count": len(incoming_pending_transfers),
      "outgoing_pending_transfer_count": len(outgoing_pending_transfers),
      "circular_shortcuts": circular_shortcuts,
      "broken_shortcuts": broken_shortcuts,
      "empty_folder_shortcuts": empty_folder_shortcuts,
      "drifted_shortcut_names": drifted_shortcut_names,
      "inaccessible_shared_shortcut_targets": (
          inaccessible_shared_shortcut_targets
      ),
      "pending_transfers": pending_transfers,
      "incoming_pending_transfers": incoming_pending_transfers,
      "outgoing_pending_transfers": outgoing_pending_transfers,
  }


def audit_cache_junk(
    items: Optional[list[dict[str, Any]]] = None,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
) -> dict[str, Any]:
  """Pillar 5: Scans for OS, camera, web/app cache, SketchUp .skb, mobile/note backup, and installer junk."""
  junk_queries = [
      ("thumbs_db", "trashed = false and name = 'Thumbs.db'"),
      ("ds_store", "trashed = false and name = '.DS_Store'"),
      ("desktop_ini", "trashed = false and name = 'desktop.ini'"),
      ("office_locks", "trashed = false and name contains '~$'"),
      (
          "shell_links_and_clippings",
          (
              "trashed = false and (name contains '.lnk' or name contains"
              " '.textClipping')"
          ),
      ),
      (
          "picasa_and_wmp_meta",
          (
              "trashed = false and (name = '.picasa.ini' or name = 'Folder.jpg'"
              " or name = 'AlbumArtSmall.jpg')"
          ),
      ),
      (
          "camera_and_album_stubs",
          (
              "trashed = false and (name contains '.CTG' or name contains"
              " '.ctg' or name contains '.cxf')"
          ),
      ),
      (
          "sketchup_backups",
          "trashed = false and name contains '.skb'",
      ),
      (
          "stale_installers",
          (
              "trashed = false and (name contains '.pkg' or name contains"
              " '.dmg' or name contains '.msi' or name contains '.exe')"
          ),
      ),
      (
          "orphaned_web_and_app_caches",
          (
              "trashed = false and (name = '_notes' or name = 'images.dfv' or"
              " name contains '.lrdata' or name = 'previews.db' or name ="
              " 'root-pixels.db')"
          ),
      ),
      (
          "legacy_mobile_and_note_backups",
          (
              "trashed = false and (name contains 'SMS Backup' or name contains"
              " 'sms-' or name contains 'calls-')"
          ),
      ),
  ]

  findings: dict[str, Any] = {}
  total_junk_count = 0
  total_junk_bytes = 0

  if items is not None:
    by_id = {
        it["id"]: it
        for it in items
        if isinstance(it, dict)
        and it.get("id")
        and not it.get("trashed", False)
    }
    html_stems_by_parent: dict[str, set[str]] = collections.defaultdict(set)
    for it in items:
      if it.get("trashed", False):
        continue
      it_name_lower = (it.get("name") or "").strip().lower()
      if it_name_lower.endswith((".htm", ".html")):
        stem = os.path.splitext(it_name_lower)[0]
        for pid in it.get("parents") or []:
          if pid and stem:
            html_stems_by_parent[pid].add(stem)

    categorized = collections.defaultdict(list)
    for item in items:
      if item.get("trashed", False):
        continue
      name = item.get("name") or ""
      stripped_name = name.strip()
      lower_name = stripped_name.lower()
      desc_lower = (item.get("description") or "").strip().lower()
      is_folder = item.get("mimeType") == "application/vnd.google-apps.folder"
      if name == "Thumbs.db":
        categorized["thumbs_db"].append(item)
      elif name == ".DS_Store":
        categorized["ds_store"].append(item)
      elif name == "desktop.ini":
        categorized["desktop_ini"].append(item)
      elif name.startswith("~$"):
        categorized["office_locks"].append(item)
      elif name.endswith(".lnk") or name.endswith(".textClipping"):
        categorized["shell_links_and_clippings"].append(item)
      elif name in (".picasa.ini", "Folder.jpg", "AlbumArtSmall.jpg"):
        categorized["picasa_and_wmp_meta"].append(item)
      elif lower_name.endswith(".ctg"):
        categorized["camera_and_album_stubs"].append(item)
      elif lower_name.endswith(".cxf"):
        parent_names = [
            (by_id.get(pid, {}).get("name") or "").strip().lower()
            for pid in item.get("parents") or []
        ]
        is_collage_def = (
            bool(item.get("isCollageXml"))
            or (item.get("mimeType") or "").lower() == "text/xml"
            or any("collage" in pname for pname in parent_names)
        )
        if not is_collage_def:
          categorized["camera_and_album_stubs"].append(item)
      elif lower_name.endswith(".skb"):
        categorized["sketchup_backups"].append(item)
      elif lower_name.endswith((".pkg", ".dmg", ".msi", ".exe")):
        categorized["stale_installers"].append(item)
      elif (
          (is_folder and lower_name == "_notes")
          or lower_name == "images.dfv"
          or lower_name.endswith(".lrdata")
          or lower_name in ("previews.db", "root-pixels.db")
      ):
        categorized["orphaned_web_and_app_caches"].append(item)
      elif (
          (is_folder and lower_name.startswith("sms backup"))
          or (
              not is_folder
              and bool(LEGACY_SMS_CALL_BACKUP_RE.match(stripped_name))
          )
          or (
              not is_folder
              and lower_name.endswith((".eml", ".mbox"))
              and "com.apple.mail-note" in desc_lower
          )
      ):
        categorized["legacy_mobile_and_note_backups"].append(item)
      elif (
          is_folder
          and lower_name.endswith("_files")
          and not lower_name.endswith("-model_files")
          and len(lower_name) > 6
      ):
        base_stem = lower_name[:-6]
        parents = item.get("parents") or []
        has_html = any(
            base_stem in html_stems_by_parent.get(pid, set()) for pid in parents
        )
        if parents and not has_html:
          categorized["orphaned_web_and_app_caches"].append(item)

    for key, lst in categorized.items():
      size = sum(int(it.get("size") or 0) for it in lst)
      findings[key] = {"count": len(lst), "bytes": size, "items": lst}
      total_junk_count += len(lst)
      total_junk_bytes += size
  else:
    for category, query in junk_queries:
      raw_results = run_gdrive_search(query, gdrive_bin)
      filtered = []
      for it in raw_results:
        if it.get("trashed", False):
          continue
        name = it.get("name") or ""
        stripped_name = name.strip()
        lower_name = stripped_name.lower()
        desc_lower = (it.get("description") or "").strip().lower()
        is_folder = it.get("mimeType") == "application/vnd.google-apps.folder"
        if category == "thumbs_db" and name == "Thumbs.db":
          filtered.append(it)
        elif category == "ds_store" and name == ".DS_Store":
          filtered.append(it)
        elif category == "desktop_ini" and name == "desktop.ini":
          filtered.append(it)
        elif category == "office_locks" and name.startswith("~$"):
          filtered.append(it)
        elif category == "shell_links_and_clippings" and (
            name.endswith(".lnk") or name.endswith(".textClipping")
        ):
          filtered.append(it)
        elif category == "picasa_and_wmp_meta" and name in (
            ".picasa.ini",
            "Folder.jpg",
            "AlbumArtSmall.jpg",
        ):
          filtered.append(it)
        elif category == "camera_and_album_stubs" and lower_name.endswith(
            (".ctg", ".cxf")
        ):
          filtered.append(it)
        elif category == "sketchup_backups" and lower_name.endswith(".skb"):
          filtered.append(it)
        elif category == "stale_installers" and lower_name.endswith(
            (".pkg", ".dmg", ".msi", ".exe")
        ):
          filtered.append(it)
        elif category == "orphaned_web_and_app_caches" and (
            lower_name
            in ("_notes", "images.dfv", "previews.db", "root-pixels.db")
            or lower_name.endswith(".lrdata")
        ):
          filtered.append(it)
        elif category == "legacy_mobile_and_note_backups" and (
            (is_folder and lower_name.startswith("sms backup"))
            or (
                not is_folder
                and bool(LEGACY_SMS_CALL_BACKUP_RE.match(stripped_name))
            )
            or (
                not is_folder
                and lower_name.endswith((".eml", ".mbox"))
                and "com.apple.mail-note" in desc_lower
            )
        ):
          filtered.append(it)
      size = sum(int(it.get("size") or 0) for it in filtered)
      findings[category] = {
          "count": len(filtered),
          "bytes": size,
          "items": filtered,
      }
      total_junk_count += len(filtered)
      total_junk_bytes += size

  findings["total_count"] = total_junk_count
  findings["total_bytes"] = total_junk_bytes
  findings["total_mb"] = round(total_junk_bytes / (1024 * 1024), 2)
  return findings


def _is_pinned_or_tracker_file(item: dict[str, Any]) -> bool:
  """Returns True if a file is a pinned overview, README, or tracker document."""
  name_lower = (item.get("name") or "").strip().lower()
  if not name_lower:
    return False
  return name_lower.startswith("readme") or any(
      k in name_lower for k in PINNED_ROOT_FILE_KEYWORDS
  )


def _is_auxiliary_project_subfolder(folder_item: Mapping[str, Any]) -> bool:
  """Returns True if a subfolder is an auxiliary project bucket, not a category."""
  name_lower = (folder_item.get("name") or "").strip().lower()
  if not name_lower:
    return False
  return (
      name_lower in AUXILIARY_PROJECT_SUBFOLDER_NAMES
      or bool(_AUXILIARY_LOAN_SUBFOLDER_RE.match(name_lower))
      or bool(_AUXILIARY_PHOTOS_SUBFOLDER_RE.search(name_lower))
  )


def is_shared_folder(
    item: dict[str, Any],
    owner_email: Optional[str] = None,
    self_aliases: Optional[set[str] | list[str]] = None,
) -> bool:
  """Returns True if `item` is a folder owned by a collaborator or shared with other users/links."""
  if not isinstance(item, dict):
    return False
  if (item.get("mimeType") or "") != "application/vnd.google-apps.folder":
    return False
  owned = _is_owned_by_me(item, owner_email)
  if owned is not None and not owned:
    return True
  if bool(item.get("shared")):
    return True
  visibility = (item.get("visibility") or "").strip()
  if visibility in (
      "anyoneWithLink",
      "anyoneCanFind",
      "domainWithLink",
      "domainCanFind",
  ):
    return True
  own_aliases = _normalize_alias_set(owner_email, self_aliases)
  for p in item.get("permissions") or []:
    if not isinstance(p, dict) or p.get("deleted", False):
      continue
    p_type = (p.get("type") or "").lower()
    if p_type in ("anyone", "anyonewithlink", "domain", "group"):
      return True
    if p_type == "user":
      if p.get("me", False):
        continue
      email = (p.get("emailAddress") or "").strip().lower()
      if email and email in own_aliases:
        continue
      if (p.get("role") or "").lower() == "owner" and owned:
        continue
      return True
  return False


def filter_items_by_scope(
    items: list[dict[str, Any]],
    owner_email: Optional[str] = None,
    self_aliases: Optional[set[str] | list[str]] = None,
    owned_only: bool = False,
    exclude_shared_folders: bool = False,
    root_folder_id: Optional[str] = None,
) -> list[dict[str, Any]]:
  """Filters a Drive inventory by ownership, shared-folder exclusion, and/or subtree root folder ID."""
  if not (owned_only or exclude_shared_folders or root_folder_id):
    return list(items)

  by_id: dict[str, dict[str, Any]] = {
      it["id"]: it for it in items if isinstance(it, dict) and it.get("id")
  }
  shared_folder_ids: set[str] = set()
  if exclude_shared_folders:
    for fid, it in by_id.items():
      if is_shared_folder(
          it, owner_email=owner_email, self_aliases=self_aliases
      ):
        shared_folder_ids.add(fid)

  filtered: list[dict[str, Any]] = []
  for item in items:
    if not isinstance(item, dict):
      continue
    fid = item.get("id")
    ancestors = _get_ancestor_items(item, by_id)
    ancestor_ids = {anc.get("id") for anc in ancestors if anc.get("id")}

    if root_folder_id:
      if fid != root_folder_id and root_folder_id not in ancestor_ids:
        continue

    if exclude_shared_folders:
      if (fid and fid in shared_folder_ids) or bool(
          ancestor_ids & shared_folder_ids
      ):
        continue

    if owned_only:
      owned = _is_owned_by_me(item, owner_email)
      if owned is not None and not owned:
        continue

    filtered.append(item)
  return filtered


def audit_structure(
    items: Optional[list[dict[str, Any]]] = None,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
    min_loose_files: int = 3,
) -> dict[str, Any]:
  """Pillar 6: Scans catch-all folders, homonyms, mixed roots, wallet traps, secret sprawl & corp leaks."""
  if items is None:
    query = "trashed = false"
    items = run_gdrive_search(query, gdrive_bin)

  by_id: dict[str, dict[str, Any]] = {}
  children_by_parent: dict[str, list[dict[str, Any]]] = collections.defaultdict(
      list
  )
  folders: list[dict[str, Any]] = []

  for item in items:
    if item.get("trashed", False):
      continue
    item_id = item.get("id")
    if item_id:
      by_id[item_id] = item
    if item.get("mimeType") == "application/vnd.google-apps.folder":
      folders.append(item)
    for pid in item.get("parents") or []:
      if pid:
        children_by_parent[pid].append(item)

  catch_all_folders: list[dict[str, Any]] = []
  nested_catch_all_folders: list[dict[str, Any]] = []
  homonym_folder_mismatches: list[dict[str, Any]] = []
  mixed_category_roots: list[dict[str, Any]] = []
  active_wallet_export_traps: list[dict[str, Any]] = []
  secret_sprawl_candidates: list[dict[str, Any]] = []
  corporate_operational_leaks: list[dict[str, Any]] = []

  for folder in folders:
    fid = folder.get("id")
    name_clean = (folder.get("name") or "").strip().lower()
    ancestors = _get_ancestor_items(folder, by_id)
    anc_names = [(anc.get("name") or "").strip().lower() for anc in ancestors]

    # 1. Catch-all folders (Misc, Varios, Otros, etc.) & nested catch-alls
    if name_clean in CATCH_ALL_FOLDER_NAMES:
      catch_all_folders.append(folder)
      if any(aname in CATCH_ALL_FOLDER_NAMES for aname in anc_names):
        nested_catch_all_folders.append(folder)

    # 2. Homonym folder mismatches (e.g., Autos/Patentes holding IP patents)
    if name_clean in HOMONYM_PATENTES_NAMES:
      under_auto_tree = any(
          aname in AUTO_FOLDER_KEYWORDS for aname in anc_names
      )
      if under_auto_tree and fid:
        active_children = children_by_parent.get(fid, [])
        has_ip_patent_docs = any(
            any(
                kw in (child.get("name") or "").lower()
                for kw in IP_PATENT_KEYWORDS
            )
            for child in active_children
        )
        if has_ip_patent_docs:
          homonym_folder_mismatches.append(folder)

    # 3. Active Wallet export wrapper traps (e.g., IDs/Photos-3-001)
    if name_clean.startswith(WALLET_EXPORT_WRAPPER_PREFIXES) and any(
        aname in IDENTITY_WALLET_FOLDER_NAMES for aname in anc_names
    ):
      active_wallet_export_traps.append(folder)

    # 4. Mixed category folder roots (subfolders + >min_loose_files unpinned)
    if (
        fid
        and name_clean not in ("root_data", "html")
        and "root_data" not in anc_names
    ):
      active_children = children_by_parent.get(fid, [])
      subfolders = [
          c
          for c in active_children
          if c.get("mimeType") == "application/vnd.google-apps.folder"
      ]
      category_subfolders = [
          c for c in subfolders if not _is_auxiliary_project_subfolder(c)
      ]
      loose_files = [
          c
          for c in active_children
          if c.get("mimeType")
          not in (
              "application/vnd.google-apps.folder",
              "application/vnd.google-apps.shortcut",
          )
      ]
      unpinned_loose_files = [
          c for c in loose_files if not _is_pinned_or_tracker_file(c)
      ]
      if subcategories_present := len(category_subfolders):
        if len(unpinned_loose_files) > min_loose_files:
          mixed_category_roots.append({
              "folder": folder,
              "subfolder_count": subcategories_present,
              "loose_file_count": len(loose_files),
              "unpinned_loose_file_count": len(unpinned_loose_files),
              "unpinned_loose_files": unpinned_loose_files,
          })

  # Scan items for raw camera files in IDs, secret sprawl outside Vault,
  # and corporate operational leaks.
  corp_leak_re = _get_corp_leak_regex()
  for item in items:
    if item.get("trashed", False):
      continue
    mime = (item.get("mimeType") or "").lower()
    if mime == "application/vnd.google-apps.shortcut":
      continue
    is_folder = mime == "application/vnd.google-apps.folder"
    raw_name = (item.get("name") or "").strip()
    name_clean = raw_name.lower()
    desc_clean = (item.get("description") or "").strip()
    ancestors = _get_ancestor_items(item, by_id)
    anc_names = [(anc.get("name") or "").strip().lower() for anc in ancestors]

    if not is_folder and (
        corp_leak_re.search(raw_name) or corp_leak_re.search(desc_clean)
    ):
      corporate_operational_leaks.append(item)

    if not is_folder and name_clean.startswith(RAW_CAMERA_SCAN_PREFIXES):
      direct_parents = [
          (by_id.get(pid, {}).get("name") or "").strip().lower()
          for pid in item.get("parents") or []
          if pid in by_id
      ]
      in_wallet_or_wrapper = any(
          pname in IDENTITY_WALLET_FOLDER_NAMES
          or pname.startswith(WALLET_EXPORT_WRAPPER_PREFIXES)
          for pname in direct_parents
      ) and any(aname in IDENTITY_WALLET_FOLDER_NAMES for aname in anc_names)
      if in_wallet_or_wrapper:
        active_wallet_export_traps.append(item)

    is_secret_item = (
        is_folder and (name_clean == "pgp" or name_clean.startswith("pgp "))
    ) or (
        not is_folder
        and (
            name_clean.endswith(SECRET_KEYRING_EXTENSIONS)
            or "recoverykey" in name_clean.replace("-", "").replace("_", "")
        )
    )
    if is_secret_item and anc_names:
      in_hardened_tree = any(
          aname in HARDENED_SECURITY_FOLDER_NAMES for aname in anc_names
      )
      if not in_hardened_tree:
        secret_sprawl_candidates.append(item)

  return {
      "catch_all_folder_count": len(catch_all_folders),
      "nested_catch_all_count": len(nested_catch_all_folders),
      "homonym_mismatch_count": len(homonym_folder_mismatches),
      "mixed_category_root_count": len(mixed_category_roots),
      "active_wallet_export_trap_count": len(active_wallet_export_traps),
      "secret_sprawl_count": len(secret_sprawl_candidates),
      "corporate_leak_count": len(corporate_operational_leaks),
      "catch_all_folders": catch_all_folders,
      "nested_catch_all_folders": nested_catch_all_folders,
      "homonym_folder_mismatches": homonym_folder_mismatches,
      "mixed_category_roots": mixed_category_roots,
      "active_wallet_export_traps": active_wallet_export_traps,
      "secret_sprawl_candidates": secret_sprawl_candidates,
      "corporate_operational_leaks": corporate_operational_leaks,
  }


def audit_empty_folders(
    items: Optional[list[dict[str, Any]]] = None,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
    owner_email: Optional[str] = None,
) -> dict[str, Any]:
  """Pillar 7A: Scans for owned folders containing 0 active child elements."""
  if items is None:
    query = (
        "trashed = false and mimeType = 'application/vnd.google-apps.folder'"
    )
    folders = run_gdrive_search(query, gdrive_bin)
  else:
    folders = [
        it
        for it in items
        if it.get("mimeType") == "application/vnd.google-apps.folder"
        and not it.get("trashed", False)
    ]

  empty_folders = []
  if items is None:
    for folder in folders:
      owned = _is_owned_by_me(folder, owner_email)
      if owned is not None and not owned:
        continue
      fid = folder.get("id")
      if not fid:
        continue
      child_query = f"trashed = false and '{fid}' in parents"
      children = run_gdrive_search(child_query, gdrive_bin)
      if not children:
        empty_folders.append(folder)
  else:
    all_parents = set()
    for it in items:
      if not it.get("trashed", False):
        for p in it.get("parents") or []:
          all_parents.add(p)
    for folder in folders:
      owned = _is_owned_by_me(folder, owner_email)
      if owned is not None and not owned:
        continue
      fid = folder.get("id")
      if fid and fid not in all_parents:
        empty_folders.append(folder)

  return {
      "empty_folder_count": len(empty_folders),
      "folders": empty_folders,
  }


def audit_naming_hygiene(
    items: Optional[list[dict[str, Any]]] = None,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
    owner_email: Optional[str] = None,
) -> dict[str, Any]:
  """Pillar 7B/7C: Scans for naming, extension, URL '+', and date defects."""
  if items is None:
    query = "trashed = false and 'me' in owners"
    items = run_gdrive_search(query, gdrive_bin)

  whitespace_names = []
  whitespace_before_ext_names = []
  double_extensions = []
  corrupted_archive_extensions = []
  double_pasted_names = []
  missing_extension_binaries = []
  opaque_names = []
  docusign_truncated_names = []
  url_plus_encoded_names = []
  invalid_date_prefix_names = []
  untitled_items = []

  double_pasted_re = re.compile(
      r".+\.(pdf|jpg|jpeg|png|docx|xlsx)[0-9A-Za-z"
      r" _-].*\.(pdf|jpg|jpeg|png|docx|xlsx)$",
      re.IGNORECASE,
  )
  whitespace_before_ext_re = re.compile(r"\s+\.[A-Za-z][A-Za-z0-9]{1,6}$")
  has_ext_re = re.compile(r"\.[A-Za-z][A-Za-z0-9]{1,6}$")
  corrupted_archive_ext_re = re.compile(
      r"\.(zip|rar|7z)\s+[a-z0-9]+$", re.IGNORECASE
  )
  docusign_truncated_re = re.compile(
      r"^(complete_with_docusign_|completed"
      r" docusign_)|(_for|_-_s|__signature_rp)\.pdf$",
      re.IGNORECASE,
  )
  docusign_complete_signed_re = re.compile(
      r"_signed[a-z0-9_+.-]*\.pdf$",
      re.IGNORECASE,
  )
  url_plus_encoded_re = re.compile(r"[A-Za-z0-9]\+[A-Za-z0-9.]*?\+[A-Za-z0-9]")
  date_prefix_re = re.compile(r"^(\d{4})-(\d{2})(?:[-_\s]+)")

  for item in items:
    if item.get("trashed", False):
      continue
    owned = _is_owned_by_me(item, owner_email)
    if owned is not None and not owned:
      continue
    name = item.get("name")
    if not name:
      continue

    stripped_name = name.strip()
    lower_name = stripped_name.lower()
    mime = (item.get("mimeType") or "").lower()

    has_outer_ws = name != stripped_name
    has_ws_before_ext = bool(whitespace_before_ext_re.search(stripped_name))
    if has_ws_before_ext:
      whitespace_before_ext_names.append(item)
    if has_outer_ws or has_ws_before_ext:
      whitespace_names.append(item)

    if any(lower_name.endswith(ext) for ext in DOUBLE_EXTENSION_SUFFIXES):
      double_extensions.append(item)

    if corrupted_archive_ext_re.search(stripped_name):
      corrupted_archive_extensions.append(item)

    if double_pasted_re.match(stripped_name) and not lower_name.endswith(
        ("_original.jpg", "_original.jpeg", "_original.png")
    ):
      double_pasted_names.append(item)

    if (
        mime in BINARY_EXTENSION_MIMES
        and not has_ext_re.search(stripped_name)
        and not corrupted_archive_ext_re.search(stripped_name)
    ):
      missing_extension_binaries.append(item)

    if lower_name in OPAQUE_FILENAMES:
      opaque_names.append(item)

    if docusign_truncated_re.search(
        stripped_name
    ) and not docusign_complete_signed_re.search(stripped_name):
      docusign_truncated_names.append(item)

    if url_plus_encoded_re.search(stripped_name):
      url_plus_encoded_names.append(item)

    date_match = date_prefix_re.match(stripped_name)
    if date_match:
      month = int(date_match.group(2))
      if month < 1 or month > 12:
        invalid_date_prefix_names.append(item)

    if lower_name == "untitled" or lower_name.startswith("untitled "):
      untitled_items.append(item)

  total_issues = (
      len(whitespace_names)
      + len(double_extensions)
      + len(corrupted_archive_extensions)
      + len(double_pasted_names)
      + len(missing_extension_binaries)
      + len(opaque_names)
      + len(docusign_truncated_names)
      + len(url_plus_encoded_names)
      + len(invalid_date_prefix_names)
      + len(untitled_items)
  )
  return {
      "total_issues": total_issues,
      "whitespace_count": len(whitespace_names),
      "whitespace_before_ext_count": len(whitespace_before_ext_names),
      "double_extension_count": len(double_extensions),
      "corrupted_archive_ext_count": len(corrupted_archive_extensions),
      "double_pasted_count": len(double_pasted_names),
      "missing_extension_count": len(missing_extension_binaries),
      "opaque_count": len(opaque_names),
      "docusign_truncated_count": len(docusign_truncated_names),
      "url_plus_encoded_count": len(url_plus_encoded_names),
      "invalid_date_prefix_count": len(invalid_date_prefix_names),
      "untitled_count": len(untitled_items),
      "whitespace_names": whitespace_names,
      "whitespace_before_ext_names": whitespace_before_ext_names,
      "double_extensions": double_extensions,
      "corrupted_archive_extensions": corrupted_archive_extensions,
      "double_pasted_names": double_pasted_names,
      "missing_extension_binaries": missing_extension_binaries,
      "opaque_names": opaque_names,
      "docusign_truncated_names": docusign_truncated_names,
      "url_plus_encoded_names": url_plus_encoded_names,
      "invalid_date_prefix_names": invalid_date_prefix_names,
      "untitled_items": untitled_items,
  }


def audit_lossless_compression_candidates(
    items: Optional[list[dict[str, Any]]] = None,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
    min_tiff_bytes: int = 10 * 1024 * 1024,
    owner_email: Optional[str] = None,
) -> dict[str, Any]:
  """Pillar 8: Scans for .wav, .bmp, large .tif, .psd, revision bloat & LoC legacy formats."""
  if items is None:
    query = "trashed = false and 'me' in owners"
    items = run_gdrive_search(query, gdrive_bin)

  open_stems_by_parent: dict[str, set[str]] = collections.defaultdict(set)
  compressed_tiff_parents: set[str] = set()
  for it in items:
    if it.get("trashed", False):
      continue
    it_mime = (it.get("mimeType") or "").lower()
    if it_mime in (
        "application/vnd.google-apps.folder",
        "application/vnd.google-apps.shortcut",
    ):
      continue
    it_name_lower = (it.get("name") or "").strip().lower()
    if it_name_lower.startswith("readme") and (
        "compression log" in it_name_lower
        or "recompression log" in it_name_lower
    ):
      for pid in it.get("parents") or []:
        if pid:
          compressed_tiff_parents.add(pid)
    if it_name_lower.endswith(OPEN_COMPANION_EXTENSIONS):
      stem = os.path.splitext(it_name_lower)[0]
      for pid in it.get("parents") or []:
        if pid and stem:
          open_stems_by_parent[pid].add(stem)

  wav_audio = []
  bmp_images = []
  large_tiff_images = []
  psd_layered_candidates = []
  revision_bloat_candidates = []
  legacy_format_candidates = []
  revision_bloat_bytes = 0
  total_bytes = 0
  estimated_savings_bytes = 0

  for item in items:
    if item.get("trashed", False):
      continue
    owned_by_me = _is_owned_by_me(item, owner_email)
    if owned_by_me is not None and not owned_by_me:
      continue
    name = (item.get("name") or "").strip().lower()
    mime = (item.get("mimeType") or "").lower()
    if mime in (
        "application/vnd.google-apps.folder",
        "application/vnd.google-apps.shortcut",
    ):
      continue
    size = int(item.get("size") or 0)
    quota_bytes = int(item.get("quotaBytesUsed") or 0)
    if size > 0 and quota_bytes > size and (owned_by_me is None or owned_by_me):
      revision_bloat_candidates.append(item)
      revision_bloat_bytes += quota_bytes - size

    if name.endswith(LEGACY_OBSOLETE_EXTENSIONS):
      stem = os.path.splitext(name)[0]
      parents = item.get("parents") or []
      has_open = any(
          stem in open_stems_by_parent.get(pid, set()) for pid in parents
      )
      if not has_open:
        legacy_format_candidates.append(item)

    if name.endswith(".wav") or mime in ("audio/wav", "audio/x-wav"):
      wav_audio.append(item)
      total_bytes += size
      estimated_savings_bytes += int(size * 0.55)
    elif name.endswith(".bmp") or mime in ("image/bmp", "image/x-ms-bmp"):
      bmp_images.append(item)
      total_bytes += size
      estimated_savings_bytes += int(size * 0.60)
    elif (
        name.endswith(".psd")
        or mime
        in (
            "image/vnd.adobe.photoshop",
            "image/x-photoshop",
            "application/x-photoshop",
        )
    ) and size > 0:
      psd_layered_candidates.append(item)
      total_bytes += size
      estimated_savings_bytes += int(size * 0.51)
    elif (
        name.endswith((".tif", ".tiff", ".toprint")) or mime == "image/tiff"
    ) and size >= min_tiff_bytes:
      parents = item.get("parents") or []
      if any(pid in compressed_tiff_parents for pid in parents):
        continue
      large_tiff_images.append(item)
      total_bytes += size
      estimated_savings_bytes += int(size * 0.50)

  total_candidates = (
      len(wav_audio)
      + len(bmp_images)
      + len(large_tiff_images)
      + len(psd_layered_candidates)
  )
  return {
      "total_candidates": total_candidates,
      "total_candidate_bytes": total_bytes,
      "estimated_savings_bytes": estimated_savings_bytes,
      "estimated_savings_mb": round(estimated_savings_bytes / (1024 * 1024), 2),
      "wav_audio": wav_audio,
      "bmp_images": bmp_images,
      "large_tiff_images": large_tiff_images,
      "psd_layered_candidates": psd_layered_candidates,
      "revision_bloat_count": len(revision_bloat_candidates),
      "revision_bloat_bytes": revision_bloat_bytes,
      "revision_bloat_mb": round(revision_bloat_bytes / (1024 * 1024), 2),
      "revision_bloat_candidates": revision_bloat_candidates,
      "legacy_format_count": len(legacy_format_candidates),
      "legacy_format_candidates": legacy_format_candidates,
  }


def _is_valid_exif_timestamp(exif_time: str) -> bool:
  """Returns True if exif_time is a valid YYYY:MM:DD timestamp in 1990..current_year+1."""
  match = re.match(r"^(\d{4}):(\d{2}):(\d{2})", exif_time or "")
  if not match:
    return False
  year, month, day = (
      int(match.group(1)),
      int(match.group(2)),
      int(match.group(3)),
  )
  max_year = max(2026, datetime.date.today().year + 1)
  return 1990 <= year <= max_year and 1 <= month <= 12 and 1 <= day <= 31


def _is_in_photo_hierarchy(
    item: dict[str, Any],
    folder_by_id: dict[str, dict[str, Any]],
) -> bool:
  """Returns True if item resides inside a Photos/Fotos folder hierarchy."""
  if not folder_by_id:
    return True
  cur_ids = list(item.get("parents") or [])
  visited: set[str] = set()
  while cur_ids:
    pid = cur_ids.pop(0)
    if not pid or pid in visited:
      continue
    visited.add(pid)
    folder = folder_by_id.get(pid)
    if not folder:
      continue
    fname = (folder.get("name") or "").strip().lower()
    if fname in ("photos", "fotos", "google photos"):
      return True
    cur_ids.extend(folder.get("parents") or [])
  return False


def audit_photos_overlap(
    items: Optional[list[dict[str, Any]]] = None,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
    owner_email: Optional[str] = None,
) -> dict[str, Any]:
  """Pillar 9: Classifies Drive media across the 4 Google Photos tiers & EXIF health."""
  if items is None:
    query = "trashed = false and 'me' in owners"
    items = run_gdrive_search(query, gdrive_bin)

  folder_by_id: dict[str, dict[str, Any]] = {}
  for it in items:
    if (
        not it.get("trashed", False)
        and (it.get("mimeType") or "").lower()
        == "application/vnd.google-apps.folder"
        and it.get("id")
    ):
      folder_by_id[it["id"]] = it

  tier1_bridge = []
  tier2_smartphone = []
  tier3_camera = []
  tier4_working = []
  corrupted_exif_images = []
  dateless_photos = []
  by_exif_key = collections.defaultdict(list)

  for item in items:
    if item.get("trashed", False):
      continue
    owned_by_me = _is_owned_by_me(item, owner_email)
    if owned_by_me is not None and not owned_by_me:
      continue

    name = item.get("name") or ""
    lower_name = name.lower()
    mime = (item.get("mimeType") or "").lower()
    if mime in (
        "application/vnd.google-apps.folder",
        "application/vnd.google-apps.shortcut",
    ):
      continue
    spaces = item.get("spaces") or []

    is_media = (
        mime.startswith(("image/", "video/"))
        or lower_name.endswith(WORKING_MASTER_EXTENSIONS)
        or "photos" in spaces
    )
    if not is_media:
      continue

    # Track EXIF (timestamp, cameraModel, filename) duplicates
    img_meta = item.get("imageMediaMetadata") or {}
    exif_time = img_meta.get("time")
    camera_model = (img_meta.get("cameraModel") or "").strip()
    camera_make = (img_meta.get("cameraMake") or "").strip()
    if exif_time and camera_model and lower_name:
      by_exif_key[f"{exif_time}|{camera_model}|{lower_name}"].append(item)

    # Tier 1: Dual-space Google Photos <-> Drive bridge files (0 B quota)
    if "photos" in spaces:
      tier1_bridge.append(item)
      continue

    if (owned_by_me is None or owned_by_me) and mime.startswith("image/"):
      if exif_time and not _is_valid_exif_timestamp(exif_time):
        corrupted_exif_images.append(item)
      elif (
          not exif_time
          and mime == "image/jpeg"
          and _is_in_photo_hierarchy(item, folder_by_id)
      ):
        dateless_photos.append(item)

    # Tier 4: Heavy working/archival masters (.psd, .tif, .nef, .toprint)
    if lower_name.endswith(WORKING_MASTER_EXTENSIONS) or mime in (
        "image/vnd.adobe.photoshop",
        "image/tiff",
        "image/x-nikon-nef",
    ):
      tier4_working.append(item)
      continue

    # Tier 2: Standalone smartphone camera-roll files charging Drive quota
    combined_camera = f"{camera_make} {camera_model}".lower()
    is_smartphone = any(
        k in combined_camera for k in SMARTPHONE_KEYWORDS
    ) or lower_name.startswith(SMARTPHONE_NAME_PREFIXES)
    if is_smartphone:
      tier2_smartphone.append(item)
    else:
      tier3_camera.append(item)

  exif_duplicates = {
      key: lst for key, lst in by_exif_key.items() if len(lst) > 1
  }

  def _sum_bytes(lst: list[dict[str, Any]], field: str = "size") -> int:
    return sum(int(it.get(field) or 0) for it in lst)

  return {
      "tier1_bridge_count": len(tier1_bridge),
      "tier1_bridge_bytes": _sum_bytes(tier1_bridge, "size"),
      "tier1_bridge_quota_bytes": _sum_bytes(tier1_bridge, "quotaBytesUsed"),
      "tier2_smartphone_count": len(tier2_smartphone),
      "tier2_smartphone_bytes": _sum_bytes(tier2_smartphone, "size"),
      "tier3_dedicated_camera_count": len(tier3_camera),
      "tier3_dedicated_camera_bytes": _sum_bytes(tier3_camera, "size"),
      "tier4_working_masters_count": len(tier4_working),
      "tier4_working_masters_bytes": _sum_bytes(tier4_working, "size"),
      "exif_duplicate_group_count": len(exif_duplicates),
      "corrupted_exif_count": len(corrupted_exif_images),
      "dateless_photo_count": len(dateless_photos),
      "tier1_bridge_zero_quota": tier1_bridge,
      "tier2_smartphone_camera_roll": tier2_smartphone,
      "tier3_dedicated_camera_media": tier3_camera,
      "tier4_working_masters": tier4_working,
      "exif_duplicate_groups": exif_duplicates,
      "corrupted_exif_images": corrupted_exif_images,
      "dateless_photos": dateless_photos,
  }


_FAMILY_DOC_MIMES = (
    "application/vnd.google-apps.document",
    "application/vnd.google-apps.spreadsheet",
    "application/vnd.google-apps.presentation",
    "application/vnd.google-gemini.conversation",
    "application/msword",
    "application/vnd.openxmlformats-officedocument",
    "application/vnd.ms-excel",
    "application/vnd.ms-powerpoint",
    "application/pdf",
    "text/plain",
    "text/markdown",
    "application/json",
    "application/rtf",
    "text/rtf",
    "text/csv",
    "application/vnd.oasis.opendocument",
)
_FAMILY_NATIVE_MIMES = (
    "application/vnd.google-apps.document",
    "application/vnd.google-apps.spreadsheet",
    "application/vnd.google-apps.presentation",
)
_FAMILY_EXT_RE = re.compile(
    r"\.(docx?|pdf|xlsx?|pptx?|txt|md|json|rtf|csv|odt|ods|odp|pages|key)$",
    re.IGNORECASE,
)
_FAMILY_DOUBLE_LANG_RE = re.compile(
    r"\.[a-z]{2}\.[a-z]{2}\.(docx?|pdf|txt|odt)$", re.IGNORECASE
)
_FAMILY_DATE_PATTERNS = (
    re.compile(
        r"\b(19|20)\d{2}[-_. ]?(0[1-9]|1[0-2])[-_. ]?(0[1-9]|[12]\d|3[01])\b"
    ),
    re.compile(r"\b(19|20)\d{2}[-_. ](0[1-9]|1[0-2])\b"),
    re.compile(
        r"\b(0?[1-9]|1[0-2])[-_.](0?[1-9]|[12]\d|3[01])[-_.](19|20)?\d{2}\b"
    ),
    re.compile(r"\b(19|20)\d{2}(0[1-9]|1[0-2])\b"),
    re.compile(r"\b(19|20)\d{2}\b"),
)
_FAMILY_AI_RE = re.compile(
    r"\((?:corp|enterprise)\s*\d+\)|\[gemini conversation\]|\bgemini\b|"
    r"\bgamini\b|\bllm\b|notebooklm|case backup|consolidating all",
    re.IGNORECASE,
)
_FAMILY_FEEDBACK_RE = re.compile(
    r"compiled feedback|\bbardeado\b|_dpb\b|_ml\b|\bcopia\b|edited copy|"
    r"shared with",
    re.IGNORECASE,
)
_FAMILY_BLANK_FILLED_RE = re.compile(
    r"\b(?:filled|signed|executed|redactable|unsigned|blank)\b|"
    r"[-_](?:filled|signed)\b",
    re.IGNORECASE,
)
_FAMILY_LENGTH_RE = re.compile(
    r"\b(?:detailed|concise|summarized|short|full|full_details|brief|chapter|"
    r"roles_detailed)\b",
    re.IGNORECASE,
)
_FAMILY_QUOTE_RE = re.compile(
    r"\b(?:quote|estimate|propuesta|presupuesto)\b", re.IGNORECASE
)
_FAMILY_ITERATION_RE = re.compile(
    r"\bv\d+(?:\.\d+)?\b|\brev\s*\d+\b|\bversion\s*\d+\b|"
    r"\bversi[oó]n\s*\d+\b|\bdraft\b|\bborrador\b|"
    r"\babsolute\s+final\b|"
    r"\bfinal\b(?!\s+(?:payment|invoice|closing|notice|bill))|"
    r"\bupdated\b|with update|\.\d(?=\.\w{2,4}$)|"
    r"\(\d+\)|\[\d+\]|\bcopy of\b|\bcopia de\b|\bcopy\b",
    re.IGNORECASE,
)
_FAMILY_PERIODIC_DOC_RE = re.compile(
    r"visit summary|clinical (?:hp |op )?notes|progress notes|test result|"
    r"meeting notes|meeting transcript|call notes|advisor notes|"
    r"statement|invoice|receipt|after visit summary|payment|superbill|"
    r"\b[12]h\s+checkpoint",
    re.IGNORECASE,
)
_FAMILY_FROZEN_PATH_RE = re.compile(
    r"/(?:[^/]*\b(?:Immigration|Naturalization|GreenCard|Green\s+Card|"
    r"H1B|H-1B|L1\s*visa|RFE|Evidence|Checklist|Enviados|Submitted)\b[^/]*|"
    r"Applications?|Sent)(?:/|$)",
    re.IGNORECASE,
)
_FAMILY_SKIP_PATH_RE = re.compile(
    r"/(?:Recibos|Sueldo|Statements|Resumenes|Taxes|"
    r"(?:[A-Z]{2}\s+)?Medical[ _]Reports|"
    r"\d{2}_[A-Za-z0-9_]+_Packet|[^/]*(?<![A-Za-z])Archive(?:s|d)?(?![A-Za-z])[^/]*|"
    r"Drafts & Templates|Superseded[ _]Drafts[ _]&[ _]Prior[ _]Quotes|"
    r"Older[ _]Drafts|Prior[ _]Drafts|Prior_Trips_Archive)(?:/|$)|"
    r"/ROOT_DATA/",
    re.IGNORECASE,
)


def _extract_family_date_key(name: str) -> str:
  """Extracts a normalized YYYY-MM or YYYY-MM-DD date string from a filename."""
  m = re.search(
      r"(19|20)\d{2}[-_. ]?(0[1-9]|1[0-2])(?:[-_. ]?(0[1-9]|[12]\d|3[01]))?",
      name or "",
  )
  if not m:
    return ""
  return re.sub(r"[_. ]", "-", m.group(0))


def _family_version_rank(name: str) -> int:
  """Computes a semantic version rank score from draft/final/version tokens."""
  n = (name or "").lower()
  score = 0
  if "final executed" in n or "as performed" in n:
    score += 40
  elif "absolute final" in n:
    score += 30
  elif re.search(r"\bfinal\b(?!\s+(?:payment|invoice|closing|notice|bill))", n):
    score += 20
  if re.search(r"\b(?:filled|signed)\b|[-_](?:filled|signed)\b", n):
    score += 25
  m_ver = re.search(r"\b(?:v|rev\s*|version\s*)(\d+)", n)
  if m_ver:
    score += int(m_ver.group(1))
  if "updated" in n:
    score += 5
  if re.search(r"\b(?:draft|borrador|redactable|unsigned|blank)\b", n):
    score -= 15
  if re.search(r"^copy of\b|^copia de\b|\bcopy\b", n):
    score -= 5
  return score


def _normalize_family_tokens(name: str) -> frozenset[str]:
  """Normalizes a filename into a frozenset of core subject tokens."""
  s = _FAMILY_EXT_RE.sub("", _FAMILY_EXT_RE.sub("", name or ""))
  s = re.sub(r"\.[a-z]{2}\.[a-z]{2}$", "", s, flags=re.IGNORECASE)
  s = re.sub(r"[_\-–—.,()\[\]&+]+", " ", s)
  for r in _FAMILY_DATE_PATTERNS:
    s = r.sub(" ", s)
  s = _FAMILY_ITERATION_RE.sub(" ", s)
  s = _FAMILY_LENGTH_RE.sub(" ", s)
  s = _FAMILY_FEEDBACK_RE.sub(" ", s)
  s = _FAMILY_BLANK_FILLED_RE.sub(" ", s)
  s = re.sub(r"\b(?:translated\s+copy\s+of|translated)\b", " ", s, flags=re.I)
  toks = [t for t in s.lower().split() if len(t) > 1]
  return frozenset(toks)


_COMMON_TWO_LETTER_ABBREVS = frozenset({
    "NC",
    "CA",
    "NY",
    "TX",
    "FL",
    "US",
    "UK",
    "GB",
    "AR",
    "IT",
    "EN",
    "ES",
    "CV",
    "ID",
    "MD",
    "NP",
    "PA",
    "DO",
    "CT",
    "MR",
    "DR",
    "ST",
    "RD",
    "LN",
    "HP",
    "OP",
    "ER",
    "OR",
    "AI",
    "ML",
    "HR",
    "PR",
    "QA",
    "PM",
    "VP",
    "II",
    "IV",
    "VI",
})


def _extract_distinct_entity_tokens(name: str) -> set[str]:
  """Extracts person initials, account/ID numbers, or estimate/option numbers that distinguish separate entities."""
  s = _FAMILY_EXT_RE.sub("", name or "")
  tokens: set[str] = set()
  for m in re.finditer(r"\b(?:estimate|option|#)\s*(\d+(?:-\d+)?)\b", s, re.I):
    tokens.add(f"num:{m.group(1)}")
  for m in re.finditer(r"(?:\(|\b-\s+|\b_)([A-Z]{2})(?:\)|\b)", s):
    initials = m.group(1)
    if initials not in _COMMON_TWO_LETTER_ABBREVS:
      tokens.add(f"init:{initials}")
  s_no_dates = s
  for r in _FAMILY_DATE_PATTERNS:
    s_no_dates = r.sub(" ", s_no_dates)
  for m in re.finditer(r"\b(\d{6,})\b", s_no_dates):
    tokens.add(f"id:{m.group(1)}")
  return tokens


def _parse_iso_seconds(ts: str) -> Optional[float]:
  """Parses an ISO-8601 timestamp string to POSIX epoch seconds, or None on error."""
  if not ts:
    return None
  try:
    norm = ts.strip()
    if norm.endswith("Z"):
      norm = norm[:-1] + "+00:00"
    return datetime.datetime.fromisoformat(norm).timestamp()
  except ValueError:
    return None


def _build_folder_path(folder_id: str, by_id: dict[str, dict[str, Any]]) -> str:
  """Builds a slash-delimited folder path from parent pointers."""
  parts: list[str] = []
  cur_id: Optional[str] = folder_id
  seen: set[str] = set()
  while cur_id and cur_id not in seen and cur_id in by_id:
    seen.add(cur_id)
    item = by_id[cur_id]
    parts.append(item.get("name") or cur_id)
    parents = item.get("parents") or []
    cur_id = parents[0] if parents else None
  return "/" + "/".join(reversed(parts)) if parts else f"/{folder_id}"


def _member_format_token(member: dict[str, Any]) -> str:
  """Returns 'native' for Google Workspace docs or lowercase extension token."""
  if (member.get("mimeType") or "") in _FAMILY_NATIVE_MIMES:
    return "native"
  ext_match = _FAMILY_EXT_RE.search(member.get("name") or "")
  return ext_match.group(1).lower() if ext_match else "?"


def _uf_find(parent_idx: list[int], x: int) -> int:
  """Finds the union-find root index for x with path compression."""
  while parent_idx[x] != x:
    parent_idx[x] = parent_idx[parent_idx[x]]
    x = parent_idx[x]
  return x


def audit_document_families(
    items: Optional[list[dict[str, Any]]] = None,
    gdrive_bin: str = DEFAULT_GDRIVE_BIN,
) -> dict[str, Any]:
  """Pillar 10: Detects evolutionary document families, classifies archetypes, and proposes canonical masters."""
  if items is None:
    query = "trashed = false"
    items = run_gdrive_search(query, gdrive_bin)

  by_id: dict[str, dict[str, Any]] = {}
  children_by_parent: dict[str, list[dict[str, Any]]] = collections.defaultdict(
      list
  )
  for it in items:
    if not isinstance(it, dict) or it.get("trashed", False):
      continue
    fid = it.get("id")
    if fid:
      by_id[fid] = it
    for pid in it.get("parents") or []:
      if pid:
        children_by_parent[pid].append(it)

  families: list[dict[str, Any]] = []
  by_type_counts: dict[str, int] = collections.Counter()

  for pid, kids in children_by_parent.items():
    fpath = _build_folder_path(pid, by_id)
    if _FAMILY_SKIP_PATH_RE.search(fpath):
      continue
    docs = [
        k
        for k in kids
        if (k.get("mimeType") or "")
        not in (
            "application/vnd.google-apps.folder",
            "application/vnd.google-apps.shortcut",
        )
        and (
            (k.get("mimeType") or "").startswith(_FAMILY_DOC_MIMES)
            or bool(_FAMILY_EXT_RE.search(k.get("name") or ""))
        )
    ]
    if len(docs) < 2:
      continue

    n = len(docs)
    parent_idx = list(range(n))
    tok_sets = [_normalize_family_tokens(d.get("name") or "") for d in docs]
    entity_sets = [
        _extract_distinct_entity_tokens(d.get("name") or "") for d in docs
    ]
    for i in range(n):
      for j in range(i + 1, n):
        if (
            entity_sets[i]
            and entity_sets[j]
            and entity_sets[i] != entity_sets[j]
        ):
          continue
        a, b = tok_sets[i], tok_sets[j]
        if not a or not b:
          continue
        if (
            a == b
            or ((a <= b or b <= a) and min(len(a), len(b)) >= 2)
            or (len(a & b) / len(a | b) >= 0.6)
        ):
          parent_idx[_uf_find(parent_idx, i)] = _uf_find(parent_idx, j)

    clusters: dict[int, list[dict[str, Any]]] = collections.defaultdict(list)
    for i in range(n):
      clusters[_uf_find(parent_idx, i)].append(docs[i])

    for members in clusters.values():
      if len(members) < 2:
        continue
      names = [m.get("name") or "" for m in members]
      if all(_FAMILY_PERIODIC_DOC_RE.search(nm) for nm in names):
        continue

      # Check 2-file editable source + static export companion pair
      if len(members) == 2:
        exts = sorted(_member_format_token(m) for m in members)
        base_stems = {
            _FAMILY_EXT_RE.sub("", m.get("name") or "").strip().lower()
            for m in members
        }
        if len(base_stems) == 1 and exts in (
            ["docx", "pdf"],
            ["doc", "pdf"],
            ["native", "pdf"],
            ["pptx", "pdf"],
            ["native", "docx"],
            ["xlsx", "pdf"],
            ["key", "pdf"],
            ["pages", "pdf"],
            ["lwp", "odt"],
        ):
          continue

      dates = [_extract_family_date_key(nm) for nm in names]
      iter_hits = sum(1 for nm in names if _FAMILY_ITERATION_RE.search(nm))

      family_type: Optional[str] = None
      if _FAMILY_FROZEN_PATH_RE.search(fpath):
        family_type = "frozen_packet"
      elif any(_FAMILY_AI_RE.search(nm) for nm in names):
        family_type = "ai_synthesis"
      elif any(
          _FAMILY_DOUBLE_LANG_RE.search(nm) or "translated copy" in nm.lower()
          for nm in names
      ):
        family_type = "translation_variant"
      elif any(_FAMILY_BLANK_FILLED_RE.search(nm) for nm in names):
        family_type = "blank_to_filled"
      elif any(_FAMILY_FEEDBACK_RE.search(nm) for nm in names):
        family_type = "reviewer_fork"
      elif any(_FAMILY_QUOTE_RE.search(nm) for nm in names) and (
          iter_hits >= 1 or len(set(d for d in dates if d)) > 1
      ):
        family_type = "vendor_quote_revision"
      elif any(_FAMILY_LENGTH_RE.search(nm) for nm in names) and iter_hits == 0:
        family_type = "audience_or_length_variant"
      elif all(
          (m.get("mimeType") or "") in _FAMILY_NATIVE_MIMES for m in members
      ) and (len(set(d for d in dates if d)) > 1 or iter_hits >= 1):
        family_type = "living_doc_fork"
      elif iter_hits >= 1 or (
          len(members) >= 3 and len(set(d[:7] for d in dates if d)) == 1
      ):
        family_type = "iteration_burst"

      if not family_type:
        continue

      # Detect bulk-copy migration signature (< 120s createdTime spread across
      # distinct filename dates).
      created_epochs = sorted(
          ep
          for m in members
          if (ep := _parse_iso_seconds(m.get("createdTime") or "")) is not None
      )
      bulk_copy_migration = (
          len(created_epochs) >= 2
          and (created_epochs[-1] - created_epochs[0]) < 120.0
          and len(set(d for d in dates if d)) > 1
      )

      # Pre-2021 0 B native Google Doc protection flag
      has_zero_byte_native_doc = any(
          (m.get("mimeType") or "") in _FAMILY_NATIVE_MIMES
          and int(m.get("size") or 0) == 0
          for m in members
      )

      canonical_candidate: Optional[dict[str, Any]] = None
      if family_type not in ("ai_synthesis", "frozen_packet"):
        canonical_candidate = max(
            members,
            key=lambda m: (
                0 if _FAMILY_DOUBLE_LANG_RE.search(m.get("name") or "") else 1,
                _family_version_rank(m.get("name") or ""),
                _extract_family_date_key(m.get("name") or ""),
                1 if (m.get("mimeType") or "") in _FAMILY_NATIVE_MIMES else 0,
                int(m.get("size") or 0),
            ),
        )

      by_type_counts[family_type] += 1
      families.append({
          "folder_id": pid,
          "parent_id": pid,
          "folder_path": fpath,
          "family_type": family_type,
          "member_count": len(members),
          "members": members,
          "canonical_candidate": canonical_candidate,
          "bulk_copy_migration": bulk_copy_migration,
          "has_zero_byte_native_doc": has_zero_byte_native_doc,
      })

  return {
      "total_families": len(families),
      "total_family_files": sum(f["member_count"] for f in families),
      "by_type_counts": dict(by_type_counts),
      "families": families,
  }


def print_report(audit_results: dict[str, Any]) -> None:
  """Prints a structured summary report to stdout."""
  print("\n=======================================================")
  print("      GOOGLE DRIVE HEALTH & HYGIENE AUDIT REPORT      ")
  print("=======================================================\n")

  if "public_shares" in audit_results:
    pub = audit_results["public_shares"]
    print(f"PILLAR 1: PUBLIC LINK SHARES ({pub['total_count']} found)")
    t1a = len(pub["tier1a_pii_and_legal"])
    t1b = len(pub["tier1b_world_writable"])
    t1c = len(pub["tier1c_private_records"])
    t1d = len(pub["tier1d_past_events"])
    t2 = len(pub["tier2_web_discoverable"])
    print(f"  * Tier 1A (PII/Legal/Car):    {t1a}")
    print(f"  * Tier 1B (WORLD-WRITABLE):   {t1b}")
    print(f"  * Tier 1C (Medical/Debt/CV):  {t1c}")
    print(f"  * Tier 1D (Past Events/Pets): {t1d}")
    print(f"  * Tier 2  (Web Discoverable): {t2}")
    print(f"  * Other Public Shares:        {len(pub['other_public'])}")
    if pub.get("collaborator_public_share_count", 0) > 0:
      print(
          "  * Collaborator Public Shares (canShare):"
          f" {pub['collaborator_public_share_count']}"
          " (World-Writable:"
          f" {pub.get('collaborator_world_writable_count', 0)})"
      )
    print()

  if "shared_with_me" in audit_results:
    swm = audit_results["shared_with_me"]
    print(
        "SHARED WITH ME TRIAGE"
        f" ({swm['active_shared_with_me_count']} active non-owned items)"
    )
    print(
        "  * Bucket A (Already Organized/Linked in My Drive):"
        f" {swm['already_organized_count']}"
    )
    print(
        "  * Bucket B (Collaborator Public Link Exposures):  "
        f" {swm['collaborator_public_exposure_count']}"
        " (Missing Named ACL on World-Writable:"
        f" {swm['missing_named_acl_world_writable_count']})"
    )
    print(
        "  * Bucket C (Unlinked Collaborator -> 0 B Shortcut):"
        f" {swm['unlinked_collaborator_count']}"
    )
    print(
        "  * Bucket D1 (Stale Direct ACL -> DELETE /permissions):"
        f" {swm['removable_via_api_direct_acl_count']}"
    )
    print(
        "  * Bucket D2 (Link-Opened -> Web UI Delete Key Only):"
        f" {swm['link_opened_web_ui_only_count']}"
    )
    print(
        "  * Owned Items w/ Historical sharedWithMeTime:      "
        f" {swm['owned_with_historical_shared_time_count']}"
    )
    print(
        "  * Unsubscribed Items w/ Lingering Direct ACL:      "
        f" {swm['unsubscribed_lingering_direct_acl_count']}\n"
    )

  if "orphans" in audit_results:
    orph = audit_results["orphans"]
    print(f"PILLAR 2: HIDDEN ORPHANS ({orph['orphan_count']} unparented files)")
    if orph["orphan_count"] > 0:
      for o in orph["items"][:5]:
        print(f"    - [{o.get('id')}] {o.get('name')}")
      if orph["orphan_count"] > 5:
        print(f"    ... and {orph['orphan_count'] - 5} more.")
    print()

  if "duplicates" in audit_results:
    dup = audit_results["duplicates"]
    print("PILLAR 3: BINARY DUPLICATES & REDUNDANCY")
    print(f"  * MD5 Duplicate Groups: {dup['md5_duplicate_groups']}")
    print(f"  * Potential Wasted Quota: {dup['wasted_mb']} MB")
    print(
        "  * Co-Owner Protected Duplicate Groups:"
        f" {dup.get('co_owner_protected_count', 0)}"
    )
    print(
        "  * Near-Duplicate Size/Stem Collisions (Inspect First):"
        f" {dup.get('near_duplicate_collision_count', 0)}"
    )
    print(
        "  * PSD vs. Sibling Export Twins (Inspect Layers [0..N]):"
        f" {dup.get('psd_sibling_export_twin_count', 0)}"
    )
    print(
        "  * Unpacked Archive Candidates (.zip/.rar):"
        f" {dup.get('unpacked_archive_candidate_count', 0)}"
    )
    print(
        "  * Same-Folder Redundant Copies:"
        f" {len(dup['same_folder_copy_patterns'])}\n"
    )

  if "pointers_and_transfers" in audit_results:
    ptr = audit_results["pointers_and_transfers"]
    print("PILLAR 4: POINTERS, SHORTCUTS & PENDING TRANSFERS")
    print(f"  * Circular Shortcuts:         {ptr['circular_count']}")
    print(f"  * Broken Shortcuts:           {ptr['broken_count']}")
    print(
        "  * Empty-Folder Shortcuts:     "
        f"{ptr.get('empty_folder_shortcut_count', 0)}"
    )
    print(
        "  * Drifted Shortcut Names:     "
        f"{ptr.get('drifted_shortcut_count', 0)}"
    )
    print(
        "  * Inaccessible Shared Targets:"
        f" {ptr.get('inaccessible_shared_shortcut_count', 0)}"
    )
    print(f"  * Pending Ownership Transfers:{ptr['pending_transfer_count']}\n")

  if "cache_junk" in audit_results:
    junk = audit_results["cache_junk"]
    print(
        f"PILLAR 5: OS & CACHE JUNK ({junk['total_count']} files,"
        f" {junk['total_mb']} MB)"
    )
    for cat in [
        "thumbs_db",
        "ds_store",
        "desktop_ini",
        "office_locks",
        "shell_links_and_clippings",
        "picasa_and_wmp_meta",
        "camera_and_album_stubs",
        "sketchup_backups",
        "stale_installers",
        "orphaned_web_and_app_caches",
        "legacy_mobile_and_note_backups",
    ]:
      if cat in junk:
        title = cat.replace("_", " ").title()
        print(f"  * {title}: {junk[cat]['count']}")
    print()

  if "structure" in audit_results:
    st = audit_results["structure"]
    print("PILLAR 6: STRUCTURAL HIERARCHY & CATCH-ALL FOLDERS")
    print(
        f"  * Catch-All Folders (Misc/Varios): {st['catch_all_folder_count']}"
    )
    print(
        "  * Nested Catch-All Folders:       "
        f" {st.get('nested_catch_all_count', 0)}"
    )
    print(
        "  * Homonym Folder Mismatches:      "
        f" {st.get('homonym_mismatch_count', 0)}"
    )
    print(
        "  * Active Wallet Export Traps:     "
        f" {st.get('active_wallet_export_trap_count', 0)}"
    )
    print(
        "  * Secret Sprawl Candidates:       "
        f" {st.get('secret_sprawl_count', 0)}"
    )
    print(
        "  * Corporate Operational Leaks:    "
        f" {st.get('corporate_leak_count', 0)}"
    )
    print(
        "  * Mixed Category Folder Roots:    "
        f" {st.get('mixed_category_root_count', 0)}\n"
    )

  if "empty_folders" in audit_results:
    ef = audit_results["empty_folders"]
    print(f"PILLAR 7A: EMPTY FOLDERS ({ef['empty_folder_count']} found)")
    if ef["empty_folder_count"] > 0:
      for f in ef["folders"][:5]:
        print(f"    - [{f.get('id')}] {f.get('name')}")
      if ef["empty_folder_count"] > 5:
        print(f"    ... and {ef['empty_folder_count'] - 5} more.")
    print()

  if "naming_hygiene" in audit_results:
    hyg = audit_results["naming_hygiene"]
    print(f"PILLAR 7B/7C: NAMING HYGIENE ({hyg['total_issues']} issues)")
    print(f"  * Whitespace Defects:          {hyg['whitespace_count']}")
    print(f"  * Double Extensions:           {hyg['double_extension_count']}")
    print(
        "  * Corrupted Archive Suffixes: "
        f" {hyg.get('corrupted_archive_ext_count', 0)}"
    )
    print(
        f"  * Double-Pasted Filenames:     {hyg.get('double_pasted_count', 0)}"
    )
    print(
        "  * Missing Binary Extensions:  "
        f" {hyg.get('missing_extension_count', 0)}"
    )
    print(f"  * Opaque Placeholder Names:    {hyg.get('opaque_count', 0)}")
    print(
        "  * DocuSign Truncated Names:   "
        f" {hyg.get('docusign_truncated_count', 0)}"
    )
    print(
        "  * URL '+' Encoded Filenames:  "
        f" {hyg.get('url_plus_encoded_count', 0)}"
    )
    print(
        "  * Invalid YYYY-MM Prefixes:   "
        f" {hyg.get('invalid_date_prefix_count', 0)}"
    )
    print(f"  * Generic 'Untitled' Items:    {hyg['untitled_count']}\n")

  if "lossless_compression" in audit_results:
    med = audit_results["lossless_compression"]
    print(
        f"PILLAR 8: LOSSLESS COMPRESSION CANDIDATES ({med['total_candidates']}"
        f" files, est. ~{med['estimated_savings_mb']} MB savings)"
    )
    print(f"  * Uncompressed .wav Audio:     {len(med['wav_audio'])}")
    print(f"  * Uncompressed .bmp Images:    {len(med['bmp_images'])}")
    print(f"  * Large .tif/.toprint Masters: {len(med['large_tiff_images'])}")
    print(
        "  * Layered .psd Masters (-> Tag 37724 .tif):"
        f" {len(med.get('psd_layered_candidates', []))}"
    )
    print(
        "  * LoC Legacy Formats (.mht/.lwp/.pages/.mts):"
        f" {med.get('legacy_format_count', 0)}"
    )
    print(
        "  * Pinned Revision Bloat (quota > size):"
        f" {med.get('revision_bloat_count', 0)}"
        f" ({med.get('revision_bloat_mb', 0.0)} MB)\n"
    )

  if "photos_overlap" in audit_results:
    pho = audit_results["photos_overlap"]
    print("PILLAR 9: GOOGLE DRIVE <-> GOOGLE PHOTOS OVERLAP")
    print(f"  * Tier 1 Bridge (0 B Quota - Keep): {pho['tier1_bridge_count']}")
    print(
        f"  * Tier 2 Smartphone Camera Roll:    {pho['tier2_smartphone_count']}"
    )
    print(
        "  * Tier 3 Dedicated Camera Media:   "
        f" {pho['tier3_dedicated_camera_count']}"
    )
    print(
        "  * Tier 4 Working/Archival Masters: "
        f" {pho['tier4_working_masters_count']}"
    )
    print(
        "  * EXIF Timestamp+Camera Duplicates:"
        f" {pho['exif_duplicate_group_count']}"
    )
    print(
        "  * Corrupted/Future EXIF Images:    "
        f"{pho.get('corrupted_exif_count', 0)}"
    )
    print(
        "  * Dateless Photos (in Photos):     "
        f"{pho.get('dateless_photo_count', 0)}\n"
    )

  if "document_families" in audit_results:
    fam = audit_results["document_families"]
    print(
        "PILLAR 10: EVOLUTIONARY DOCUMENT FAMILIES & CANONICAL MASTERS"
        f" ({fam['total_families']} families,"
        f" {fam.get('total_family_files', 0)} files)"
    )
    for ftype, cnt in sorted(fam.get("by_type_counts", {}).items()):
      print(f"  * {ftype}: {cnt}")
    print()

  print("=======================================================\n")


def main() -> None:
  _configure_utf8_stdio()
  parser = argparse.ArgumentParser(
      description="Google Drive Curator & Hygiene Scanner"
  )
  parser.add_argument(
      "--mode",
      choices=[
          "full",
          "all",
          "public",
          "shared-with-me",
          "orphans",
          "duplicates",
          "pointers",
          "junk",
          "structure",
          "empty",
          "hygiene",
          "media",
          "photos",
          "families",
      ],
      default="full",
      help="Scan mode to run (default: full)",
  )
  parser.add_argument(
      "--input-json",
      type=str,
      help="Optional pre-dumped Drive files JSON inventory to audit offline",
  )
  parser.add_argument(
      "--cache-json",
      type=str,
      default=None,
      help="Optional path to read/write cached Drive inventory JSON",
  )
  parser.add_argument(
      "--refresh-cache",
      action="store_true",
      help="Force refreshing --cache-json from the Drive API",
  )
  parser.add_argument(
      "--owned-only",
      action="store_true",
      help="Only include items owned by the current user",
  )
  parser.add_argument(
      "--exclude-shared-folders",
      action="store_true",
      help="Exclude shared folders and all items inside shared folders",
  )
  parser.add_argument(
      "--folder-id",
      type=str,
      default=None,
      help="Restrict audit to a specific folder ID and its descendants",
  )
  parser.add_argument(
      "--owner-email",
      type=str,
      default=None,
      help=(
          "Optional owner email address for filtering owned items in offline"
          " mode"
      ),
  )
  parser.add_argument(
      "--self-aliases",
      type=str,
      default="",
      help=(
          "Comma-separated list of user's own secondary/corporate email aliases"
      ),
  )
  parser.add_argument(
      "--household-emails",
      type=str,
      default="",
      help="Comma-separated list of household/partner collaborator emails",
  )
  parser.add_argument(
      "--gdrive-bin",
      type=str,
      default=DEFAULT_GDRIVE_BIN,
      help=f"Path to gdrive CLI binary (default: {DEFAULT_GDRIVE_BIN})",
  )
  parser.add_argument(
      "--json",
      action="store_true",
      help="Output raw JSON results instead of text report",
  )

  args = parser.parse_args()
  mode = "full" if args.mode == "all" else args.mode
  alias_list = [
      a.strip().lower()
      for a in (args.self_aliases or "").split(",")
      if a.strip()
  ]
  household_list = [
      h.strip().lower()
      for h in (args.household_emails or "").split(",")
      if h.strip()
  ]

  preloaded_items = None
  if args.input_json:
    with open(args.input_json, "r", encoding="utf-8") as f:
      data = json.load(f)
      preloaded_items = (
          data
          if isinstance(data, list)
          else (data.get("files") or data.get("items") or [])
      )
  elif (
      args.cache_json
      and os.path.exists(args.cache_json)
      and not args.refresh_cache
  ):
    with open(args.cache_json, "r", encoding="utf-8") as f:
      data = json.load(f)
      preloaded_items = (
          data
          if isinstance(data, list)
          else (data.get("files") or data.get("items") or [])
      )
  else:
    if args.folder_id:
      preloaded_items = fetch_drive_api_subtree(args.folder_id)
    else:
      preloaded_items = fetch_drive_api_files("trashed = false")
    if preloaded_items is None and _bin_is_available(args.gdrive_bin):
      preloaded_items = fetch_drive_cli_inventory(
          gdrive_bin=args.gdrive_bin, folder_id=args.folder_id
      )
    if preloaded_items is not None and args.cache_json:
      parent_dir = os.path.dirname(os.path.abspath(args.cache_json))
      if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
      with open(args.cache_json, "w", encoding="utf-8") as f:
        json.dump(preloaded_items, f, indent=2)

  if preloaded_items is not None and (
      args.owned_only or args.exclude_shared_folders or args.folder_id
  ):
    preloaded_items = filter_items_by_scope(
        preloaded_items,
        owner_email=args.owner_email,
        self_aliases=alias_list,
        owned_only=args.owned_only,
        exclude_shared_folders=args.exclude_shared_folders,
        root_folder_id=args.folder_id,
    )

  results: dict[str, Any] = {}

  if mode in ("full", "public"):
    results["public_shares"] = audit_public_shares(
        preloaded_items,
        args.gdrive_bin,
        owner_email=args.owner_email,
        self_aliases=alias_list,
        household_emails=household_list,
    )
  if mode in ("full", "shared-with-me"):
    results["shared_with_me"] = audit_shared_with_me(
        preloaded_items,
        args.gdrive_bin,
        owner_email=args.owner_email,
        self_aliases=alias_list,
        household_emails=household_list,
    )
  if mode in ("full", "orphans"):
    results["orphans"] = audit_orphans(
        preloaded_items, args.gdrive_bin, owner_email=args.owner_email
    )
  if mode in ("full", "duplicates"):
    results["duplicates"] = audit_duplicates(
        preloaded_items,
        args.gdrive_bin,
        household_emails=household_list,
        owner_email=args.owner_email,
    )
  if mode in ("full", "pointers"):
    results["pointers_and_transfers"] = audit_pointers_and_transfers(
        preloaded_items,
        args.gdrive_bin,
        owner_email=args.owner_email,
        self_aliases=alias_list,
    )
  if mode in ("full", "junk"):
    results["cache_junk"] = audit_cache_junk(preloaded_items, args.gdrive_bin)
  if mode in ("full", "structure"):
    results["structure"] = audit_structure(preloaded_items, args.gdrive_bin)
  if mode in ("full", "empty"):
    results["empty_folders"] = audit_empty_folders(
        preloaded_items, args.gdrive_bin, owner_email=args.owner_email
    )
  if mode in ("full", "hygiene"):
    results["naming_hygiene"] = audit_naming_hygiene(
        preloaded_items, args.gdrive_bin, owner_email=args.owner_email
    )
  if mode in ("full", "media"):
    results["lossless_compression"] = audit_lossless_compression_candidates(
        preloaded_items, args.gdrive_bin, owner_email=args.owner_email
    )
  if mode in ("full", "photos"):
    results["photos_overlap"] = audit_photos_overlap(
        preloaded_items, args.gdrive_bin, owner_email=args.owner_email
    )
  if mode in ("full", "families"):
    results["document_families"] = audit_document_families(
        preloaded_items, args.gdrive_bin
    )

  if args.json:
    print(json.dumps(results, indent=2))
  else:
    print_report(results)


if __name__ == "__main__":
  main()
