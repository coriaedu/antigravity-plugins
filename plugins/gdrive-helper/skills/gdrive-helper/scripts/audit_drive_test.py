"""Tests verifying Google Drive auditor and hygiene scanner functions."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error
import urllib.parse

# Add script directory to sys.path
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
  sys.path.insert(0, SCRIPT_DIR)

# pylint: disable=g-import-not-at-top
import audit_drive

# pylint: enable=g-import-not-at-top


class AuditDriveTest(unittest.TestCase):
  """Unit tests for Google Drive auditing and hygiene functions."""

  def setUp(self):
    super().setUp()
    self.sample_items = [
        # Tier 1A: Legal / Car / Title
        {
            "id": "item_1a",
            "name": "Sedan Title Registration.pdf",
            "permissions": [{"role": "reader", "type": "anyoneWithLink"}],
            "visibility": "anyoneWithLink",
            "parents": ["folder_cars"],
            "size": "1048576",
            "md5Checksum": "md5_title_1",
            "mimeType": "application/pdf",
        },
        # Tier 1B: World Writable
        {
            "id": "item_1b",
            "name": "Collaborative Sign Up Sheet.xlsx",
            "permissions": [{"role": "writer", "type": "anyoneWithLink"}],
            "visibility": "anyoneWithLink",
            "parents": ["folder_docs"],
            "size": "204800",
            "md5Checksum": "md5_sheet_1",
            "mimeType": (
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            ),
        },
        # Tier 1C: Sensitive / Medical / Resume
        {
            "id": "item_1c",
            "name": "Health Medical Claims 2024.pdf",
            "permissions": [{"role": "reader", "type": "anyoneWithLink"}],
            "visibility": "anyoneWithLink",
            "parents": ["folder_health"],
            "size": "512000",
            "md5Checksum": "md5_health_1",
            "mimeType": "application/pdf",
        },
        # Tier 1D: Past Events
        {
            "id": "item_1d",
            "name": "Birthday Party Game Clues.pdf",
            "permissions": [{"role": "reader", "type": "anyoneWithLink"}],
            "visibility": "anyoneWithLink",
            "parents": ["folder_party"],
            "size": "102400",
            "md5Checksum": "md5_party_1",
            "mimeType": "application/pdf",
        },
        # Tier 2: Web Discoverable
        {
            "id": "item_t2",
            "name": "Japan Trip Ideas Map.kml",
            "permissions": [{"role": "reader", "type": "anyone"}],
            "visibility": "anyoneCanFind",
            "parents": ["folder_travel"],
            "size": "51200",
            "md5Checksum": "md5_japan_1",
            "mimeType": "application/vnd.google-earth.kml+xml",
        },
        # Other Public
        {
            "id": "item_other_pub",
            "name": "Landscape Wallpaper.jpg",
            "permissions": [{"role": "reader", "type": "anyoneWithLink"}],
            "visibility": "anyoneWithLink",
            "parents": ["folder_art"],
            "size": "2097152",
            "md5Checksum": "md5_art_1",
            "mimeType": "image/jpeg",
        },
        # Orphan: No parents
        {
            "id": "item_orphan_1",
            "name": "Orphaned Invoice.pdf",
            "permissions": [],
            "parents": [],
            "size": "100000",
            "md5Checksum": "md5_inv_1",
            "mimeType": "application/pdf",
        },
        # MD5 Duplicate of item_1a
        {
            "id": "item_dup_1a",
            "name": "Sedan Title Registration copy.pdf",
            "permissions": [],
            "parents": ["folder_backup"],
            "size": "1048576",
            "md5Checksum": "md5_title_1",
            "mimeType": "application/pdf",
        },
        # Cache Junk: Thumbs.db
        {
            "id": "item_junk_thumbs",
            "name": "Thumbs.db",
            "permissions": [],
            "parents": ["folder_art"],
            "size": "65536",
            "mimeType": "application/octet-stream",
        },
        # Cache Junk: .DS_Store
        {
            "id": "item_junk_ds",
            "name": ".DS_Store",
            "permissions": [],
            "parents": ["folder_art"],
            "size": "14336",
            "mimeType": "application/octet-stream",
        },
        # Cache Junk: desktop.ini
        {
            "id": "item_junk_ini",
            "name": "desktop.ini",
            "permissions": [],
            "parents": ["folder_art"],
            "size": "282",
            "mimeType": "application/octet-stream",
        },
        # Cache Junk: Office lock
        {
            "id": "item_junk_lock",
            "name": "~$Document.docx",
            "permissions": [],
            "parents": ["folder_docs"],
            "size": "162",
            "mimeType": "application/octet-stream",
        },
        # Folder: empty
        {
            "id": "folder_empty",
            "name": "Old Empty Folder",
            "permissions": [],
            "parents": ["folder_root"],
            "size": "0",
            "mimeType": "application/vnd.google-apps.folder",
        },
        # Folder: non-empty
        {
            "id": "folder_art",
            "name": "Art",
            "permissions": [],
            "parents": ["folder_root"],
            "size": "0",
            "mimeType": "application/vnd.google-apps.folder",
        },
        # Trashed child of folder_empty (should NOT count as active child)
        {
            "id": "item_trashed_child",
            "name": "Deleted Doc.pdf",
            "parents": ["folder_empty"],
            "trashed": True,
            "size": "5000",
            "mimeType": "application/pdf",
        },
    ]

  def test_audit_public_shares_classifies_all_tiers(self):
    results = audit_drive.audit_public_shares(self.sample_items)
    self.assertEqual(len(results["tier1a_pii_and_legal"]), 1)
    self.assertEqual(results["tier1a_pii_and_legal"][0]["id"], "item_1a")

    self.assertEqual(len(results["tier1b_world_writable"]), 1)
    self.assertEqual(results["tier1b_world_writable"][0]["id"], "item_1b")

    self.assertEqual(len(results["tier1c_private_records"]), 1)
    self.assertEqual(results["tier1c_private_records"][0]["id"], "item_1c")

    self.assertEqual(len(results["tier1d_past_events"]), 1)
    self.assertEqual(results["tier1d_past_events"][0]["id"], "item_1d")

    self.assertEqual(len(results["tier2_web_discoverable"]), 1)
    self.assertEqual(results["tier2_web_discoverable"][0]["id"], "item_t2")

    self.assertEqual(len(results["other_public"]), 1)
    self.assertEqual(results["other_public"][0]["id"], "item_other_pub")

  def test_audit_orphans_finds_unparented_items(self):
    results = audit_drive.audit_orphans(self.sample_items)
    self.assertEqual(results["orphan_count"], 1)
    self.assertEqual(results["items"][0]["id"], "item_orphan_1")

  def test_audit_duplicates_detects_md5_collisions_and_copy_patterns(self):
    results = audit_drive.audit_duplicates(self.sample_items)
    self.assertEqual(results["md5_duplicate_groups"], 1)
    self.assertEqual(results["wasted_bytes"], 1048576)
    self.assertIn("md5_title_1", results["duplicates"])
    self.assertEqual(len(results["duplicates"]["md5_title_1"]), 2)
    self.assertEqual(len(results["same_folder_copy_patterns"]), 1)
    self.assertEqual(
        results["same_folder_copy_patterns"][0]["id"], "item_dup_1a"
    )

  def test_audit_pointers_and_transfers_detects_loops_broken_and_pending(self):
    pointer_items = [
        {
            "id": "folder_wedding",
            "name": "Wedding",
            "parents": ["folder_root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "folder_varios",
            "name": "Varios",
            "parents": ["folder_wedding"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "shortcut_circular",
            "name": "Household Wedding Folder",
            "parents": ["folder_varios"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "folder_wedding"},
        },
        {
            "id": "shortcut_broken",
            "name": "Broken Link",
            "parents": ["folder_varios"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "item_trashed"},
        },
        {
            "id": "item_trashed",
            "name": "Trashed Target.pdf",
            "trashed": True,
            "parents": ["folder_root"],
            "mimeType": "application/pdf",
        },
        {
            "id": "video_pending_1",
            "name": "MVI_4566.MP4",
            "parents": ["folder_wedding"],
            "mimeType": "video/mp4",
            "permissions": [{"role": "writer", "pendingOwner": True}],
        },
    ]
    results = audit_drive.audit_pointers_and_transfers(pointer_items)
    self.assertEqual(results["circular_count"], 1)
    self.assertEqual(
        results["circular_shortcuts"][0]["id"], "shortcut_circular"
    )
    self.assertEqual(results["broken_count"], 1)
    self.assertEqual(results["broken_shortcuts"][0]["id"], "shortcut_broken")
    self.assertEqual(results["pending_transfer_count"], 1)
    self.assertEqual(results["pending_transfers"][0]["id"], "video_pending_1")

  def test_audit_cache_junk_detects_all_categories(self):
    results = audit_drive.audit_cache_junk(self.sample_items)
    self.assertEqual(results["total_count"], 4)
    self.assertEqual(results["thumbs_db"]["count"], 1)
    self.assertEqual(results["ds_store"]["count"], 1)
    self.assertEqual(results["desktop_ini"]["count"], 1)
    self.assertEqual(results["office_locks"]["count"], 1)
    expected_bytes = 65536 + 14336 + 282 + 162
    self.assertEqual(results["total_bytes"], expected_bytes)

  def test_audit_cache_junk_detects_shell_links_and_picasa_metadata(self):
    extra_junk = [
        {
            "id": "junk_lnk",
            "name": "Copy of Sample Pictures.lnk",
            "size": "600",
            "parents": ["folder_photos"],
        },
        {
            "id": "junk_clip",
            "name": "Viajes.textClipping",
            "size": "275",
            "parents": ["folder_photos"],
        },
        {
            "id": "junk_picasa",
            "name": ".picasa.ini",
            "size": "120",
            "parents": ["folder_photos"],
        },
    ]
    results = audit_drive.audit_cache_junk(extra_junk)
    self.assertEqual(results["total_count"], 3)
    self.assertEqual(results["shell_links_and_clippings"]["count"], 2)
    self.assertEqual(results["picasa_and_wmp_meta"]["count"], 1)

  def test_audit_empty_folders_ignores_trashed_children(self):
    results = audit_drive.audit_empty_folders(self.sample_items)
    empty_ids = [f["id"] for f in results["folders"]]
    self.assertIn("folder_empty", empty_ids)
    self.assertNotIn("folder_art", empty_ids)

  def test_audit_naming_hygiene_detects_whitespace_double_ext_and_untitled(
      self,
  ):
    hygiene_items = [
        {"id": "ws_1", "name": "23-MAR-2024 Empanadas "},
        {"id": "ws_2", "name": " Project"},
        {"id": "ext_1", "name": "Insurance FAQs_Jan2024.pdf.pdf"},
        {"id": "ext_2", "name": "TaxTable.xls.xls"},
        {"id": "unt_1", "name": "Untitled spreadsheet"},
        {"id": "unt_2", "name": "untitled folder"},
        {"id": "clean_1", "name": "2025_Transactions (2026-02-01 export).csv"},
    ]
    results = audit_drive.audit_naming_hygiene(hygiene_items)
    self.assertEqual(results["whitespace_count"], 2)
    self.assertEqual(results["double_extension_count"], 2)
    self.assertEqual(results["untitled_count"], 2)
    self.assertEqual(results["total_issues"], 6)

  def test_audit_lossless_compression_candidates(self):
    media_items = [
        {
            "id": "wav_1",
            "name": "Portrait Workshop talk at home.wav",
            "mimeType": "audio/x-wav",
            "size": "100000000",
        },
        {
            "id": "bmp_1",
            "name": "IMG.bmp",
            "mimeType": "image/bmp",
            "size": "40000000",
        },
        {
            "id": "tif_large",
            "name": "flamingox4_100ppp.tif",
            "mimeType": "image/tiff",
            "size": "700000000",
        },
        {
            "id": "tif_small",
            "name": "page06.tif",
            "mimeType": "image/tiff",
            "size": "500000",
        },
        {
            "id": "shortcut_wav",
            "name": "Portrait Workshop talk at home.wav",
            "mimeType": "application/vnd.google-apps.shortcut",
            "size": "0",
        },
    ]
    results = audit_drive.audit_lossless_compression_candidates(media_items)
    self.assertEqual(results["total_candidates"], 3)
    self.assertEqual(len(results["wav_audio"]), 1)
    self.assertEqual(len(results["bmp_images"]), 1)
    self.assertEqual(len(results["large_tiff_images"]), 1)
    self.assertEqual(results["large_tiff_images"][0]["id"], "tif_large")

  def test_audit_photos_overlap_classifies_all_four_tiers_and_exif_twins(self):
    photos_items = [
        # Tier 1: Dual-space bridge file (0 B quota)
        {
            "id": "bridge_1",
            "name": "IMG_20171001_120000.jpg",
            "mimeType": "image/jpeg",
            "spaces": ["drive", "photos"],
            "size": "3000000",
            "quotaBytesUsed": "0",
        },
        # Tier 2: Smartphone camera roll in ['drive']
        {
            "id": "phone_1",
            "name": "IMG_20180515_093000.jpg",
            "mimeType": "image/jpeg",
            "spaces": ["drive"],
            "size": "4000000",
            "quotaBytesUsed": "4000000",
            "imageMediaMetadata": {
                "cameraMake": "LGE",
                "cameraModel": "Nexus 5X",
                "time": "2018:05:15 09:30:00",
            },
        },
        # Tier 3: Dedicated camera photo + EXIF duplicate twin
        {
            "id": "cam_1",
            "name": "IMG_0150.JPG",
            "mimeType": "image/jpeg",
            "spaces": ["drive"],
            "size": "3500000",
            "quotaBytesUsed": "3500000",
            "imageMediaMetadata": {
                "cameraMake": "Canon",
                "cameraModel": "Canon PowerShot SX260 HS",
                "time": "2013:03:20 14:10:00",
            },
        },
        {
            "id": "cam_1_orig",
            "name": "IMG_0150.JPG",
            "mimeType": "image/jpeg",
            "spaces": ["drive"],
            "size": "3600000",
            "quotaBytesUsed": "3600000",
            "imageMediaMetadata": {
                "cameraMake": "Canon",
                "cameraModel": "Canon PowerShot SX260 HS",
                "time": "2013:03:20 14:10:00",
            },
        },
        # Tier 4: Working master (.psd)
        {
            "id": "psd_1",
            "name": "Untitled_Panorama1.psd",
            "mimeType": "image/vnd.adobe.photoshop",
            "spaces": ["drive"],
            "size": "406880000",
            "quotaBytesUsed": "406880000",
        },
        # Shortcut to a .tif file (must be ignored by photos media classifier)
        {
            "id": "shortcut_tif",
            "name": "Permit Scan.tif",
            "mimeType": "application/vnd.google-apps.shortcut",
            "spaces": ["drive"],
            "size": "0",
        },
    ]
    results = audit_drive.audit_photos_overlap(photos_items)
    self.assertEqual(results["tier1_bridge_count"], 1)
    self.assertEqual(results["tier1_bridge_quota_bytes"], 0)
    self.assertEqual(results["tier2_smartphone_count"], 1)
    self.assertEqual(results["tier3_dedicated_camera_count"], 2)
    self.assertEqual(results["tier4_working_masters_count"], 1)
    self.assertEqual(results["exif_duplicate_group_count"], 1)

  def test_null_and_missing_field_safety(self):
    bare_items = [
        {"id": "bare_1", "name": None, "permissions": None, "parents": None},
        {
            "id": "bare_2",
            "name": "bare.txt",
            "size": None,
            "permissions": [None, {"role": "reader", "type": "anyone"}],
        },
    ]
    pub = audit_drive.audit_public_shares(bare_items)
    self.assertEqual(pub["total_count"], 1)

    orph = audit_drive.audit_orphans(bare_items)
    self.assertEqual(orph["orphan_count"], 2)

    dup = audit_drive.audit_duplicates(bare_items)
    self.assertEqual(dup["md5_duplicate_groups"], 0)

    ptr = audit_drive.audit_pointers_and_transfers(bare_items)
    self.assertEqual(ptr["circular_count"], 0)

    junk = audit_drive.audit_cache_junk(bare_items)
    self.assertEqual(junk["total_count"], 0)

    st = audit_drive.audit_structure(bare_items)
    self.assertEqual(st["catch_all_folder_count"], 0)

    empty = audit_drive.audit_empty_folders(bare_items)
    self.assertEqual(empty["empty_folder_count"], 0)

    hyg = audit_drive.audit_naming_hygiene(bare_items)
    self.assertEqual(hyg["total_issues"], 0)

    med = audit_drive.audit_lossless_compression_candidates(bare_items)
    self.assertEqual(med["total_candidates"], 0)

    pho = audit_drive.audit_photos_overlap(bare_items)
    self.assertEqual(pho["tier1_bridge_count"], 0)

    fam = audit_drive.audit_document_families(bare_items)
    self.assertEqual(fam["total_families"], 0)

  def test_cli_execution_with_offline_json(self):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
      json.dump(self.sample_items, f)
      temp_path = f.name

    try:
      # Run with --json output
      cmd = [
          sys.executable,
          "-B",
          os.path.join(SCRIPT_DIR, "audit_drive.py"),
          "--mode",
          "all",
          "--input-json",
          temp_path,
          "--json",
      ]
      res = subprocess.run(
          cmd,
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
          check=True,
      )
      output = json.loads(res.stdout)
      self.assertIn("public_shares", output)
      self.assertIn("orphans", output)
      self.assertIn("duplicates", output)
      self.assertIn("pointers_and_transfers", output)
      self.assertIn("cache_junk", output)
      self.assertIn("structure", output)
      self.assertIn("empty_folders", output)
      self.assertIn("naming_hygiene", output)
      self.assertIn("lossless_compression", output)
      self.assertIn("photos_overlap", output)
      self.assertIn("document_families", output)
      self.assertEqual(output["orphans"]["orphan_count"], 1)

      # Run without --json (text report)
      cmd_text = [
          sys.executable,
          "-B",
          os.path.join(SCRIPT_DIR, "audit_drive.py"),
          "--mode",
          "full",
          "--input-json",
          temp_path,
      ]
      res_text = subprocess.run(
          cmd_text,
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
          check=True,
      )
      self.assertIn(
          "GOOGLE DRIVE HEALTH & HYGIENE AUDIT REPORT", res_text.stdout
      )
      self.assertIn("PILLAR 1: PUBLIC LINK SHARES", res_text.stdout)
      self.assertIn("PILLAR 2: HIDDEN ORPHANS", res_text.stdout)
      self.assertIn(
          "PILLAR 4: POINTERS, SHORTCUTS & PENDING TRANSFERS", res_text.stdout
      )
      self.assertIn(
          "PILLAR 6: STRUCTURAL HIERARCHY & CATCH-ALL FOLDERS", res_text.stdout
      )
      self.assertIn(
          "PILLAR 9: GOOGLE DRIVE <-> GOOGLE PHOTOS OVERLAP", res_text.stdout
      )
      self.assertIn(
          "PILLAR 10: EVOLUTIONARY DOCUMENT FAMILIES", res_text.stdout
      )
    finally:
      os.unlink(temp_path)

  def test_parse_query_to_flag_sets_handles_all_patterns(self):
    # Single condition
    flags_single = audit_drive._parse_query_to_flag_sets("name = 'Thumbs.db'")
    self.assertEqual(len(flags_single), 1)
    self.assertIn("--name-exact", flags_single[0])
    self.assertIn("Thumbs.db", flags_single[0])

    # Disjunction condition (or)
    flags_or = audit_drive._parse_query_to_flag_sets(
        "trashed = false and (name = 'Thumbs.db' or name = 'desktop.ini')"
    )
    self.assertEqual(len(flags_or), 2)
    self.assertIn("--name-exact", flags_or[0])
    self.assertIn("Thumbs.db", flags_or[0])
    self.assertIn("--name-exact", flags_or[1])
    self.assertIn("desktop.ini", flags_or[1])

    # Name contains
    flags_contains = audit_drive._parse_query_to_flag_sets(
        r"trashed = false and name contains '~\$'"
    )
    self.assertEqual(len(flags_contains), 1)
    self.assertIn("--name-contains", flags_contains[0])

    # Parent folder and type folder
    flags_folder = audit_drive._parse_query_to_flag_sets(
        "trashed = false and mimeType = 'application/vnd.google-apps.folder'"
        " and 'folder_123' in parents"
    )
    self.assertEqual(len(flags_folder), 1)
    self.assertIn("--type", flags_folder[0])
    self.assertIn("folder", flags_folder[0])
    self.assertIn("--parent-id", flags_folder[0])
    self.assertIn("folder_123", flags_folder[0])

    # Trashed included
    flags_trashed = audit_drive._parse_query_to_flag_sets("trashed = true")
    self.assertEqual(len(flags_trashed), 1)
    self.assertIn("--include-trashed", flags_trashed[0])

  def test_print_report_handles_empty_and_populated_results(self):
    empty_results = {}
    with mock.patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
      audit_drive.print_report(empty_results)
      output = mock_stdout.getvalue()
      self.assertIn("GOOGLE DRIVE HEALTH & HYGIENE AUDIT REPORT", output)

    populated_results = {
        "public_shares": {
            "total_count": 0,
            "tier1a_pii_and_legal": [],
            "tier1b_world_writable": [],
            "tier1c_private_records": [],
            "tier1d_past_events": [],
            "tier2_web_discoverable": [],
            "other_public": [],
        },
        "orphans": {"orphan_count": 0, "items": []},
        "duplicates": {
            "md5_duplicate_groups": 0,
            "wasted_mb": 0.0,
            "same_folder_copy_patterns": [],
        },
        "pointers_and_transfers": {
            "circular_count": 0,
            "broken_count": 0,
            "pending_transfer_count": 0,
        },
        "cache_junk": {
            "total_count": 0,
            "total_mb": 0.0,
            "thumbs_db": {"count": 0},
            "ds_store": {"count": 0},
        },
        "structure": {
            "catch_all_folder_count": 0,
            "nested_catch_all_count": 0,
            "homonym_mismatch_count": 0,
            "mixed_category_root_count": 0,
        },
        "empty_folders": {"empty_folder_count": 0, "folders": []},
        "naming_hygiene": {
            "total_issues": 0,
            "whitespace_count": 0,
            "double_extension_count": 0,
            "untitled_count": 0,
        },
        "lossless_compression": {
            "total_candidates": 0,
            "estimated_savings_mb": 0.0,
            "wav_audio": [],
            "bmp_images": [],
            "large_tiff_images": [],
        },
        "photos_overlap": {
            "tier1_bridge_count": 0,
            "tier2_smartphone_count": 0,
            "tier3_dedicated_camera_count": 0,
            "tier4_working_masters_count": 0,
            "exif_duplicate_group_count": 0,
        },
        "document_families": {
            "total_families": 1,
            "total_family_files": 2,
            "by_type_counts": {"iteration_burst": 1},
            "families": [],
        },
    }
    with mock.patch("sys.stdout", new_callable=io.StringIO) as mock_stdout:
      audit_drive.print_report(populated_results)
      output = mock_stdout.getvalue()
      for pillar in [
          "PILLAR 1: PUBLIC LINK SHARES",
          "PILLAR 2: HIDDEN ORPHANS",
          "PILLAR 3: BINARY DUPLICATES",
          "PILLAR 4: POINTERS, SHORTCUTS",
          "PILLAR 5: OS & CACHE JUNK",
          "PILLAR 6: STRUCTURAL HIERARCHY",
          "PILLAR 7A: EMPTY FOLDERS",
          "PILLAR 7B/7C: NAMING HYGIENE",
          "PILLAR 8: LOSSLESS COMPRESSION",
          "PILLAR 9: GOOGLE DRIVE <-> GOOGLE PHOTOS",
          "PILLAR 10: EVOLUTIONARY DOCUMENT FAMILIES",
      ]:
        self.assertIn(pillar, output)

  def test_audit_duplicates_detects_co_owner_and_near_duplicate_collisions(
      self,
  ):
    shared_items = [
        {
            "id": "contract_user",
            "name": "Partner, Alex (Contract).pdf",
            "parents": ["folder_wedding"],
            "size": "412000",
            "md5Checksum": "md5_contract_shared",
            "mimeType": "application/pdf",
            "owners": [{"me": True, "emailAddress": "user@gmail.com"}],
        },
        {
            "id": "contract_collab",
            "name": "Partner, Alex (Contract)_signed",
            "parents": ["folder_wedding"],
            "size": "412000",
            "md5Checksum": "md5_contract_shared",
            "mimeType": "application/pdf",
            "owners": [{"me": False, "emailAddress": "partner@gmail.com"}],
        },
        {
            "id": "inv_20741",
            "name": "20250829 Invoice#20741.pdf",
            "parents": ["folder_speech"],
            "size": "49526",
            "md5Checksum": "md5_inv_20741",
            "mimeType": "application/pdf",
        },
        {
            "id": "inv_20912_misnamed",
            "name": "20250829 Invoice #20741.pdf",
            "parents": ["folder_speech"],
            "size": "49526",
            "md5Checksum": "md5_inv_20912",
            "mimeType": "application/pdf",
        },
        {
            "id": "retire_roth",
            "name": "Retirement Statement.pdf",
            "parents": ["folder_retirement"],
            "size": "120000",
            "md5Checksum": "md5_roth_10000001",
            "mimeType": "application/pdf",
        },
        {
            "id": "retire_trad",
            "name": "Retirement Statement[1].pdf",
            "parents": ["folder_retirement"],
            "size": "122000",
            "md5Checksum": "md5_trad_10000002",
            "mimeType": "application/pdf",
        },
    ]
    results = audit_drive.audit_duplicates(shared_items)
    self.assertEqual(results["co_owner_protected_count"], 1)
    protected = results["co_owner_protected_duplicates"]["md5_contract_shared"]
    self.assertEqual(
        protected["collaborator_canonical"][0]["id"], "contract_collab"
    )
    self.assertEqual(protected["user_redundant"][0]["id"], "contract_user")

    self.assertEqual(results["near_duplicate_collision_count"], 2)
    self.assertEqual(len(results["same_folder_copy_patterns"]), 1)
    self.assertEqual(
        results["same_folder_copy_patterns"][0]["id"], "retire_trad"
    )

  def test_audit_pointers_detects_empty_folder_shortcuts(self):
    items = [
        {
            "id": "folder_external_empty",
            "name": "FOR_PARTNER",
            "parents": ["ext_root"],
            "mimeType": "application/vnd.google-apps.folder",
            "trashed": False,
        },
        {
            "id": "trashed_video_in_external",
            "name": "MVI_0001.MP4",
            "parents": ["folder_external_empty"],
            "mimeType": "video/mp4",
            "trashed": True,
        },
        {
            "id": "shortcut_dead_folder",
            "name": "FOR_PARTNER",
            "parents": ["folder_wedding"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "folder_external_empty"},
        },
        {
            "id": "folder_non_empty",
            "name": "DeluxePaint",
            "parents": ["folder_art"],
            "mimeType": "application/vnd.google-apps.folder",
            "trashed": False,
        },
        {
            "id": "active_child",
            "name": "dpaint.iff",
            "parents": ["folder_non_empty"],
            "mimeType": "application/octet-stream",
            "trashed": False,
        },
        {
            "id": "shortcut_live_folder",
            "name": "DeluxePaint",
            "parents": ["folder_programacion"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "folder_non_empty"},
        },
    ]
    results = audit_drive.audit_pointers_and_transfers(items)
    self.assertEqual(results["empty_folder_shortcut_count"], 1)
    self.assertEqual(
        results["empty_folder_shortcuts"][0]["id"], "shortcut_dead_folder"
    )

  def test_audit_cache_junk_detects_camera_stubs_and_installers_preserving_gps(
      self,
  ):
    items = [
        {
            "id": "canon_ctg_1",
            "name": "M0100.CTG",
            "size": "2048",
            "parents": ["folder_canonmsc"],
        },
        {
            "id": "picasa_cxf_1",
            "name": "My Pictures.cxf",
            "size": "1020",
            "parents": ["folder_photos"],
        },
        {
            "id": "zoom_pkg",
            "name": "Zoom.pkg",
            "size": "41198000",
            "parents": ["folder_learn"],
        },
        {
            "id": "canon_gps_log",
            "name": "20130315.LOG",
            "size": "16384",
            "parents": ["folder_canonmsc_gps"],
        },
        {
            "id": "gps_gpx",
            "name": "mountain_track.gpx",
            "size": "32768",
            "parents": ["folder_viajes"],
        },
    ]
    results = audit_drive.audit_cache_junk(items)
    self.assertEqual(results["camera_and_album_stubs"]["count"], 2)
    self.assertEqual(results["stale_installers"]["count"], 1)
    self.assertEqual(results["total_count"], 3)

  def test_audit_naming_hygiene_detects_waves_1_to_4_and_shared_defects(self):
    items = [
        {
            "id": "missing_ext_pdf",
            "name": "2026-01 Online Bank Statement",
            "mimeType": "application/pdf",
        },
        {
            "id": "missing_ext_jpg",
            "name": "photo2018129999581863",
            "mimeType": "image/jpeg",
        },
        {
            "id": "missing_ext_version_suffix",
            "name": "General Contractor Contract v1.10",
            "mimeType": "application/pdf",
        },
        {
            "id": "cross_double_1",
            "name": "Resume.docx.pdf",
            "mimeType": "application/pdf",
        },
        {
            "id": "cross_double_2",
            "name": "Avatar.jpg.webp",
            "mimeType": "image/webp",
        },
        {
            "id": "double_dot_pdf",
            "name": "Closing Disclosure..pdf",
            "mimeType": "application/pdf",
        },
        {
            "id": "ws_before_ext",
            "name": "Samsung fridge label .jpg",
            "mimeType": "image/jpeg",
        },
        {
            "id": "double_pasted",
            "name": (
                "2026-06-01 - Meeting Details.pdf2026-06-01 - Meeting Notes.pdf"
            ),
            "mimeType": "application/pdf",
        },
        {
            "id": "opaque_1",
            "name": "Book1.xlsx",
            "mimeType": (
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            ),
        },
        {
            "id": "opaque_2",
            "name": "Documents & Statements.pdf",
            "mimeType": "application/pdf",
        },
        {
            "id": "invalid_month_folder",
            "name": "2023-13 Universal Studios Florida",
            "mimeType": "application/vnd.google-apps.folder",
        },
    ]
    results = audit_drive.audit_naming_hygiene(items)
    self.assertEqual(results["missing_extension_count"], 3)
    self.assertEqual(results["double_extension_count"], 3)
    self.assertEqual(results["whitespace_before_ext_count"], 1)
    self.assertEqual(results["whitespace_count"], 1)
    self.assertEqual(results["double_pasted_count"], 1)
    self.assertEqual(results["opaque_count"], 2)
    self.assertEqual(results["invalid_date_prefix_count"], 1)
    self.assertEqual(results["total_issues"], 11)

  def test_audit_psd_sibling_export_twins_and_layered_tiff_candidates(self):
    items = [
        {
            "id": "psd_back1",
            "name": "1 back.psd",
            "parents": ["folder_scavenger"],
            "size": "12390772",
            "md5Checksum": "md5_psd_1",
            "mimeType": "image/x-photoshop",
        },
        {
            "id": "png_back1",
            "name": "1 back.png",
            "parents": ["folder_scavenger"],
            "size": "2930000",
            "md5Checksum": "md5_png_1",
            "mimeType": "image/png",
        },
        {
            "id": "psd_empty_stub",
            "name": "New Adobe Photoshop Image.psd",
            "parents": ["folder_deadpool"],
            "size": "0",
            "mimeType": "image/vnd.adobe.photoshop",
        },
        {
            "id": "png_deadpool_sibling",
            "name": "New Adobe Photoshop Image.png",
            "parents": ["folder_deadpool"],
            "size": "120000",
            "md5Checksum": "md5_deadpool_png",
            "mimeType": "image/png",
        },
        {
            "id": "shortcut_psd",
            "name": "time portrait.psd",
            "parents": ["folder_scavenger"],
            "size": "0",
            "mimeType": "application/vnd.google-apps.shortcut",
        },
        {
            "id": "jpg_time_portrait",
            "name": "time portrait.jpg",
            "parents": ["folder_scavenger"],
            "size": "450000",
            "md5Checksum": "md5_tg_jpg",
            "mimeType": "image/jpeg",
        },
    ]
    dup_res = audit_drive.audit_duplicates(items)
    self.assertEqual(dup_res["psd_sibling_export_twin_count"], 1)
    twin_group = dup_res["psd_sibling_export_twins"]["folder_scavenger|1back"]
    self.assertEqual(twin_group["psd_masters"][0]["id"], "psd_back1")
    self.assertEqual(twin_group["sibling_exports"][0]["id"], "png_back1")

    med_res = audit_drive.audit_lossless_compression_candidates(items)
    self.assertEqual(len(med_res["psd_layered_candidates"]), 1)
    self.assertEqual(med_res["psd_layered_candidates"][0]["id"], "psd_back1")
    self.assertEqual(med_res["total_candidates"], 1)

  def test_audit_duplicates_detects_unpacked_archive_candidates(self):
    items = [
        {
            "id": "zip_model_kit",
            "name": "Articulated Model Kit 5-20-24.zip",
            "parents": ["folder_models"],
            "size": "158234282",
            "md5Checksum": "md5_zip_model_kit",
            "mimeType": "application/zip",
        },
        {
            "id": "folder_model_kit_unpacked",
            "name": "Articulated Model Kit 5-20-24",
            "parents": ["folder_models"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "zip_docusign",
            "name": "Complete_with_DocuSign_Candidate_Offer_L.zip",
            "parents": ["folder_employer"],
            "size": "1176193",
            "md5Checksum": "md5_zip_offer",
            "mimeType": "application/zip",
        },
        {
            "id": "folder_docusign_unzipped",
            "name": (
                "Complete_with_DocuSign_Candidate_Offer_L.zip (Unzipped Files)"
            ),
            "parents": ["folder_employer"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "zip_standalone",
            "name": "ChatTranscripts.zip",
            "parents": ["folder_employer"],
            "size": "5000000",
            "md5Checksum": "md5_sametime",
            "mimeType": "application/zip",
        },
        {
            "id": "folder_named_zip",
            "name": "LegacyArchive.zip",
            "parents": ["folder_employer"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "shortcut_to_zip",
            "name": "Articulated Model Kit 5-20-24.zip",
            "parents": ["folder_models"],
            "size": "0",
            "mimeType": "application/vnd.google-apps.shortcut",
        },
    ]
    res = audit_drive.audit_duplicates(items)
    self.assertEqual(res["unpacked_archive_candidate_count"], 2)
    cand_ids = [c["id"] for c in res["unpacked_archive_candidates"]]
    self.assertIn("zip_model_kit", cand_ids)
    self.assertIn("zip_docusign", cand_ids)
    self.assertNotIn("zip_standalone", cand_ids)
    self.assertNotIn("folder_named_zip", cand_ids)
    self.assertNotIn("shortcut_to_zip", cand_ids)

  def test_audit_pointers_detects_drifted_names_and_inaccessible_shared_targets(
      self,
  ):
    items = [
        {
            "id": "folder_retirement_shared",
            "name": "Retirement",
            "parents": ["folder_shared_household"],
            "mimeType": "application/vnd.google-apps.folder",
            "permissions": [
                {
                    "type": "user",
                    "role": "owner",
                    "emailAddress": "user@gmail.com",
                    "me": True,
                },
                {
                    "type": "user",
                    "role": "writer",
                    "emailAddress": "partner@gmail.com",
                    "me": False,
                },
            ],
        },
        {
            "id": "target_brokerage_private",
            "name": (
                "2024-04-26 Brokerage Transfer of Assets"
                " (ACC000001).pdf"
            ),
            "parents": ["folder_brokerage_private"],
            "mimeType": "application/pdf",
            "permissions": [
                {
                    "type": "user",
                    "role": "owner",
                    "emailAddress": "user@gmail.com",
                    "me": True,
                },
            ],
        },
        {
            "id": "shortcut_retirement_inaccessible_and_drifted",
            "name": "Request_to_Fund_from_Brokerage_Account_for.pdf",
            "parents": ["folder_retirement_shared"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "target_brokerage_private"},
        },
    ]
    res = audit_drive.audit_pointers_and_transfers(items)
    self.assertEqual(res["drifted_shortcut_count"], 1)
    self.assertEqual(
        res["drifted_shortcut_names"][0]["id"],
        "shortcut_retirement_inaccessible_and_drifted",
    )
    self.assertEqual(res["inaccessible_shared_shortcut_count"], 1)
    self.assertEqual(
        res["inaccessible_shared_shortcut_targets"][0]["id"],
        "shortcut_retirement_inaccessible_and_drifted",
    )

  def test_audit_naming_hygiene_detects_docusign_truncated_and_corrupted_archive_ext(
      self,
  ):
    items = [
        {
            "id": "zip_origi",
            "name": "car_sale_archive.zip origi",
            "mimeType": "application/octet-stream",
        },
        {
            "id": "docusign_pdf_1",
            "name": "Request_to_Fund_from_Brokerage_Account_for.pdf",
            "mimeType": "application/pdf",
        },
        {
            "id": "docusign_pdf_2",
            "name": "Wealth_Portal_-_Address_Change_Request_-_S.pdf",
            "mimeType": "application/pdf",
        },
        {
            "id": "docusign_folder",
            "name": "Complete_with_DocuSign_Candidate_Offer_L",
            "mimeType": "application/vnd.google-apps.folder",
        },
    ]
    res = audit_drive.audit_naming_hygiene(items)
    self.assertEqual(res["corrupted_archive_ext_count"], 1)
    self.assertEqual(res["docusign_truncated_count"], 3)
    self.assertEqual(res["total_issues"], 4)

  def test_audit_lossless_compression_detects_pinned_revision_bloat(self):
    items = [
        {
            "id": "tif_cable",
            "name": "Cable en escala.tif",
            "mimeType": "image/tiff",
            "size": "52310000",
            "quotaBytesUsed": "161011341",
        },
        {
            "id": "pdf_permit_notice",
            "name": "2014 Work Permit Notice.pdf",
            "mimeType": "application/pdf",
            "size": "141238",
            "quotaBytesUsed": "4643040",
            "owners": [{"me": True, "emailAddress": "user@gmail.com"}],
        },
        {
            "id": "pdf_collab_closing",
            "name": "Buyer information Packet - Signed by A+B.pdf",
            "mimeType": "application/pdf",
            "size": "1029474",
            "quotaBytesUsed": "2031848",
            "owners": [{"me": False, "emailAddress": "partner@gmail.com"}],
        },
    ]
    res = audit_drive.audit_lossless_compression_candidates(items)
    self.assertEqual(res["revision_bloat_count"], 2)
    self.assertEqual(res["revision_bloat_bytes"], 108701341 + 4501802)

  def test_audit_structure_detects_catch_all_nested_homonym_and_mixed_roots(
      self,
  ):
    items = [
        # Catch-all parent & nested catch-all child (Photos/Varios/Misc)
        {
            "id": "folder_photos_varios",
            "name": "Varios",
            "parents": ["folder_photos"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "folder_photos_varios_misc",
            "name": "Misc",
            "parents": ["folder_photos_varios"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        # Homonym trap: Autos/Patentes containing IP patent application
        {
            "id": "folder_autos",
            "name": "Autos",
            "parents": ["folder_archive"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "folder_patentes_ip",
            "name": "Patentes",
            "parents": ["folder_autos"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "doc_ip_patent",
            "name": "US0001_FirstDraftApplication.docx",
            "parents": ["folder_patentes_ip"],
            "mimeType": (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            ),
        },
        # Legitimate car tax folder under Autos (not an IP homonym)
        {
            "id": "folder_patentes_car",
            "name": "Patentes",
            "parents": ["folder_autos"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "doc_car_tax",
            "name": "Recibo Impuesto Automotor 2012.pdf",
            "parents": ["folder_patentes_car"],
            "mimeType": "application/pdf",
        },
        # Mixed root: 1 subfolder, 1 pinned tracker, 4 unpinned loose files
        {
            "id": "folder_recibos",
            "name": "Recibos",
            "parents": ["folder_docs"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "folder_recibos_visa",
            "name": "VISA",
            "parents": ["folder_recibos"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "sheet_pagos_mensuales",
            "name": "Pagos mensuales",
            "parents": ["folder_recibos"],
            "mimeType": "application/vnd.google-apps.spreadsheet",
        },
        {
            "id": "loose_rec_1",
            "name": "2026-09-07-parking-receipt.pdf",
            "parents": ["folder_recibos"],
            "mimeType": "application/pdf",
        },
        {
            "id": "loose_rec_2",
            "name": "2024-03-22 Hardware Store Return Process.pdf",
            "parents": ["folder_recibos"],
            "mimeType": "application/pdf",
        },
        {
            "id": "loose_rec_3",
            "name": "OnlineStore - Order Kitchen Mixer.pdf",
            "parents": ["folder_recibos"],
            "mimeType": "application/pdf",
        },
        {
            "id": "loose_rec_4",
            "name": "CreditBureau Claim Form.pdf",
            "parents": ["folder_recibos"],
            "mimeType": "application/pdf",
        },
        # Healthy hub root: 1 subfolder, 2 pinned trackers, 2 unpinned files
        {
            "id": "folder_wedding",
            "name": "Wedding",
            "parents": ["folder_shared_household"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "folder_wedding_video",
            "name": "Video",
            "parents": ["folder_wedding"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "doc_wedding_planning",
            "name": "Wedding Planning",
            "parents": ["folder_wedding"],
            "mimeType": "application/vnd.google-apps.spreadsheet",
        },
        {
            "id": "doc_wedding_todo",
            "name": "Various TO-DOs April 2022",
            "parents": ["folder_wedding"],
            "mimeType": "application/vnd.google-apps.shortcut",
        },
        {
            "id": "doc_wedding_1",
            "name": "Ceremony notes",
            "parents": ["folder_wedding"],
            "mimeType": "application/vnd.google-apps.document",
        },
        {
            "id": "doc_wedding_2",
            "name": "HouseholdSaveTheDate.jpg",
            "parents": ["folder_wedding"],
            "mimeType": "image/jpeg",
        },
        {
            "id": "doc_wedding_trashed_1",
            "name": "OldDraft1.pdf",
            "parents": ["folder_wedding"],
            "mimeType": "application/pdf",
            "trashed": True,
        },
        {
            "id": "doc_wedding_trashed_2",
            "name": "OldDraft2.pdf",
            "parents": ["folder_wedding"],
            "mimeType": "application/pdf",
            "trashed": True,
        },
        # Circular parent cycle on a catch-all folder (must not self-nest)
        {
            "id": "folder_cycle_parent",
            "name": "NormalHub",
            "parents": ["folder_cycle_varios"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "folder_cycle_varios",
            "name": "Varios",
            "parents": ["folder_cycle_parent"],
            "mimeType": "application/vnd.google-apps.folder",
        },
    ]
    res = audit_drive.audit_structure(items)
    self.assertEqual(res["catch_all_folder_count"], 3)
    self.assertEqual(res["nested_catch_all_count"], 1)
    self.assertEqual(
        res["nested_catch_all_folders"][0]["id"], "folder_photos_varios_misc"
    )
    self.assertEqual(res["homonym_mismatch_count"], 1)
    self.assertEqual(
        res["homonym_folder_mismatches"][0]["id"], "folder_patentes_ip"
    )
    self.assertEqual(res["mixed_category_root_count"], 1)
    mixed = res["mixed_category_roots"][0]
    self.assertEqual(mixed["folder"]["id"], "folder_recibos")
    self.assertEqual(mixed["subfolder_count"], 1)
    self.assertEqual(mixed["loose_file_count"], 5)
    self.assertEqual(mixed["unpinned_loose_file_count"], 4)

  def test_collaborator_populated_folders_not_flagged_empty_and_owner_filtering(
      self,
  ):
    items = [
        # User-owned folder holding only a collaborator child (not empty)
        {
            "id": "folder_user_with_collab_child",
            "name": "Maintenance Guides & Proposals",
            "parents": ["folder_house_records"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "user@gmail.com"}],
        },
        {
            "id": "file_collab_child",
            "name": "HVAC Proposal.pdf",
            "parents": ["folder_user_with_collab_child"],
            "mimeType": "application/pdf",
            "owners": [{"me": False, "emailAddress": "partner@gmail.com"}],
        },
        # Truly empty user-owned folder (SHOULD be flagged)
        {
            "id": "folder_user_truly_empty",
            "name": "Empty Subfolder",
            "parents": ["folder_house_records"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "user@gmail.com"}],
        },
        # Empty collaborator-owned folder (not flagged as user's empty folder)
        {
            "id": "folder_collab_empty",
            "name": "Partner Empty Folder",
            "parents": ["folder_shared_household"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": False, "emailAddress": "partner@gmail.com"}],
        },
        # Collaborator-owned orphan & public file (not flagged as user's)
        {
            "id": "file_collab_public_orphan",
            "name": "Partner med tracking",
            "parents": [],
            "mimeType": "application/vnd.google-apps.spreadsheet",
            "owners": [{"me": False, "emailAddress": "partner@gmail.com"}],
            "permissions": [{"type": "anyone", "role": "reader"}],
        },
    ]
    empty_res = audit_drive.audit_empty_folders(
        items, owner_email="user@gmail.com"
    )
    self.assertEqual(empty_res["empty_folder_count"], 1)
    self.assertEqual(empty_res["folders"][0]["id"], "folder_user_truly_empty")

    orphan_res = audit_drive.audit_orphans(items, owner_email="user@gmail.com")
    self.assertEqual(orphan_res["orphan_count"], 0)

    pub_res = audit_drive.audit_public_shares(
        items, owner_email="user@gmail.com"
    )
    self.assertEqual(pub_res["total_count"], 0)

  def test_cross_domain_owned_items_named_collabs_and_allow_file_discovery(
      self,
  ):
    items = [
        {
            "id": "folder_media_recuerdos",
            "name": "Media & Recuerdos",
            "parents": ["folder_main_drive"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "user@gmail.com"}],
            "permissions": [
                {
                    "type": "user",
                    "role": "owner",
                    "emailAddress": "user@gmail.com",
                    "me": True,
                },
                {
                    "type": "user",
                    "role": "writer",
                    "emailAddress": "user@corp.example.com",
                    "me": False,
                },
                {
                    "type": "user",
                    "role": "reader",
                    "emailAddress": "friend@gmail.com",
                    "me": False,
                },
            ],
        },
        {
            "id": "doc_vtf_readme_corp",
            "name": "VTF.doc — README & Retrospective Specification (2007)",
            "parents": ["folder_media_recuerdos"],
            "mimeType": "application/vnd.google-apps.document",
            "owners": [{"me": False, "emailAddress": "user@corp.example.com"}],
        },
        {
            "id": "file_discoverable_via_perm",
            "name": "Public Discoverable Map.kml",
            "parents": ["folder_media_recuerdos"],
            "mimeType": "application/vnd.google-earth.kml+xml",
            "owners": [{"me": True, "emailAddress": "user@gmail.com"}],
            "permissions": [{
                "type": "anyone",
                "role": "reader",
                "allowFileDiscovery": True,
            }],
        },
    ]
    res = audit_drive.audit_public_shares(
        items,
        owner_email="user@gmail.com",
        self_aliases=["user@corp.example.com"],
    )
    self.assertEqual(res["cross_domain_owned_count"], 1)
    self.assertEqual(
        res["cross_domain_owned_items"][0]["id"], "doc_vtf_readme_corp"
    )
    self.assertEqual(res["named_collaborator_share_count"], 1)
    self.assertEqual(
        res["named_collaborator_shares"][0]["id"], "folder_media_recuerdos"
    )
    self.assertEqual(len(res["tier2_web_discoverable"]), 1)
    self.assertEqual(
        res["tier2_web_discoverable"][0]["id"], "file_discoverable_via_perm"
    )

  def test_incoming_vs_outgoing_pending_transfers_and_self_alias_shortcuts(
      self,
  ):
    items = [
        {
            "id": "folder_3d_printing",
            "name": "3D Printing",
            "parents": ["folder_art"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "user@gmail.com"}],
            "permissions": [
                {
                    "type": "user",
                    "role": "writer",
                    "emailAddress": "user.travel@gmail.com",
                    "pendingOwner": True,
                    "me": False,
                },
                {
                    "type": "user",
                    "role": "writer",
                    "emailAddress": "user@corp.example.com",
                    "me": False,
                },
            ],
        },
        {
            "id": "video_incoming_transfer",
            "name": "MVI_4566.MP4",
            "parents": ["folder_wedding"],
            "mimeType": "video/mp4",
            "owners": [{"me": False, "emailAddress": "partner@gmail.com"}],
            "permissions": [{
                "type": "user",
                "role": "writer",
                "emailAddress": "user@gmail.com",
                "pendingOwner": True,
                "me": True,
            }],
        },
        {
            "id": "target_personal_only",
            "name": "Private Target.pdf",
            "parents": ["folder_private"],
            "mimeType": "application/pdf",
            "permissions": [{
                "type": "user",
                "role": "owner",
                "emailAddress": "user@gmail.com",
                "me": True,
            }],
        },
        {
            "id": "shortcut_with_only_self_alias_on_parent",
            "name": "Private Target.pdf",
            "parents": ["folder_3d_printing"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "target_personal_only"},
        },
    ]
    res = audit_drive.audit_pointers_and_transfers(
        items,
        owner_email="user@gmail.com",
        self_aliases=["user@corp.example.com", "user.travel@gmail.com"],
    )
    self.assertEqual(res["pending_transfer_count"], 2)
    # When user.travel@gmail.com is NOT in self_aliases, it's outgoing:
    res_no_alias = audit_drive.audit_pointers_and_transfers(
        items,
        owner_email="user@gmail.com",
        self_aliases=["user@corp.example.com"],
    )
    self.assertEqual(res_no_alias["outgoing_pending_transfer_count"], 1)
    self.assertEqual(
        res_no_alias["outgoing_pending_transfers"][0]["id"],
        "folder_3d_printing",
    )
    self.assertEqual(res_no_alias["incoming_pending_transfer_count"], 1)
    self.assertEqual(
        res_no_alias["incoming_pending_transfers"][0]["id"],
        "video_incoming_transfer",
    )
    # With self aliases excluded, shortcut target is not flagged inaccessible
    self.assertEqual(res["inaccessible_shared_shortcut_count"], 0)

  def test_sketchup_backups_cxf_collage_exemption_and_docusign_signed_exemption(
      self,
  ):
    items = [
        {
            "id": "folder_collages",
            "name": "Collages",
            "parents": ["folder_digital"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "cxf_in_collages",
            "name": "Album1.cxf",
            "parents": ["folder_collages"],
            "size": "1989",
            "mimeType": "application/octet-stream",
        },
        {
            "id": "cxf_xml_in_oleo",
            "name": "Pintura.cxf",
            "parents": ["folder_oleo"],
            "size": "916",
            "mimeType": "text/xml",
        },
        {
            "id": "cxf_camera_stub",
            "name": "AlbumStub.cxf",
            "parents": ["folder_other"],
            "size": "512",
            "mimeType": "application/octet-stream",
        },
        {
            "id": "sketchup_skb",
            "name": "model_03.skb",
            "parents": ["folder_reforma"],
            "size": "23397377",
            "mimeType": "application/octet-stream",
        },
        {
            "id": "docusign_complete_signed",
            "name": "Complete_with_Docusign_Pre-Listing_Paperwork_SignedA.pdf",
            "parents": ["folder_house"],
            "mimeType": "application/pdf",
        },
        {
            "id": "picasa_original_backup",
            "name": "artwork_ruins_scene.jpg_original.jpg",
            "parents": ["folder_oleo"],
            "mimeType": "image/jpeg",
        },
        {
            "id": "numbered_paystub_pdf",
            "name": "2015-13.pdf",
            "parents": ["folder_paystubs"],
            "mimeType": "application/pdf",
        },
        {
            "id": "collab_whitespace_file",
            "name": "Lesson1 ",
            "parents": ["folder_shared_with_me"],
            "mimeType": "application/vnd.google-apps.document",
            "ownedByMe": False,
        },
    ]
    junk_res = audit_drive.audit_cache_junk(items)
    self.assertEqual(junk_res["camera_and_album_stubs"]["count"], 1)
    self.assertEqual(
        junk_res["camera_and_album_stubs"]["items"][0]["id"], "cxf_camera_stub"
    )
    self.assertEqual(junk_res["sketchup_backups"]["count"], 1)
    self.assertEqual(
        junk_res["sketchup_backups"]["items"][0]["id"], "sketchup_skb"
    )

    hyg_res = audit_drive.audit_naming_hygiene(items)
    self.assertEqual(hyg_res["docusign_truncated_count"], 0)
    self.assertEqual(hyg_res["double_pasted_count"], 0)
    self.assertEqual(hyg_res["invalid_date_prefix_count"], 0)
    self.assertEqual(hyg_res["whitespace_count"], 0)

  def test_orphaned_web_and_app_caches_detection(self):
    items = [
        {
            "id": "folder_cap_files_orphaned",
            "name": "captainamerica_files",
            "parents": ["folder_cap_ref"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "folder_valid_page_files",
            "name": "savedpage_files",
            "parents": ["folder_cap_ref"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "file_valid_page_html",
            "name": "savedpage.html",
            "parents": ["folder_cap_ref"],
            "mimeType": "text/html",
        },
        {
            "id": "folder_dreamweaver_notes",
            "name": "_notes",
            "parents": ["folder_poses"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "file_dreamweaver_dfv",
            "name": "images.dfv",
            "parents": ["folder_dreamweaver_notes"],
            "size": "4096",
            "mimeType": "application/octet-stream",
        },
        {
            "id": "folder_lrdata",
            "name": "Lightroom Catalog Previews.lrdata",
            "parents": ["folder_lightroom"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "file_previews_db",
            "name": "previews.db",
            "parents": ["folder_lrdata"],
            "size": "150000",
            "mimeType": "application/octet-stream",
        },
        {
            "id": "folder_3d_model_files",
            "name": "dummy-13-printable-jointed-figure-beta-files-model_files",
            "parents": ["folder_3d_printing"],
            "mimeType": "application/vnd.google-apps.folder",
        },
    ]
    res = audit_drive.audit_cache_junk(items)
    self.assertEqual(res["orphaned_web_and_app_caches"]["count"], 5)
    found_ids = [it["id"] for it in res["orphaned_web_and_app_caches"]["items"]]
    self.assertIn("folder_cap_files_orphaned", found_ids)
    self.assertIn("folder_dreamweaver_notes", found_ids)
    self.assertIn("file_dreamweaver_dfv", found_ids)
    self.assertIn("folder_lrdata", found_ids)
    self.assertIn("file_previews_db", found_ids)
    self.assertNotIn("folder_valid_page_files", found_ids)
    self.assertNotIn("folder_3d_model_files", found_ids)

  def test_active_wallet_export_traps_and_secret_sprawl_detection(self):
    items = [
        {
            "id": "folder_docs",
            "name": "Documents",
            "parents": ["folder_main_drive"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "folder_ids",
            "name": "IDs",
            "parents": ["folder_docs"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "folder_photos_export_trap",
            "name": "Photos-3-001",
            "parents": ["folder_ids"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "file_raw_pxl_in_trap",
            "name": "PXL_20260226_161048969.jpg",
            "parents": ["folder_photos_export_trap"],
            "mimeType": "image/jpeg",
        },
        {
            "id": "file_clean_id_card",
            "name": (
                "2025-10-09 State Driver License 000012345678 Holder"
                " (Front).jpg"
            ),
            "parents": ["folder_ids"],
            "mimeType": "image/jpeg",
        },
        {
            "id": "file_recovery_in_ids_safe",
            "name": "MEGA-RECOVERYKEY.txt",
            "parents": ["folder_ids"],
            "mimeType": "text/plain",
        },
        {
            "id": "folder_varios",
            "name": "Varios",
            "parents": ["folder_main_drive"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "folder_pgp_sprawl",
            "name": "PGP 2016",
            "parents": ["folder_varios"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "file_secring_sprawl",
            "name": "secring.skr",
            "parents": ["folder_pgp_sprawl"],
            "mimeType": "application/octet-stream",
        },
    ]
    res = audit_drive.audit_structure(items)
    self.assertEqual(res["active_wallet_export_trap_count"], 2)
    trap_ids = [it["id"] for it in res["active_wallet_export_traps"]]
    self.assertIn("folder_photos_export_trap", trap_ids)
    self.assertIn("file_raw_pxl_in_trap", trap_ids)
    self.assertNotIn("file_clean_id_card", trap_ids)

    self.assertEqual(res["secret_sprawl_count"], 2)
    sprawl_ids = [it["id"] for it in res["secret_sprawl_candidates"]]
    self.assertIn("folder_pgp_sprawl", sprawl_ids)
    self.assertIn("file_secring_sprawl", sprawl_ids)
    self.assertNotIn("file_recovery_in_ids_safe", sprawl_ids)

  def test_url_plus_encoded_names_and_lang_double_extensions(self):
    items = [
        {
            "id": "pdf_lang_suffix",
            "name": "Course-Module1-Lesson6-en.pdf.en",
            "mimeType": "application/pdf",
        },
        {
            "id": "url_plus_1",
            "name": "Como+crear+tu+portafolio+personal+-+Guia.ppt",
            "mimeType": "application/vnd.ms-powerpoint",
        },
        {
            "id": "url_plus_2",
            "name": "STEP+1.+Week2Page1SkullLessen.JPG",
            "mimeType": "image/jpeg",
        },
        {
            "id": "url_plus_3",
            "name": "west+coast+avengers+45.jpg",
            "mimeType": "image/jpeg",
        },
        {
            "id": "normal_single_plus",
            "name": "Buyer information Packet - Signed by A+B.pdf",
            "mimeType": "application/pdf",
        },
        {
            "id": "normal_cpp",
            "name": "C++ Programming Notes.pdf",
            "mimeType": "application/pdf",
        },
    ]
    res = audit_drive.audit_naming_hygiene(items)
    self.assertEqual(res["double_extension_count"], 1)
    self.assertEqual(res["double_extensions"][0]["id"], "pdf_lang_suffix")
    self.assertEqual(res["url_plus_encoded_count"], 3)
    plus_ids = [it["id"] for it in res["url_plus_encoded_names"]]
    self.assertIn("url_plus_1", plus_ids)
    self.assertIn("url_plus_2", plus_ids)
    self.assertIn("url_plus_3", plus_ids)
    self.assertNotIn("normal_single_plus", plus_ids)
    self.assertNotIn("normal_cpp", plus_ids)
    self.assertEqual(res["total_issues"], 4)

  def test_loc_legacy_format_candidates_with_companion_exemption(self):
    items = [
        {
            "id": "mht_unpaired",
            "name": "2011-05 Monthly Card Statement.mht",
            "parents": ["folder_card"],
            "size": "85000",
            "mimeType": "message/rfc822",
        },
        {
            "id": "pages_unpaired",
            "name": "Power_of_Attorney_Draft.pages",
            "parents": ["folder_legal"],
            "size": "240000",
            "mimeType": "application/vnd.apple.pages",
        },
        {
            "id": "mts_unpaired",
            "name": "00022.MTS",
            "parents": ["folder_video"],
            "size": "45000000",
            "mimeType": "video/mp2t",
        },
        {
            "id": "lwp_paired",
            "name": "Fomulario de Inscripcion PP.lwp",
            "parents": ["folder_pension"],
            "size": "102400",
            "mimeType": "application/vnd.lotus-wordpro",
        },
        {
            "id": "odt_companion",
            "name": "Fomulario de Inscripcion PP.odt",
            "parents": ["folder_pension"],
            "size": "42000",
            "mimeType": "application/vnd.oasis.opendocument.text",
        },
    ]
    res = audit_drive.audit_lossless_compression_candidates(items)
    self.assertEqual(res["legacy_format_count"], 3)
    legacy_ids = [it["id"] for it in res["legacy_format_candidates"]]
    self.assertIn("mht_unpaired", legacy_ids)
    self.assertIn("pages_unpaired", legacy_ids)
    self.assertIn("mts_unpaired", legacy_ids)
    self.assertNotIn("lwp_paired", legacy_ids)

  def test_corrupted_exif_and_dateless_photos_detection(self):
    items = [
        {
            "id": "folder_photos_root",
            "name": "Photos",
            "parents": ["folder_main_drive"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "folder_trip",
            "name": "2009-02-13 Birthday Dinner",
            "parents": ["folder_photos_root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "folder_art",
            "name": "Art",
            "parents": ["folder_main_drive"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "photo_future_clock",
            "name": "IMGP0500.jpg",
            "parents": ["folder_trip"],
            "mimeType": "image/jpeg",
            "spaces": ["drive"],
            "ownedByMe": True,
            "imageMediaMetadata": {"time": "2068:05:07 08:47:25"},
        },
        {
            "id": "photo_zero_clock",
            "name": "P1000011.JPG",
            "parents": ["folder_trip"],
            "mimeType": "image/jpeg",
            "spaces": ["drive"],
            "ownedByMe": True,
            "imageMediaMetadata": {"time": "0000:00:00 00:00:00"},
        },
        {
            "id": "photo_dateless_in_photos",
            "name": "ScannedEvent1.jpg",
            "parents": ["folder_trip"],
            "mimeType": "image/jpeg",
            "spaces": ["drive"],
            "ownedByMe": True,
            "imageMediaMetadata": {},
        },
        {
            "id": "art_dateless_outside_photos",
            "name": "anatomy_ref.jpg",
            "parents": ["folder_art"],
            "mimeType": "image/jpeg",
            "spaces": ["drive"],
            "ownedByMe": True,
            "imageMediaMetadata": {},
        },
        {
            "id": "photo_valid_exif",
            "name": "IMG_20251018_140000.jpg",
            "parents": ["folder_trip"],
            "mimeType": "image/jpeg",
            "spaces": ["drive"],
            "ownedByMe": True,
            "imageMediaMetadata": {"time": "2025:10:18 14:00:00"},
        },
        {
            "id": "bridge_dateless_exempt",
            "name": "bridge_photo.jpg",
            "parents": ["folder_trip"],
            "mimeType": "image/jpeg",
            "spaces": ["drive", "photos"],
            "ownedByMe": True,
            "imageMediaMetadata": {},
        },
    ]
    res = audit_drive.audit_photos_overlap(items)
    self.assertEqual(res["corrupted_exif_count"], 2)
    corrupted_ids = [it["id"] for it in res["corrupted_exif_images"]]
    self.assertIn("photo_future_clock", corrupted_ids)
    self.assertIn("photo_zero_clock", corrupted_ids)
    self.assertEqual(res["dateless_photo_count"], 1)
    self.assertEqual(
        res["dateless_photos"][0]["id"], "photo_dateless_in_photos"
    )

  def test_tiff_compression_log_readme_exempts_already_compressed_tiffs(self):
    items = [
        {
            "id": "readme_log",
            "name": "README - Lossless TIFF Compression Log.md",
            "parents": ["folder_scanned"],
            "mimeType": "text/markdown",
            "size": "4096",
        },
        {
            "id": "tif_already_deflate",
            "name": "2016-05-24 Portrait Scan.tif",
            "parents": ["folder_scanned"],
            "mimeType": "image/tiff",
            "size": "450000000",
        },
        {
            "id": "tif_uncompressed_other_folder",
            "name": "RawScan.tif",
            "parents": ["folder_uncompressed"],
            "mimeType": "image/tiff",
            "size": "120000000",
        },
    ]
    res = audit_drive.audit_lossless_compression_candidates(items)
    self.assertEqual(len(res["large_tiff_images"]), 1)
    self.assertEqual(
        res["large_tiff_images"][0]["id"], "tif_uncompressed_other_folder"
    )

  def test_audit_document_families_classifies_all_archetypes_and_guards(self):
    items = [
        # Folders
        {
            "id": "f_wedding",
            "name": "How to Get Married",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_medical_ai",
            "name": "Case_Notes",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_procedure",
            "name": "Procedure",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_pets",
            "name": "Pet Care Guides",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_immigration",
            "name": "H1B",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_italian",
            "name": "Citizenship",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_quotes",
            "name": "Renovation",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        # 1. Iteration burst (bulk_copy_migration timestamps < 120s)
        {
            "id": "wed_draft",
            "name": "2022-04-01 The Marriage Service - CUSTOM.v1.docx",
            "parents": ["f_wedding"],
            "mimeType": (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            ),
            "size": "24000",
            "createdTime": "2026-10-12T15:16:50.000Z",
        },
        {
            "id": "wed_final",
            "name": "FINAL - The Marriage Service.docx",
            "parents": ["f_wedding"],
            "mimeType": (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            ),
            "size": "19700",
            "createdTime": "2026-10-12T15:16:58.000Z",
        },
        {
            "id": "wed_abs_final",
            "name": "2022-05-06 The Marriage Service - ABSOLUTE FINAL.docx",
            "parents": ["f_wedding"],
            "mimeType": (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            ),
            "size": "19594",
            "createdTime": "2026-10-12T15:17:10.000Z",
        },
        # 2. AI synthesis family (canonical must be None)
        {
            "id": "ai_ent1",
            "name": "Master_Medical_Timeline (Enterprise 1).md",
            "parents": ["f_medical_ai"],
            "mimeType": "text/markdown",
            "size": "28524",
        },
        {
            "id": "ai_corp1",
            "name": "Master_Medical_Timeline (Corp 1).md",
            "parents": ["f_medical_ai"],
            "mimeType": "text/markdown",
            "size": "6190",
        },
        # 3. Blank to filled state transition
        {
            "id": "form_blank",
            "name": "HEALTH HISTORY FORM - REC.pdf",
            "parents": ["f_procedure"],
            "mimeType": "application/pdf",
            "size": "347488",
        },
        {
            "id": "form_filled",
            "name": "HEALTH HISTORY FORM - REC - filled.pdf",
            "parents": ["f_procedure"],
            "mimeType": "application/pdf",
            "size": "343463",
        },
        # 4. Living doc forks across dates (with a 0 B pre-2021 native doc)
        {
            "id": "pet_2025_01",
            "name": "2025-01 Pet Care Guide",
            "parents": ["f_pets"],
            "mimeType": "application/vnd.google-apps.document",
            "size": "0",
        },
        {
            "id": "pet_2026_09",
            "name": "2026-09-04 Pet Care Guide",
            "parents": ["f_pets"],
            "mimeType": "application/vnd.google-apps.document",
            "size": "2625257",
        },
        # 5. Frozen immigration packet (canonical must be None)
        {
            "id": "h1b_cv_1",
            "name": "Candidate_Resume_2018_12_05.pdf",
            "parents": ["f_immigration"],
            "mimeType": "application/pdf",
            "size": "78814",
        },
        {
            "id": "h1b_cv_2",
            "name": "Candidate_Resume_2019_03_13.pdf",
            "parents": ["f_immigration"],
            "mimeType": "application/pdf",
            "size": "82840",
        },
        # 6. Double-code machine translation variant (.ht.af.docx)
        {
            "id": "dom_orig",
            "name": "103946_address_change_form_2013.docx",
            "parents": ["f_italian"],
            "mimeType": (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            ),
            "size": "71429",
        },
        {
            "id": "dom_ht_af",
            "name": "103946_address_change_form_2013.ht.af.docx",
            "parents": ["f_italian"],
            "mimeType": (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            ),
            "size": "66101",
        },
        # 7. Distinct estimate numbers (2033-1 vs 2033-3 -> must NOT cluster)
        {
            "id": "est_1",
            "name": "Maple Flooring #1 (Estimate 2033-1).pdf",
            "parents": ["f_quotes"],
            "mimeType": "application/pdf",
            "size": "150000",
        },
        {
            "id": "est_3",
            "name": "Maple Flooring #2 (Estimate 2033-3).pdf",
            "parents": ["f_quotes"],
            "mimeType": "application/pdf",
            "size": "155000",
        },
        # 8. Final Payment homonym (must NOT be flagged as a version family)
        {
            "id": "reg_initial",
            "name": "Park Online Registration.pdf",
            "parents": ["f_quotes"],
            "mimeType": "application/pdf",
            "size": "140000",
        },
        {
            "id": "reg_final_payment",
            "name": "Final Payment Park Online Registration.pdf",
            "parents": ["f_quotes"],
            "mimeType": "application/pdf",
            "size": "140300",
        },
        # 9. Distinct person initials (P1 vs P2) and distinct account numbers
        {
            "id": "vax_p1",
            "name": "2025 Vaccination Record Draft (P1).pdf",
            "parents": ["f_quotes"],
            "mimeType": "application/pdf",
            "size": "110000",
        },
        {
            "id": "vax_p2",
            "name": "2025 Vaccination Record Final (P2).pdf",
            "parents": ["f_quotes"],
            "mimeType": "application/pdf",
            "size": "112000",
        },
        {
            "id": "ira_roth",
            "name": "2025 IRA Rollover Form 10000001 Draft.pdf",
            "parents": ["f_quotes"],
            "mimeType": "application/pdf",
            "size": "95000",
        },
        {
            "id": "ira_trad",
            "name": "2025 IRA Rollover Form 10000002 Final.pdf",
            "parents": ["f_quotes"],
            "mimeType": "application/pdf",
            "size": "96000",
        },
        # 10. Healthy 2-file editable source + PDF export pair (not flagged)
        {
            "id": "speech_gdoc",
            "name": "Thank you speech",
            "parents": ["f_wedding"],
            "mimeType": "application/vnd.google-apps.document",
            "size": "2174",
        },
        {
            "id": "speech_pdf",
            "name": "Thank you speech.pdf",
            "parents": ["f_wedding"],
            "mimeType": "application/pdf",
            "size": "37671",
        },
    ]
    res = audit_drive.audit_document_families(items)
    self.assertEqual(res["total_families"], 6)
    by_folder = {f["folder_id"]: f for f in res["families"]}

    self.assertEqual(by_folder["f_wedding"]["family_type"], "iteration_burst")
    self.assertTrue(by_folder["f_wedding"]["bulk_copy_migration"])
    self.assertEqual(
        by_folder["f_wedding"]["canonical_candidate"]["id"], "wed_abs_final"
    )

    self.assertEqual(by_folder["f_medical_ai"]["family_type"], "ai_synthesis")
    self.assertIsNone(by_folder["f_medical_ai"]["canonical_candidate"])

    self.assertEqual(by_folder["f_procedure"]["family_type"], "blank_to_filled")
    self.assertEqual(
        by_folder["f_procedure"]["canonical_candidate"]["id"], "form_filled"
    )

    self.assertEqual(by_folder["f_pets"]["family_type"], "living_doc_fork")
    self.assertTrue(by_folder["f_pets"]["has_zero_byte_native_doc"])
    self.assertEqual(
        by_folder["f_pets"]["canonical_candidate"]["id"], "pet_2026_09"
    )

    self.assertEqual(by_folder["f_immigration"]["family_type"], "frozen_packet")
    self.assertIsNone(by_folder["f_immigration"]["canonical_candidate"])

    self.assertEqual(
        by_folder["f_italian"]["family_type"], "translation_variant"
    )
    self.assertEqual(
        by_folder["f_italian"]["canonical_candidate"]["id"], "dom_orig"
    )
    self.assertNotIn("f_quotes", by_folder)

  def test_external_third_party_dup_and_root_data_html_allowlist(self):
    items = [
        # External third-party duplicate in a separate folder
        {
            "id": "user_doc",
            "name": "Shared Spec.pdf",
            "parents": ["folder_my_docs"],
            "size": "50000",
            "md5Checksum": "md5_ext_1",
            "mimeType": "application/pdf",
            "owners": [{"me": True, "emailAddress": "user@gmail.com"}],
        },
        {
            "id": "stranger_doc",
            "name": "Shared Spec.pdf",
            "parents": ["folder_external_unlinked"],
            "size": "50000",
            "md5Checksum": "md5_ext_1",
            "mimeType": "application/pdf",
            "owners": [{"me": False, "emailAddress": "stranger@external.org"}],
        },
        # ROOT_DATA/HTML gallery tree with subfolders + >3 loose files
        {
            "id": "f_root_data",
            "name": "ROOT_DATA",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_html",
            "name": "HTML",
            "parents": ["f_root_data"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_html_img",
            "name": "IMAGES",
            "parents": ["f_html"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "h1",
            "name": "a.htm",
            "parents": ["f_html"],
            "mimeType": "text/html",
        },
        {
            "id": "h2",
            "name": "b.htm",
            "parents": ["f_html"],
            "mimeType": "text/html",
        },
        {
            "id": "h3",
            "name": "c.htm",
            "parents": ["f_html"],
            "mimeType": "text/html",
        },
        {
            "id": "h4",
            "name": "d.htm",
            "parents": ["f_html"],
            "mimeType": "text/html",
        },
    ]
    dup_res = audit_drive.audit_duplicates(items)
    self.assertEqual(dup_res["md5_duplicate_groups"], 1)
    self.assertEqual(dup_res["co_owner_protected_count"], 0)

    st_res = audit_drive.audit_structure(items)
    self.assertEqual(st_res["mixed_category_root_count"], 0)

  def test_pptx_double_ext_owner_email_filtering_and_family_archive_skips(self):
    hyg_items = [
        {
            "id": "pptx_double",
            "name": "DesignWorkshop2022.pptx.pptx",
            "mimeType": (
                "application/vnd.openxmlformats-officedocument.presentationml.presentation"
            ),
        },
        {
            "id": "ppt_double",
            "name": "LegacyDeck.ppt.ppt",
            "mimeType": "application/vnd.ms-powerpoint",
        },
    ]
    hyg_res = audit_drive.audit_naming_hygiene(hyg_items)
    self.assertEqual(hyg_res["double_extension_count"], 2)

    media_items = [
        {
            "id": "owned_wav",
            "name": "interview.wav",
            "mimeType": "audio/wav",
            "size": "10000000",
            "owners": [{"emailAddress": "me@gmail.com", "me": True}],
        },
        {
            "id": "collab_wav",
            "name": "partner_song.wav",
            "mimeType": "audio/wav",
            "size": "20000000",
            "owners": [{"emailAddress": "partner@gmail.com", "me": False}],
        },
        {
            "id": "owned_photo",
            "name": "PXL_20250101_120000.jpg",
            "mimeType": "image/jpeg",
            "size": "4000000",
            "owners": [{"emailAddress": "me@gmail.com", "me": True}],
        },
        {
            "id": "collab_photo",
            "name": "PXL_20250101_120001.jpg",
            "mimeType": "image/jpeg",
            "size": "5000000",
            "owners": [{"emailAddress": "partner@gmail.com", "me": False}],
        },
    ]
    med_res = audit_drive.audit_lossless_compression_candidates(
        media_items, owner_email="me@gmail.com"
    )
    self.assertEqual(med_res["total_candidates"], 1)
    self.assertEqual(med_res["wav_audio"][0]["id"], "owned_wav")

    pho_res = audit_drive.audit_photos_overlap(
        media_items, owner_email="me@gmail.com"
    )
    self.assertEqual(pho_res["tier2_smartphone_count"], 1)
    self.assertEqual(
        pho_res["tier2_smartphone_camera_roll"][0]["id"], "owned_photo"
    )

    fam_items = [
        {
            "id": "f_active_pets",
            "name": "Pet Sitter & Care Guides",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_prior_trips",
            "name": "Prior_Trips_Archive",
            "parents": ["f_active_pets"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_drafts_templates",
            "name": "Drafts & Templates",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "arch_pet_1",
            "name": "2025-08 Pet Care Guide",
            "parents": ["f_prior_trips"],
            "mimeType": "application/vnd.google-apps.document",
        },
        {
            "id": "arch_pet_2",
            "name": "2025-11-25 Pet Care Guide",
            "parents": ["f_prior_trips"],
            "mimeType": "application/vnd.google-apps.document",
        },
        {
            "id": "draft_wed_1",
            "name": "Wedding Ceremony Script Draft v1.docx",
            "parents": ["f_drafts_templates"],
            "mimeType": (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            ),
        },
        {
            "id": "draft_wed_2",
            "name": "Wedding Ceremony Script Draft v2.docx",
            "parents": ["f_drafts_templates"],
            "mimeType": (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            ),
        },
        {
            "id": "active_pet_1",
            "name": "2025-01 Pet Care Guide",
            "parents": ["f_active_pets"],
            "mimeType": "application/vnd.google-apps.document",
        },
        {
            "id": "active_pet_2",
            "name": "2026-09-04 Pet Care Guide",
            "parents": ["f_active_pets"],
            "mimeType": "application/vnd.google-apps.document",
        },
    ]
    fam_res = audit_drive.audit_document_families(fam_items)
    self.assertEqual(fam_res["total_families"], 1)
    self.assertEqual(fam_res["families"][0]["folder_id"], "f_active_pets")
    self.assertEqual(fam_res["families"][0]["parent_id"], "f_active_pets")

  def test_corporate_leaks_and_legacy_mobile_backups(self):
    items = [
        # Legacy mobile backup folder & XML dumps + Apple Notes IMAP .eml dump
        {
            "id": "f_sms_backup",
            "name": "SMS Backup & Restore",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "sms_xml_1",
            "name": "sms-20231015120000.xml",
            "parents": ["f_sms_backup"],
            "mimeType": "text/xml",
            "size": "400000000",
        },
        {
            "id": "calls_xml_1",
            "name": "calls-20231015120000.xml",
            "parents": ["f_sms_backup"],
            "mimeType": "text/xml",
            "size": "2500000",
        },
        {
            "id": "apple_note_eml",
            "name": "Note_Autosave_1.eml",
            "parents": ["root"],
            "mimeType": "message/rfc822",
            "description": "X-Uniform-Type-Identifier: com.apple.mail-note",
            "size": "12000",
        },
        # Corporate operational leaks inside personal Drive
        {
            "id": "f_work",
            "name": "Work",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "corp_postmortem",
            "name": "Postmortem: Service Outage (INC-12345)",
            "parents": ["f_work"],
            "mimeType": "application/vnd.google-apps.document",
        },
        {
            "id": "corp_onduty",
            "name": "On-Duty Handoff & Incident Triage",
            "parents": ["f_work"],
            "mimeType": "application/vnd.google-apps.document",
        },
        {
            "id": "corp_snippets",
            "name": "Snippets 2025",
            "parents": ["f_work"],
            "mimeType": "application/vnd.google-apps.document",
        },
        {
            "id": "corp_runbook",
            "name": "Production Failover Runbook",
            "parents": ["f_work"],
            "mimeType": "application/vnd.google-apps.spreadsheet",
        },
        {
            "id": "corp_onboarding",
            "name": "SWE Onboarding Plan",
            "description": "See internal team pagerduty checklist",
            "parents": ["f_work"],
            "mimeType": "application/vnd.google-apps.document",
        },
        # Legitimate personal HR documents (must NOT be flagged as corp leaks)
        {
            "id": "hr_offer",
            "name": "2024 Signed Offer Letter.pdf",
            "parents": ["f_work"],
            "mimeType": "application/pdf",
        },
        {
            "id": "hr_w2",
            "name": "2025 W-2 Wage and Tax Statement.pdf",
            "parents": ["f_work"],
            "mimeType": "application/pdf",
        },
        # Generalized _FAMILY_SKIP_PATH_RE folders
        {
            "id": "f_med_reports",
            "name": "Medical_Reports",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "med_rep_1",
            "name": "2025-01 Lab Report v1.pdf",
            "parents": ["f_med_reports"],
            "mimeType": "application/pdf",
        },
        {
            "id": "med_rep_2",
            "name": "2025-02 Lab Report v2.pdf",
            "parents": ["f_med_reports"],
            "mimeType": "application/pdf",
        },
        {
            "id": "f_clinic_packet",
            "name": "04_Specialist_Clinic_Packet",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "pkt_1",
            "name": "Packet Summary Draft v1.pdf",
            "parents": ["f_clinic_packet"],
            "mimeType": "application/pdf",
        },
        {
            "id": "pkt_2",
            "name": "Packet Summary Final v2.pdf",
            "parents": ["f_clinic_packet"],
            "mimeType": "application/pdf",
        },
    ]

    junk_res = audit_drive.audit_cache_junk(items)
    self.assertIn("legacy_mobile_and_note_backups", junk_res)
    self.assertEqual(junk_res["legacy_mobile_and_note_backups"]["count"], 4)

    st_res = audit_drive.audit_structure(items)
    self.assertEqual(st_res["corporate_leak_count"], 5)
    leak_ids = {it["id"] for it in st_res["corporate_operational_leaks"]}
    self.assertEqual(
        leak_ids,
        {
            "corp_postmortem",
            "corp_onduty",
            "corp_snippets",
            "corp_runbook",
            "corp_onboarding",
        },
    )

    fam_res = audit_drive.audit_document_families(items)
    self.assertEqual(fam_res["total_families"], 0)

  def test_is_shared_folder_and_filter_items_by_scope(self):
    scope_items = [
        {
            "id": "f_personal",
            "name": "My Personal Docs",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "shared": False,
            "permissions": [{
                "type": "user",
                "role": "owner",
                "me": True,
                "emailAddress": "owner@gmail.com",
            }],
        },
        {
            "id": "doc_personal",
            "name": "Tax Return 2025.pdf",
            "parents": ["f_personal"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
        },
        {
            "id": "doc_collab_in_personal",
            "name": "Guest Photo.jpg",
            "parents": ["f_personal"],
            "mimeType": "image/jpeg",
            "ownedByMe": False,
            "owners": [{"me": False, "emailAddress": "friend@gmail.com"}],
        },
        {
            "id": "f_shared_household",
            "name": "SharedHousehold",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "shared": True,
            "permissions": [
                {
                    "type": "user",
                    "role": "owner",
                    "me": True,
                    "emailAddress": "owner@gmail.com",
                },
                {
                    "type": "user",
                    "role": "writer",
                    "me": False,
                    "emailAddress": "partner@gmail.com",
                },
            ],
        },
        {
            "id": "f_nested_in_shared",
            "name": "Travel",
            "parents": ["f_shared_household"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "shared": False,
        },
        {
            "id": "doc_inside_shared",
            "name": "Itinerary.pdf",
            "parents": ["f_nested_in_shared"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
        },
    ]

    self.assertFalse(
        audit_drive.is_shared_folder(scope_items[0], owner_email="owner@gmail.com")
    )
    self.assertTrue(
        audit_drive.is_shared_folder(scope_items[3], owner_email="owner@gmail.com")
    )

    # Filter with owned_only=True and exclude_shared_folders=True
    filtered = audit_drive.filter_items_by_scope(
        scope_items,
        owner_email="owner@gmail.com",
        owned_only=True,
        exclude_shared_folders=True,
    )
    filtered_ids = [it["id"] for it in filtered]
    self.assertEqual(filtered_ids, ["f_personal", "doc_personal"])

    # Filter by specific root_folder_id (explicit folder inspection)
    subtree = audit_drive.filter_items_by_scope(
        scope_items,
        root_folder_id="f_nested_in_shared",
    )
    subtree_ids = [it["id"] for it in subtree]
    self.assertEqual(subtree_ids, ["f_nested_in_shared", "doc_inside_shared"])

  def test_cross_platform_discovery_and_cache_json_cli(self):
    with tempfile.TemporaryDirectory() as tmpdir:
      plugin_bin_dir = os.path.join(tmpdir, "plugin_data", "gdrive", "bin")
      os.makedirs(plugin_bin_dir, exist_ok=True)
      fake_exe = os.path.join(plugin_bin_dir, "gdrive-windows-amd64.exe")
      with open(fake_exe, "w", encoding="utf-8") as f:
        f.write("rem fake binary\n")
      fake_tok = os.path.join(tmpdir, "plugin_data", "gdrive", "token.json")
      with open(fake_tok, "w", encoding="utf-8") as f:
        json.dump({"access_token": "tok"}, f)

      with (
          mock.patch.dict(
              os.environ,
              {
                  "ANTIGRAVITY_APP_DATA_DIR": tmpdir,
                  "GDRIVE_BIN": "",
                  "GDRIVE_TOKEN_PATH": "",
                  "HOME": tmpdir,
                  "USERPROFILE": tmpdir,
              },
              clear=False,
          ),
          mock.patch(
              "os.path.exists",
              side_effect=os.path.isfile,
          ),
          mock.patch("shutil.which", return_value=None),
      ):
        self.assertEqual(audit_drive.discover_gdrive_bin(), fake_exe)
        self.assertEqual(audit_drive.discover_token_path(), fake_tok)

      # When `gdrive` is on PATH (Antigravity shim), it must win over raw
      # plugin_data/gdrive/bin/ binaries so Antigravity injects credentials.
      with (
          mock.patch.dict(
              os.environ,
              {"ANTIGRAVITY_APP_DATA_DIR": tmpdir, "GDRIVE_BIN": ""},
              clear=False,
          ),
          mock.patch(
              "shutil.which",
              side_effect=lambda name: "/usr/local/bin/gdrive"
              if name == "gdrive"
              else None,
          ),
      ):
        self.assertEqual(
            audit_drive.discover_gdrive_bin(), "/usr/local/bin/gdrive"
        )

      # Verify --cache-json and --owned-only --exclude-shared-folders via CLI
      cache_path = os.path.join(tmpdir, "inventory_cache.json")
      with open(cache_path, "w", encoding="utf-8") as f:
        json.dump(self.sample_items, f)

      cmd = [
          sys.executable,
          "-B",
          os.path.join(SCRIPT_DIR, "audit_drive.py"),
          "--mode",
          "junk",
          "--cache-json",
          cache_path,
          "--owned-only",
          "--exclude-shared-folders",
          "--json",
      ]
      res = subprocess.run(
          cmd,
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
          check=True,
      )
      output = json.loads(res.stdout)
      self.assertEqual(output["cache_junk"]["total_count"], 4)

  def test_shared_with_me_triage_and_collaborator_public_shares(self):
    items = [
        # Owned root folder
        {
            "id": "f_my_root",
            "name": "PersonalDrive",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{
                "emailAddress": "owner@gmail.com",
                "me": True,
                "permissionId": "perm_owner",
            }],
        },
        # Owned subfolder with 1 sub-subfolder + 4 shortcuts (must NOT trigger
        # mixed_category_roots)
        {
            "id": "f_health",
            "name": "Health",
            "parents": ["f_my_root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
        },
        {
            "id": "f_health_sub",
            "name": "Archive",
            "parents": ["f_health"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
        },
        {
            "id": "sc_1",
            "name": "Shortcut 1",
            "parents": ["f_health"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "swm_bucket_a_sc"},
            "ownedByMe": True,
        },
        {
            "id": "sc_2",
            "name": "Shortcut 2",
            "parents": ["f_health"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "swm_bucket_a_sc"},
            "ownedByMe": True,
        },
        {
            "id": "sc_3",
            "name": "Shortcut 3",
            "parents": ["f_health"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "swm_bucket_a_sc"},
            "ownedByMe": True,
        },
        {
            "id": "sc_4",
            "name": "Shortcut 4",
            "parents": ["f_health"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "swm_bucket_a_sc"},
            "ownedByMe": True,
        },
        # Owned item retaining historical sharedWithMeTime after transfer
        {
            "id": "owned_hist_swm",
            "name": "Wedding_Raw_01.mp4",
            "parents": ["f_my_root"],
            "mimeType": "video/mp4",
            "ownedByMe": True,
            "sharedWithMeTime": "2025-10-01T00:00:00Z",
        },
        # Bucket A (1): Collaborator item parented directly inside f_my_root
        {
            "id": "swm_bucket_a_parented",
            "name": "Shared Home Tracker",
            "parents": ["f_my_root"],
            "mimeType": "application/vnd.google-apps.spreadsheet",
            "ownedByMe": False,
            "sharedWithMeTime": "2026-01-01T00:00:00Z",
            "owners": [{"emailAddress": "partner@gmail.com", "me": False}],
        },
        # Bucket A (2): Collaborator item linked via 0 B shortcut sc_1
        {
            "id": "swm_bucket_a_sc",
            "name": "Partner Tax Folder",
            "parents": [],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": False,
            "sharedWithMeTime": "2026-01-02T00:00:00Z",
            "owners": [{"emailAddress": "partner@gmail.com", "me": False}],
        },
        # Bucket B + Bucket C (1): Partner medical sheet with anyoneWithLink
        # and canShare: True
        {
            "id": "swm_med_public",
            "name": "Personal med tracking",
            "parents": [],
            "mimeType": "application/vnd.google-apps.spreadsheet",
            "ownedByMe": False,
            "sharedWithMeTime": "2026-01-19T00:00:00Z",
            "owners": [{"emailAddress": "partner@gmail.com", "me": False}],
            "capabilities": {"canShare": True},
            "permissions": [
                {"id": "anyoneWithLink", "type": "anyone", "role": "reader"},
                {
                    "id": "perm_owner",
                    "type": "user",
                    "role": "writer",
                    "emailAddress": "owner@gmail.com",
                    "me": True,
                },
            ],
        },
        # Bucket B + Bucket C (2): Partner world-writable sheet lacking named
        # ACL
        {
            "id": "swm_cabin_world_writable",
            "name": "Mountain Cabin 2026 Expenses",
            "parents": [],
            "mimeType": "application/vnd.google-apps.spreadsheet",
            "ownedByMe": False,
            "sharedWithMeTime": "2026-09-01T00:00:00Z",
            "owners": [{"emailAddress": "partner@gmail.com", "me": False}],
            "capabilities": {"canShare": True},
            "permissions": [
                {"id": "anyoneWithLink", "type": "anyone", "role": "writer"},
            ],
        },
        # Bucket D1: Stale third-party direct-ACL share removable via API
        {
            "id": "swm_d1_direct",
            "name": "2023 Mock Interview Doc",
            "parents": [],
            "mimeType": "application/vnd.google-apps.document",
            "ownedByMe": False,
            "sharedWithMeTime": "2023-09-19T00:00:00Z",
            "owners": [
                {"emailAddress": "interviewer@example.com", "me": False}
            ],
            "permissions": [
                {
                    "id": "perm_owner",
                    "type": "user",
                    "role": "writer",
                    "emailAddress": "owner@gmail.com",
                    "me": True,
                },
            ],
        },
        # Bucket D2: Stale third-party link-opened share (Web UI Delete key
        # only)
        {
            "id": "swm_d2_link_only",
            "name": "Old Restaurant Menu.pdf",
            "parents": [],
            "mimeType": "application/pdf",
            "ownedByMe": False,
            "sharedWithMeTime": "2022-05-01T00:00:00Z",
            "owners": [{"emailAddress": "stranger@example.com", "me": False}],
            "permissions": [
                {"id": "anyoneWithLink", "type": "anyone", "role": "reader"},
            ],
        },
        # Unsubscribed from Web UI (sharedWithMeTime=None) with lingering ACL
        {
            "id": "unsub_lingering_acl",
            "name": "Infinite Jumper",
            "parents": [],
            "mimeType": "application/vnd.google-apps.document",
            "ownedByMe": False,
            "owners": [{"emailAddress": "oldfriend@example.com", "me": False}],
            "permissions": [
                {
                    "id": "perm_owner",
                    "type": "user",
                    "role": "writer",
                    "emailAddress": "owner@gmail.com",
                    "me": True,
                },
            ],
        },
    ]

    pub = audit_drive.audit_public_shares(items, owner_email="owner@gmail.com")
    self.assertEqual(pub["total_count"], 0)
    self.assertEqual(pub["collaborator_public_share_count"], 2)
    self.assertEqual(pub["collaborator_world_writable_count"], 1)
    self.assertEqual(
        pub["collaborator_world_writable_shares"][0]["id"],
        "swm_cabin_world_writable",
    )

    swm = audit_drive.audit_shared_with_me(items, owner_email="owner@gmail.com")
    self.assertEqual(swm["active_shared_with_me_count"], 6)
    self.assertEqual(swm["already_organized_count"], 2)
    self.assertEqual(swm["collaborator_public_exposure_count"], 2)
    self.assertEqual(swm["missing_named_acl_world_writable_count"], 1)
    self.assertEqual(swm["unlinked_collaborator_count"], 2)
    self.assertEqual(swm["removable_via_api_direct_acl_count"], 1)
    self.assertEqual(
        swm["removable_via_api_direct_acl"][0]["my_permission_id"], "perm_owner"
    )
    self.assertEqual(swm["link_opened_web_ui_only_count"], 1)
    self.assertEqual(swm["owned_with_historical_shared_time_count"], 1)
    self.assertEqual(swm["unsubscribed_lingering_direct_acl_count"], 1)
    self.assertEqual(
        swm["unsubscribed_lingering_direct_acl"][0]["id"],
        "unsub_lingering_acl",
    )

    # Verify shortcuts in f_health do not count as unorganized loose files
    st = audit_drive.audit_structure(items)
    self.assertEqual(st["mixed_category_root_count"], 0)

    # Verify --mode shared-with-me CLI execution
    with tempfile.TemporaryDirectory() as tmpdir:
      inv_path = os.path.join(tmpdir, "swm.json")
      with open(inv_path, "w", encoding="utf-8") as f:
        json.dump(items, f)
      cmd = [
          sys.executable,
          "-B",
          os.path.join(SCRIPT_DIR, "audit_drive.py"),
          "--mode",
          "shared-with-me",
          "--input-json",
          inv_path,
          "--owner-email",
          "owner@gmail.com",
          "--json",
      ]
      res = subprocess.run(
          cmd,
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
          check=True,
      )
      cli_out = json.loads(res.stdout)
      self.assertEqual(
          cli_out["shared_with_me"]["active_shared_with_me_count"], 6
      )

  def test_intentional_shortcut_aliases_exempt_from_drifted_names(self):
    items = [
        {
            "id": "f_taxes",
            "name": "Taxes",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_taxes_2026",
            "name": "2026",
            "parents": ["f_taxes"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_tax_underscore",
            "name": "Tax_2026",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_taxonomy",
            "name": "Taxonomy",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_home",
            "name": "Home",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "target_hpwh",
            "name": "2026-05 Water Heater receipt.pdf",
            "parents": ["f_home"],
            "mimeType": "application/pdf",
        },
        {
            "id": "target_closing",
            "name": "Buyer Closing.pdf",
            "parents": ["f_home"],
            "mimeType": "application/pdf",
        },
        {
            "id": "target_manual",
            "name": "Bosch Dishwasher Manual.pdf",
            "parents": ["f_home"],
            "mimeType": "application/pdf",
        },
        # 1. Explicit #shortcut-alias tag (including parenthesized) exempts
        {
            "id": "sc_tagged_alias",
            "name": "2026-03-31 123 Oak Lane Closing Disclosure.pdf",
            "description": "Contextual link (#SHORTCUT-ALIAS)",
            "parents": ["f_home"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {
                "targetId": "target_closing",
                "targetMimeType": "application/pdf",
            },
        },
        # 1b. Non-exact suffix #shortcut-alias-disabled is NOT exempt
        {
            "id": "sc_disabled_alias",
            "name": "Stale Alias Copy.pdf",
            "description": "#shortcut-alias-disabled",
            "parents": ["f_home"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {
                "targetId": "target_closing",
                "targetMimeType": "application/pdf",
            },
        },
        # 2. YYYY Form ... inside Taxes/2026 exempt even without description tag
        {
            "id": "sc_tax_form",
            "name": "2026 Form 5695 - Home Depot HPWH Receipt.pdf",
            "parents": ["f_taxes_2026"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {
                "targetId": "target_hpwh",
                "targetMimeType": "application/pdf",
            },
        },
        # 2b. Underscore-delimited YYYY_Form_... inside Tax_2026 is exempt
        {
            "id": "sc_tax_form_underscore",
            "name": "2026_Form_5695_HPWH.pdf",
            "parents": ["f_tax_underscore"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {
                "targetId": "target_hpwh",
                "targetMimeType": "application/pdf",
            },
        },
        # 3. YYYY Form ... outside Taxes/ (or inside Taxonomy) is caught
        {
            "id": "sc_form_outside_taxes",
            "name": "2026 Form 5695 - Outside Taxes.pdf",
            "parents": ["f_home"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {
                "targetId": "target_hpwh",
                "targetMimeType": "application/pdf",
            },
        },
        {
            "id": "sc_form_in_taxonomy",
            "name": "2026 Form 5695 - Taxonomy False Match.pdf",
            "parents": ["f_taxonomy"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {
                "targetId": "target_hpwh",
                "targetMimeType": "application/pdf",
            },
        },
        # 4. Ordinary drifted shortcut is still caught
        {
            "id": "sc_ordinary_drift",
            "name": "Old Manual Name.pdf",
            "parents": ["f_home"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {
                "targetId": "target_manual",
                "targetMimeType": "application/pdf",
            },
        },
    ]
    res = audit_drive.audit_pointers_and_transfers(items)
    drifted_ids = sorted(it["id"] for it in res["drifted_shortcut_names"])
    self.assertEqual(
        drifted_ids,
        [
            "sc_disabled_alias",
            "sc_form_in_taxonomy",
            "sc_form_outside_taxes",
            "sc_ordinary_drift",
        ],
    )

  def test_tracking_pinned_root_and_auxiliary_project_subfolders(self):
    base_items = [
        # Property root with category subfolder, pinned Projects Tracking,
        # and 3 unpinned loose files (<= default min_loose_files=3 -> healthy)
        {
            "id": "f_oak_lane",
            "name": "123 Oak Lane",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_plumbing",
            "name": "2026-06 Plumbing pipe replacement",
            "parents": ["f_oak_lane"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "sheet_projects_tracking",
            "name": "Projects Tracking",
            "parents": ["f_oak_lane"],
            "mimeType": "application/vnd.google-apps.spreadsheet",
        },
        {
            "id": "bp_loose_1",
            "name": "Neighborhood HOA Handbook.pdf",
            "parents": ["f_oak_lane"],
            "mimeType": "application/pdf",
        },
        {
            "id": "bp_loose_2",
            "name": "USPS Change-of-Address.pdf",
            "parents": ["f_oak_lane"],
            "mimeType": "application/pdf",
        },
        {
            "id": "bp_loose_3",
            "name": "Pest Control Comparison.xlsx",
            "parents": ["f_oak_lane"],
            "mimeType": "application/vnd.google-apps.spreadsheet",
        },
        # Auxiliary subfolders inside YYYY-MM project folder with 5 active PDFs
        {
            "id": "f_plumbing_superseded",
            "name": "Superseded_Drafts_&_Prior_Quotes",
            "parents": ["f_plumbing"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_plumbing_quotes",
            "name": "Quotes",
            "parents": ["f_plumbing"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_plumbing_loan",
            "name": "Loan (HomeLender)",
            "parents": ["f_plumbing"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_plumbing_photos",
            "name": "Plumber Service photos",
            "parents": ["f_plumbing"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_plumbing_diagrams",
            "name": "diagrams",
            "parents": ["f_plumbing"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "plumb_doc_1",
            "name": "2026-06-01 Signed Contract.pdf",
            "parents": ["f_plumbing"],
            "mimeType": "application/pdf",
        },
        {
            "id": "plumb_doc_2",
            "name": "2026-06-10 Final Invoice.pdf",
            "parents": ["f_plumbing"],
            "mimeType": "application/pdf",
        },
        {
            "id": "plumb_doc_3",
            "name": "2026-06-11 Payment Receipt.pdf",
            "parents": ["f_plumbing"],
            "mimeType": "application/pdf",
        },
        {
            "id": "plumb_doc_4",
            "name": "2026-06-12 Permit Inspection Pass.pdf",
            "parents": ["f_plumbing"],
            "mimeType": "application/pdf",
        },
        {
            "id": "plumb_doc_5",
            "name": "2026-06-12 Warranty Certificate.pdf",
            "parents": ["f_plumbing"],
            "mimeType": "application/pdf",
        },
    ]
    res = audit_drive.audit_structure(base_items)
    self.assertEqual(res["mixed_category_root_count"], 0)

    # Adding a 4th unpinned loose file at property root DOES trigger alert
    with_fourth_loose = base_items + [
        {
            "id": "bp_loose_4",
            "name": "Random Unfiled Receipt.pdf",
            "parents": ["f_oak_lane"],
            "mimeType": "application/pdf",
        },
    ]
    res_flagged = audit_drive.audit_structure(with_fourth_loose)
    self.assertEqual(res_flagged["mixed_category_root_count"], 1)
    self.assertEqual(
        res_flagged["mixed_category_roots"][0]["folder"]["id"], "f_oak_lane"
    )
    self.assertEqual(
        res_flagged["mixed_category_roots"][0]["unpinned_loose_file_count"], 4
    )

  def test_document_families_skips_spaced_superseded_and_prior_drafts(self):
    items = [
        {
            "id": "f_proj",
            "name": "2026-09 Remodel",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_superseded_spaces",
            "name": "Superseded Drafts & Prior Quotes",
            "parents": ["f_proj"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "f_prior_spaces",
            "name": "Prior Drafts",
            "parents": ["f_proj"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "q_old_1",
            "name": "Paint Quote v1.pdf",
            "parents": ["f_superseded_spaces"],
            "mimeType": "application/pdf",
        },
        {
            "id": "q_old_2",
            "name": "Paint Quote v2.pdf",
            "parents": ["f_superseded_spaces"],
            "mimeType": "application/pdf",
        },
        {
            "id": "d_old_1",
            "name": "Spec Draft v1.pdf",
            "parents": ["f_prior_spaces"],
            "mimeType": "application/pdf",
        },
        {
            "id": "d_old_2",
            "name": "Spec Draft v2.pdf",
            "parents": ["f_prior_spaces"],
            "mimeType": "application/pdf",
        },
    ]
    res = audit_drive.audit_document_families(items)
    self.assertEqual(res["total_families"], 0)

  def test_fetch_drive_cli_inventory_ls_and_stream_info(self):
    ls_payload = [
        {
            "id": "f_root",
            "name": "Docs",
            "mimeType": "application/vnd.google-apps.folder",
        },
        {"id": "doc_1", "name": "Budget.pdf", "mimeType": "application/pdf"},
        {"id": "doc_2", "name": "Shared.pdf", "mimeType": "application/pdf"},
    ]
    stream_lines = (
        "\n".join([
            json.dumps({
                "id": "f_root",
                "target": "f_root",
                "data": {
                    "id": "f_root",
                    "name": "Docs",
                    "parents": ["root"],
                    "owners": [{"emailAddress": "me@gmail.com", "me": True}],
                    "permissions": [{
                        "type": "user",
                        "role": "owner",
                        "emailAddress": "me@gmail.com",
                    }],
                },
            }),
            json.dumps({
                "id": "doc_1",
                "target": "doc_1",
                "data": {
                    "id": "doc_1",
                    "name": "Budget.pdf",
                    "parents": ["f_root"],
                    "size": "1234",
                    "owners": [{"emailAddress": "me@gmail.com", "me": True}],
                },
            }),
            json.dumps({
                "_ok": True,
                "id": "doc_2",
                "target": "doc_2",
                "data": {
                    "id": "doc_2",
                    "name": "Shared.pdf",
                    "parents": ["f_root"],
                    # Real Go drive.User omits `"me"` (omitempty) when False.
                    "owners": [{"emailAddress": "partner@gmail.com"}],
                },
            }),
            json.dumps({
                "_ok": False,
                "id": "doc_missing",
                "error": "404 Not Found",
            }),
        ])
        + "\n"
    )

    calls: list[tuple[list[str], str | None]] = []

    def fake_run(cmd, **kwargs):
      calls.append((cmd, kwargs.get("input")))
      if "ls" in cmd:
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout=json.dumps(ls_payload), stderr=""
        )
      if "stream" in cmd:
        # Simulate non-zero exit code on partial stream failure: valid rows
        # must still be parsed and merged rather than discarded.
        return subprocess.CompletedProcess(
            args=cmd, returncode=1, stdout=stream_lines, stderr="1 item failed"
        )
      raise AssertionError(f"Unexpected cmd: {cmd}")

    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/gdrive"),
        mock.patch("subprocess.run", side_effect=fake_run),
    ):
      items = audit_drive.fetch_drive_cli_inventory(gdrive_bin="gdrive")

    self.assertEqual(len(calls), 2)
    self.assertEqual(
        calls[0][0], ["gdrive", "readonly", "ls", "--max", "0", "--json"]
    )
    self.assertEqual(
        calls[1][0],
        ["gdrive", "readonly", "stream", "info", "-i", "-", "-c", "10"],
    )
    self.assertIn('{"id": "doc_1"}', calls[1][1] or "")
    by_id = {it["id"]: it for it in items}
    self.assertEqual(by_id["doc_1"]["parents"], ["f_root"])
    self.assertTrue(by_id["doc_1"]["ownedByMe"])
    self.assertIs(by_id["doc_2"]["ownedByMe"], False)
    # Collaborator-owned item with Go omitempty owners must be excluded by
    # owned_only=True.
    owned_only_items = audit_drive.filter_items_by_scope(items, owned_only=True)
    self.assertEqual({it["id"] for it in owned_only_items}, {"f_root", "doc_1"})

  def test_cross_domain_owned_items_walks_ancestors_and_household_trees(self):
    items = [
        # Personal folder -> corp-owned archive subfolder -> corp-owned file
        {
            "id": "f_health",
            "name": "Health",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "me@gmail.com"}],
        },
        {
            "id": "f_archive_corp",
            "name": "90_AI_Workspace_Archive",
            "parents": ["f_health"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": False,
            "owners": [{"me": False, "emailAddress": "me@corp.example.com"}],
        },
        {
            "id": "nested_corp_note",
            "name": "Export.md",
            "parents": ["f_archive_corp"],
            "mimeType": "text/markdown",
            "ownedByMe": False,
            "owners": [{"me": False, "emailAddress": "me@corp.example.com"}],
        },
        # Partner-owned household folder -> corp-owned file by self-alias
        {
            "id": "f_house_partner",
            "name": "House Records",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": False,
            "owners": [{"me": False, "emailAddress": "partner@gmail.com"}],
        },
        {
            "id": "house_corp_pdf",
            "name": "Address Change.pdf",
            "parents": ["f_house_partner"],
            "mimeType": "application/pdf",
            "ownedByMe": False,
            "owners": [{"me": False, "emailAddress": "me@corp.example.com"}],
        },
    ]
    res = audit_drive.audit_public_shares(
        items,
        owner_email="me@gmail.com",
        self_aliases=["me@corp.example.com"],
        household_emails=["partner@gmail.com"],
    )
    flagged = {it["id"] for it in res["cross_domain_owned_items"]}
    self.assertEqual(
        flagged, {"f_archive_corp", "nested_corp_note", "house_corp_pdf"}
    )

  def test_env_corp_leak_regex_extends_default_patterns(self):
    items = [
        {
            "id": "f_work",
            "name": "Work",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
        },
        {
            "id": "custom_tool_doc",
            "name": "AcmeInternalTracker Q4 Notes",
            "parents": ["f_work"],
            "mimeType": "application/vnd.google-apps.document",
        },
    ]
    with mock.patch.dict(
        os.environ, {"GDRIVE_CORP_LEAK_REGEX": r"\bacmeinternaltracker\b"}
    ):
      res = audit_drive.audit_structure(items)
    self.assertEqual(
        [it["id"] for it in res["corporate_operational_leaks"]],
        ["custom_tool_doc"],
    )

  def test_fetch_drive_api_files_uses_gcli_access_token_env(self):
    captured_auth: list[str] = []

    class _FakeResp:

      def __enter__(self):
        return self

      def __exit__(self, exc_type, exc_val, exc_tb):
        return False

      def read(self):
        return json.dumps(
            {"files": [{"id": "f1", "name": "Doc.pdf", "ownedByMe": True}]}
        ).encode("utf-8")

    def fake_urlopen(req, timeout=60):
      del timeout
      captured_auth.append(req.get_header("Authorization"))
      return _FakeResp()

    with (
        mock.patch.dict(
            os.environ, {"GCLI_ACCESS_TOKEN": "env_tok_123"}, clear=False
        ),
        mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
    ):
      files = audit_drive.fetch_drive_api_files(
          "trashed = false", token_path="/nonexistent/token.json"
      )
    self.assertEqual(captured_auth, ["Bearer env_tok_123"])
    self.assertEqual(len(files or []), 1)
    self.assertEqual(files[0]["id"], "f1")

  def test_fetch_drive_api_files_retries_429_and_403_rate_limit(self):
    sleeps: list[float] = []
    call_count = 0

    class _FakeResp:

      def __enter__(self):
        return self

      def __exit__(self, exc_type, exc_val, exc_tb):
        return False

      def read(self):
        return json.dumps(
            {"files": [{"id": "ok_1", "name": "Recovered.pdf"}]}
        ).encode("utf-8")

    def fake_urlopen(req, timeout=60):
      nonlocal call_count
      del timeout
      call_count += 1
      if call_count == 1:
        raise urllib.error.HTTPError(
            req.full_url,
            403,
            "Forbidden",
            hdrs={},
            fp=io.BytesIO(
                b'{"error":{"errors":[{"reason":"rateLimitExceeded"}]}}'
            ),
        )
      if call_count == 2:
        raise urllib.error.HTTPError(
            req.full_url,
            429,
            "Too Many Requests",
            hdrs={"Retry-After": "3"},
            fp=io.BytesIO(b"rate limit"),
        )
      return _FakeResp()

    with (
        mock.patch.dict(
            os.environ, {"GCLI_ACCESS_TOKEN": "tok_retry"}, clear=False
        ),
        mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
    ):
      files = audit_drive.fetch_drive_api_files(
          "trashed = false",
          token_path="/nonexistent/token.json",
          max_retries=3,
          base_delay=1.0,
          sleep_fn=sleeps.append,
      )
    self.assertEqual(call_count, 3)
    self.assertEqual(sleeps, [1.0, 3.0])
    self.assertEqual([f["id"] for f in files or []], ["ok_1"])

    # Non-retryable 403 (permission denied) must NOT sleep/retry.
    perm_sleeps: list[float] = []

    def perm_denied_urlopen(req, timeout=60):
      del timeout
      raise urllib.error.HTTPError(
          req.full_url,
          403,
          "Forbidden",
          hdrs={},
          fp=io.BytesIO(
              b'{"error":{"errors":[{"reason":"insufficientFilePermissions"}]}}'
          ),
      )

    with (
        mock.patch.dict(
            os.environ, {"GCLI_ACCESS_TOKEN": "tok_retry"}, clear=False
        ),
        mock.patch("urllib.request.urlopen", side_effect=perm_denied_urlopen),
    ):
      denied = audit_drive.fetch_drive_api_files(
          "trashed = false",
          token_path="/nonexistent/token.json",
          max_retries=3,
          base_delay=1.0,
          sleep_fn=perm_sleeps.append,
      )
    self.assertIsNone(denied)
    self.assertEqual(perm_sleeps, [])

  def test_fetch_drive_api_subtree_bfs_with_ancestors(self):
    requested_urls: list[str] = []

    class _FakeResp:

      def __init__(self, payload):
        self._payload = payload

      def __enter__(self):
        return self

      def __exit__(self, exc_type, exc_val, exc_tb):
        return False

      def read(self):
        return json.dumps(self._payload).encode("utf-8")

    items_by_id = {
        "f_parent": {
            "id": "f_parent",
            "name": "House Records",
            "mimeType": "application/vnd.google-apps.folder",
            "parents": [],
            "ownedByMe": True,
        },
        "f_target": {
            "id": "f_target",
            "name": "2026-04 Structural",
            "mimeType": "application/vnd.google-apps.folder",
            "parents": ["f_parent"],
            "ownedByMe": True,
        },
        "f_sub": {
            "id": "f_sub",
            "name": "Foundation Crack Photos",
            "mimeType": "application/vnd.google-apps.folder",
            "parents": ["f_target"],
            "ownedByMe": True,
        },
        "doc_root": {
            "id": "doc_root",
            "name": "Signed Report.pdf",
            "mimeType": "application/pdf",
            "parents": ["f_target"],
            "ownedByMe": True,
        },
        "img_nested": {
            "id": "img_nested",
            "name": "Crack_C1.png",
            "mimeType": "image/png",
            "parents": ["f_sub"],
            "ownedByMe": True,
        },
    }

    def fake_urlopen(req, timeout=60):
      del timeout
      url = req.full_url
      requested_urls.append(url)
      parsed = urllib.parse.urlparse(url)
      if parsed.path.startswith("/drive/v3/files/"):
        fid = parsed.path.rsplit("/", 1)[-1]
        return _FakeResp(items_by_id[fid])
      qs = urllib.parse.parse_qs(parsed.query)
      q = qs.get("q", [""])[0]
      if "'f_target' in parents" in q:
        return _FakeResp(
            {"files": [items_by_id["f_sub"], items_by_id["doc_root"]]}
        )
      if "'f_sub' in parents" in q:
        return _FakeResp({"files": [items_by_id["img_nested"]]})
      raise AssertionError(f"Unexpected query: {q}")

    with (
        mock.patch.dict(
            os.environ, {"GCLI_ACCESS_TOKEN": "tok_bfs"}, clear=False
        ),
        mock.patch("urllib.request.urlopen", side_effect=fake_urlopen),
    ):
      result = audit_drive.fetch_drive_api_subtree(
          "f_target", token_path="/nonexistent/token.json"
      )
    ids = {it["id"] for it in result or []}
    self.assertEqual(
        ids, {"f_parent", "f_target", "f_sub", "doc_root", "img_nested"}
    )
    # Must never issue an unscoped full-Drive query.
    self.assertTrue(all("q=trashed+%3D+false" not in u for u in requested_urls))
    scoped = audit_drive.filter_items_by_scope(
        result or [], root_folder_id="f_target"
    )
    self.assertEqual(
        {it["id"] for it in scoped},
        {"f_target", "f_sub", "doc_root", "img_nested"},
    )

  def test_run_gdrive_cli_with_retry_backoff_and_non_retryable(self):
    sleeps: list[float] = []
    attempts = {"count": 0}

    def fake_rate_limited(cmd, **kwargs):
      attempts["count"] += 1
      if attempts["count"] == 1:
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=1,
            stdout="",
            stderr="googleapi: Error 403: RATE_LIMIT_EXCEEDED on project",
        )
      if attempts["count"] == 2:
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=1,
            stdout="",
            stderr="HTTP 429 Too Many Requests; Retry-After: 7",
        )
      return subprocess.CompletedProcess(
          args=cmd, returncode=0, stdout='{"ok": true}', stderr=""
      )

    with mock.patch("subprocess.run", side_effect=fake_rate_limited):
      res = audit_drive.run_gdrive_cli_with_retry(
          ["gdrive", "readonly", "ls", "--json"],
          base_delay=2.0,
          sleep_fn=sleeps.append,
      )
    self.assertEqual(res.returncode, 0)
    self.assertEqual(attempts["count"], 3)
    self.assertEqual(sleeps, [2.0, 7.0])

    # Non-retryable permission / security-policy errors must fail immediately.
    non_retry_sleeps: list[float] = []
    with mock.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess(
            args=["gdrive"],
            returncode=1,
            stdout="",
            stderr="Error 403: violates the current security policy",
        ),
    ) as mock_denied:
      with self.assertRaises(subprocess.CalledProcessError):
        audit_drive.run_gdrive_cli_with_retry(
            ["gdrive", "mutate", "trash", "f1"],
            rate_limit_only=True,
            sleep_fn=non_retry_sleeps.append,
        )
    self.assertEqual(mock_denied.call_count, 1)
    self.assertEqual(non_retry_sleeps, [])

    # rate_limit_only=True (mutations) must not retry 503 backend errors.
    mut_sleeps: list[float] = []
    with mock.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess(
            args=["gdrive"],
            returncode=1,
            stdout="",
            stderr="HTTP 503 Service Unavailable",
        ),
    ) as mock_503:
      with self.assertRaises(subprocess.CalledProcessError):
        audit_drive.run_gdrive_cli_with_retry(
            ["gdrive", "mutate", "mkdir", "Test"],
            rate_limit_only=True,
            sleep_fn=mut_sleeps.append,
        )
    self.assertEqual(mock_503.call_count, 1)
    self.assertEqual(mut_sleeps, [])

  def test_fetch_drive_cli_inventory_retries_rate_limited_ls_and_stream_rows(
      self,
  ):
    ls_payload = [
        {"id": "doc_1", "name": "One.pdf"},
        {"id": "doc_2", "name": "Two.pdf"},
        {"id": "doc_missing", "name": "Gone.pdf"},
    ]
    calls: list[tuple[list[str], str | None]] = []
    sleeps: list[float] = []
    state = {"ls": 0, "stream": 0}

    def fake_run(cmd, **kwargs):
      calls.append((cmd, kwargs.get("input")))
      if "ls" in cmd:
        state["ls"] += 1
        if state["ls"] == 1:
          return subprocess.CompletedProcess(
              args=cmd,
              returncode=1,
              stdout="",
              stderr="403 RATE_LIMIT_EXCEEDED",
          )
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout=json.dumps(ls_payload), stderr=""
        )
      if "stream" in cmd:
        state["stream"] += 1
        if state["stream"] == 1:
          out = (
              "\n".join([
                  json.dumps({
                      "_ok": True,
                      "data": {
                          "id": "doc_1",
                          "name": "One.pdf",
                          "parents": ["root"],
                          "owners": [{"me": True}],
                      },
                  }),
                  json.dumps({
                      "_ok": False,
                      "id": "doc_2",
                      "error": "googleapi: Error 403: RATE_LIMIT_EXCEEDED",
                  }),
                  json.dumps({
                      "_ok": False,
                      "id": "doc_missing",
                      "error": "404 Not Found",
                  }),
              ])
              + "\n"
          )
          return subprocess.CompletedProcess(
              args=cmd, returncode=1, stdout=out, stderr="partial error"
          )
        out2 = (
            json.dumps({
                "_ok": True,
                "data": {
                    "id": "doc_2",
                    "name": "Two.pdf",
                    "parents": ["root"],
                    "owners": [{"me": True}],
                },
            })
            + "\n"
        )
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout=out2, stderr=""
        )
      raise AssertionError(f"Unexpected cmd: {cmd}")

    with (
        mock.patch("shutil.which", return_value="/usr/local/bin/gdrive"),
        mock.patch("subprocess.run", side_effect=fake_run),
    ):
      items = audit_drive.fetch_drive_cli_inventory(
          gdrive_bin="gdrive",
          concurrency=10,
          base_delay=2.0,
          sleep_fn=sleeps.append,
      )

    self.assertEqual(state["ls"], 2)
    self.assertEqual(state["stream"], 2)
    self.assertEqual(sleeps, [2.0, 2.0])
    # Verify `gdrive readonly ls` always passes `--max 0` for unlimited paging.
    ls_calls = [c for c in calls if "ls" in c[0]]
    self.assertIn("--max", ls_calls[0][0])
    self.assertEqual(ls_calls[0][0][ls_calls[0][0].index("--max") + 1], "0")
    # Second stream attempt retries ONLY doc_2 with halved concurrency (-c 5).
    stream_calls = [c for c in calls if "stream" in c[0]]
    self.assertIn("-c", stream_calls[1][0])
    self.assertEqual(
        stream_calls[1][0][stream_calls[1][0].index("-c") + 1], "5"
    )
    self.assertEqual(stream_calls[1][1], '{"id": "doc_2"}\n')
    by_id = {it["id"]: it for it in items}
    self.assertEqual(by_id["doc_1"]["parents"], ["root"])
    self.assertEqual(by_id["doc_2"]["parents"], ["root"])


if __name__ == "__main__":
  unittest.main()
