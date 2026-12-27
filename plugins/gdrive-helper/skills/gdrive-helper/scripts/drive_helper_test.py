"""Unit tests for Friendly Personal Google Drive Helper CLI (`drive_helper.py`)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
  sys.path.insert(0, SCRIPT_DIR)

# pylint: disable=g-import-not-at-top
import drive_helper

# pylint: enable=g-import-not-at-top


class DriveHelperTest(unittest.TestCase):
  """Tests verifying summary, plan, verify-plan, apply, undo, and peek."""

  def setUp(self):
    super().setUp()
    self.sample_items = [
        # Personal folders
        {
            "id": "f_taxes",
            "name": "Documents",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "shared": False,
        },
        {
            "id": "f_empty_personal",
            "name": "Empty Old Folder",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "shared": False,
        },
        # Shared folder (must be skipped by default!)
        {
            "id": "f_shared_family",
            "name": "Shared Family Folder",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "shared": True,
            "permissions": [{
                "type": "user",
                "role": "writer",
                "me": False,
                "emailAddress": "partner@gmail.com",
            }],
        },
        {
            "id": "junk_inside_shared",
            "name": "Thumbs.db",
            "parents": ["f_shared_family"],
            "mimeType": "application/octet-stream",
            "size": "4096",
            "ownedByMe": True,
        },
        # Clutter: Exact MD5 duplicate in f_taxes + Thumbs.db + broken shortcut
        {
            "id": "tax_orig",
            "name": "2025 W2 Statement.pdf",
            "parents": ["f_taxes"],
            "mimeType": "application/pdf",
            "size": "200000",
            "md5Checksum": "md5_w2_2025",
            "createdTime": "2026-01-15T10:00:00Z",
            "ownedByMe": True,
        },
        {
            "id": "tax_dup",
            "name": "2025 W2 Statement (1).pdf",
            "parents": ["f_taxes"],
            "mimeType": "application/pdf",
            "size": "200000",
            "md5Checksum": "md5_w2_2025",
            "createdTime": "2026-01-16T10:00:00Z",
            "ownedByMe": True,
        },
        {
            "id": "junk_thumbs_personal",
            "name": "Thumbs.db",
            "parents": ["f_taxes"],
            "mimeType": "application/octet-stream",
            "size": "8192",
            "ownedByMe": True,
        },
        {
            "id": "broken_sc",
            "name": "Old Tax Link",
            "parents": ["f_taxes"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "deleted_target"},
            "ownedByMe": True,
        },
        {
            "id": "deleted_target",
            "name": "Deleted.pdf",
            "parents": ["f_taxes"],
            "mimeType": "application/pdf",
            "trashed": True,
            "ownedByMe": True,
        },
        # Tier-1 0B Google Photos bridge file (never trash even if duplicate)
        {
            "id": "photo_bridge_1",
            "name": "IMG_20180101.jpg",
            "parents": ["f_taxes"],
            "mimeType": "image/jpeg",
            "size": "1500000",
            "quotaBytesUsed": "0",
            "spaces": ["drive", "photos"],
            "md5Checksum": "md5_bridge_dup",
            "ownedByMe": True,
        },
        {
            "id": "photo_bridge_2",
            "name": "IMG_20180101 copy.jpg",
            "parents": ["f_taxes"],
            "mimeType": "image/jpeg",
            "size": "1500000",
            "quotaBytesUsed": "0",
            "spaces": ["drive", "photos"],
            "md5Checksum": "md5_bridge_dup",
            "ownedByMe": True,
        },
        # Names: double extension, missing extension, URL '+', Untitled
        {
            "id": "name_double_ext",
            "name": "Home Insurance Policy.pdf.pdf",
            "parents": ["f_taxes"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
        },
        {
            "id": "name_missing_ext",
            "name": "2025 Property Tax Receipt",
            "parents": ["f_taxes"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
        },
        {
            "id": "name_plus",
            "name": "Family+Recipe+Collection.pdf",
            "parents": ["f_taxes"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
        },
        {
            "id": "name_untitled",
            "name": "Untitled spreadsheet",
            "parents": ["f_taxes"],
            "mimeType": "application/vnd.google-apps.spreadsheet",
            "createdTime": "2026-02-10T12:00:00Z",
            "ownedByMe": True,
        },
        # Drafts: Document family in f_taxes (v1, v2, FINAL, and .docx)
        {
            "id": "fam_v1",
            "name": "Kitchen Remodel Plan v1.pdf",
            "parents": ["f_taxes"],
            "mimeType": "application/pdf",
            "size": "100000",
            "ownedByMe": True,
        },
        {
            "id": "fam_v2",
            "name": "Kitchen Remodel Plan v2.pdf",
            "parents": ["f_taxes"],
            "mimeType": "application/pdf",
            "size": "110000",
            "ownedByMe": True,
        },
        {
            "id": "fam_final_pdf",
            "name": "Kitchen Remodel Plan FINAL.pdf",
            "parents": ["f_taxes"],
            "mimeType": "application/pdf",
            "size": "120000",
            "ownedByMe": True,
        },
        {
            "id": "fam_final_docx",
            "name": "Kitchen Remodel Plan FINAL.docx",
            "parents": ["f_taxes"],
            "mimeType": (
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            ),
            "size": "50000",
            "ownedByMe": True,
        },
        # Loose: Orphaned file with no parents
        {
            "id": "orphan_1",
            "name": "Lost Travel Notes.txt",
            "parents": [],
            "mimeType": "text/plain",
            "size": "2048",
            "ownedByMe": True,
        },
        # Privacy: Publicly shared personal file
        {
            "id": "pub_1",
            "name": "Car Title Scan.pdf",
            "parents": ["f_taxes"],
            "mimeType": "application/pdf",
            "visibility": "anyoneWithLink",
            "permissions": [{
                "id": "anyoneWithLink",
                "type": "anyone",
                "role": "reader",
            }],
            "ownedByMe": True,
        },
    ]

  def test_summary_skips_shared_folders_and_counts_all_missions(self):
    summary = drive_helper.run_summary(
        self.sample_items, owner_email="owner@gmail.com", include_shared=False
    )
    self.assertEqual(summary["shared_folders_skipped"], 1)
    # Clutter: 4 personal items (shared junk and Tier-1 photo bridge excluded)
    self.assertEqual(summary["missions"]["clutter"]["count"], 4)
    self.assertEqual(summary["missions"]["names"]["count"], 4)
    # Drafts: fam_v1 and fam_v2 moved to Older Drafts; FINAL pdf/docx kept
    self.assertEqual(summary["missions"]["drafts"]["count"], 2)
    # Loose: only orphan_1
    self.assertEqual(summary["missions"]["loose"]["count"], 1)
    self.assertEqual(summary["missions"]["privacy"]["count"], 1)

  def test_verify_plan_catches_all_safety_violations(self):
    unsafe_plan = {
        "mission": "drafts",
        "allow_shared_folders": False,
        "items": [
            {
                "file_id": "bad_1",
                "name": "PermanentDelete.pdf",
                "action": "delete",
                "ownedByMe": True,
                "in_shared_folder": False,
                "pillar": 3,
            },
            {
                "file_id": "bad_2",
                "name": "PartnerFile.pdf",
                "action": "trash",
                "ownedByMe": False,
                "in_shared_folder": False,
                "pillar": 3,
            },
            {
                "file_id": "bad_3",
                "name": "SharedFolderFile.pdf",
                "action": "rename",
                "ownedByMe": True,
                "in_shared_folder": True,
                "pillar": 7,
            },
            {
                "file_id": "bad_4",
                "name": "PhotosBridge.jpg",
                "action": "trash",
                "ownedByMe": True,
                "in_shared_folder": False,
                "spaces": ["drive", "photos"],
                "quotaBytesUsed": 0,
                "pillar": 9,
            },
            {
                "file_id": "bad_5",
                "name": "Resume Draft v1.docx",
                "action": "trash",
                "ownedByMe": True,
                "in_shared_folder": False,
                "folder_path": "Documents/Immigration/H1B",
                "pillar": 10,
            },
        ],
    }
    res = drive_helper.verify_plan(unsafe_plan)
    self.assertFalse(res["valid"])
    self.assertEqual(len(res["violations"]), 6)

  def test_plan_apply_with_excluded_indices_and_undo_round_trip(self):
    with tempfile.TemporaryDirectory() as tmpdir:
      inv_path = os.path.join(tmpdir, "inventory_cache.json")
      with open(inv_path, "w", encoding="utf-8") as f:
        json.dump(self.sample_items, f)

      cands = drive_helper.build_mission_candidates(
          self.sample_items, mission="names", owner_email="owner@gmail.com"
      )
      self.assertEqual(len(cands), 4)
      by_id = {c["file_id"]: c for c in cands}
      self.assertEqual(
          by_id["name_double_ext"]["new_name"], "Home Insurance Policy.pdf"
      )
      self.assertEqual(
          by_id["name_missing_ext"]["new_name"],
          "2025 Property Tax Receipt.pdf",
      )
      self.assertEqual(
          by_id["name_plus"]["new_name"], "Family Recipe Collection.pdf"
      )

      plan_obj = {
          "mission": "names",
          "allow_shared_folders": False,
          "items": cands[:2],
      }

      with mock.patch("subprocess.run") as mock_run:
        mock_run.return_value = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="{}", stderr=""
        )
        # Skip item #2, applying only item #1
        apply_res = drive_helper.apply_plan(
            plan_obj,
            state_dir=tmpdir,
            gdrive_bin="/fake/gdrive",
            exclude_indices={2},
            dry_run=False,
        )
        self.assertTrue(apply_res["applied"])
        self.assertEqual(apply_res["applied_count"], 1)
        self.assertEqual(
            apply_res["operations"][0]["new_name"], "Home Insurance Policy.pdf"
        )
        self.assertEqual(mock_run.call_count, 1)

        # Verify inventory_cache.json was updated in-place
        with open(inv_path, "r", encoding="utf-8") as f:
          updated_inv = json.load(f)
        renamed_item = next(
            it for it in updated_inv if it["id"] == "name_double_ext"
        )
        self.assertEqual(renamed_item["name"], "Home Insurance Policy.pdf")

        # Now Undo the batch and verify original name is restored
        undo_res = drive_helper.undo_batch(
            state_dir=tmpdir,
            gdrive_bin="/fake/gdrive",
            dry_run=False,
        )
        self.assertTrue(undo_res["undone"])
        self.assertEqual(undo_res["restored_count"], 1)
        self.assertEqual(
            undo_res["reverse_operations"][0]["new_name"],
            "Home Insurance Policy.pdf.pdf",
        )

        with open(inv_path, "r", encoding="utf-8") as f:
          restored_inv = json.load(f)
        restored_item = next(
            it for it in restored_inv if it["id"] == "name_double_ext"
        )
        self.assertEqual(restored_item["name"], "Home Insurance Policy.pdf.pdf")

  def test_extract_local_file_preview_for_docx_and_xlsx(self):
    with tempfile.TemporaryDirectory() as tmpdir:
      docx_path = os.path.join(tmpdir, "sample.docx")
      with zipfile.ZipFile(docx_path, "w") as zf:
        zf.writestr(
            "word/document.xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?><w:document'
                ' xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Hello'
                " there! This is your 2025 Dental"
                " Receipt.</w:t></w:r></w:p></w:body></w:document>"
            ),
        )
      preview_docx = drive_helper.extract_local_file_preview(docx_path)
      self.assertIn("2025 Dental Receipt", preview_docx["text_preview"])

      xlsx_path = os.path.join(tmpdir, "Book1.xlsx")
      with zipfile.ZipFile(xlsx_path, "w") as zf:
        zf.writestr(
            "xl/sharedStrings.xml",
            (
                '<?xml version="1.0" encoding="UTF-8"?><sst'
                ' xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>Guest'
                " Name</t></si><si><t>RSVP Status</t></si></sst>"
            ),
        )
      preview_xlsx = drive_helper.extract_local_file_preview(xlsx_path)
      self.assertEqual(preview_xlsx["text_preview"], "Guest Name | RSVP Status")

  def test_cli_end_to_end_subcommands(self):
    with tempfile.TemporaryDirectory() as tmpdir:
      inv_path = os.path.join(tmpdir, "input.json")
      with open(inv_path, "w", encoding="utf-8") as f:
        json.dump(self.sample_items, f)
      state_dir = os.path.join(tmpdir, "state")
      plan_file = os.path.join(tmpdir, "plan.json")

      # 1. summary
      res_sum = subprocess.run(
          [
              sys.executable,
              "-B",
              os.path.join(SCRIPT_DIR, "drive_helper.py"),
              "--state-dir",
              state_dir,
              "--input-json",
              inv_path,
              "--owner-email",
              "owner@gmail.com",
              "summary",
          ],
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
          check=True,
      )
      sum_data = json.loads(res_sum.stdout)
      self.assertEqual(sum_data["missions"]["clutter"]["count"], 4)

      # 2. plan
      res_plan = subprocess.run(
          [
              sys.executable,
              "-B",
              os.path.join(SCRIPT_DIR, "drive_helper.py"),
              "--state-dir",
              state_dir,
              "--input-json",
              inv_path,
              "--owner-email",
              "owner@gmail.com",
              "plan",
              "--mission",
              "clutter",
              "--limit",
              "5",
              "--plan-file",
              plan_file,
          ],
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
          check=True,
      )
      plan_data = json.loads(res_plan.stdout)
      self.assertEqual(plan_data["batch_count"], 4)
      self.assertIn("| # | File | Folder |", plan_data["markdown_table"])

      # 3. verify-plan
      res_vp = subprocess.run(
          [
              sys.executable,
              "-B",
              os.path.join(SCRIPT_DIR, "drive_helper.py"),
              "--state-dir",
              state_dir,
              "verify-plan",
              "--plan-file",
              plan_file,
          ],
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
          check=True,
      )
      vp_data = json.loads(res_vp.stdout)
      self.assertTrue(vp_data["valid"])

      # 4. apply (--dry-run) & undo (--dry-run)
      res_app = subprocess.run(
          [
              sys.executable,
              "-B",
              os.path.join(SCRIPT_DIR, "drive_helper.py"),
              "--state-dir",
              state_dir,
              "apply",
              "--plan-file",
              plan_file,
              "--dry-run",
          ],
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
          check=True,
      )
      app_data = json.loads(res_app.stdout)
      self.assertTrue(app_data["applied"])
      self.assertEqual(app_data["applied_count"], 4)

      res_undo = subprocess.run(
          [
              sys.executable,
              "-B",
              os.path.join(SCRIPT_DIR, "drive_helper.py"),
              "--state-dir",
              state_dir,
              "undo",
              "--last",
              "--dry-run",
          ],
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
          check=True,
      )
      undo_data = json.loads(res_undo.stdout)
      self.assertTrue(undo_data["undone"])
      self.assertEqual(undo_data["restored_count"], 4)

  def test_drafts_move_to_older_drafts_and_doctor(self):
    with tempfile.TemporaryDirectory() as tmpdir:
      inv_path = os.path.join(tmpdir, "inventory_cache.json")
      with open(inv_path, "w", encoding="utf-8") as f:
        json.dump(self.sample_items, f)

      cands = drive_helper.build_mission_candidates(
          self.sample_items, mission="drafts", owner_email="owner@gmail.com"
      )
      self.assertEqual(len(cands), 2)
      plan_obj = {
          "mission": "drafts",
          "allow_shared_folders": False,
          "items": cands,
      }
      with mock.patch("subprocess.run") as mock_run:
        mock_run.side_effect = [
            subprocess.CompletedProcess(
                args=[],
                returncode=0,
                stdout='{"id": "f_older_drafts"}',
                stderr="",
            ),
            subprocess.CompletedProcess(
                args=[], returncode=0, stdout="{}", stderr=""
            ),
        ]
        apply_res = drive_helper.apply_plan(
            plan_obj,
            state_dir=tmpdir,
            gdrive_bin="/fake/gdrive",
            dry_run=False,
        )
        self.assertTrue(apply_res["applied"])
        self.assertEqual(apply_res["applied_count"], 2)

      with open(inv_path, "r", encoding="utf-8") as f:
        updated_inv = json.load(f)
      remaining = drive_helper.build_mission_candidates(
          updated_inv, mission="drafts", owner_email="owner@gmail.com"
      )
      self.assertEqual(len(remaining), 0)

      fake_bin = os.path.join(tmpdir, "gdrive.exe")
      with open(fake_bin, "w", encoding="utf-8") as f:
        f.write("fake")
      fake_tok = os.path.join(tmpdir, "token.json")
      with open(fake_tok, "w", encoding="utf-8") as f:
        json.dump({"access_token": "valid_token"}, f)
      doc = drive_helper.run_doctor(
          gdrive_bin=fake_bin, token_path=fake_tok, state_dir=tmpdir
      )
      self.assertTrue(doc["ready"])

  def test_co_owner_duplicate_protection_and_extended_hygiene_repairs(self):
    items = [
        {
            "id": "f_docs",
            "name": "Documents",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "shared": False,
        },
        # Partner-owned file and user's duplicate with identical MD5:
        # Must keep partner_copy and propose trashing user_early_copy!
        {
            "id": "user_early_copy",
            "name": "Contract.pdf",
            "parents": ["f_docs"],
            "mimeType": "application/pdf",
            "size": "50000",
            "md5Checksum": "md5_shared_contract",
            "createdTime": "2025-01-01T00:00:00Z",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "partner_copy",
            "name": "Contract (Partner).pdf",
            "parents": ["f_docs"],
            "mimeType": "application/pdf",
            "size": "50000",
            "md5Checksum": "md5_shared_contract",
            "createdTime": "2025-02-01T00:00:00Z",
            "ownedByMe": False,
            "owners": [{"me": False, "emailAddress": "partner@gmail.com"}],
        },
        # Extended hygiene defects: corrupted archive, double-pasted, DocuSign
        {
            "id": "arch_corrupt",
            "name": "2024 Photos.zip 1",
            "parents": ["f_docs"],
            "mimeType": "application/zip",
            "ownedByMe": True,
        },
        {
            "id": "double_paste",
            "name": "Receipt.pdfReceipt.pdf",
            "parents": ["f_docs"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
        },
        {
            "id": "docusign_trunc",
            "name": "Complete_with_DocuSign_Lease_Agreement_for.pdf",
            "parents": ["f_docs"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
        },
    ]

    clutter_cands = drive_helper.build_mission_candidates(
        items, mission="clutter", owner_email="owner@gmail.com"
    )
    self.assertEqual(len(clutter_cands), 1)
    self.assertEqual(clutter_cands[0]["file_id"], "user_early_copy")
    self.assertEqual(clutter_cands[0]["keeper_id"], "partner_copy")

    name_cands = drive_helper.build_mission_candidates(
        items, mission="names", owner_email="owner@gmail.com"
    )
    by_id = {c["file_id"]: c for c in name_cands}
    self.assertEqual(by_id["arch_corrupt"]["new_name"], "2024 Photos.zip")
    self.assertEqual(by_id["double_paste"]["new_name"], "Receipt.pdf")
    self.assertEqual(by_id["docusign_trunc"]["new_name"], "Lease_Agreement.pdf")

  def test_peek_drive_file_and_edge_cases(self):
    with tempfile.TemporaryDirectory() as tmpdir:
      # 1. Empty undo history returns undone=False cleanly
      empty_undo = drive_helper.undo_batch(
          state_dir=tmpdir, gdrive_bin="/fake/gdrive"
      )
      self.assertFalse(empty_undo["undone"])

      # 2. Skipping all items in a batch returns applied=False, applied_count=0
      plan_obj = {
          "mission": "clutter",
          "allow_shared_folders": False,
          "items": [{
              "file_id": "f1",
              "name": "Thumbs.db",
              "action": "trash",
              "ownedByMe": True,
              "in_shared_folder": False,
              "pillar": 5,
          }],
      }
      skip_res = drive_helper.apply_plan(
          plan_obj,
          state_dir=tmpdir,
          gdrive_bin="/fake/gdrive",
          exclude_indices={1},
      )
      self.assertFalse(skip_res["applied"])
      self.assertEqual(skip_res["applied_count"], 0)

      # 3. peek_drive_file for a Google Doc
      def fake_run(cmd, **kwargs):
        del kwargs
        if "info" in cmd:
          return subprocess.CompletedProcess(
              args=cmd,
              returncode=0,
              stdout=json.dumps({
                  "id": "doc_123",
                  "name": "Untitled document",
                  "mimeType": "application/vnd.google-apps.document",
              }),
              stderr="",
          )
        if "export" in cmd:
          out_file = cmd[4]
          with open(out_file, "w", encoding="utf-8") as f:
            f.write(
                "Packing list for our October trip: passport, camera, charger."
            )
          return subprocess.CompletedProcess(
              args=cmd, returncode=0, stdout="", stderr=""
          )
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="", stderr=""
        )

      with mock.patch("subprocess.run", side_effect=fake_run):
        peek_res = drive_helper.peek_drive_file(
            "doc_123", gdrive_bin="/fake/gdrive"
        )
      self.assertEqual(peek_res["name"], "Untitled document")
      self.assertIn(
          "Packing list for our October trip", peek_res["text_preview"]
      )

  def test_collaborator_public_link_hardening_when_include_shared_enabled(self):
    items = list(self.sample_items) + [
        {
            "id": "collab_med_public",
            "name": "Partner med tracking",
            "parents": ["f_shared_family"],
            "mimeType": "application/vnd.google-apps.spreadsheet",
            "ownedByMe": False,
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
        {
            "id": "collab_world_writable_no_named_acl",
            "name": "Mountain Cabin 2026 Expenses",
            "parents": ["f_shared_family"],
            "mimeType": "application/vnd.google-apps.spreadsheet",
            "ownedByMe": False,
            "owners": [{"emailAddress": "partner@gmail.com", "me": False}],
            "capabilities": {"canShare": True},
            "permissions": [
                {"id": "anyoneWithLink", "type": "anyone", "role": "writer"},
            ],
        },
    ]
    # Default (include_shared=False) skips collaborator public shares
    cands_personal = drive_helper.build_mission_candidates(
        items,
        mission="privacy",
        owner_email="owner@gmail.com",
        include_shared=False,
    )
    self.assertEqual([c["file_id"] for c in cands_personal], ["pub_1"])

    # With include_shared=True, collaborator public share with canShare=True
    # and a named user permission is surfaced (while world-writable files
    # lacking a named user ACL are skipped to prevent self-lockout)
    cands_shared = drive_helper.build_mission_candidates(
        items,
        mission="privacy",
        owner_email="owner@gmail.com",
        include_shared=True,
    )
    self.assertEqual(
        [c["file_id"] for c in cands_shared], ["pub_1", "collab_med_public"]
    )
    plan_res = drive_helper.verify_plan({
        "mission": "privacy",
        "allow_shared_folders": True,
        "items": cands_shared,
    })
    self.assertTrue(plan_res["valid"])

  def test_names_mission_honors_shortcut_alias_and_tax_form_shortcuts(self):
    items = [
        {
            "id": "f_taxes",
            "name": "Taxes",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_taxes_2026",
            "name": "2026",
            "parents": ["f_taxes"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_misc",
            "name": "Appliances",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "t_receipt",
            "name": "2026-05 Water Heater receipt.pdf",
            "parents": ["f_misc"],
            "mimeType": "application/pdf",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "t_closing",
            "name": "Buyer Closing.pdf",
            "parents": ["f_misc"],
            "mimeType": "application/pdf",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "t_manual",
            "name": "Dryer Manual.pdf",
            "parents": ["f_misc"],
            "mimeType": "application/pdf",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "sc_alias_tagged",
            "name": "2026-03-31 Closing Disclosure.pdf",
            "description": "#shortcut-alias",
            "parents": ["f_taxes_2026"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "t_closing"},
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "sc_tax_form",
            "name": "2026 Form 5695 - HPWH Receipt.pdf",
            "parents": ["f_taxes_2026"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "t_receipt"},
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "sc_drifted_in_taxes_2026",
            "name": "Old Tax Manual Link.pdf",
            "parents": ["f_taxes_2026"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "t_manual"},
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "sc_drifted_regular",
            "name": "Old Dryer Name.pdf",
            "parents": ["f_misc"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "t_manual"},
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
    ]
    cands = drive_helper.build_mission_candidates(
        items, mission="names", owner_email="owner@gmail.com"
    )
    self.assertEqual(
        sorted(c["file_id"] for c in cands),
        ["sc_drifted_in_taxes_2026", "sc_drifted_regular"],
    )
    self.assertEqual(cands[0]["new_name"], "Dryer Manual.pdf")

    # Scoping to Taxes/2026 still resolves ancestor Taxes/ (exempting Form 5695)
    # and cross-folder target t_manual while emitting only in-scope shortcuts.
    scoped_cands = drive_helper.build_mission_candidates(
        items,
        mission="names",
        owner_email="owner@gmail.com",
        folder_id="f_taxes_2026",
    )
    self.assertEqual(
        [c["file_id"] for c in scoped_cands], ["sc_drifted_in_taxes_2026"]
    )
    self.assertEqual(scoped_cands[0]["new_name"], "Dryer Manual.pdf")

  def test_loose_mission_honors_tracking_and_auxiliary_project_subfolders(self):
    items = [
        {
            "id": "f_house",
            "name": "123 Oak Lane",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_proj",
            "name": "2026-06 Plumbing pipe replacement",
            "parents": ["f_house"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "sheet_tracking",
            "name": "Projects Tracking",
            "parents": ["f_house"],
            "mimeType": "application/vnd.google-apps.spreadsheet",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "h_file_1",
            "name": "HOA Handbook.pdf",
            "parents": ["f_house"],
            "mimeType": "application/pdf",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "h_file_2",
            "name": "USPS Notice.pdf",
            "parents": ["f_house"],
            "mimeType": "application/pdf",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "h_file_3",
            "name": "Pest Control Sheet.pdf",
            "parents": ["f_house"],
            "mimeType": "application/pdf",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_proj_superseded",
            "name": "Superseded_Drafts_&_Prior_Quotes",
            "parents": ["f_proj"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_proj_loan",
            "name": "Loan (HomeLender)",
            "parents": ["f_proj"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_proj_photos",
            "name": "Plumber Service photos",
            "parents": ["f_proj"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "p_1",
            "name": "Contract.pdf",
            "parents": ["f_proj"],
            "mimeType": "application/pdf",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "p_2",
            "name": "Invoice 1.pdf",
            "parents": ["f_proj"],
            "mimeType": "application/pdf",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "p_3",
            "name": "Invoice 2.pdf",
            "parents": ["f_proj"],
            "mimeType": "application/pdf",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "p_4",
            "name": "Receipt.pdf",
            "parents": ["f_proj"],
            "mimeType": "application/pdf",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
    ]
    cands = drive_helper.build_mission_candidates(
        items, mission="loose", owner_email="owner@gmail.com"
    )
    self.assertEqual(cands, [])

  def test_drafts_mission_prefers_superseded_drafts_and_prior_quotes(self):
    items = [
        # Case 1: Parent already has Superseded_Drafts_&_Prior_Quotes
        {
            "id": "f_existing_superseded",
            "name": "2026-04 Flooring",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_existing_superseded_sub",
            "name": "Superseded_Drafts_&_Prior_Quotes",
            "parents": ["f_existing_superseded"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "spec_v1",
            "name": "Flooring Plan v1.pdf",
            "parents": ["f_existing_superseded"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-04-01T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "spec_v2",
            "name": "Flooring Plan v2.pdf",
            "parents": ["f_existing_superseded"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-04-05T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # Case 2: Vendor quote revision with no archive subfolder yet
        {
            "id": "f_vendor_quotes",
            "name": "2026-11 Ducts",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "quote_v1",
            "name": "2026-11-01 Acme HVAC Quote v1.pdf",
            "parents": ["f_vendor_quotes"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-11-01T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "quote_v2",
            "name": "2026-11-05 Acme HVAC Quote v2.pdf",
            "parents": ["f_vendor_quotes"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-11-05T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # Case 3: Parent already has Prior_Drafts
        {
            "id": "f_prior_drafts_parent",
            "name": "Essays",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_prior_drafts_sub",
            "name": "Prior_Drafts",
            "parents": ["f_prior_drafts_parent"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "essay_v1",
            "name": "Cover Letter v1.pdf",
            "parents": ["f_prior_drafts_parent"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-01-01T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "essay_v2",
            "name": "Cover Letter v2.pdf",
            "parents": ["f_prior_drafts_parent"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-01-05T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # Case 4: Personal drafts with no archive subfolder -> Older Drafts
        {
            "id": "f_personal_drafts",
            "name": "Career",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "resume_v1",
            "name": "Bio v1.pdf",
            "parents": ["f_personal_drafts"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-02-01T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "resume_v2",
            "name": "Bio v2.pdf",
            "parents": ["f_personal_drafts"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-02-05T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # Case 5: Existing space-separated Superseded Drafts & Prior Quotes
        # (already archived files inside must not be re-flagged)
        {
            "id": "f_spaced_superseded_parent",
            "name": "2026-05 Deck",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_spaced_superseded_sub",
            "name": "Superseded Drafts & Prior Quotes",
            "parents": ["f_spaced_superseded_parent"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "deck_v1",
            "name": "Deck Plan v1.pdf",
            "parents": ["f_spaced_superseded_parent"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-05-01T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "deck_v2",
            "name": "Deck Plan v2.pdf",
            "parents": ["f_spaced_superseded_parent"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-05-05T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "deck_archived_v0",
            "name": "Deck Plan v0.pdf",
            "parents": ["f_spaced_superseded_sub"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-04-20T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "deck_archived_v0b",
            "name": "Deck Plan v0 draft.pdf",
            "parents": ["f_spaced_superseded_sub"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-04-21T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # Case 6: Existing Older_Drafts (underscore) is reused
        {
            "id": "f_older_underscore_parent",
            "name": "Notes",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_older_underscore_sub",
            "name": "Older_Drafts",
            "parents": ["f_older_underscore_parent"],
            "mimeType": "application/vnd.google-apps.folder",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "note_v1",
            "name": "Garden Guide v1.pdf",
            "parents": ["f_older_underscore_parent"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-03-01T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "note_v2",
            "name": "Garden Guide v2.pdf",
            "parents": ["f_older_underscore_parent"],
            "mimeType": "application/pdf",
            "modifiedTime": "2026-03-05T10:00:00Z",
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
    ]
    cands = drive_helper.build_mission_candidates(
        items, mission="drafts", owner_email="owner@gmail.com"
    )
    by_fid = {c["file_id"]: c for c in cands}
    self.assertEqual(
        by_fid["spec_v1"]["target_subfolder_name"],
        "Superseded_Drafts_&_Prior_Quotes",
    )
    self.assertIn(
        "Superseded_Drafts_&_Prior_Quotes", by_fid["spec_v1"]["what_and_why"]
    )
    self.assertEqual(
        by_fid["quote_v1"]["target_subfolder_name"],
        "Superseded_Drafts_&_Prior_Quotes",
    )
    self.assertIn(
        "Superseded_Drafts_&_Prior_Quotes", by_fid["quote_v1"]["what_and_why"]
    )
    self.assertEqual(
        by_fid["essay_v1"]["target_subfolder_name"], "Prior_Drafts"
    )
    self.assertEqual(
        by_fid["resume_v1"]["target_subfolder_name"], "Older Drafts"
    )
    self.assertEqual(
        by_fid["deck_v1"]["target_subfolder_name"],
        "Superseded Drafts & Prior Quotes",
    )
    self.assertNotIn("deck_archived_v0", by_fid)
    self.assertNotIn("deck_archived_v0b", by_fid)
    self.assertEqual(by_fid["note_v1"]["target_subfolder_name"], "Older_Drafts")

  def test_gdrive_cli_contract_batch_mkdir_peek_and_antigravity_doctor(self):
    with tempfile.TemporaryDirectory() as tmpdir:
      inv_path = os.path.join(tmpdir, "inventory_cache.json")
      with open(inv_path, "w", encoding="utf-8") as f:
        json.dump(self.sample_items, f)

      # 1. apply_plan + undo_batch must emit top-level JSON array with camelCase
      #    keys (fileId, name, dest), and mkdir must use `--parent` and parse
      #    `(ID: ...)` even when the folder name itself is >= 15 chars.
      captured_cmds: list[list[str]] = []
      captured_batch_payloads: list[object] = []

      def fake_cli_run(cmd, **kwargs):
        del kwargs
        captured_cmds.append(cmd)
        if "mkdir" in cmd:
          return subprocess.CompletedProcess(
              args=cmd,
              returncode=0,
              stdout=(
                  "Created folder: Superseded_Drafts_&_Prior_Quotes"
                  " (ID: 1abcXYZ9876543210)\n"
              ),
              stderr="",
          )
        if "batch" in cmd:
          batch_path = cmd[cmd.index("-f") + 1]
          with open(batch_path, "r", encoding="utf-8") as bf:
            captured_batch_payloads.append(json.load(bf))
          return subprocess.CompletedProcess(
              args=cmd, returncode=0, stdout="Executed.\n", stderr=""
          )
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="", stderr=""
        )

      plan_obj = {
          "mission": "custom",
          "allow_shared_folders": False,
          "items": [
              {
                  "file_id": "f_ren",
                  "name": "old.pdf.pdf",
                  "old_name": "old.pdf.pdf",
                  "new_name": "old.pdf",
                  "action": "rename",
                  "ownedByMe": True,
                  "in_shared_folder": False,
              },
              {
                  "file_id": "f_mov",
                  "name": "Quote v1.pdf",
                  "action": "move_to_subfolder",
                  "old_parent_id": "f_parent_1",
                  "target_parent_id": "f_parent_1",
                  "target_subfolder_name": "Superseded_Drafts_&_Prior_Quotes",
                  "ownedByMe": True,
                  "in_shared_folder": False,
              },
              {
                  "file_id": "f_tr",
                  "name": "Thumbs.db",
                  "action": "trash",
                  "ownedByMe": True,
                  "in_shared_folder": False,
              },
          ],
      }

      with mock.patch("subprocess.run", side_effect=fake_cli_run):
        apply_res = drive_helper.apply_plan(
            plan_obj, state_dir=tmpdir, gdrive_bin="gdrive", dry_run=False
        )
        self.assertTrue(apply_res["applied"])
        undo_res = drive_helper.undo_batch(
            state_dir=tmpdir, gdrive_bin="gdrive", dry_run=False
        )
        self.assertTrue(undo_res["undone"])

      # Verify mkdir used --parent (never --parent-id) and parsed true ID
      mkdir_cmd = [c for c in captured_cmds if "mkdir" in c][0]
      self.assertIn("--parent", mkdir_cmd)
      self.assertNotIn("--parent-id", mkdir_cmd)

      # Verify apply batch JSON is a top-level list with camelCase fields
      self.assertEqual(len(captured_batch_payloads), 2)
      apply_payload = captured_batch_payloads[0]
      self.assertIsInstance(apply_payload, list)
      self.assertEqual(
          apply_payload,
          [
              {"op": "rename", "fileId": "f_ren", "name": "old.pdf"},
              {
                  "op": "move",
                  "fileId": "f_mov",
                  "dest": "1abcXYZ9876543210",
              },
              {"op": "trash", "fileId": "f_tr"},
          ],
      )
      undo_payload = captured_batch_payloads[1]
      self.assertEqual(
          undo_payload,
          [
              {"op": "untrash", "fileId": "f_tr"},
              {"op": "move", "fileId": "f_mov", "dest": "f_parent_1"},
              {"op": "rename", "fileId": "f_ren", "name": "old.pdf.pdf"},
          ],
      )

      # 2. peek_drive_file must use `--format txt|csv` for export and `--out`
      #    for binary download.
      peek_cmds: list[list[str]] = []

      def fake_peek_run(cmd, **kwargs):
        del kwargs
        peek_cmds.append(cmd)
        if "info" in cmd:
          fid = cmd[3]
          if fid == "sheet_1":
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout=json.dumps({
                    "id": "sheet_1",
                    "name": "Budget",
                    "mimeType": "application/vnd.google-apps.spreadsheet",
                }),
                stderr="",
            )
          return subprocess.CompletedProcess(
              args=cmd,
              returncode=0,
              stdout=json.dumps({
                  "id": "bin_1",
                  "name": "Notes.txt",
                  "mimeType": "text/plain",
              }),
              stderr="",
          )
        if "export" in cmd:
          with open(cmd[4], "w", encoding="utf-8") as ef:
            ef.write("col1,col2\n100,200\n")
          return subprocess.CompletedProcess(
              args=cmd, returncode=0, stdout="", stderr=""
          )
        if "download" in cmd:
          out_path = cmd[cmd.index("--out") + 1]
          with open(out_path, "w", encoding="utf-8") as df:
            df.write("Hello binary peek!")
          return subprocess.CompletedProcess(
              args=cmd, returncode=0, stdout="", stderr=""
          )
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="", stderr=""
        )

      with mock.patch("subprocess.run", side_effect=fake_peek_run):
        sh_res = drive_helper.peek_drive_file("sheet_1", gdrive_bin="gdrive")
        bin_res = drive_helper.peek_drive_file("bin_1", gdrive_bin="gdrive")
      self.assertIn("col1,col2", sh_res["text_preview"])
      self.assertIn("Hello binary peek!", bin_res["text_preview"])
      export_cmd = [c for c in peek_cmds if "export" in c][0]
      self.assertIn("--format", export_cmd)
      self.assertIn("csv", export_cmd)
      self.assertNotIn("--mime-type", export_cmd)
      dl_cmd = [c for c in peek_cmds if "download" in c][0]
      self.assertIn("--out", dl_cmd)

      # 3. run_doctor succeeds in Antigravity-managed mode (no token.json)
      missing_tok = os.path.join(tmpdir, "missing_token.json")
      with (
          mock.patch.dict(os.environ, {"GCLI_ACCESS_TOKEN": ""}, clear=False),
          mock.patch("shutil.which", return_value="/usr/local/bin/gdrive"),
          mock.patch(
              "subprocess.run",
              return_value=subprocess.CompletedProcess(
                  args=[], returncode=0, stdout='{"usage":"100"}', stderr=""
              ),
          ),
      ):
        doc_ag = drive_helper.run_doctor(
            gdrive_bin="gdrive", token_path=missing_tok, state_dir=tmpdir
        )
      self.assertTrue(doc_ag["ready"])
      self.assertEqual(doc_ag["auth_mode"], "antigravity_managed")
      self.assertFalse(doc_ag["full_metadata_available"])

      # 4. run_doctor distinguishes Antigravity sign-in card vs CLI auth login
      with (
          mock.patch.dict(os.environ, {"GCLI_ACCESS_TOKEN": ""}, clear=False),
          mock.patch("shutil.which", return_value="/usr/local/bin/gdrive"),
          mock.patch(
              "subprocess.run",
              return_value=subprocess.CompletedProcess(
                  args=[],
                  returncode=1,
                  stdout="",
                  stderr="Plugin google needs authentication",
              ),
          ),
      ):
        doc_signin = drive_helper.run_doctor(
            gdrive_bin="gdrive", token_path=missing_tok, state_dir=tmpdir
        )
      self.assertFalse(doc_signin["ready"])
      self.assertEqual(doc_signin["auth_mode"], "antigravity_signin_required")
      self.assertIn("Sign in", doc_signin["message"])

      with (
          mock.patch.dict(os.environ, {"GCLI_ACCESS_TOKEN": ""}, clear=False),
          mock.patch("shutil.which", return_value="/usr/local/bin/gdrive"),
          mock.patch(
              "subprocess.run",
              return_value=subprocess.CompletedProcess(
                  args=[],
                  returncode=1,
                  stdout="",
                  stderr="no credentials found: run gdrive auth login",
              ),
          ),
      ):
        doc_cli = drive_helper.run_doctor(
            gdrive_bin="gdrive", token_path=missing_tok, state_dir=tmpdir
        )
      self.assertFalse(doc_cli["ready"])
      self.assertEqual(doc_cli["auth_mode"], "cli_login_required")
      self.assertIn("auth login", doc_cli["message"])

      # 5. run_doctor recognizes GCLI_ACCESS_TOKEN env var with full metadata
      with (
          mock.patch.dict(
              os.environ, {"GCLI_ACCESS_TOKEN": "env_tok_abc"}, clear=False
          ),
          mock.patch("shutil.which", return_value="/usr/local/bin/gdrive"),
      ):
        doc_env = drive_helper.run_doctor(
            gdrive_bin="gdrive", token_path=missing_tok, state_dir=tmpdir
        )
      self.assertTrue(doc_env["ready"])
      self.assertEqual(doc_env["auth_mode"], "env_access_token")
      self.assertTrue(doc_env["full_metadata_available"])

      # 6. CLI accepts global flags (e.g. --json, --include-shared, --folder-id,
      #    --input-json, --state-dir) AFTER subcommands as well as before.
      cli_doc = subprocess.run(
          [
              sys.executable,
              "-B",
              os.path.join(SCRIPT_DIR, "drive_helper.py"),
              "doctor",
              "--state-dir",
              tmpdir,
              "--gdrive-bin",
              "gdrive",
              "--token-path",
              missing_tok,
              "--json",
          ],
          env={**os.environ, "GCLI_ACCESS_TOKEN": "env_tok_cli"},
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
          check=True,
      )
      cli_doc_data = json.loads(cli_doc.stdout)
      self.assertIn("ready", cli_doc_data)
      self.assertIn("auth_mode", cli_doc_data)

      cli_sum = subprocess.run(
          [
              sys.executable,
              "-B",
              os.path.join(SCRIPT_DIR, "drive_helper.py"),
              "summary",
              "--input-json",
              inv_path,
              "--state-dir",
              tmpdir,
              "--include-shared",
              "--json",
          ],
          stdout=subprocess.PIPE,
          stderr=subprocess.PIPE,
          text=True,
          check=True,
      )
      cli_sum_data = json.loads(cli_sum.stdout)
      self.assertTrue(cli_sum_data["include_shared"])

      # 7. peek_drive_file sanitizes dot-dot filenames against temp dir escape
      dotdot_cmds: list[list[str]] = []

      def fake_dotdot_run(cmd, **kwargs):
        del kwargs
        dotdot_cmds.append(cmd)
        if "info" in cmd:
          return subprocess.CompletedProcess(
              args=cmd,
              returncode=0,
              stdout=json.dumps({
                  "id": "weird_1",
                  "name": "..",
                  "mimeType": "text/plain",
              }),
              stderr="",
          )
        if "download" in cmd:
          out_path = cmd[cmd.index("--out") + 1]
          with open(out_path, "w", encoding="utf-8") as df:
            df.write("Safe peek!")
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="", stderr=""
        )

      with mock.patch("subprocess.run", side_effect=fake_dotdot_run):
        dotdot_res = drive_helper.peek_drive_file(
            "weird_1", gdrive_bin="gdrive"
        )
      dl_dotdot = [c for c in dotdot_cmds if "download" in c][0]
      dl_target = dl_dotdot[dl_dotdot.index("--out") + 1]
      self.assertEqual(os.path.basename(dl_target), "weird_1.txt")
      self.assertIn("Safe peek!", dotdot_res["text_preview"])

  def test_peek_drive_file_retries_transient_rate_limit(self):
    attempts = {"info": 0, "download": 0}
    sleeps: list[float] = []

    def fake_run(cmd, **kwargs):
      if "info" in cmd:
        attempts["info"] += 1
        if attempts["info"] == 1:
          return subprocess.CompletedProcess(
              args=cmd,
              returncode=1,
              stdout="",
              stderr="googleapi: Error 403: RATE_LIMIT_EXCEEDED",
          )
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout=json.dumps({
                "id": "f_retry",
                "name": "note.txt",
                "mimeType": "text/plain",
            }),
            stderr="",
        )
      if "download" in cmd:
        attempts["download"] += 1
        out_path = cmd[cmd.index("--out") + 1]
        if attempts["download"] == 1:
          return subprocess.CompletedProcess(
              args=cmd,
              returncode=1,
              stdout="",
              stderr="429 Too Many Requests",
          )
        with open(out_path, "w", encoding="utf-8") as f:
          f.write("Recovered after rate limit!")
        return subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="", stderr=""
        )
      raise AssertionError(f"Unexpected cmd: {cmd}")

    with (
        mock.patch("subprocess.run", side_effect=fake_run),
        mock.patch("audit_drive.time.sleep", side_effect=sleeps.append),
    ):
      res = drive_helper.peek_drive_file("f_retry", gdrive_bin="gdrive")

    self.assertEqual(attempts, {"info": 2, "download": 2})
    self.assertEqual(sleeps, [2.0, 2.0])
    self.assertIn("Recovered after rate limit!", res["text_preview"])

  def test_clutter_safety_guards_and_mostly_shared_summary(self):
    items = [
        {
            "id": "f_shared_root",
            "name": "SharedMain",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "shared": True,
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
            "permissions": [
                {
                    "type": "user",
                    "role": "owner",
                    "emailAddress": "owner@gmail.com",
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
        # 1. External unfiled "Shared with me" copy must NEVER become keeper
        # to trash the user's personal copy.
        {
            "id": "f_hobby",
            "name": "Comics",
            "parents": ["f_shared_root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "user_comic_copy",
            "name": "Archive Vol 1.zip",
            "parents": ["f_hobby"],
            "mimeType": "application/zip",
            "size": "5000000",
            "md5Checksum": "md5_external_swm",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "external_swm_copy",
            "name": "Archive Vol 1.zip",
            "parents": None,
            "mimeType": "application/zip",
            "size": "5000000",
            "md5Checksum": "md5_external_swm",
            "ownedByMe": False,
            "owners": [{"me": False, "emailAddress": "stranger@example.com"}],
        },
        # 2. Frozen legal packet (/Immigration/Naturalization/) duplicate must
        # never be proposed for trashing.
        {
            "id": "f_imm",
            "name": "Immigration",
            "parents": ["f_shared_root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_nat",
            "name": "Naturalization",
            "parents": ["f_imm"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_ids",
            "name": "Identification",
            "parents": ["f_shared_root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "birth_cert_frozen",
            "name": "Birth Certificate Certified Copy.jpg",
            "parents": ["f_nat"],
            "mimeType": "image/jpeg",
            "size": "1500000",
            "md5Checksum": "md5_birth_cert",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "birth_cert_raw",
            "name": "PXL_20250422.jpg",
            "parents": ["f_ids"],
            "mimeType": "image/jpeg",
            "size": "1500000",
            "md5Checksum": "md5_birth_cert",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # 3. Software viewer bundle (bin/x86 vs bin/x64) must not be deduped.
        {
            "id": "f_viewer_bin",
            "name": "bin",
            "parents": ["f_shared_root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_x86",
            "name": "x86",
            "parents": ["f_viewer_bin"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_x64",
            "name": "x64",
            "parents": ["f_viewer_bin"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "dll_x86",
            "name": "Theme.dll",
            "parents": ["f_x86"],
            "mimeType": "application/octet-stream",
            "size": "200000",
            "md5Checksum": "md5_theme_dll",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "dll_x64",
            "name": "Theme.dll",
            "parents": ["f_x64"],
            "mimeType": "application/octet-stream",
            "size": "200000",
            "md5Checksum": "md5_theme_dll",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "ini_x86",
            "name": "Theme.ini",
            "parents": ["f_x86"],
            "mimeType": "text/plain",
            "size": "200",
            "md5Checksum": "md5_theme_ini",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "ini_x64",
            "name": "Theme.ini",
            "parents": ["f_x64"],
            "mimeType": "text/plain",
            "size": "200",
            "md5Checksum": "md5_theme_ini",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # 4. Offline HTML gallery assets under ROOT_DATA/HTML must not be deduped.
        {
            "id": "f_root_data",
            "name": "ROOT_DATA",
            "parents": ["f_shared_root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_html",
            "name": "HTML",
            "parents": ["f_root_data"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_sec_a",
            "name": "section_a",
            "parents": ["f_html"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_sec_b",
            "name": "section_b",
            "parents": ["f_html"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "gif_a",
            "name": "next.gif",
            "parents": ["f_sec_a"],
            "mimeType": "image/gif",
            "size": "270",
            "md5Checksum": "md5_next_gif",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "gif_b",
            "name": "next.gif",
            "parents": ["f_sec_b"],
            "mimeType": "image/gif",
            "size": "270",
            "md5Checksum": "md5_next_gif",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # 5. Shortcut to folder containing only collaborator-owned subfolders
        # must NOT be flagged as an empty-folder shortcut.
        {
            "id": "f_collab_populated",
            "name": "Prior Homes",
            "parents": ["f_shared_root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_collab_child",
            "name": "Partner Photos",
            "parents": ["f_collab_populated"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": False,
            "owners": [{"me": False, "emailAddress": "partner@gmail.com"}],
        },
        {
            "id": "sc_to_collab_populated",
            "name": "Prior Homes",
            "parents": ["f_shared_root"],
            "mimeType": "application/vnd.google-apps.shortcut",
            "shortcutDetails": {"targetId": "f_collab_populated"},
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # 6. Genuine personal duplicate outside protected trees IS still caught.
        {
            "id": "real_dup_orig",
            "name": "Manual.pdf",
            "parents": ["f_hobby"],
            "mimeType": "application/pdf",
            "size": "50000",
            "md5Checksum": "md5_real_dup",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "real_dup_copy",
            "name": "Manual (1).pdf",
            "parents": ["f_hobby"],
            "mimeType": "application/pdf",
            "size": "50000",
            "md5Checksum": "md5_real_dup",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # Unshared root folder so personal_scoped_items is small (<20%)
        {
            "id": "f_unshared_empty",
            "name": "Empty Root Folder",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
    ]

    cands = drive_helper.build_mission_candidates(
        items,
        mission="clutter",
        owner_email="owner@gmail.com",
        include_shared=True,
    )
    cand_ids = {c["file_id"] for c in cands}
    self.assertNotIn("user_comic_copy", cand_ids)
    self.assertNotIn("birth_cert_frozen", cand_ids)
    self.assertNotIn("dll_x86", cand_ids)
    self.assertNotIn("dll_x64", cand_ids)
    self.assertNotIn("ini_x86", cand_ids)
    self.assertNotIn("ini_x64", cand_ids)
    self.assertNotIn("gif_a", cand_ids)
    self.assertNotIn("gif_b", cand_ids)
    self.assertNotIn("sc_to_collab_populated", cand_ids)
    self.assertIn("real_dup_copy", cand_ids)
    self.assertIn("f_unshared_empty", cand_ids)

    # verify_plan must also refuse trashing inside a frozen legal packet even
    # when pillar != 10 (hard backstop).
    frozen_check = drive_helper.verify_plan({
        "mission": "clutter",
        "allow_shared_folders": True,
        "items": [{
            "file_id": "birth_cert_frozen",
            "name": "Birth Certificate Certified Copy.jpg",
            "folder_path": "SharedMain/Immigration/Naturalization",
            "ownedByMe": True,
            "in_shared_folder": True,
            "action": "trash",
            "pillar": 3,
        }],
    })
    self.assertFalse(frozen_check["valid"])

    # Default summary (include_shared=False) sets mostly_shared_drive=True.
    summary = drive_helper.run_summary(
        items, owner_email="owner@gmail.com", include_shared=False
    )
    self.assertTrue(summary["mostly_shared_drive"])
    self.assertGreater(summary["shared_items_skipped"], 15)

  def test_names_privacy_drafts_loose_and_sandbox_state_dir_guards(self):
    items = [
        # 1. HTML gallery double-extension image must NOT be renamed (breaks HTML)
        {
            "id": "f_gallery_root",
            "name": "ROOT_DATA",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_gallery_html",
            "name": "HTML",
            "parents": ["f_gallery_root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "gallery_img_dup_ext",
            "name": "station.JPG.jpg",
            "parents": ["f_gallery_html"],
            "mimeType": "image/jpeg",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # 2. Unfiled external Shared-with-me public sheet must NOT be flagged
        # in privacy mission even when include_shared=True and canShare=True.
        {
            "id": "swm_unfiled_public",
            "name": "Friend Trip Expenses",
            "parents": [],
            "mimeType": "application/vnd.google-apps.spreadsheet",
            "ownedByMe": False,
            "owners": [{"me": False, "emailAddress": "friend@example.com"}],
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
        # 3. Drafts false-positive guards:
        # 3a. Folder already named *Archive* (with suffix)
        {
            "id": "f_ai_archive",
            "name": "90_AI_Workspace_Archive (Raw, Unverified)",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "arch_v1",
            "name": "Summary v1.pdf",
            "parents": ["f_ai_archive"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "arch_v2",
            "name": "Summary v2.pdf",
            "parents": ["f_ai_archive"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # 3b. Concise vs Detailed companion pair (audience_or_length_variant)
        {
            "id": "f_summaries",
            "name": "Summaries",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "sum_concise",
            "name": "2025-05-14 - Summary - Concise.pdf",
            "parents": ["f_summaries"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "sum_detailed",
            "name": "2025-05-14 - Summary - Detailed.pdf",
            "parents": ["f_summaries"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # 3c. Distinct dated meeting notes logs
        {
            "id": "f_meetings",
            "name": "Advisor",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "mtg_old",
            "name": "2024-04 Advisor Meeting Notes",
            "parents": ["f_meetings"],
            "mimeType": "application/vnd.google-apps.document",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "mtg_new",
            "name": "2026-12-18 Advisor Meeting Notes",
            "parents": ["f_meetings"],
            "mimeType": "application/vnd.google-apps.document",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # 3d. Frozen H-1B checklist folder with prefixed year/title
        {
            "id": "f_h1b_proc",
            "name": "2018 H1B process",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "h1b_doc_1",
            "name": "Support_Letter-signed.pdf",
            "parents": ["f_h1b_proc"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "h1b_doc_2",
            "name": "Support_Letter_2018_12_13-signed.pdf",
            "parents": ["f_h1b_proc"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        # 4. Dated leaf project folder with a non-auxiliary subfolder must NOT
        # be swept into Unsorted Items by the loose mission.
        {
            "id": "f_dated_case",
            "name": "2026-11 Dental Crown Case",
            "parents": ["root"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "f_cbct_sub",
            "name": "2026-12-21 3D CBCT Scan",
            "parents": ["f_dated_case"],
            "mimeType": "application/vnd.google-apps.folder",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "case_f1",
            "name": "2026-12-21 Evaluation Report.pdf",
            "parents": ["f_dated_case"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "case_f2",
            "name": "2026-12-21 Treatment Plan.pdf",
            "parents": ["f_dated_case"],
            "mimeType": "application/pdf",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "case_f3",
            "name": "2026-12-21 Payment Slip.jpg",
            "parents": ["f_dated_case"],
            "mimeType": "image/jpeg",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
        {
            "id": "case_f4",
            "name": "2026-12-21 Consult Receipt.jpg",
            "parents": ["f_dated_case"],
            "mimeType": "image/jpeg",
            "ownedByMe": True,
            "owners": [{"me": True, "emailAddress": "owner@gmail.com"}],
        },
    ]

    self.assertEqual(
        drive_helper.build_mission_candidates(
            items, mission="names", owner_email="owner@gmail.com"
        ),
        [],
    )
    self.assertEqual(
        drive_helper.build_mission_candidates(
            items,
            mission="privacy",
            owner_email="owner@gmail.com",
            include_shared=True,
        ),
        [],
    )
    self.assertEqual(
        drive_helper.build_mission_candidates(
            items, mission="drafts", owner_email="owner@gmail.com"
        ),
        [],
    )
    self.assertEqual(
        drive_helper.build_mission_candidates(
            items, mission="loose", owner_email="owner@gmail.com"
        ),
        [],
    )

    # 5. default_state_dir() falls back to tempfile dir if app-data is read-only.
    with (
        mock.patch.dict(
            os.environ,
            {"ANTIGRAVITY_APP_DATA_DIR": "/nonexistent-ro-root"},
            clear=False,
        ),
        mock.patch("os.makedirs", side_effect=PermissionError("read-only")),
    ):
      os.environ.pop("GDRIVE_HELPER_STATE_DIR", None)
      fallback = drive_helper.default_state_dir()
    self.assertEqual(
        fallback, os.path.join(tempfile.gettempdir(), "gdrive_helper_state")
    )


if __name__ == "__main__":
  unittest.main()
