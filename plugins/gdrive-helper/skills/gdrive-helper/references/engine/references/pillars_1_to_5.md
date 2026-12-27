# Pillars 1 to 5: Security, Orphans, Deduplication, Pointers, and Junk

Deep-dive playbooks for Pillars 1 through 5 of the `gdrive-helper` Expert Mode engine. Always prefer
running `python3 scripts/audit_drive.py --mode <mode>` first, and invoke bare
`gdrive` (never raw `plugin_data/gdrive/bin/` paths) so Antigravity injects
credentials automatically.

--------------------------------------------------------------------------------

## Pillar 1: Security and Privacy Hardening (`--mode public`, `--mode shared-with-me`)

Identify and revoke publicly link-shared (`anyoneWithLink` / `anyoneCanFind`),
stale external collaborator permissions, or employer operational files leaked
into a personal Drive.

1.  **Audit**:

    ```bash
    python3 scripts/audit_drive.py --mode public --json
    python3 scripts/audit_drive.py --mode shared-with-me --json
    ```

2.  **Triage by Risk Tier**:

    -   **Tier 1A (Critical PII / Legal IDs / Financial)**: Vehicle titles,
        driver's licenses, insurance, tax records, medical files. Revoke
        immediately.
    -   **Tier 1B (World-Writable Files)**: Any file where `anyoneWithLink` has
        role `writer`. Public users can overwrite or inject malicious content.
        Revoke immediately.
    -   **Tier 1C (Private Personal Files)**: Debt logs, resumes, medical
        claims, sensitive family docs. Revoke public links.
    -   **Tier 1D (Past Events and Media)**: Completed party sheets,
        game/activity packets, hobby inventories. Revoke links.
    -   **Tier 2 (Web-Discoverable Files)**: Files with
        `visibility = 'anyoneCanFind'` (`allowFileDiscovery = true`, indexed in
        search). Revoke discoverability.
    -   **Tier 3 (Inherited Folder Shares)**: Folders sharing access downward to
        child documents. Revoke at folder root to secure all children in one
        command.

3.  **Revocation Commands**:

    ```bash
    gdrive mutate remove-permission <FILE_ID> anyoneWithLink
    # If web-discoverable:
    gdrive mutate remove-permission <FILE_ID> anyone
    ```

4.  **Employer Operational File Leak Detection (Personal Drive vs. Work
    Drive)**:

    -   Scan personal `@gmail.com` folders (`Work/`, `Documents/Work/`,
        `Learn/`) for internal employer operational artifacts (`Postmortem`,
        `On-duty`, `Runbook`, `Incident Review`, `Onboarding Plan`, `Snippets`)
        as distinct from legitimate personal HR/compensation/patent records
        (offer letters, W-2s, paystubs, stock grants, personal CVs, invention
        patents).
    -   Optionally pass employer-specific keywords at runtime via the
        `GDRIVE_CORP_LEAK_REGEX` environment variable without embedding employer
        tool names in skill files.
    -   When employer operational docs are found in a personal Drive, migrate
        them to the work account (or confirm canonical work copies exist),
        remove their links from personal index docs, and trash the personal
        Drive copies so work artifacts do not remain on consumer storage.

5.  **Collaborator-Owned Public Link Hardening (`collaborator_public_shares`)**:

    -   Partner- or household-owned files (`ownedByMe = false`) frequently carry
        accidental `anyoneWithLink` (`reader` or world-writable `writer`)
        exposure while granting the user editor sharing rights
        (`capabilities.canShare = true`).
    -   When a collaborator file is world-writable (`anyoneWithLink: writer`)
        and the user is not yet listed as a named `type='user'` collaborator on
        its ACL, add the user as a named `writer` first
        (`POST /drive/v3/files/{fileId}/permissions?sendNotificationEmail=false`)
        before revoking `anyoneWithLink`.

6.  **`Shared with me` Triage (`--mode shared-with-me`)**:

    -   The Drive Web UI (`https://drive.google.com/drive/shared-with-me`)
        queries `sharedWithMe = true and trashed = false and not 'me' in owners`
        ordered by `sharedWithMeTime desc`, whereas a raw REST API query
        `sharedWithMe = true` also returns user-owned files that retain a
        historical pre-transfer `sharedWithMeTime`.
    -   Classify non-owned `Shared with me` items into 4 action buckets:
        -   **Bucket A (`already_organized_in_drive`)**: Items already parented
            inside `My Drive`, targeted by a `0 B` shortcut, or folders whose
            active children are all shortcut-linked. Keep as-is.
        -   **Bucket B (`collaborator_public_link_exposures`)**: Partner/trusted
            collaborator files with `anyoneWithLink` and `canShare = true`.
            Revoke `anyoneWithLink` (after adding a named `writer` ACL if
            world-writable).
        -   **Bucket C (`unlinked_collaborator_items`)**: Valuable partner,
            family, or class files not yet linked into `My Drive`. Connect into
            canonical domain folders via `0 B` shortcuts (stripping trailing
            whitespace and disambiguating colliding folder shortcut names such
            as `Taxes (Partner)`).
        -   **Bucket D1 vs. D2 (`removable_via_api_direct_acl` vs.
            `link_opened_web_ui_only`)**: Stale third-party items carrying a
            direct `type='user'` ACL (`my_permission_id`) can have their ACL
            revoked via `DELETE /drive/v3/files/{fileId}/permissions/{myPermId}`
            (which also removes the item from `Shared with me` when the file is
            not publicly link-readable; also check
            `unsubscribed_lingering_direct_acl` for items previously dismissed
            in the Web UI that still retain a direct user ACL). Link-opened
            items without a direct user ACL (`direct_acl = false`) can only be
            dismissed in the Drive Web UI (`Delete` key), because the public
            Drive v3 API does not expose an endpoint to hide link-opened items.

--------------------------------------------------------------------------------

## Pillar 2: Hidden Orphan Recovery (`--mode orphans`)

Identify and restore files that consume storage quota or belong to the user but
are unreachable when browsing from `My Drive` (`root`).

1.  **Three Classes of Unreachable Items**:
    -   **2A (`parents=None`, `spaces=['drive']`)**: Unparented personal
        documents or orphaned desktop backup trees (`My Laptop/Desktop`). Rescue
        unique personal files into canonical folders before trashing
        empty/link-only backup shells.
    -   **2B (Owned Items Trapped in Unlinked External Folders)**: Files where
        `'me' in owners`, `trashed = false`, and the parent folder is owned by
        an external account that is not linked in the user's `root` hierarchy.
        Create a `0 B` folder shortcut to the external parent folder (if shared
        project context matters) or move the user-owned file directly into a
        canonical user folder.
    -   **2C (`parents=None`, `spaces=['drive', 'photos']`)**: Legacy 2014-2018
        Google Photos-Drive bridge media orphaned when the `Google Photos`
        folder was deleted. Re-parent into a dedicated camera-roll folder (for
        example, `Photos/celular`) via `addParents`.
2.  **Rescue Command**:

    ```bash
    gdrive mutate mv <FILE_ID> <CANONICAL_FOLDER_ID>
    ```

--------------------------------------------------------------------------------

## Pillar 3: Binary, Stream, Archive, and PSD Layer Deduplication (`--mode duplicates`)

Eliminate redundant binary and media stream copies while preserving access and
protecting collaborator-owned files.

1.  **MD5 Inventory**:
    -   Group files by `md5Checksum` (available when running with
        `GCLI_ACCESS_TOKEN` or `token.json`). Only binary files (PDFs, images,
        videos, audio, Office docs) have MD5 checksums; native Google
        Docs/Sheets do not.
2.  **Resolution Rules**:

    -   **3A (Split Duplicate Folder Trees)**: When two folders represent the
        same logical entity, merge unique scans into the canonical folder, trash
        exact MD5 duplicates, and trash the emptied duplicate folder tree.
    -   **3B (Cross-Folder and Co-Owner Exact Binary Duplicates)**:

        -   Keep the file in the most logical canonical directory, create a
            `0 B` shortcut in secondary project directories if cross-referencing
            is needed, and trash the duplicate binary:

            ```bash
            gdrive mutate create-shortcut <CANONICAL_FILE_ID> <SECONDARY_FOLDER_ID>
            gdrive mutate trash <DUPLICATE_FILE_ID>
            ```

        -   **Co-Owner Duplicate Protection**: If an exact MD5 duplicate group
            contains both a user-owned file and a collaborator-owned file in a
            shared folder, **always keep the collaborator-owned file**
            (appending `.pdf` in-place if extensionless) and trash only the
            user-owned duplicate.

    -   **3C (Same-Folder Near-Duplicates and "The 3 Critical Saves")**:

        -   Identify filenames containing `copy`, `(1)`, `(2)`, `[1]`-`[4]`,
            `OBSOLETE`, or minor spacing differences.
        -   **NEVER trash same-folder near-duplicates when `md5Checksum` differs
            without byte-level content verification**:
            1.  *Save #1 (Misnamed Sequential Invoices with Identical Byte
                Size)*: Two files in the same folder with nearly identical names
                and identical byte size but different MD5s can be distinct
                sequential invoices where the second file was misnamed on save.
                Inspect via `pdftotext` or raw PDF text operators to reveal the
                true invoice number/date and rename in-place.
            2.  *Save #2 (Bracketed `[1]`-`[N]` Multi-Account Financial
                Packets)*: In financial/retirement folders, bracketed suffixes
                (`Statement[1].pdf`-`[4].pdf`) often belong to a second account
                (e.g., Traditional IRA vs. Roth IRA). Verify account numbers via
                `pdftotext` and disambiguate filenames instead of trashing.
            3.  *Save #3 (Superseded `"In Progress"` Drafts vs. `SIGNED` Finals
                and Expired Secure-Envelope Wrappers)*: Verify identical page
                counts (`pdfinfo`) and matching loan/contract IDs (`pdftotext`)
                before trashing unsigned drafts or expired `.html` secure
                envelope wrappers.

    -   **3D (Editable Source + Final `.pdf` Pairs vs. True Redundancies)**:

        -   **Keep both** when an authored `.docx` or Google Doc sits alongside
            its exported `.pdf` (editability vs. fixed layout).
        -   **Trash only true redundancies**: `0`-word/`0`-row empty native
            stubs, exact cell-identical native spreadsheet imports of static
            bank `.xls` exports, or verified superseded unsigned pre-signature
            drafts sitting beside the countersigned `.pdf`.

    -   **3E (Audio/Video Stream-Level Deduplication)**:

        -   Conference recorders often save an audio-only `.mp4` alongside the
            muxed video+audio `.mp4`. Prove bit-exact AAC stream equivalence
            before trashing the audio-only `.mp4`:

            ```bash
            ffmpeg -v error -i audio_only.mp4 -vn -acodec copy -f adts - | sha256sum
            ffmpeg -v error -i video_and_audio.mp4 -vn -acodec copy -f adts - | sha256sum
            ```

    -   **3F (Photoshop `.psd` Per-Layer, Cross-PSD, and Sibling Export
        Deduplication)**:

        1.  *External sibling `.png`/`.tif`/`.jpg` matching internal layer
            `psd[1..N]`*: Compare decoded pixel SHA-256
            (`magick identify -format "[%s] %wx%h %#\n" file.psd`).
        2.  *External sibling matching composite `psd[0]`*: Keep the layered
            working master and trash redundant flattened exports (outside
            numbered painting progression series).
        3.  *Cross-PSD subset redundancy*: Trash a single-layer `.psd` whose
            decoded pixel SHA-256 is 100% preserved inside a multi-layer sibling
            `.psd`.
        4.  *Internal duplicate layer stripping*: Only deduplicate when bounds,
            blend mode, opacity, clipping, and normalized channel hashes are
            100% identical, `w_l > 0 and h_l > 0`, and no
            adjustment/text/effects blocks exist (normalizing 100%-opaque alpha
            channel `-1`, preferring the visible layer).

    -   **3G (Unpacked `.zip` / `.rar` Archive Redundancy Verification)**:

        -   Verify 100% non-OS-junk member MD5 / CRC-32 match against active
            unpacked files before trashing an archive.
        -   Create a `0 B` shortcut for any member whose canonical copy lives in
            another folder before trashing the `.zip`.
        -   Eliminate password-locked archival `.zip` traps
            (`flag_bits & 1 != 0`) once all members are verified unencrypted in
            `Archive/`.
        -   Unpack opaque single-file resume/ticket `.zip` wrappers directly
            into the parent folder, verify MD5/size, then trash the `.zip`.

    -   **3H (Format-Agnostic Content, Pixel, and Cell Deduplication)**:

        -   Compare decoded pixel SHA-256 (`magick identify -format "%#"`),
            extracted PDF raster images (`pdfimages -png`), normalized
            `pdftotext` text, `.docx` `word/media/*` hashes, and Excel cell
            values when distinct MD5s hide identical content.

--------------------------------------------------------------------------------

## Pillar 4: Pointer, Shortcut, `README` Sync, and Ownership Transfers (`--mode pointers`)

1.  **4A (Circular, Broken, Empty-Target, Drifted-Name, and Inaccessible
    Shortcuts)**:
    -   **Circular Shortcuts**: Trash any shortcut pointing to one of its own
        ancestors.
    -   **Broken Shortcuts**: Trash shortcuts whose target is missing or
        `trashed = true`.
    -   **Empty-Target ("Dead Folder") Shortcuts**: Trash shortcuts targeting an
        active folder that now has `0` active children.
    -   **Drifted Shortcut Names (`shortcut.name != target.name`)**: Synchronize
        in-place via `gdrive mutate rename <SHORTCUT_ID> "<TARGET_NAME>"`.
        Exempt intentional contextual aliases tagged with `#shortcut-alias` in
        their Drive `description`, as well as `YYYY Form ...` shortcuts residing
        under a `Taxes/` folder tree.
    -   **Inaccessible Shared-Container Shortcut Targets (Guardrail 6)**: Detect
        shortcuts inside shared containers whose `targetId` points to a private
        file lacking collaborator access, and grant at least `reader` access on
        the target file.
2.  **4B (Stale File ID and Path Synchronization in Markdown `README` Docs)**:
    -   After renames, folder flattening, cross-account migrations, or in-place
        media conversions, update companion `README*.md` docs in-place via
        `gdrive mutate update <README_ID> <updated_file.md>`.
3.  **4C (Accepting Pending Same-Domain Ownership Transfers)**:
    -   Accept `pendingOwner: true` transfers via Drive v3 Permissions API:
        `PATCH
        /drive/v3/files/{fileId}/permissions/{permId}?transferOwnership=true`
        with JSON body `{"role": "owner"}`.

--------------------------------------------------------------------------------

## Pillar 5: OS, Camera, Web-Asset, Mobile Backup, and App Cache Junk (`--mode junk`)

Purge junk created by OS sync clients, cameras, legacy photo managers, web
browsers, mobile backup apps, and stale installers (`Thumbs.db`, `desktop.ini`,
`.DS_Store`, `.textClipping`, `~$*`, `.lnk`, `.picasa.ini`, `Folder.jpg`,
`AlbumArtSmall.jpg`, Canon `M01*.CTG`, `_notes`, `images.dfv`, `.lrdata`,
`previews.db`, `root-pixels.db`, `.pkg`/`.dmg`, `SMS Backup*`).

```bash
python3 scripts/audit_drive.py --mode junk --json
# Targeted spot-checks with valid bare gdrive flags:
gdrive readonly search --name-exact "Thumbs.db" --json
gdrive readonly search --name-exact ".DS_Store" --json
gdrive readonly search --name-contains ".CTG" --json
```

**Mandatory Preservation Rules**:

-   **Canon GPS Tracks**: Inside `CANONMSC`, strictly preserve any
    `CANONMSC/GPS/*.LOG` or `*.gpx` tracks and move them into the corresponding
    trip folder before trashing `CANONMSC`.
-   **Picasa Collages**: Inspect `.cxf` files before trashing; preserve `.cxf`
    files inside `Collages` or containing `<collage version="2">` XML.
-   **SketchUp `AutoSave_*.skp` vs. `.skb`**: Trash `.skb` backups only when
    provably older than the canonical `.skp`; preserve `AutoSave_*.skp` when its
    revision timestamp is newer than the master (prefixing `YYYY-MM-DD`).
-   **3D-Printing Model Folders**: When flagging orphaned browser
    `"Web Page, Complete"` `*_files` folders lacking a sibling `.htm`/`.html`,
    exempt 3D-printing model folders ending in `-model_files`.
-   **Android `SMS Backup & Restore` and Apple Notes IMAP Sync**: Rescue curated
    photo subfolders (`MMS_Photos`) before trashing multi-GB `sms-*.xml` /
    `calls-*.xml` dumps. For Apple Notes Gmail IMAP autosaves
    (`X-Uniform-Type-Identifier: com.apple.mail-note`), group by
    `X-Universally-Unique-Identifier`, keep only the latest revision, graduate
    enduring notes to Google Docs, and purge superseded autosaves.
