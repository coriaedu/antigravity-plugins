# Pillars 6 to 10: Structure, Hygiene, Lossless Media, Photos, and Document Families

Deep-dive playbooks for Pillars 6 through 10 of the `gdrive-helper` Expert Mode engine.

--------------------------------------------------------------------------------

## Pillar 6: Structural Hierarchy, Wrapper Flattening, PARA, and Multi-Home Shortcuts (`--mode structure`)

1.  **Zero-Loose-File Container Rule**:
    -   Enforce `0` loose files in `My Drive` (`root`) and major domain
        containers (`MainDrive`, `Documents`, `Photos`, `Learn`, `Proyectos`).
        Route every loose file into its canonical domain folder.
2.  **Working-Master (`.psd`) Triage**:
    -   Confirm with the user before trashing massive `.psd` files sitting next
        to archived `.jpg`/`.tif` exports, or convert active layered `.psd`
        masters in-place to single-file layered `Tag 37724` `.tif` (Pillar 8D).
3.  **Micro-Folder Consolidation and Wrapper Flattening**:
    -   Consolidate fragmented 1-3 file top-level folders into cohesive domain
        categories.
    -   Flatten redundant intermediate wrappers (`Fotos`, single-file wrappers).
        Before flattening a nested `Fotos` folder, check whether its files are
        cropped/downscaled derivatives of full-resolution originals already in
        the parent folder.
4.  **Misleading Folder Names and Multi-Home `0 B` Folder Cross-Linking**:
    -   Always inspect child contents before routing a folder by its name.
    -   When a folder spans two domains, keep one canonical folder and create a
        `0 B` folder shortcut in the secondary domain.
5.  **Domain-Based Shared Container Architecture**:
    -   Separate **property-bound appliances and fixtures** (staying with a
        prior/sold residence) from **portable tools and appliances** (moving
        with the household).
6.  **Catch-All `Misc`/`Varios` Dissolution, Homonyms, Folder-Root Triage, and
    Virtual Tagging**:
    -   **Catch-All Folders**: Rename single-topic `Misc`/`Varios`/`OTROS`
        folders in-place to their true topic; route multi-topic contents to
        canonical sibling folders and trash the emptied catch-all wrapper.
    -   **Bilingual Homonym Trap (`Autos/Patentes`)**: In Spanish/bilingual
        hierarchies, `"Patentes"` means both vehicle license-plate tax
        (`Patentes Automotor`) and IP invention patents
        (`Patentes de Invencion`). Inspect child filenames so invention patents
        route to `Documents/Work/Patents`, not `Autos`.
    -   **Folder-Root File Triage (3 Healthy Patterns vs. Unsorted Drops)**:
        Keep files at a folder's root when they are (1) pinned overview,
        tracker, or `README` docs, (2) primary subject masters or whole-domain
        reference books beside supporting subfolders, or (3) core "Active
        Wallet" cards. Auxiliary project subfolders
        (`Superseded_Drafts_&_Prior_Quotes`, `Quotes`, `Loan (...)`, `diagrams`,
        `* photos`/`fotos`, `Older Drafts`, `Prior_Drafts`, `Archive`,
        `90_AI_Workspace_Archive`) do not count as category subfolders, so
        `YYYY-MM` project folders holding active contracts/invoices/receipts at
        root are not flagged.
    -   **OLE2 Forensic Provenance Protection**: Never trash an original binary
        Word `.doc` just because a companion Google Doc contains its transcript
        when the binary preserves original OLE2 `\x05SummaryInformation`
        creation/revision timestamps.
    -   **Virtual Folders by Tagging on Personal Accounts**: Official Drive
        Labels (`drivelabels.googleapis.com`) require paid Google Workspace. On
        personal `@gmail.com` accounts, combine `0 B` shortcuts, `#hashtag`
        tokens in `description`, and Drive API v3 `properties` /
        `appProperties`.
7.  **PARA Active Wallet vs. Archive Separation and Secret Sprawl**:
    -   Promote current IDs (`REAL ID`, active passports, naturalization
        certificates) to `Documents/IDs` root (1-click Active Wallet); move
        superseded cards to `Documents/IDs/Archive`.
    -   Detect Google Photos/Takeout wrapper folders (`Photos-3-001`,
        `Takeout*`) and raw camera scans (`PXL_*`, `IMG_*`, `Scan*`) inside ID
        folders.
    -   Consolidate cryptographic keyrings (`*.pkr`, `*.skr`, `*.asc`, `*.gpg`,
        `*.pem`, `PGP*`) and recovery keys outside hardened security folders
        into `Documents/IDs/Archive` with `0` external collaborators.

--------------------------------------------------------------------------------

## Pillar 7: Hygiene, Extensions, Chronological Dates, and Content-Aware Disambiguation (`--mode empty`, `--mode hygiene`)

1.  **7A (Empty Owned Folders)**: Trash owned folders with `0` active children
    (excluding intentionally staged empty folders verified with the user).
2.  **7B (Filename and Extension Defects)**:
    -   Append missing extensions (`.pdf`, `.jpg`, `.png`, `.webp`) to binary
        files after verifying magic bytes (`%PDF-`, `\xff\xd8\xff`, `\x89PNG`).
    -   Strip identical (`.pdf.pdf`), cross-type (`.docx.pdf`, `.jpg.pdf`), and
        trailing language (`.pdf.en`) double extensions, and repair corrupted
        archive extensions (`.zip origi`).
    -   Decode URL `+`-encoded names (`2+` plus signs between words) to normal
        spaces while preserving single `+` signs (`A+B`, `C++`).
    -   Strip browser `(1)` / `(2)` suffixes when `0` unsuffixed siblings exist
        in the same folder.
    -   Strip leading/trailing whitespace, spaces before extensions, and
        double-pasted filenames.
    -   Normalize trip/event folders to `YYYY-MM` / `YYYY-MM-DD_DD` and repair
        impossible month numbers using EXIF capture dates.
3.  **7C (Content-Aware Renaming and Embedded PDF Image Extraction)**:
    -   Inspect first-page PDF text (`pdftotext`), Excel shared strings
        (`unzip -p file.xlsx xl/sharedStrings.xml`), and image pixels to
        disambiguate `Untitled`, `downloadFile.pdf`, `Book1.xlsx`, raw
        screenshots, and sideways handwritten scans.
    -   Expand 44-character truncated DocuSign folder/PDF filenames using
        `pdftotext` headers.
    -   Verify magic bytes when Drive mislabels a genuine PDF as `text/html` or
        DICOM `.iso` as `image/x-coreldraw`, and update `--mime-type` in-place.
    -   **Embedded PDF Image Extraction**: When searching for visual evidence
        (e.g., property inspection or structural engineering photos) with no
        standalone `.jpg`/`.png` in Drive, correlate captions via `pdftotext`,
        inventory XObjects via `pdfimages -list`, extract losslessly via
        `pdfimages -png -f <p> -l <p>`, and render annotated report pages via
        `pdftoppm -png -r 150`.

--------------------------------------------------------------------------------

## Pillar 8: Lossless Media, Layered `.psd` to `.tif`, Revision Bloat, and LoC Sustainability (`--mode media`)

1.  **8A (Audio `.wav` to `.flac`)**:

    ```bash
    ffmpeg -i input.wav -c:a flac -compression_level 12 output.flac
    ffmpeg -v error -i input.wav -f s16le -acodec pcm_s16le - | sha256sum
    ffmpeg -v error -i output.flac -f s16le -acodec pcm_s16le - | sha256sum
    ```

2.  **8B and 8C (Uncompressed / Unpredicted LZW `.tif` to Deflate +
    `Predictor=2`)**:

    -   Recompress in-place using `ADOBE_DEFLATE` (`Compression=8`) +
        `Predictor=2` (`tag 317 = 2`), preserving ICC (`34675`), Photoshop
        (`34377`), XMP (`700`), and EXIF (`34665`) tags.
    -   Verify bit-exact decoded pixel SHA-256 match before calling
        `gdrive mutate update <FILE_ID> <out.tif>`.

3.  **8D (Single-File Photoshop `Tag 37724` Layered `.tif` In-Place
    Conversion)**:

    -   Convert `.psd` composite IFD `[0]` to Deflate + `Predictor=2` TIFF,
        recompress Section 4 layer channels (`cid >= -1`) with horizontal delta
        prediction + zlib level 9 (`Compression=3`) inside `Tag 37724`
        (stripping exact internal duplicate layers per Pillar 3F and preserving
        native TIFF endianness on existing layered `.tif` files).
    -   Update in-place via
        `gdrive mutate update <FILE_ID> <path.tif> --mime-type image/tiff` and
        rename `<stem>.tif` (plus any incoming `.psd` shortcuts) to preserve
        File IDs and permissions while saving ~50% storage and restoring Drive
        previews.

4.  **8E (Pinned `keepForever=True` Superseded Revision Bloat)**:

    -   Scan user-owned files (`ownedByMe = true`) for
        `int(quotaBytesUsed) > int(size) > 0`.
    -   **Backdated `modifiedTime` Guard**: Never assume `revisions[-1]` is the
        head revision when a file's `modifiedTime` was backdated. Always fetch
        `GET /drive/v3/files/{fileId}?fields=headRevisionId` and delete only
        `[r['id'] for r in revisions if r['id'] != headRevisionId]`.

5.  **8F (Library of Congress `RFS 2025-2026` Legacy De-Obsolescence and OCR)**:

    -   Convert unpreviewable legacy containers (`.mht`/`.mhtml`, `.lwp`,
        `.pages`, `.key`, `.mts`) to searchable `.pdf` or lossless-video `.mp4`
        (`-c:v copy -c:a aac -b:a 256k -movflags +faststart`), verifying
        bit-exact video stream SHA-256 on `.mts` remuxes.
    -   Inspect `/Encrypt` before trashing `.mht` companions of historical bank
        PDFs so unencrypted `.mht` files can unlock encrypted `.pdf`s in-place.
    -   For image-only scanned PDFs (`0` text bytes from `pdftotext`), inject an
        invisible (`3 Tr`) OCR layer without re-encoding page image XObjects,
        verifying 100% `pdfimages` SHA-256 identity before in-place update.

--------------------------------------------------------------------------------

## Pillar 9: Drive to Google Photos 4-Tier Overlap and EXIF Curation (`--mode photos`)

1.  **Google One Quota Breakdown**: Query
    `GET /drive/v3/about?fields=user,storageQuota` to separate Active Drive
    (`usageInDrive - usageInDriveTrash`), Drive Trash (`usageInDriveTrash`), and
    Google Photos + Gmail (`usage - usageInDrive`).
2.  **The 4 Structural Media Tiers (`spaces` and `quotaBytesUsed`)**:
    -   **Tier 1 (`spaces=['drive', 'photos']`, `quotaBytesUsed = 0`)**: Legacy
        pre-July-2019 Drive-Photos bridge files. **NEVER trash to save space**:
        frees `0 B` and risks unlinking/deleting the Google Photos copy.
    -   **Tier 2 (`spaces=['drive']`, `quotaBytesUsed = size`)**: Smartphone
        camera-roll media uploaded directly to Drive folders (charges 100% Drive
        quota even if backed up in Google Photos).
    -   **Tier 3 (`spaces=['drive']`, `quotaBytesUsed = size`)**: Dedicated
        camera and event hierarchies; support EXIF/focal-length/revision
        clustering and lossless JPEG `APP1` EXIF capture timestamp repair
        (modifying only the `APP1` segment without touching DCT scan bytes after
        `0xFFDA`, verified via `rgb24` pixel SHA-256).
    -   **Tier 4 (`spaces=['drive']`)**: Working/archival masters (redundant
        large `.png` exports next to `.tif`+`.jpg`, unpredicted LZW `.tif`,
        layered `.psd`, `.picasaoriginals`, unpaired `.NEF`/`.CR2` RAW files
        that must be preserved when `0` `.JPG` twins exist).

--------------------------------------------------------------------------------

## Pillar 10: Evolutionary Document Families and Canonical Masters (`--mode families`)

1.  **The 9 Family Archetypes**:
    -   **10A (`iteration_burst`)**: Versioned chains (`v1`, `v2`, `draft`,
        `FINAL`, `Copy of`, or >=3 same-stem dated drafts in one month). Keep
        latest master at root; move older iterations into
        `Superseded_Drafts_&_Prior_Quotes/`, `Prior_Drafts/`, or `Archive/`.
    -   **10B (`living_doc_fork`)**: Living docs cloned per event/round.
        Consolidate into one Google Doc using Tabs and Named Versions, or
        archive prior user-owned rounds into `Prior_Trips_Archive/`.
    -   **10C (`reviewer_fork`)**: Reviewer-initialed markup copies. Preserve in
        draft/era archives rather than trashing.
    -   **10D (`ai_synthesis`)**: Multi-session LLM exports. **Never auto-pick a
        canonical file by timestamp or size**: rescue trashed timeline branches
        first, verify dates against primary PDFs, synthesize a single `VERIFIED`
        master doc citing primary File IDs, and archive raw AI exports in
        `90_AI_Workspace_Archive/`.
    -   **10E (`blank_to_filled`)**: Keep executed/filled record at root;
        archive prior contract drafts (or trash verified-blank templates).
    -   **10F (`translation_variant`)**: Flag accidental double-language-code
        Google Translate outputs while preserving intentional bilingual pairs.
    -   **10G (`vendor_quote_revision`)**: Keep distinct scope options
        (`Estimate 2033-1` vs. `2033-3`) and archive superseded revisions into
        `Superseded_Drafts_&_Prior_Quotes/`.
    -   **10H (`audience_or_length_variant`)**: Keep intentional `DETAILED` and
        `Summarized` masters in `Current/`; group historical checkpoints in
        `Archive/` by era.
    -   **10I (`frozen_packet`)**: Historical legal/immigration/tax submission
        packets (`/Immigration/`, `/GreenCard/`, `/H1B/`, `/RFE/`, `/Evidence/`,
        `/Applications/`). **Never consolidate or delete**; link via `0 B`
        shortcuts.
2.  **Mandatory Scanner False-Positive Guards**:
    -   Exclude recurring chronological series (`Visit Summary`,
        `Clinical Notes`, `Statement`, `Invoice`, `Receipt`).
    -   Do not treat `final` as a version marker when followed by `payment`,
        `invoice`, `closing`, `notice`, or `bill`.
    -   Never cluster distinct option/estimate numbers.
    -   Inspect legacy `.doc` text as UTF-16LE (`strings -el`), and never flag
        pre-2021 native Google Docs reporting `size=0` as empty stubs without
        exporting text.
    -   When sibling files share `createdTime` within 60-120s (bulk migration),
        rank canonical candidates by filename date and semantic version rank.
