# Edge Cases, Safety Rules & Plain-English Translation Guide

This reference bridges `gdrive-helper`'s friendly, everyday conversation with
the deep 10-pillar engineering rules in
[engine/ENGINE_REFERENCE.md](engine/ENGINE_REFERENCE.md).

--------------------------------------------------------------------------------

## 1. Hard Safety Guardrails (Enforced Automatically by `verify-plan`)

1.  **Personal Ownership Only (`ownedByMe == True`)**:
    -   `drive_helper.py` refuses to trash, rename, move, or alter permissions
        on any file owned by someone else.
    -   If an identical duplicate exists between a file owned by the user and a
        file owned by a partner or collaborator, always keep the partner's copy
        and only trash the user's extra copy (Pillar 3B / Guardrail 2).
2.  **Shared Folders Skipped by Default (`--exclude-shared-folders`)**:
    -   Any folder that is shared with another person (or has link sharing
        enabled) and all files/subfolders inside it are excluded from automatic
        scans unless the user explicitly asks to inspect that specific folder.
3.  **Reversible Trash Only (Never Permanent Delete)**:
    -   Never run `gdrive mutate delete` or `gdrive mutate empty-trash`. Every
        removal uses `gdrive mutate trash`, which is recoverable from Google
        Drive Trash for 30 days and logged in `undo_log.jsonl`.
4.  **Google Photos Zero-Quota Bridge Protection (Pillar 9 Tier 1)**:
    -   Never trash photos or videos that belong to `spaces=['drive', 'photos']`
        with `quotaBytesUsed = 0`. Trashing them frees `0 B` of storage and can
        remove the photo from Google Photos.
5.  **Document Drafts & Legal Packets Are Never Trashed (Pillar 10)**:
    -   When tidying multiple drafts (`v1`, `v2`, `Draft`, `FINAL`), older
        drafts are moved into an `Older Drafts` subfolder (never trashed).
    -   Files inside legal/application folders (`Immigration`, `GreenCard`,
        `H1B`, `Applications`, `Evidence`) are historical as-filed records and
        are never consolidated or moved.

--------------------------------------------------------------------------------

## 2. Tricky File Situations & How to Explain Them Simply

Situation                                                                                                    | Rule in `ENGINE_REFERENCE.md`                       | What to Do & How to Explain It to the User
:----------------------------------------------------------------------------------------------------------- | :-------------------------------------------------- | :-----------------------------------------
**Two files with `(1)` or `[1]` in the name, but different file contents**                                   | **Pillar 3C ("The 3 Critical Saves")**              | Do **not** assume they are duplicates! Peek inside both files (`drive_helper.py peek`). Often `[1]` and `[2]` are statements for two different accounts (e.g., Checking vs. Savings, or Roth vs. Traditional IRA) or sequential invoices that were misnamed when saved. Rename each one clearly instead of trashing.
**A Word document (`.docx` / Google Doc) sitting next to a `.pdf` with the same name**                       | **Pillar 3D (Editable Source + Final PDF Pairs)**   | **Keep both!** Explain: *"One is your editable Word/Google Doc version in case you ever want to make changes, and the other is the finished PDF for printing or sending, so it's best to keep both together."*
**A `.zip` file sitting next to a folder with the same name**                                                | **Pillar 3G (Unpacked Archive Verification)**       | Only suggest moving the `.zip` to Trash after verifying that every file inside the `.zip` is already unpacked in that folder. Never suggest trashing a password-locked `.zip` unless its contents are already safely saved in the folder.
**Multiple versions of a resume, contract, or project doc (`v1`, `v2`, `FINAL`)**                            | **Pillar 10 (Evolutionary Document Families)**      | Keep the newest/final version right in the main folder so it's easy to find, and offer to tuck the earlier drafts (`v1`, `v2`, `Draft`) neatly into an `Older Drafts` subfolder inside that same folder.
**Multiple AI / ChatGPT / Gemini notes on the same topic**                                                   | **Pillar 10D (`ai_synthesis`)**                     | Never automatically guess which AI note is "best" by date alone. Offer to peek at them together or keep them grouped in a subfolder so no details are lost.
**A file that belongs in two different places (e.g., a receipt needed for both `Taxes` and `Home Repairs`)** | **Core Principle 3 & Pillar 6.5 (`0 B` Shortcuts)** | Keep the real file in one main folder and create a **Shortcut** in the second folder. Explain: *"I can put a shortcut in your second folder so you can open it from either place without taking up any extra storage space."*
