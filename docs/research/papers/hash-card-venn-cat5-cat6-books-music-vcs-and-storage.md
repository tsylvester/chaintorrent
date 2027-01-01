# Primary-Source Evidence Capture: Categories 5 & 6 — Book/Audiobook & Music Storefronts, Version Control, and Cloud Storage

- **Evidence ID:** `E-HC-VENN-04`
- **Research Area / Question:** `hash-card` / `Q-TOP-PLATFORM-VENN-SURVEY`
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (EDItEUR ONIX 3.0/3.1, W3C EPUB 3.3, Kindle KDP / Audible ACX, DDEX ERN, MusicBrainz / Bandcamp / Apple Music, Git / GitHub / GitLab REST APIs, Google Drive API v3, and Dropbox API v2 examined via `search_web`)

---

## 1. Category 5 — Book, Audiobook, and Music Store Schemas

### 1.1 EDItEUR ONIX for Books 3.0 / 3.1, W3C EPUB 3.3, and Kindle KDP / Audible ACX
- **Source Identity & Version:** EDItEUR ONIX for Books Release 3.0 / 3.1 (`https://www.editeur.org/83/Overview/`), W3C Recommendation *EPUB 3.3* Package Document (`https://www.w3.org/TR/epub-33/`, 25 May 2023), and Amazon Kindle Direct Publishing (KDP) / Audible Audiobook Creation Exchange (ACX) Submission Requirements (`https://kdp.amazon.com/en_US/help/`, `https://www.acx.com/help/`).
- **Examined Fields & Limits:**
  - **EDItEUR ONIX 3.0 / 3.1 Product Record:**
    - `<ProductIdentifier>`: `<ProductIDType>` (`15` = `ISBN-13` / `GTIN-13`) + `<IDValue>`.
    - `<DescriptiveDetail>`: `<TitleDetail>` (distinctive title, subtitle, collection/series part numbers), `<Contributor>` (`<SequenceNumber>`, `<ContributorRole>` from Codelist 17 e.g. author/editor/illustrator/translator/narrator, `<PersonName>`), `<Language>` (BCP 47), `<Extent>` (page count or audio duration), `<Subject>` (`SubjectSchemeIdentifier`: `04` = `BISAC`, `93` = `Thema`, plus keywords), `<Audience>` / `<AudienceRange>` (age/grade appropriateness).
    - `<CollateralDetail>`: `<TextContent>` discriminated by Codelist 33 `<TextType>`: **`02` = Short Description/Blurb** (retailer guidelines typically `~350` characters) vs. **`03` = Long Description**; `<SupportingResource>` (cover image, sample excerpt, audio sample).
    - `<PublishingDetail>` & `<ProductSupply>`: publisher/imprint, publication date, territorial sales rights, and commercial `<SupplyDetail>`/`<Price>` blocks decoupled from `<DescriptiveDetail>`.
  - **W3C EPUB 3.3 Package Document (`.opf`):**
    - Mandatory minimal `<metadata>`: `dc:identifier` (UUID, ISBN, or DOI URI), `dc:title`, `dc:language` (`RFC 5646` / `BCP 47`), and `<meta property="dcterms:modified">` (UTC ISO 8601 timestamp); optional `dc:creator`, `dc:contributor`, `dc:subject`, `dc:description`, `dc:rights`.
    - Mandatory `<manifest>`: exhaustive inventory of internal `<item id href media-type properties/>` resources (`application/xhtml+xml`, `text/css`, images, fonts, `nav`).
    - Mandatory `<spine>`: ordered `<itemref idref linear/>` sequence defining linear reading order across manifest items.
  - **Amazon Kindle (KDP) & Audible (ACX) Storefront Rules:**
    - Combined `Title + Subtitle`: **hard maximum `200` characters** (including spaces).
    - `Description`: **hard maximum `4,000` characters** (including permitted HTML formatting tags).
    - `ASIN`: 10-character Amazon Standard Identification Number linking Kindle, print, and Audible editions; ACX requires explicit `Narrator` credits matching spoken opening credits, per-chapter audio files (`<= 120 minutes` per file, CBR MP3 `>= 192 kbps`), and a **`1`–`5` minute retail sample audio** preview file.

### 1.2 DDEX ERN (`NewReleaseMessage`), MusicBrainz, Bandcamp, and Apple Music
- **Source Identity & Version:** DDEX Electronic Release Notification (`ERN` 4.3, `https://kb.ddex.net/implementing-each-standard/electronic-release-notification-ern/`), MusicBrainz Database Schema (`https://musicbrainz.org/doc/MusicBrainz_Database/Schema`), Bandcamp Help Center (`https://get.bandcamp.help/`), and Apple Music Style & Delivery Guide.
- **Examined Fields & Structural Separation:**
  - **DDEX ERN Three-Part Graph (`ResourceList` / `ReleaseList` / `DealList`):**
    - `ResourceList`: individual `<SoundRecording>` tracks (anchored by 12-char alphanumeric `ISO 3901` **`ISRC`**, `<Duration>`, lossless WAV/FLAC master asset descriptor, and `<TechnicalSoundRecordingDetails>` preview start/duration), `<Image>` cover art, and `<Text>` lyrics/booklets.
    - `ReleaseList`: `<Release>` product (album, EP, single) anchored by 12/13-digit **`UPC` / `EAN` / `GRid`**, `<DisplayTitleText>`, `<DisplayArtist>` & `<ResourceContributor>` (primary/featured artists, composers, lyricists, producers, engineers), `<Genre>`, `<PLine>` / `<CLine>` copyright notices, `<ParentalWarningType>` (`Explicit`, `ExplicitContentEdited`, `NoAdviceAvailable`, `NotExplicit`), and ordered track/disc sequence.
    - `DealList`: commercial `<ReleaseDeal>` terms (territories, subscription streaming vs. permanent download rights, retail price tiers, pre-order/takedown validity windows) completely separated from `ResourceList` and `ReleaseList`.
  - **Bandcamp & MusicBrainz:** Bandcamp pairs album/track `UPC` & `ISRC` metadata with lossless (`FLAC`/`ALAC`/`WAV`) buyer downloads, public lossy (`MP3`) streaming previews, track-level lyrics/credits, and bundled PDF digital booklets/liner notes; MusicBrainz links `Recording` (`ISRC`), `Release` (`UPC`/barcode), `Release Group`, `Work` (`ISWC`), and `Artist` (`MBID` / `ISNI`).

---

## 2. Category 6 — Version Control Systems (VCS) and Cloud Storage Schemas

### 2.1 Git Object Model, GitHub REST API, and GitLab REST API (`Repository`, `Commit`, `Tree`, `Release`)
- **Source Identity & Version:** GitHub REST API (`https://docs.github.com/en/rest/repos/repos`, `https://docs.github.com/en/rest/releases/releases`, `https://docs.github.com/en/rest/git/trees`, `git/commits`) and GitLab REST API v4 (`https://docs.gitlab.com/ee/api/releases/`).
- **Examined Fields & Limits:**
  - **Low-Level Git Content-Addressed DAG (`Commit`, `Tree`, `Blob`, `Tag`):**
    - `Commit`: identified by cryptographic `sha` (SHA-1 or SHA-256), binding root `tree` `sha`, `parents[]` (`0` for root, `1` for linear, `>= 2` for merge DAG), `author` (`name`, `email`, `date`), `committer` (`name`, `email`, `date`), optional cryptographic signature (`gpgsig` / SSH signature), and `message` (conventionally first-line subject headline + blank line + extended body).
    - `Tree`: array of directory entries `{ path, mode ("100644"|"100755"|"040000"|"120000"|"160000" submodule), type ("blob"|"tree"|"commit"), sha, size }`.
  - **Repository / Project Metadata:**
    - `name`, `full_name` (`namespace/repo`), `visibility` (`public | private | internal`).
    - `description`: concise repository summary blurb (nullable plain text, typically kept `<= 255`–`350` characters for UI display).
    - `topics`: array of discovery tags; GitHub enforces **at most `20` topics**, each **at most `50` characters** (`[a-z0-9-]`).
    - `license`: `{ key, name, spdx_id, url }` (`spdx_id` holds SPDX identifier or `NOASSERTION` for bespoke/unrecognized licenses), paired with repository `README.md` for long-form documentation.
  - **Release Objects (GitHub & GitLab):**
    - `tag_name` (required Git tag, e.g., `v1.0.0`), `target_commitish` / `commit.id`, `name` (release title), `body` / `description` (Markdown release notes), `draft: bool`, `prerelease` / `upcoming: bool`, `created_at`, `published_at` / `released_at`, `author`.
    - `assets`: downloadable binary attachments; GitHub `assets[]` binds `{ name, label, content_type (MIME), size (bytes), browser_download_url }`, while GitLab `assets` separates auto-generated `sources[]` (`zip`, `tar.gz` URLs) from `links[]` (`{ name, url (http/https/ftp), direct_asset_path, link_type: "other"|"runbook"|"image"|"package" }`).

### 2.2 Google Drive API v3 (`Files` Resource) and Dropbox API v2 (`FileMetadata`)
- **Source Identity & Version:** Google Drive API v3 `Files` & `Permissions` Reference (`https://developers.google.com/drive/api/v3/reference/files`) and Dropbox HTTP API v2 `files/FileMetadata` & Content Hash Specification (`https://www.dropbox.com/developers/documentation/http/documentation#files-file_metadata`, `https://www.dropbox.com/developers/reference/content-hash`).
- **Examined Fields & Limits:**
  - **Google Drive `Files` Resource:**
    - `id` (opaque file/folder ID), `name` (filename), `description` (optional user summary), `mimeType` (RFC 6838 IANA media type or `application/vnd.google-apps.*` container type), `size` (bytes), `sha256Checksum` & `md5Checksum` (populated for binary files), `createdTime`, `modifiedTime`.
    - Hierarchy & versioning: `parents[]` (parent folder IDs), `version` (monotonic metadata/content counter), `headRevisionId` (specific binary revision pointer).
    - Preview & access control: `thumbnailLink` (short-lived preview URL), `permissions[]` (`role: owner | organizer | fileOrganizer | writer | commenter | reader`, `type: user | group | domain | anyone`).
  - **Dropbox `FileMetadata`:**
    - `id`, `name`, `path_lower` / `path_display`, `size` (bytes), `client_modified`, `server_modified`, `is_downloadable`.
    - `rev`: opaque alphanumeric revision identifier updating on both content writes and path moves/renames.
    - `content_hash`: deterministic two-level block hash (**file split into `4 MiB` blocks -> SHA-256 over each block -> SHA-256 over concatenated 32-byte block digests**), enabling content verification without full download while Sharing API (`file_members`, shared-folder ACLs) manages private access separately from file hashes.

