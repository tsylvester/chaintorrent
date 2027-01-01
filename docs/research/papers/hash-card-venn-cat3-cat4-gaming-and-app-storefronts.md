# Primary-Source Evidence Capture: Categories 3 & 4 — Gaming/Console Storefronts and Mobile/Desktop App Stores

- **Evidence ID:** `E-HC-VENN-03`
- **Research Area / Question:** `hash-card` / `Q-TOP-PLATFORM-VENN-SURVEY`
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` across Steamworks, Epic Games Store Developer Portal, Xbox / Microsoft Partner Center, Apple App Store Connect, and Google Play Developer API; **explicit partial-inaccessibility note:** internal PlayStation Partner Central publisher submission field character limits are gated behind Sony Interactive Entertainment developer NDA (recorded plainly per `evidence.md`, while public PlayStation Store Concept/Product/SKU/Entitlement architecture, IARC/ESRB/PEGI rating compliance, and public review limits `200`-char title / `4,000`-char body are `reviewed`).

---

## 1. Category 3 — Gaming and Console Storefront Schemas

### 1.1 Valve Steamworks (`AppID`, `Depots`, `Manifests`, `DLC`, `Workshop`, Storefront Copy)
- **Source Identity & Version:** Steamworks Partner Documentation (`https://partner.steamgames.com/doc/store/application/depots`, `https://partner.steamgames.com/doc/store/page/description`, `https://partner.steamgames.com/doc/store/getreviews`).
- **Examined Fields & Limits:**
  - **Application & Content Hierarchy:**
    - `AppID` (`uint32`): primary product identifier assigned to every base game, demo, tool, soundtrack, or DLC.
    - `Depots` (`DepotID`): logical file groupings mounted selectively onto customer machines by rule predicates (`OSlist`: Windows/macOS/Linux, CPU `osarch`: 32/64-bit, `language`, and owned `DLC AppID`).
    - `Manifest` (SteamPipe build output): immutable content-addressed build snapshot enumerating every file path, byte size, chunk SHA-1 hash list, and executable/symlink flags.
    - `Launch Options`: OS/arch/branch-filtered executable entrypoints, working directories, and command-line flags stored in app configuration outside the raw file chunks.
    - `DLC` & `Steam Workshop`: DLC products carry their own `AppID` with a typed parent pointer to the base game `AppID`; Workshop UGC items carry author SteamID, preview image, file/folder depot manifest, tags, and dependency Workshop IDs.
  - **Storefront Text & Media:**
    - `Short Description`: plain-text summary (no links or rich markup), **strict maximum `300` characters**, displayed at top of store page and in OpenGraph/link embeds.
    - `About This Game`: long-form rich-text/BBCode/WYSIWYG description with embedded media assets.
    - Graphical & preview assets: capsule images (header, small, main, vertical), screenshots, and public HLS/MP4 trailers (`preview` assets accessible without game ownership).
    - Age & content ratings: Steam Content Survey + regional rating board descriptors (ESRB, PEGI, USK, CERO, GRAC) + Mature Content Description text.

### 1.2 Epic Games Store (`Catalog Offer` vs. `Artifact`, `BuildPatchTool`, `IARC`)
- **Source Identity & Version:** Epic Games Store Developer Portal Documentation (`https://dev.epicgames.com/docs/epic-games-store/store-presence/manage-pages`, `manage-offers`, `manage-artifacts`, `build-patch-tool`, `ratings`).
- **Examined Fields & Limits:**
  - **Offer vs. Artifact Decoupling:**
    - `Catalog Offer`: commercial storefront entity pairing an audience item with pricing, discount rules, release/availability dates, and regional restrictions.
    - `Artifact` (`ArtifactId`): downloadable binary unit (base client, dedicated server, mod editor, or downloadable DLC; non-file entitlement add-ons omit artifacts).
    - `BuildPatchTool (BPT) Manifest`: rolling-hash chunked binary manifest enabling delta patching and integrity verification independently of storefront offer pricing.
  - **Storefront Text & Ratings:**
    - `Short Description`: **hard maximum `280` characters** across all languages (`~200` characters recommended for English UI truncation safety).
    - `Long Description` (*About* section): **hard maximum `10,000` characters** (Markdown/rich text supporting up to `30` inline images).
    - `DLC / Add-Ons`: child offers linked to the base product in the EOS catalog.
    - `IARC` (International Age Rating Coalition): mandatory global questionnaire generating regional age tiers and content descriptors (ESRB, PEGI, USK, CLASSIND, GRAC).

### 1.3 Sony PlayStation Store (`Concept -> Product -> SKU -> Entitlement`)
- **Source Identity & Version:** PlayStation Partners / PlayStation Store Compliance & Public Storefront Schema (`https://partners.playstation.net/`, `https://www.playstation.com/en-us/legal/ratings/`).
- **Examined Structure & Plainly Stated NDA Limit:**
  - **Hierarchy:** Separates `Concept` (overarching game title) -> `Product` / `SKU` (Standard Edition, Deluxe Edition, PS4/PS5 edition, or child Add-on/Season Pass) -> `Entitlement` (account-bound license granting download/play rights to one or more PKG containers).
  - **Ratings & Storefront Copy:** Requires regional rating certificates (IARC, ESRB, PEGI, CERO) + content descriptors, localized title, short description, long description, key art, screenshots, and video trailers. Exact Partner Central character caps on publisher short/long descriptions are behind Sony NDA (inaccessible primary text noted plainly); public PlayStation Store player reviews enforce **`200` characters** on review titles and **`4,000` characters** on review bodies.

### 1.4 Xbox / Microsoft Store (`Partner Center`, `Product -> SKU -> Availability`, `MSIXVC`)
- **Source Identity & Version:** Microsoft Partner Center Store Listing & GDK Documentation (`https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/create-app-store-listings`, `https://learn.microsoft.com/en-us/gaming/gdk/`).
- **Examined Fields & Limits:**
  - `Description`: required localized store description, **hard maximum `10,000` characters**.
  - `Short Description`: localized brief summary, **technical maximum `1,000` characters**, with Microsoft UI guidelines recommending **under `270` characters** to avoid storefront truncation.
  - `Title` / `Short Title`, `Release Notes` (*What's new in this version*), search keywords (max `7` terms), trailers, screenshots, poster/box art, hardware/OS minimum & recommended specs.
  - **Packaging & Commercial Model:** Encrypted `MSIXVC` / `MSIX` deployment packages targeted by device family (`Windows.Xbox`, `Windows.Desktop`); `Add-ons` (durables, consumables, DLC, subscriptions) configured separately via `XStore` SKU/Availability records; mandatory `IARC` `ageRatings`.

---

## 2. Category 4 — Mobile and Desktop App Store Schemas

### 2.1 Apple App Store (`App Store Connect` Product Page Metadata & `.ipa` Bundles)
- **Source Identity & Version:** Apple Developer App Store Connect Help & App Store Connect REST API (`AppInfoLocalization`, `AppStoreVersionLocalization`, `AgeRatingDeclaration`, `https://developer.apple.com/help/app-store-connect/reference/app-information/`).
- **Examined Fields & Limits:**
  - `Name` (App Name): **maximum `30` characters** (search-indexed).
  - `Subtitle`: **maximum `30` characters** (brief summary beneath app name, search-indexed).
  - `Promotional Text`: **maximum `170` characters** (updatable without submitting a new binary version).
  - `Description`: **maximum `4,000` characters** (plain text with line breaks).
  - `Keywords`: **maximum `100` UTF-8 bytes** (comma-separated search keywords; explicitly measured in bytes rather than characters).
  - `What's New` (Version Release Notes): **maximum `4,000` characters**.
  - **Binary, Preview & Rating Metadata:** `bundleId` (reverse-DNS identifier), `versionString`, platform/architecture Mach-O `.ipa` bundle + `Info.plist` entrypoints/entitlements, device-class `Screenshots` (up to `10` per display family) and `App Previews` (`15`–`30` second muted-autoplay preview videos), App Privacy "nutrition" disclosures, and multi-axis `AgeRatingDeclaration` questionnaire (separating cartoon/fantasy vs. realistic violence, sexual content/nudity, profanity/crude humor, alcohol/tobacco/drugs, gambling, horror/fear, and medical information into `NONE | INFREQUENT_OR_MILD | FREQUENT_OR_INTENSE`).

### 2.2 Google Play Store (`Google Play Developer API` v3 `Edits.listings` & Android App Bundles `.aab`)
- **Source Identity & Version:** Google Play Developer API `androidpublisher` v3 `Edits.listings` Resource (`https://developers.google.com/android-publisher/api-ref/rest/v3/edits.listings`) and Play Console Store Listing Guidelines.
- **Examined Fields & Limits:**
  - `language`: BCP 47 localization code (e.g., `en-US`).
  - `title`: localized app name, **hard maximum `30` characters**.
  - `shortDescription`: brief hook shown before user expands listing, **hard maximum `80` characters**.
  - `fullDescription`: detailed plain/light-formatted app overview, **hard maximum `4,000` characters**.
  - `video`: optional promotional YouTube video URL; `Edits.images` manages `icon`, `featureGraphic`, `phoneScreenshots`, `sevenInchScreenshots`, `tenInchScreenshots`, `tvBanner`, `wearScreenshots`.
  - **Binary & Compliance Metadata:** `packageName` (reverse-DNS application ID), monotonic integer `versionCode` + human `versionName`, Android App Bundle (`.aab`) multi-ABI/density/language split-APK manifest (`AndroidManifest.xml`), Data Safety disclosure schema, and `IARC` content rating certificate + regional descriptors.

---

## 3. Storefront Receipt-Verified Review Schemas (Steam, Apple App Store, Google Play)

- **Steam `IUserReviewsService/GetAppReviews` (`https://partner.steamgames.com/doc/store/getreviews`):**
  - Each review record carries `recommendationid`, `author.steamid`, `language`, `review` text, `timestamp_created`, `timestamp_updated`, `voted_up: bool` (binary positive/negative sentiment), `votes_up`, `votes_funny`, `weighted_vote_score`, `written_during_early_access: bool`, and explicit acquisition/usage provenance flags:
    - `steam_purchase: bool` (`true` if acquired via paid Steam Store transaction vs. external retail key);
    - `received_for_free: bool` (`true` if reviewer disclosed free/promotional copy);
    - `refunded: bool` (`true` if product was subsequently refunded);
    - `author.playtime_at_review` & `author.playtime_forever` (integer minutes recorded by Steam client).
- **Apple App Store `CustomerReview` & Google Play `Reviews` Resources:**
  - Both platforms gate review submission at the account level so only accounts holding a download/purchase entitlement record for `bundleId` / `packageName` can submit a review (`1`–`5` integer star `rating`/`score`, optional `title` on Apple, review `body`/`text`, `appVersion` / `appVersionCode`, `createdDate`/`lastModified`, and optional `developerResponse`).

