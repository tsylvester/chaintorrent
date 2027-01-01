# Primary-Source Evidence Capture: Storefront and Streaming Multi-Axis Self-Declarations

- **Evidence ID:** `E-HC-RATE-02`
- **Research Area / Question:** `hash-card` / `Q-SENSITIVITY-AND-QUALITY-RATING-TAXONOMY`
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (official Apple App Store Connect API, Steamworks, Epic/Xbox/PlayStation/Google Play, Twitch Helix API, and DDEX ERN specifications examined via `search_web`)

---

## 1. Apple App Store Connect API (`AgeRatingDeclaration` & 5-Tier `AppStoreAgeRating`)

- **Source Identity & Version:** Apple App Store Connect REST API `AgeRatingDeclaration.Attributes` (`PATCH /v1/ageRatingDeclarations/{id}`, `https://developer.apple.com/documentation/appstoreconnectapi/ageratingdeclaration/attributes`) and App Store Age Ratings specification (`AppStoreAgeRating`: `FOUR_PLUS`, `NINE_PLUS`, `THIRTEEN_PLUS`, `SIXTEEN_PLUS`, `EIGHTEEN_PLUS`).
- **Examined Per-Axis Intensity Enum:**
  - Current 3-level frequency/severity enum: **`NONE`**, **`INFREQUENT`**, **`FREQUENT`** (superseding deprecated legacy tokens `INFREQUENT_OR_MILD` and `FREQUENT_OR_INTENSE`).
- **Examined Multi-Axis Content & Capability Attributes:**
  - **Violence Axes (Split Across 3 Granular Attributes):**
    1. `violenceCartoonOrFantasy`: `NONE | INFREQUENT | FREQUENT`;
    2. `violenceRealistic`: `NONE | INFREQUENT | FREQUENT`;
    3. `violenceRealisticProlongedGraphicOrSadistic`: `NONE | INFREQUENT | FREQUENT` (plus `gunsOrOtherWeapons`).
  - **Sexuality & Nudity Axes (Split Across 3 Granular Attributes):**
    1. `matureOrSuggestiveThemes`: `NONE | INFREQUENT | FREQUENT` (provocative/suggestive themes short of nudity);
    2. `sexualContentOrNudity`: `NONE | INFREQUENT | FREQUENT`;
    3. `sexualContentGraphicAndNudity`: `NONE | INFREQUENT | FREQUENT`.
  - **Language / Humor Axis:**
    - `profanityOrCrudeHumor`: `NONE | INFREQUENT | FREQUENT`.
  - **Substances Axis:**
    - `alcoholTobaccoOrDrugUseOrReferences`: `NONE | INFREQUENT | FREQUENT`.
  - **Gambling & Contests Axes:**
    - `gamblingSimulated`: `NONE | INFREQUENT | FREQUENT` (virtual-currency casino simulation);
    - `gambling`: `boolean` (real-money wagering/betting; `true` mandates `18+`);
    - `contests`: `NONE | INFREQUENT | FREQUENT`;
    - `lootBox`: `boolean` (randomized virtual item purchases; `true` raises floor to at least `9+`).
  - **Horror / Fear & Medical Axes:**
    - `horrorOrFearThemes`: `NONE | INFREQUENT | FREQUENT`;
    - `medicalOrTreatmentInformation`: `NONE | INFREQUENT | FREQUENT`.
  - **Interactive / Capability Disclosures & Floor Overrides:**
    - `unrestrictedWebAccess`: `boolean` (`true` raises floor to `16+`), plus social/location/AI-chatbot disclosures;
    - **5-Tier Calculated & Developer-Overridable Global Age Floor (`AppStoreAgeRating`):** `FOUR_PLUS` (`4+`), `NINE_PLUS` (`9+`), `THIRTEEN_PLUS` (`13+`), `SIXTEEN_PLUS` (`16+`), and `EIGHTEEN_PLUS` (`18+`) (replacing Apple's older 4-tier `4+/9+/12+/17+` model), plus explicit developer-assigned higher minimum age overrides and territory-specific overrides (e.g., `koreaAgeRatingOverride`).

---

## 2. Steamworks Mature Content Survey & Storefront Filtering Preferences

- **Source Identity & Version:** Valve Steamworks Documentation — *Mature Content Survey* (`https://partner.steamgames.com/doc/gettingstarted/contentsurvey`) and Steam Account Store Preferences.
- **Examined Disaggregated Mature Categories & Survey Rules:**
  - Rather than a single boolean `NSFW` gate, Steam mandates developer disclosure and gives users independent per-category store opt-in/opt-out filters across four distinct mature buckets:
    1. **`Frequent Violence or Gore`:** Explicit, intense, or frequent depictions of physical violence, blood, mutilation, or gore.
    2. **`Some Nudity or Sexual Content`:** Nudity, suggestive/erotic themes, or non-explicit sexual content (distinct from explicit pornography).
    3. **`Adult Only Sexual Content`:** Explicit/uncensored depictions of sexual acts (`AO`-equivalent pornography, filtered off by default unless the user explicitly enables Adult Only Sexual Content).
    4. **`General Mature Content`:** Mature adult topics that are neither heavy gore nor sexual content—such as strong profanity, drug/alcohol abuse, dark psychological horror, or self-harm/suicide themes—paired with a mandatory developer free-text content description displayed on the store page.
  - **Build-Asset Completeness & Store Capsule Hygiene:** Steamworks requires disclosure of all mature assets present anywhere in shipped depot files and enforces general-audience safety rules on primary store capsule thumbnails even when the underlying game or screenshots carry mature flags.

---

## 3. Epic Games Store, Xbox, PlayStation, & Google Play IARC Integration and Regional Overrides

- **Source Identity & Version:** Epic Games Developer Portal Ratings Guide (`https://dev.epicgames.com/docs/epic-games-store/requirements-guidelines/distribution-requirements/ratings`), Microsoft Partner Center Age Ratings (`https://learn.microsoft.com/en-us/windows/apps/publish/publish-your-app/age-ratings`), Google Play Console Content Ratings (`https://support.google.com/googleplay/android-developer/answer/9859655`), and PlayStation Store Global Ratings intake.
- **Examined Storefront Rating & Certificate Mechanics:**
  - **IARC Certificate Ingestion:** Google Play, Epic Games Store, and Xbox Partner Center allow developers either to complete the embedded IARC questionnaire directly or to import an existing **IARC Certificate ID** (`GRID`) returning localized territorial ratings (`ESRB`, `PEGI`, `USK`, `ClassInd`, `ACB`, `GRAC`, `Generic`).
  - **Non-IARC & Statutory Override Seams (`CERO`, `GRAC 19+`, Physical Board Certificates):**
    - Japan's **CERO** (`A`, `B`, `C`, `D`, `Z`) operates outside automated IARC rollout on console/PC storefronts and requires dedicated CERO certificate metadata for Japanese console/storefront compliance.
    - South Korea's **GRAC** requires direct statutory classification for `19+` mature or gambling-adjacent titles.
    - Storefront portals model traditional board-issued certificates as explicit regional `(authority, rating_value, certificate_id, descriptors[])` records that lock/override automated questionnaire outputs whenever a local rating board audits or directly classifies a title.

---

## 4. Twitch Helix API Content Classification Labels (`CCL`s Replacing Boolean `is_mature`)

- **Source Identity & Version:** Twitch Helix REST API (`GET https://api.twitch.tv/helix/content_classification_labels`, `GET / PATCH /helix/channels` `content_classification_labels`, `https://dev.twitch.tv/docs/api/reference/#get-content-classification-labels` and Twitch Content Classification Guidelines).
- **Examined Deprecation & Multi-Axis Schema:**
  - Twitch explicitly deprecated its legacy single-boolean `is_mature` flag because one undifferentiated mature toggle failed to distinguish profanity, violent gameplay, sexual themes, and gambling.
  - Replaced by `content_classification_labels: string[]`, carrying zero or more exact label IDs:
    1. **`SexualThemes`:** Content featuring suggestive dialogue, simulated sexual contexts, or sustained focus on sexualized body parts (explicit pornography remains prohibited on Twitch).
    2. **`ViolentGraphic`:** Realistic or graphic depictions of violence, gore, severe physical injury, or extreme combat.
    3. **`ProfanityVulgarity`:** Frequent or prominent use of strong profanity, obscenities, or vulgar language.
    4. **`DrugsIntoxication`:** Excessive tobacco/alcohol consumption or depictions/references to illegal drug use.
    5. **`Gambling`:** Playing casino games, poker, slots, or sports betting/wagering.
    6. **`DebatedSocialIssuesAndPolitics`:** Broadcasts centered on elections, sensitive political debates, or contested social issues (advertiser/topic brand-safety tag rather than an age-restriction tier).
    7. **`MatureGame`:** Automatically derived when the broadcast's selected `game_id` carries an ESRB `Mature (M)` or `Adults Only (AO)` (or regional equivalent) classification.

---

## 5. DDEX ERN `<ParentalWarningType>` & Audio/Podcast Explicit Advisory Flags

- **Source Identity & Version:** DDEX Electronic Release Notification (`ERN 3.8.x` / `ERN 4.3`) Allowed Value Set `ParentalWarningType` (`https://kb.ddex.net/implementing-each-standard/electronic-release-notification-message-suite-(ern)/`), Spotify Web API (`Track.explicit`, `Episode.explicit`), and Apple Podcasts RSS (`<itunes:explicit>`).
- **Examined DDEX `ParentalWarningType` Enumeration:**
  - **`Explicit`:** Resource/release contains explicit lyrics or adult themes (strong language, violence, sex, or substance abuse under RIAA Parental Advisory Label guidelines); renders `"E"` / `"Explicit"` badge and triggers parental-control blocks on Spotify and Apple Music.
  - **`ExplicitContentEdited`:** Clean/censored radio or retail edit of an explicit recording (`"Clean"` badge/variant).
  - **`NotExplicit`:** Reviewed and confirmed free of explicit content (distinct from unassessed material).
  - **`Unknown`:** No parental advice evaluation has been performed or supplied (superseding deprecated legacy token **`NoAdviceAvailable`**).
  - **`UserDefined`:** Bilateral partner-specific extension value.
- **Examined Audio/Podcast Collapse Limitation:** Spotify (`explicit: bool`) and Apple Podcasts (`<itunes:explicit>true|false</itunes:explicit>`) project DDEX into a single boolean on consumer playback objects, losing whether the trigger was strong profanity, sexual content, or graphic true-crime violence unless accompanied by episode show-note content warnings.


