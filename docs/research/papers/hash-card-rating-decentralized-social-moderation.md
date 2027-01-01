# Primary-Source Evidence Capture: Decentralized Social Moderation, Self-Labels, and Safety Warnings

- **Evidence ID:** `E-HC-RATE-03`
- **Research Area / Question:** `hash-card` / `Q-SENSITIVITY-AND-QUALITY-RATING-TAXONOMY`
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (ATProto `com.atproto.label.defs` Lexicons, Bluesky Moderation Service taxonomy, W3C ActivityStreams 2.0 / Mastodon API, Nostr `NIP-32`/`NIP-36`/`NIP-56`, Reddit/X/YouTube APIs, and W3C `WCAG 2.3.1` / `ITU-R BT.1702` examined via `search_web`)

---

## 1. AT Protocol & Bluesky Moderation Labels (`com.atproto.label.defs`)

- **Source Identity & Version:** AT Protocol Label Specification and Lexicon `com.atproto.label.defs` (`https://atproto.com/specs/label`, `https://docs.bsky.app/docs/advanced-guides/moderation`, `ver: 1`).
- **Examined Author Self-Labels (`com.atproto.label.defs#selfLabels` & `#selfLabel`):**
  - Embedded directly inside the author's unsigned/signed content record (e.g., `app.bsky.feed.post.labels`):
    - `values`: array (`maxLength: 10`) of `selfLabel` objects `{ "val": string }` where `val` has `maxLength: 128` bytes.
  - Authors are restricted to globally recognized self-label values rather than system override flags.
- **Examined Signed Third-Party Label Objects (`com.atproto.label.defs#label`):**
  - Issued and cryptographically signed by independent moderation labeler services (`src` DID) without mutating the target record:
    - `ver`: integer schema version (`1`);
    - `src`: `did` of the labeler service issuing the attestation;
    - `uri`: target `at-uri` (record or account DID);
    - `cid`: optional `cid` pinning the exact immutable content version of `uri`;
    - `val`: label identifier string (`maxLength: 128`, lowercase `[a-z-]+` or `!`-prefixed system token);
    - `neg`: optional `boolean` (**negation label**: when `neg: true`, explicitly revokes/cancels a prior label having the same `(src, uri, val)`);
    - `cts`: RFC 3339 creation timestamp;
    - `exp`: optional RFC 3339 expiration timestamp (auto-expiring temporary labels);
    - `sig`: raw signature bytes over the canonical `DAG-CBOR` encoded label object.
- **Examined Global Values & Bluesky Safety Taxonomy (`labelValueDefinition`):**
  - **System Control Values (`!`-prefixed, labeler-only):** `!hide` (unconditional hide), `!warn` (generic interstitial warning), `!no-unauthenticated` (hide from logged-out viewers).
  - **Global Disaggregated Media/Maturity Values (Self-Label & Labeler Admissible):**
    1. **`porn`:** Explicit sexual activity / pornography (`18+` `adultOnly: true`, blurs media, default `hide`);
    2. **`sexual`:** Strong sexually suggestive / erotic content short of explicit `porn` (`adultOnly: true`, blurs media, default `warn`);
    3. **`nudity`:** Non-sexual / artistic / educational nudity (`adultOnly: false`, blurs media, default `ignore` or `warn` per user setting);
    4. **`graphic-media`** (and alias **`gore`**): Explicit physical violence, blood, mutilation, or visceral trauma (`adultOnly: true`, blurs media, default `warn`/`hide`).
  - **Bluesky Moderation Service (`@moderation.bsky.app`) Custom `labelValueDefinition`s:**
    - Each definition specifies `identifier`, `severity` (`inform | alert | none`), `blurs` (`content | media | none`), `defaultSetting` (`ignore | warn | hide`), and `adultOnly: boolean`.
    - Key speech and safety labels: **`intolerant`** (hate speech, slurs, or discrimination against protected groups), **`rude`** (crude/hostile/vulgar harassment without slurs), **`self-harm`** (suicide, self-injury, or eating-disorder promotion/depiction), **`spam`**, and **`impersonation`**.

---

## 2. ActivityPub & Mastodon (`as:sensitive`, `spoiler_text`, & `Filter` v2)

- **Source Identity & Version:** W3C ActivityStreams 2.0 Extension `as:sensitive` (`https://www.w3.org/ns/activitystreams#sensitive`) and Mastodon REST API `Status` & `Filter` v2 Entities (`https://docs.joinmastodon.org/entities/Status/`, `https://docs.joinmastodon.org/entities/Filter/`).
- **Examined Fields & UI Scope Distinction:**
  - **`sensitive` (`as:sensitive`, `boolean`):** Flags attached media (`media_attachments[]`) as sensitive so clients obscure thumbnails/video behind a blurhash click-through overlay while leaving non-collapsed post text readable unless `spoiler_text` is also set.
  - **`spoiler_text` (mapped over ActivityStreams `summary` on `Note`):** Free-text **Content Warning (CW)** string authored by the submitter. When non-empty, clients collapse the entire post body and display only `spoiler_text` as the clickable warning banner (used across the Fediverse for plot spoilers, phobias, mental-health triggers, politics, and explicit warnings alike).
  - **User `Filter` v2 (`filter_action`):** Per-viewer client/server filter rules yielding `warn` (interstitial collapse), `blur` (blur media attachments only), or `hide` (omit from timeline).
  - **Limitation Observed:** Because `as:sensitive` is a single boolean and `spoiler_text` is unstructured free text without machine-typed harm axes, automated client filtering cannot reliably separate plot spoilers from graphic gore or pornography without fragile keyword heuristics.

---

## 3. Nostr `NIP-36` Content Warnings, `NIP-32` Labeling (`kind: 1985`), & `NIP-56` Reporting (`kind: 1984`)

- **Source Identity & Version:** Nostr Protocol Specifications (`https://github.com/nostr-protocol/nips`: `NIP-32.md` *Labeling*, `NIP-36.md` *Sensitive Content / Content Warning*, and `NIP-56.md` *Reporting*).
- **Examined Self-Warning & Third-Party Label Schemas:**
  - **`NIP-36` (`content-warning` Event Tag):** Authors attach `["content-warning", "<optional reason>"]` inside an event's `tags` array to request default client blur/interstitial masking; `NIP-36` explicitly recommends pairing `content-warning` with structured `NIP-32` `L`/`l` tags so clients can filter by specific warning type.
  - **`NIP-32` (`kind: 1985` Decentralized Label Events):** Standardizes standalone signed label events attaching typed labels to target events (`e`), pubkeys (`p`), addressable records (`a`), relays (`r`), or topics (`t`):
    - `["L", "<namespace>"]` declares the ontology or label namespace (e.g., `"content-warning"`, `"ugc"`, `"ISO-639-1"`, or reverse-DNS namespace);
    - `["l", "<label-value>", "<namespace>"]` asserts a specific value inside that namespace, enabling user-chosen web-of-trust moderation communities to classify existing immutable events post-publication.
  - **`NIP-56` (`kind: 1984` Moderation Report Events):** Defines signed user/labeler report events referencing target `e`/`p`/`x` (blob hash) identifiers with closed base report categories (`nudity`, `profanity` [including hateful speech], `malware`, `illegal`, `spam`, `impersonation`, `other`) extensible via embedded `NIP-32` `L`/`l` tags.

---

## 4. Centralized Social Baselines & Photosensitivity / Self-Harm Safety Standards

- **Centralized Social Media Sensitivity Fields (for `L3` Bidirectional Compatibility Shims):**
  - **Reddit (`POST /api/submit` & `t3_` Listings):** Separates `over_18: boolean` (undifferentiated adult/`NSFW` flag) from `spoiler: boolean` (non-adult plot/reveal preview blur), supplemented only by community-specific unstructured `flair_text`.
  - **X / Twitter (`API v2 Post` & `Media`):** Carries top-level `possibly_sensitive: boolean` on the post alongside per-media `sensitive_media_warning` categories separating **`adult_content`** (nudity/sexual), **`graphic_violence`** (gore/physical trauma), and **`other`** (general sensitive/spoiler media).
  - **YouTube (`Data API v3 Videos`):** Combines `contentDetails.contentRating.ytRating = "ytAgeRestricted"` (`18+` gate) with regional film/broadcast ratings (`mpaaRating`, `tvpgRating`, `bbfcRating`, `fskRating`) and creator self-certification ad-suitability axes (inappropriate language, violence, adult content, shocking content, harmful/dangerous acts, recreational drugs, hateful/derogatory content, firearms, sensitive issues).
- **W3C `WCAG 2.3.1` & `ITU-R BT.1702` Photosensitive Epilepsy / Flashing-Lights Hazard Standard:**
  - **Source Identity & Version:** W3C *Web Content Accessibility Guidelines (WCAG) 2.1 / 2.2* Success Criterion `2.3.1` (*Three Flashes or Below Threshold*, Level A, `https://www.w3.org/WAI/WCAG22/Understanding/three-flashes-or-below-threshold.html`), ITU-R Recommendation `BT.1702` (SDR/HDR luminance and saturated-red flash thresholds), and Xbox / PlayStation / Steam platform photosensitivity guidelines.
  - **Examined Hazard Boundary:** Visual media exceeding **3 flashes within any 1-second period** above general luminance or saturated-red flash area thresholds presents an immediate neurological seizure risk completely orthogonal to audience age (`AllAges` animations, music videos, and games can trigger photosensitive seizures unless flagged prior to auto-play).


