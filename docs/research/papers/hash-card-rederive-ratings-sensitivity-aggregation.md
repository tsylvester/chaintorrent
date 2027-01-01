# Primary-Source Capture: Multi-Axis Content/Maturity Sensitivity Taxonomy, Spoiler Signaling, & Quality Rating Aggregation

**Capture Context:** Blind re-derivation (`research-rederive`) for the `hash-card` research area.
**Primary Sources Examined:**
- AT Protocol Moderation Label Specification (`atproto.com/specs/label`): global values (`porn`, `sexual`, `nudity`, `graphic-media`), `blurs` (`content | media | none`), `severity`, `selfLabels`, and user-subscribed external `app.bsky.labeler.service` labelers.
- Apple App Store Connect API `AgeRatingDeclaration.Attributes` (`NONE`, `INFREQUENT_OR_MILD`, `FREQUENT_OR_INTENSE` per content axis) (`developer.apple.com`), Entertainment Software Rating Board (`ESRB`), Pan European Game Information (`PEGI`), International Age Rating Coalition (`IARC`), Motion Picture Association (`MPA`), and Twitch Helix Content Classification Labels (`SexualThemes`, `ViolentGraphic`, `ProfanityVulgarity`).
- W3C ActivityPub / Mastodon (`summary` / `spoiler_text` Content Warning + `as:sensitive` boolean) (`joinmastodon.org`) and Reddit API (`spoiler` vs. `over_18`).
- Edwin B. Wilson (1927), *"Probable Inference, the Law of Succession, and Statistical Inference"*, *Journal of the American Statistical Association* 22(158): 209–212 (Wilson score confidence interval), plus Beta-Binomial / Dirichlet-Multinomial Bayesian shrinkage over fixed-point integer basis points (`0..=10,000 bps`).

## 1. Disaggregated Sensitivity, Maturity, & Orthogonal Spoiler Taxonomy

### 1.1 Why Single-Bit `NSFW` Fails Across Platforms
- Platforms that collapse all adult/sensitive content into a single `over_18` or `possibly_sensitive` bit (Reddit, X/Twitter) cannot distinguish sexually explicit material from graphic war/medical/gaming violence or slurs/abusive speech, forcing communities to misuse `NSFW` or `spoiler` tags for trauma/topic warnings and preventing viewers from filtering e.g. sexual content while permitting `R`-rated action games (`R-DISAGGREGATED-CONTENT-AND-QUALITY-RATINGS`).

### 1.2 Convergent Multi-Axis Intensity + Age-Floor Model
- **Three Primary Required Disaggregated Sensitivity Axes (Plus Extensible Secondary Descriptors):** Across ATProto (`nudity`/`sexual`/`porn` vs. `graphic-media`), Apple `AgeRatingDeclaration` (`NONE` / `INFREQUENT_OR_MILD` / `FREQUENT_OR_INTENSE`), Twitch CCLs (`SexualThemes`, `ViolentGraphic`, `ProfanityVulgarity`), and ESRB/PEGI/IARC/MPA:
  1. `sexual_content`: `0 = None`, `1 = MildOrSuggestive` (artistic/non-erotic nudity or mild romance, `PG-13`/`12+`), `2 = MatureNonExplicit` (`R`/`16+` sexual themes), `3 = ExplicitPornographic` (`NC-17`/`18+` `porn`);
  2. `violence_and_gore`: `0 = None`, `1 = MildOrCartoon` (`PG`/`E10+`), `2 = RealisticViolence` (`PG-13`/`T`/`16+`), `3 = GraphicGoreOrExtreme` (`R`/`M`/`18+` `graphic-media`);
  3. `offensive_or_abusive_speech`: `0 = None`, `1 = MildProfanity`, `2 = StrongLanguage` (`R`-level profanity), `3 = SlursHateOrHarassment` (targeted slurs, hate/discrimination descriptors per PEGI *Discrimination*);
  4. Auxiliary IARC/Apple/Twitch axes (compact fixed-slot `u8` severity nibbles/fields, zero floats): `substances_or_gambling` (`0..=3`) and `self_harm_or_distressing_themes` (`0..=3`), paired with an explicit `recommended_age_floor: AgeMaturityFloorV1` (`AllAges`, `Age7Plus` `PG`, `Age13Plus` `PG-13`/`T`, `Age16Plus` `PEGI-16`, `Age17Or18Plus` `R`/`M`, `AdultsOnly18Plus` `NC-17`/`AO`).

### 1.3 Orthogonal Native Spoiler & Topic-Reveal Gate (`R-AUTHOR-AND-VIEWER-TAGGING`)
- Combining Reddit's orthogonal `spoiler: bool` (independent of maturity/age gates), ATProto's `blurs: None | MediaOnly | TextAndMedia`, and Mastodon's `spoiler_text` (`summary` banner): a dedicated `SpoilerWarningV1` (`blur_scope: BlurScopeV1`, `reason: Option<BoundedUtf8<144>>`, e.g., `"Boss fight ending spoiler"` or `"Flashing lights"`) can be set **inline by the author** on `HashCardV1` AND **post-hoc by any viewer or subscribed labeler** via a backward-referencing `MetaRefV1` (`TagOrWarning`) rendered as a Layer-3 click-to-reveal overlay (`BX08`).

## 2. AI/Commercial Disclosures & Quality Rating Encoding / Aggregation

### 2.1 Author & Viewer AI-Generated (`aigc`) and Commercial Disclosure Flags (`P-SURVEYED-MEDIA-HINT-DISCLOSURE-AND-VERTICAL-SEAMS`)
- Matching YouTube `containsSyntheticMedia` + `paidProductPlacementDetails` and TikTok `is_aigc` + `brand_content_toggle`, author declarations on `HashCardV1` (and viewer/labeler post-hoc `MetaRefV1` `TagOrWarning` assertions) include orthogonal disclosure flags for synthetic/AI-generated media (`ContentOriginDisclosureV1`: `Unspecified`, `HumanAuthored`, `AiAssisted`, `AiGenerated`) and commercial/sponsored status (`CommercialDisclosureV1`: `None`, `PaidPartnershipOrSponsored`, `SelfPromotionOrAffiliate`), aligning sponsored discovery cleanly with Cross-Zero `p < 0` `PublisherPays` terms (`P-CROSS-ZERO-NEGATIVE-PRICE-SPONSORED-CONTENT`).

### 2.2 Float-Free Quality Rating Representation (`0..=10,000 bps` + Display Scale Hint)
- **Unified Integer Basis-Point Wire Scale (`BS33` Zero-Float Rule):** Every common quality scale maps bijectively without loss or floating-point rounding into an integer basis-point score `score_bps: u16` in `0..=10_000` paired with a closed `QualityScaleKindV1` enum (`OneToTen` -> `k * 1000`, `HalfStarsFive` `1..=10` half-stars -> `k * 1000`, `Percentage0To100` -> `p * 100`, `BasisPoints0To10000` -> raw `bps`), plus optional `receipt_entitlement_proof: Option<Digest64>` linking an on-chain entitlement/purchase receipt (`Steam` `playtime_at_review` analog).

### 2.3 Sample-Size-Aware Local Aggregation (`Wilson 1927` & Dirichlet-Bayesian Shrinkage)
- **Binary Upvote/Downvote Ranking:** Viewers rank binary vote streams (`+1` / `-1` `ReactionOrVote` `MetaRefV1` records) locally using the **Wilson (1927) score confidence interval lower bound** (at viewer-chosen confidence $z$, e.g., $z = 1.96$), avoiding both `up - down` traffic bias and `1/1 = 100%` small-sample distortion.
- **Ordinal Star / `1–10` Quality Aggregation:** Viewers aggregate `RatingOrReview` `score_bps` records via **Dirichlet / Bayesian prior shrinkage** $\hat{q}_v = \frac{M \cdot \mu_0 + \sum_{u} w_v(u) \cdot s_u}{M + \sum_{u} w_v(u)}$ using fixed-point integer arithmetic in Layer-3 `AppView` / local daemon lenses (`P-NO-GLOBAL-CENTRAL-AGGREGATE`, `R-SUBJECTIVE-GOSSIP-AGGREGATION`).
