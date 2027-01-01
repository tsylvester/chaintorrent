# Primary-Source Evidence Capture: Quality Rating Scales, Binary Recommendations, and Normalization Standards

- **Evidence ID:** `E-HC-RATE-04`
- **Research Area / Question:** `hash-card` / `Q-SENSITIVITY-AND-QUALITY-RATING-TAXONOMY`
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (Apple App Store Connect API, Google Play Developer API, Kindle/Audible/Letterboxd, IMDb/Metacritic/OpenCritic/Rotten Tomatoes, Steamworks `GetAppReviews`, Reddit/YouTube, W3C ActivityStreams 2.0, Nostr `NIP-25`/`NIP-85`, and Schema.org `Rating` specifications examined via `search_web`)

---

## 1. Five-Star Whole and Half-Star Quality Scales (`1..=5` Whole vs. `0.5..=5.0` Half-Stars)

- **Apple App Store Connect API (`CustomerReview.Attributes`):**
  - **Source Identity & Version:** Apple App Store Connect REST API `CustomerReview.Attributes` (`https://developer.apple.com/documentation/appstoreconnectapi/customerreview/attributes`).
  - **Examined Fields:** `rating` (`integer`, closed discrete domain **`1..=5`**, minimum `1`, maximum `5`; zero or half-star inputs are inadmissible on individual submissions), paired with `title`, `body`, `reviewerNickname`, `createdDate`, and `territory`.
- **Google Play Developer API (`Reviews` / `UserComment`):**
  - **Source Identity & Version:** Google Play Android Publisher API v3 `Reviews` resource (`UserComment`, `https://developers.google.com/android-publisher/api-ref/rest/v3/reviews`).
  - **Examined Fields:** `starRating` (`integer`, closed discrete domain **`1..=5`**), paired with `text`, `lastModified`, `reviewerLanguage`, `appVersionCode`, and device metadata; purchase/install verification is enforced by Google Play account entitlement.
- **Amazon / Kindle / Audible & Goodreads (`1..=5` Whole-Star Submissions):**
  - **Source Identity & Version:** Amazon Customer Reviews / Kindle Direct Publishing (KDP) / Audible storefront review schemas.
  - **Examined Fields:** Individual user review submissions take an integer star score in **`1..=5`** (alongside verified-purchase badge metadata), while storefront display aggregates render 1-decimal weighted averages (e.g., `4.6 out of 5`).
- **Letterboxd (`0.5..=5.0` Half-Star Granularity = `1..=10` Half-Steps):**
  - **Source Identity & Version:** Letterboxd member film log/review rating scale (`0.5` to `5.0` stars in `0.5`-star increments).
  - **Examined Fields:** Supports **10 discrete positive steps** (`0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 3.5, 4.0, 4.5, 5.0`), represented losslessly in integer form as `half_stars: 1..=10` without floating-point representation error.

---

## 2. Ten-Point (`1..=10`), Hundred-Point (`0..=100`), and Percentage (`0%..=100%`) Scales

- **IMDb (`1..=10` Integer User Rating & Bayesian Weighted Display):**
  - **Source Identity & Version:** IMDb User Rating specification (`https://help.imdb.com/article/imdb/track-movies-tv/ratings-faq/G67Y87TFYYP6TWAV`).
  - **Examined Fields:** Registered users submit a discrete integer in **`1..=10`** (`0` is not an admissible vote); IMDb computes a Bayesian/credibility-weighted display average rather than a raw unweighted arithmetic mean to dampen Sybil vote-brigading.
- **Metacritic (`0..=100` Metascore & `0..=10` User Score):**
  - **Source Identity & Version:** Metacritic Scoring FAQ (`https://metacritichelp.zendesk.com/`).
  - **Examined Fields:**
    - *Metascore:* Integer **`0..=100`** weighted critic aggregate normalizing heterogeneous publication scales (`A..F`, `1..=5`, `0.0..=10.0`, `0..=100`).
    - *User Score:* Individual user integer votes on **`0..=10`** (rendered as a `0.0..=10.0` unweighted average separate from critic Metascore).
- **OpenCritic (`0..=100` Top Critic Average + `0%..=100%` Critics Recommend) & Rotten Tomatoes (Tomatometer `%`):**
  - **Source Identity & Version:** OpenCritic Scoring FAQ (`https://opencritic.com/faq`) and Rotten Tomatoes Tomatometer / Popcornmeter methodology.
  - **Examined Dual-Metric Separation:**
    - OpenCritic explicitly separates **Top Critic Average** (unweighted mean of numeric critic scores normalized to **`0..=100`**) from **Critics Recommend** (**`0%..=100%`** share of critics — including non-numeric reviewers — who recommend the title).
    - Rotten Tomatoes' **Tomatometer** (`0%..=100%`) measures the binary proportion of positive (`Fresh`) vs. negative (`Rotten`) reviews separately from the underlying numeric average rating (e.g., `7.4 / 10`), proving that a binary positive recommendation (`Fresh` / `Recommended`) is semantically distinct from a `100 / 100` numeric perfection score.

---

## 3. Binary Recommendation, Sentiment Votes, & Decentralized Reaction/Assertion Schemas

- **Steamworks Web API (`IUserReviewsService/GetAppReviews`):**
  - **Source Identity & Version:** Valve Steamworks Web API `GetAppReviews` (`https://partner.steamgames.com/doc/store/getreviews`).
  - **Examined Fields:**
    - `voted_up`: **`boolean`** (`true` = `Recommended`, `false` = `Not Recommended` — Steam intentionally prohibits numeric star scores on user reviews in favor of a binary recommendation verdict);
    - `steam_purchase: boolean`, `received_for_free: boolean`, `playtime_at_review: integer` (entitlement and usage provenance flags enabling viewer filtering of paid vs. free-grant reviews);
    - `votes_up`, `votes_funny`, and `weighted_vote_score` (review helpfulness metadata).
- **Reddit (`POST /api/vote`) & YouTube (`Videos: rate`):**
  - **Source Identity & Version:** Reddit OAuth2 API `POST /api/vote` (`dir: 1 | 0 | -1`) and YouTube Data API v3 `videos.rate` (`rating: "like" | "dislike" | "none"`).
  - **Examined Retraction State:** Both APIs model vote/rating retraction as an explicit neutral/cleared state (`dir = 0` or `rating = "none"`), strictly distinct from casting a negative vote (`dir = -1` / `"dislike"`).
- **W3C ActivityStreams 2.0 (`as:Like`, `as:Dislike`, `as:Undo`, `as:Review`) & Nostr (`NIP-25`, `NIP-85`):**
  - **Source Identity & Version:** W3C *Activity Vocabulary* Recommendation (23 May 2017, `https://www.w3.org/TR/activitystreams-vocabulary/#dfn-like`) and Nostr `NIP-25` (`kind: 7` Reactions `+`/`-`/emoji) & `NIP-85` (Trusted Assertions).
  - **Examined Semantic Rule:** W3C Activity Vocabulary normatively specifies that `Dislike` is **not** the inverse/retraction of `Like`; retracting a prior `Like` or `Review` requires an explicit **`Undo`** activity referencing the prior activity ID.

---

## 4. Schema.org `Rating` / `AggregateRating` & Cross-Scale Normalization Mathematics

- **Schema.org `Rating` and `AggregateRating`:**
  - **Source Identity & Version:** Schema.org `Rating` (`https://schema.org/Rating`) and `AggregateRating` (`https://schema.org/AggregateRating`).
  - **Examined Properties:**
    - `ratingValue` (`Number | Text`): assigned score within `[worstRating, bestRating]`;
    - `bestRating` (`Number | Text`, default `5` if omitted);
    - `worstRating` (`Number | Text`, default `1` if omitted);
    - `ratingCount` (`Integer`: total quantitative ratings) and `reviewCount` (`Integer`: total written reviews).
- **Examined Cross-Scale Normalization Formulas & Arithmetic Properties:**
  - **Formula A — Ratio-of-Maximum Linear Projection (`score / bestRating`):**
    - Projects `1..=5` whole stars (`worstRating = 1, bestRating = 5`) to `20, 40, 60, 80, 100` out of `100` (`2_000, 4_000, 6_000, 8_000, 10_000` basis points), `0.5..=5.0` half-stars (`1..=10` half-steps) to `1_000..=10_000` bps, `1..=10` points to `1_000..=10_000` bps, and `0..=100` points/percent to `0..=10_000` bps.
    - Used in critic-aggregation practice (Metacritic / OpenCritic conventions where `3 / 5` stars represents a `60%` passing/mediocre grade rather than a `50%` failure) and yields **exact integer basis points (`0..=10_000`)** for every surveyed scale without remainder.
  - **Formula B — Zero-Anchored Min-Max Range Projection (`(score - worstRating) / (bestRating - worstRating)`):**
    - Projects `1..=5` whole stars (`denominator = 4`) to `0, 2_500, 5_000, 7_500, 10_000` bps, whereas `1..=10` (`denominator = 9`) and `1..=10` half-stars (`denominator = 9`) have denominator `9`, which does not divide `10_000` evenly (`10_000 mod 9 = 1`), requiring an integer common denominator divisible by `LCM(1, 4, 9, 100, 10_000) = 90_000` for exact remainder-free integer arithmetic.
  - **IEEE-754 Binary Floating-Point Non-Determinism Hazard:** Representing decimal scores such as `4.2`, `0.1`, or `8.7` in IEEE-754 `f32`/`f64` introduces binary rounding residuals (`0.1 + 0.2 != 0.3`) and cross-platform NaN/subnormal canonicalization hazards forbidden by deterministic wire framing (`BS33`).


