# Primary-Source Evidence Capture: Category 1 — Social Media Platforms and Decentralized Social Protocols

- **Evidence ID:** `E-HC-VENN-01`
- **Research Area / Question:** `hash-card` / `Q-TOP-PLATFORM-VENN-SURVEY`
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (official API schemas, protocol Lexicons, W3C recommendations, and NIP specifications examined via `search_web`)

---

## 1. Centralized Social Media Schemas (Platforms 1–4)

### 1.1 Reddit Data API (`POST /api/submit` & `t3_` Link / `t1_` Comment Listings)
- **Source Identity & Version:** Reddit OAuth2 Data API (`https://oauth.reddit.com/api/submit`, `https://www.reddit.com/dev/api/#POST_api_submit`).
- **Examined Fields & Limits:**
  - `kind`: submission discriminator (`self` for Markdown text post, `link` for outbound URL, `image`, `video`, `videogif`, `crosspost`).
  - `sr`: target community/subreddit identifier string (without `r/` prefix).
  - `title`: required string, **hard maximum `300` characters** (spaces, punctuation, and emojis count toward the limit).
  - `text` / `selftext`: optional Markdown body string (when `kind=self`), **hard maximum `40,000` characters**.
  - `url`: outbound target URL (when `kind=link`) or hosted media URL.
  - `over_18`: boolean flag marking adult/`NSFW` content (single undifferentiated boolean on submission, supplemented by `spoiler: bool` and subreddit-scoped `flair_id` / `flair_text`).
  - `crosspost_parent`: full-name ID (`t3_<id>`) when reposting/crossposting an existing submission; comments (`t1_<id>`) carry `link_id` (root `t3_`) and `parent_id` (`t3_` or `t1_`) plus `body` (up to `10,000` characters).

### 1.2 X / Twitter API v2 (`Post` Object & `twitter/twitter-text` `config/v3.json`)
- **Source Identity & Version:** X Developer Platform API v2 Post Object (`https://developer.x.com/en/docs/x-api/data-dictionary/object-model/tweet`) and `twitter/twitter-text` Configuration v3 (`https://github.com/twitter/twitter-text/blob/master/config/v3.json`, `version: 3`).
- **Examined Fields & Limits:**
  - `id`: unique 64-bit snowflake string identifier; `author_id`: user ID string; `created_at`: ISO 8601 UTC timestamp.
  - `text`: primary post text, bounded for standard posts by `twitter-text` v3 rules:
    - `maxWeightedTweetLength: 280`, `scale: 100`, `defaultWeight: 200` (effective weight `2` per character for CJK ideographs and unassigned/outside-range scripts).
    - `ranges` assigned `weight: 100` (effective weight `1`): code points `0..=4351` (Latin, Greek, Cyrillic, Hebrew, Arabic, combining diacritics), `8192..=8205`, `8208..=8223`, `8242..=8247` (general punctuation & ZWJ).
    - `emojiParsingEnabled: true`: multi-codepoint emoji sequences (including skin-tone modifiers and ZWJ sequences) count as a single logical emoji at `defaultWeight: 200` (effective weight `2`).
    - `transformedURLLength: 23`: every URL counts as a flat `23` weighted units regardless of raw URI length.
  - `note_tweet`: optional extended-text object for long-form posts (`tweet.fields=note_tweet`), holding `note_tweet.text` (supporting **4,000** characters in initial rollout and up to **25,000** characters for X Premium tiers), `entities` (`hashtags`, `mentions`, `urls`, `cashtags`), and `richtext_styles`, while top-level `text` holds an ellipsis-truncated preview.
  - `referenced_tweets`: array of `{ "type": "replied_to" | "retweeted" | "quoted", "id": "<tweet_id>" }`.
  - `edit_history_tweet_ids`: ordered array of immutable Tweet IDs tracking chronological edit versions (unedited posts contain a single-element array `[id]`; each edit mints a new Tweet ID rather than overwriting historical IDs without trace).
  - `attachments`: `{ media_keys: string[], poll_ids: string[] }` referencing separate `Media` objects (`photo`, `video`, `animated_gif`, `preview_image_url`, `duration_ms`, `alt_text`).
  - `possibly_sensitive`: single boolean sensitivity indicator; `lang`: BCP 47 language code; `geo`: `{ place_id, coordinates }`.

### 1.3 YouTube Data API v3 (`Videos` Resource)
- **Source Identity & Version:** Google YouTube Data API v3 `Videos` resource (`https://developers.google.com/youtube/v3/docs/videos`).
- **Examined Fields & Limits:**
  - `id`: video identifier string.
  - `snippet.title`: required UTF-8 string, **maximum `100` characters** (forbids `<` and `>`).
  - `snippet.description`: UTF-8 string, **maximum `5,000` bytes** (measured in UTF-8 bytes rather than characters; forbids `<` and `>`).
  - `snippet.channelId`, `snippet.publishedAt` (ISO 8601), `snippet.categoryId`, `snippet.defaultLanguage`, `snippet.defaultAudioLanguage`.
  - `snippet.tags`: array of keyword strings (combined length capped at `500` characters).
  - `snippet.thumbnails`: map of resolution-keyed preview image objects (`url`, `width`, `height`).
  - `snippet.liveBroadcastContent`: enum `none | upcoming | live`.
  - `contentDetails`: `duration` (ISO 8601 duration, e.g., `PT15M33S`), `dimension` (`2d`/`3d`), `definition` (`hd`/`sd`), `caption` (`"true"`/`"false"`), `contentRating` (regional rating authorities: MPAA, BBFC, FSK, `ytRating: ytAgeRestricted`), `regionRestriction`.
  - `liveStreamingDetails`: `scheduledStartTime`, `scheduledEndTime`, `actualStartTime`, `actualEndTime`, `activeLiveChatId` (present only for live/upcoming/archived live broadcasts).

### 1.4 LinkedIn Posts API (`/rest/posts`)
- **Source Identity & Version:** LinkedIn Community Management / Share Posts API (`https://learn.microsoft.com/en-us/linkedin/marketing/community-management/shares/posts-api`, `X-Restli-Protocol-Version: 2.0.0`, versioned `Linkedin-Version: YYYYMM`).
- **Examined Fields & Limits:**
  - `author`: URN of submitting entity (`urn:li:person:{id}` or `urn:li:organization:{id}`).
  - `commentary`: primary post text in LinkedIn "Little Text" format, **hard maximum `3,000` characters** (returns HTTP `422 FIELD_LENGTH_TOO_LONG` above 3,000 chars).
  - `content`: optional structured attachment referencing pre-uploaded asset URNs (`urn:li:image:{id}`, `urn:li:video:{id}`, `urn:li:document:{id}`, `article` with `source` URL, `title`, `description`, `thumbnail`, `multiImage`, or `poll`).
  - `reshareContext`: `{ parent: "urn:li:share:..." }` for reposts/quote-shares, paired with `isReshareDisabledByAuthor: bool`.
  - `visibility`: `PUBLIC | CONNECTIONS | LOGGED_IN | CONTAINER`; `lifecycleState`: `PUBLISHED`.

---

## 2. Centralized Social Media Schemas (Platforms 5–8)

### 2.1 Meta Facebook Graph API (`Post` / `Page Post`)
- **Source Identity & Version:** Meta Facebook Graph API Reference (`/{page-id}/feed`, `Post` node, `https://developers.facebook.com/docs/graph-api/reference/v21.0/post`).
- **Examined Fields & Limits:**
  - `id`, `from` (author profile/page), `created_time`, `updated_time`, optional `scheduled_publish_time`.
  - `message`: primary post body text, **hard maximum `63,206` characters** (requests exceeding 63,206 characters are rejected rather than truncated).
  - `attachments`: media/link attachments (up to `10` photos in a multi-photo feed package, single video/Reel, or outbound link preview with `title`, `description`, `url`, `media`).
  - `place`: optional geo/location page reference; `privacy`: audience access selector.

### 2.2 Meta Instagram Graph API (`IG Media`)
- **Source Identity & Version:** Meta Instagram Graph API Content Publishing & `IG Media` Reference (`POST /{ig-user-id}/media`, `https://developers.facebook.com/docs/instagram-platform/instagram-graph-api/reference/ig-media`).
- **Examined Fields & Limits:**
  - Two-phase container model (`POST /media` container staging -> `POST /media_publish`).
  - `caption`: accompanying text string, **hard maximum `2,200` characters**, with inline limits of **at most `30` `#` hashtags** and **at most `20` `@` mentions** (exceeding 2,200 characters triggers API error `36004` / subcode `2207010`).
  - `media_type`: `IMAGE | VIDEO | CAROUSEL_ALBUM | REELS`; `media_url` (outbound media binary URL); `thumbnail_url` (preview image URL for video); `children` (up to `10` child `IG Media` containers for `CAROUSEL_ALBUM`); `location_id`; `timestamp`.

### 2.3 Snapchat Creative Kit & Spotlight Metadata
- **Source Identity & Version:** Snap Kit — Creative Kit Web/Mobile & Spotlight Guidelines (`https://docs.snap.com/snap-kit/creative-kit/Tutorials/web`, `https://kit.snapchat.com/`).
- **Examined Fields & Limits:**
  - `caption` / `captionText`: pre-populated Snap/Spotlight caption text passed into the preview layer, **maximum `250` characters** (native camera overlay text bands often constrain to `80`–`160` characters).
  - `attachmentUrl`: whitelisted `http`/`https` URL or registered mobile deep-link URI bound to the Snap swipe-up action.
  - Media payload constraints: `PNG`/`JPEG` photo or `MP4`/`MOV` video (`<= 300 MB` via Creative Kit SDK, up to `5 minutes` duration), plus optional Lens UUID (`lensUUID`) and topic tags for Spotlight seeding.

### 2.4 TikTok Content Posting API & Research API (`Video` Object)
- **Source Identity & Version:** TikTok Developers Content Posting API (`POST /v2/post/publish/video/init/`, `https://developers.tiktok.com/doc/content-posting-api-reference-direct-post`) and Research / Display Video Object (`https://developers.tiktok.com/doc/tiktok-api-v2-video-object`).
- **Examined Fields & Limits:**
  - `post_info.title`: video caption string (including inline `#hashtags` and `@mentions`), **hard maximum `2,200` UTF-16 code units** (supplementary-plane emojis consume `2` UTF-16 surrogate code units each). For TikTok photo-carousel posts, `title` is capped at **`90` characters** and `description` supports up to **`4,000` characters**.
  - `video_description` (query/research schema): text description field corresponding to the published caption/expanded text (`2,200`–`4,000` characters depending on video vs. photo/text mode).
  - `cover_image_url`: static video cover preview URL; **carries a hard `6-hour` CDN Time-To-Live (TTL)** after which links expire unless re-queried via `/v2/video/query/`.
  - `privacy_level`: closed visibility enum `PUBLIC_TO_EVERYONE | MUTUAL_FOLLOW_FRIENDS | FOLLOWER_OF_CREATOR | SELF_ONLY`.
  - Interaction & provenance toggles: `disable_comment: bool`, `disable_duet: bool`, `disable_stitch: bool`, `brand_content_toggle: bool` (paid partnership disclosure), `brand_organic_toggle: bool`, `is_aigc: bool` (AI-generated content disclosure).
  - `source_info`: `FILE_UPLOAD` or `PULL_FROM_URL` (`video_url`), `duration`, `height`, `width`, `create_time` (Unix epoch seconds).

---

## 3. Decentralized Social Protocol Schemas

### 3.1 Bluesky / AT Protocol (`app.bsky.feed.post` Lexicon & Lexicon String Model)
- **Source Identity & Version:** AT Protocol Lexicon Specification (`https://atproto.com/specs/lexicon`) and Bluesky `app.bsky.feed.post` Lexicon (`https://github.com/bluesky-social/atproto/blob/main/lexicons/app/bsky/feed/post.json`).
- **Examined Fields & Limits:**
  - `text`: primary string body (may be empty if `embed` is present), subject to **dual mandatory limits**:
    - `maxLength: 3000` (measured strictly in **UTF-8 bytes**);
    - `maxGraphemes: 300` (measured in **Unicode Extended Grapheme Clusters** per `UAX #29`; ATProto Lexicon Style Guide recommends a `10`–`20` UTF-8-byte-per-grapheme ratio as a data-size safety backstop).
  - `facets`: optional array of `app.bsky.richtext.facet` annotations (`link`, `mention`, `tag`) indexed by exact UTF-8 byte slices (`index: { byteStart, byteEnd }`).
  - `reply`: optional `{ root: com.atproto.repo.strongRef, parent: com.atproto.repo.strongRef }`, where each `strongRef` binds `{ uri: at-uri, cid: CID }` for both the immediate parent and the conversation thread root.
  - `embed`: union over `app.bsky.embed.images` (up to `4` blob CIDs with MIME type, byte size, aspect ratio, and `alt` text), `app.bsky.embed.video`, `app.bsky.embed.external` (`uri`, `title`, `description`, `thumb` blob), `app.bsky.embed.record` (quote-post `strongRef`), and `app.bsky.embed.recordWithMedia`.
  - `langs`: optional array of up to `3` BCP 47 language tags (`maxLength: 3`).
  - `labels`: optional `com.atproto.label.defs#selfLabels` array of author self-applied content warning/moderation string values (complemented off-record by third-party signed `com.atproto.label.defs#label` labeler services).
  - `tags`: optional array of up to `8` out-of-band topic tags, each `maxGraphemes: 64` and `maxLength: 640` UTF-8 bytes.
  - `createdAt`: ISO 8601 datetime string.

### 3.2 W3C ActivityStreams 2.0 / ActivityPub & Mastodon `Status` Entity
- **Source Identity & Version:** W3C Recommendation *Activity Vocabulary* (`https://www.w3.org/TR/activitystreams-vocabulary/`, 23 May 2017) and Mastodon REST API `Status` Entity (`https://docs.joinmastodon.org/entities/Status/`).
- **Examined Fields & Limits:**
  - **W3C ActivityStreams 2.0 Core Objects:** `Note` (short written work/microblog status), `Article` (multi-paragraph substantive written work), `Video` / `Audio` / `Image` / `Document`, and `Tombstone` (represents a deleted object, retaining `id` plus `formerType` and `deleted` timestamp so reply/share reference chains do not dangle).
  - **W3C Object Properties:** `id` (global HTTPS URI), `attributedTo` (author actor URI(s)), `name` (plain-text title), `summary` (brief excerpt, or in Mastodon ActivityPub mapping, the Content Warning line), `content` / `contentMap` (HTML/text body), `attachment` (media resources with `url`, `mediaType`, `width`, `height`, `blurhash`), `inReplyTo` (parent object URI), `tag` (`Hashtag`, `Mention`), `to`/`cc` (audience addressing), `published`, `updated`.
  - **Mastodon `Status` Constraints:** Default **`500`-character** maximum for status text (instance-configurable), paired with `spoiler_text` (collapsible content warning subject line), `sensitive: bool` (`false` default), `visibility` (`public | unlisted | private | direct`), `media_attachments[]`, `in_reply_to_id`, and `reblog` (wrapping a boosted `Status`).

### 3.3 Nostr Protocol (`NIP-01`, `NIP-23`, `NIP-94`)
- **Source Identity & Version:** Nostr Implementation Possibilities Repository (`https://github.com/nostr-protocol/nips`: `NIP-01.md`, `NIP-23.md`, `NIP-94.md`).
- **Examined Fields & Limits:**
  - **`NIP-01` (Base Event Envelope):**
    - `id`: 32-byte lowercase hex SHA-256 of canonical JSON `[0, pubkey, created_at, kind, tags, content]` (**unsigned payload hash**, excluding `sig`);
    - `pubkey`: 32-byte author public key; `created_at`: Unix timestamp (seconds);
    - `kind`: integer kind classifying retention semantics (`0..9999` regular immutable, `10000..19999` replaceable, `20000..29999` ephemeral, `30000..39999` addressable parameterized replaceable keyed by `["d", "<identifier>"]`);
    - `tags`: array of string arrays (`["e", "<event-id>", "<relay-url>", "<marker: root|reply|mention>"]`, `["p", "<pubkey>"]`, `["a", "<kind>:<pubkey>:<d-tag>"]`, `["t", "<hashtag>"]`);
    - `content`: arbitrary string payload; `sig`: 64-byte Schnorr signature over `id`.
  - **`NIP-23` (Long-Form Content, `kind: 30023` published / `30024` draft):**
    - `content` holds Markdown long-form article text (no hardcoded protocol character ceiling); structured metadata lives in tags: `["d", "<slug>"]`, `["title", "..."]`, `["image", "<hero-url>"]`, `["summary", "..."]`, `["published_at", "<unix-sec>"]`, `["t", "<topic>"]`.
  - **`NIP-94` (File Metadata, `kind: 1063`):**
    - Describes off-chain shared files via tags: `["url", "<download-url>"]`, `["m", "<RFC-6838-mime-type>"]`, `["x", "<sha256-hex>"]`, `["ox", "<original-pre-transform-sha256-hex>"]`, `["size", "<bytes>"]`, `["dim", "<WxH>"]`, `["magnet", "<magnet-uri>"]`, `["i", "<torrent-infohash>"]`, `["blurhash", "<blurhash>"]`, `["thumb", "<thumbnail-url>"]`, `["image", "<preview-url>"]`, `["summary", "<excerpt>"]`, `["alt", "<accessibility-description>"]`, with `content` holding a free-text file caption/description.


