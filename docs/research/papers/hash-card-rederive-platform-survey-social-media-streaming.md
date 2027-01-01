# Primary-Source Capture: Cross-Domain Platform Schema Survey — Part A (Social Media, Streaming, Live & Audio)

**Capture Context:** Blind re-derivation (`research-rederive`) for the `hash-card` research area.
**Primary Sources Examined:**
- Bluesky / AT Protocol Lexicon Specification: `app.bsky.feed.post`, `com.atproto.repo.strongRef`, `com.atproto.label.defs#selfLabels` (`bsky.network` / ATProto specs).
- X (Twitter) API v2 Tweet Object Schema (`text`, `note_tweet`, `referenced_tweets`, `possibly_sensitive`, `attachments`, `geo`).
- Reddit API Submission (`Link`, `t3_`) and Comment (`t1_`) Object Schema (`title`, `selftext`, `sr`, `over_18`, `spoiler`, `crosspost_parent`).
- YouTube Data API v3 `videos` Resource (`snippet`, `contentDetails`, `status.containsSyntheticMedia`, `contentRating`, `liveStreamingDetails`) (`developers.google.com`).
- Meta Instagram Graph API (`POST /{ig-user-id}/media`: `caption`, `alt_text`, carousels) and Facebook Graph API (`/{node-id}/feed`: `message`, `attached_media`).
- LinkedIn Posts API (`commentary`, `content` poll/article/document, feed truncation preview) and Snapchat Story/Spotlight Media Specifications.
- TikTok Content Posting API v2 (`post_info`: `title`, `brand_content_toggle`, `is_aigc`).
- MovieLabs Media Entertainment Core (`MEC`) & Entertainment Identifier Registry (`EIDR`) (`movielabs.com`), plus IETF `RFC 8216` (HTTP Live Streaming / HLS + WebVTT).
- Twitch Helix API (`PATCH /channels`: `title`, `tags`, `content_classification_labels`) (`dev.twitch.tv`).
- Spotify Web API (`Track` & `Episode` objects: `duration_ms`, `explicit`, `external_ids.isrc`) and Podcasting 2.0 RSS Namespace (`https://podcastindex.org/namespace/1.0`).

## 1. Social Media & Microblogging Platform Schemas

### 1.1 Bluesky / AT Protocol (`app.bsky.feed.post`)
- **Text Constraints:** `text` enforces dual limits: `maxGraphemes: 300` and `maxLength: 3000` UTF-8 bytes; both must hold simultaneously so dense multi-byte scripts or emoji sequences never exceed a deterministic byte envelope.
- **Inline Rich-Text Facets (`facets`):** Byte-offset spans (`byteStart`, `byteEnd`) mapping to `mention` (DID), `link` (URI), or `tag` (hashtag) without mutating the plain UTF-8 string.
- **Thread Lineage (`reply`):** Uses `com.atproto.repo.strongRef` (`uri` + immutable content hash `cid`) with explicit `root` (thread root post) and `parent` (immediate parent post).
- **Media & Quote Attachments (`embed`):** Separated from text budget; supports `images` (up to 4 with `alt` text and aspect ratio), `video`, `external` link preview card, `record` (quote post), and `recordWithMedia`.
- **Self-Labels (`labels`):** `com.atproto.label.defs#selfLabels` carrying structured content-warning tokens (`porn`, `sexual`, `nudity`, `graphic-media`) separate from third-party moderation labeler streams.

### 1.2 X / Twitter API v2 (`Tweet` Object)
- **Composable Text Tiers:** Standard `text` capped at `280` weighted characters; long-form `note_tweet.text` extends up to `25,000` characters while preserving a short feed preview in `text`.
- **Typed Backward References (`referenced_tweets`):** Array of `{ type: "replied_to" | "quoted" | "retweeted", id }` modeling replies, quote-posts, and pure reposts inside the unified `Tweet` record type.
- **Sensitivity, Polls, & Geo:** `possibly_sensitive` (single undifferentiated boolean — noted limitation), `attachments.media_keys` and `attachments.poll_ids` (structured choice options + `end_datetime`), and `geo` (`place_id` + WGS84 point `[lon, lat]`).

### 1.3 Reddit API (`Link` / `Submission` `t3_` and `Comment` `t1_`)
- **Text Tiers:** Submission `title` (`1..=300` chars) + optional `selftext` markdown body (up to `40,000` chars; empty `""` for pure link/media posts).
- **Community, Tags, & Orthogonal Reveal Gates:** `sr` (subreddit community container), `link_flair_text` (categorical tag), `over_18` (`bool` adult gate), and orthogonal `spoiler` (`bool` plot/reveal blur gate independent of `over_18`).
- **Crosspost Lineage:** `crosspost_parent` (`t3_<id>`) links a reposted card in another community back to the original submission.

### 1.4 YouTube Data API v3 (`videos`), TikTok Posting API v2, Meta (IG/FB), LinkedIn, & Snapchat
- **YouTube `videos`:** `snippet.title` (`<= 100` chars), `snippet.description` (`<= 5,000` UTF-8 bytes), `tags[]`, `thumbnails`, `contentDetails.duration` (ISO 8601), `contentRating` (regional MPAA/TVPG/rating board descriptors), `status.containsSyntheticMedia` (`bool` altered/AI-generated media disclosure), and `liveStreamingDetails` (`scheduledStartTime`, `scheduledEndTime`, `actualStartTime`).
- **TikTok `post_info`:** Video caption `title` (`<= 2,200` chars; photo `title <= 90` chars + `description`), explicit commercial disclosure `brand_content_toggle` (`bool`), and explicit AI disclosure `is_aigc` (`bool`).
- **Instagram & Facebook Graph API:** IG `caption` (`<= 2,200` chars, `<= 30` hashtags), per-image `alt_text` (`<= 1,000` chars) for screen-reader accessibility, multi-item carousel containers; FB `message` (`<= 63,000` chars) + `attached_media`.
- **LinkedIn & Snapchat:** LinkedIn `commentary` (`<= 3,000` chars with `~140–210` char feed cutoff preview; Articles up to `125,000` chars; native `poll` and PDF/document carousel attachments); Snapchat `1–60 s` vertical `9:16` clips (`1080x1920`) with concise overlay/caption text (`< 250` chars).

## 2. Streaming, Live Broadcast, & Audio Platform Schemas

### 2.1 OTT Video & MovieLabs MEC / EIDR / IETF `RFC 8216` (HLS)
- **Catalog Identity & Episodic Hierarchy:** MovieLabs Media Entertainment Core (`MEC`) binds audiovisual works via `EIDR` identifiers, linking `Episode` -> `Season` -> `Series` via typed parent edges and sequence ordinals (`WorkTypeDetail`).
- **Maturity Ratings:** MovieLabs Common Metadata Content Rating separates regional rating board classifications (`MPAA`, `TV-MA`, `BBFC`, `FSK`) and specific content descriptors.
- **Multi-Track ABR & Accessibility Packaging (`RFC 8216`):** HTTP Live Streaming (`HLS`) packages master playlists (`.m3u8`) pointing to multi-bitrate video/audio segments alongside synchronized `WebVTT` (`.vtt`) subtitle and closed-caption tracks (`X-TIMESTAMP-MAP`) and separate trailer/preview assets.

### 2.2 Twitch Helix API (`channels` & `schedule`)
- **Stream Metadata:** Stream `title` (`<= 140` chars), custom `tags` (up to `10` tags, `<= 25` chars each), category/game reference (`game_id`), and scheduled broadcast windows (RFC 3339 start/end segments).
- **Disaggregated Content Classification Labels (`CCLs`):** Rather than a single `NSFW` flag, Twitch exposes orthogonal typed boolean classification axes: `SexualThemes`, `ViolentGraphic`, `ProfanityVulgarity`, `DrugsIntoxication`, `Gambling`, `MatureGame`, and `PoliticsAndSensitiveSocialIssues`.

### 2.3 Spotify Web API & Podcasting 2.0 RSS (`xmlns:podcast`)
- **Spotify `Track` & `Episode`:** `duration_ms` (integer milliseconds), `explicit` (`bool`), `external_ids.isrc` (International Standard Recording Code for tracks), `artists[]` / `album` parent ordering, and 30-second `preview_url` distinct from full track playback.
- **Podcasting 2.0 Open Namespace:** Core RSS `<enclosure url length type>` plus `<podcast:alternateEnclosure>` (multi-bitrate/transport mirrors including BitTorrent/IPFS), `<podcast:transcript>` (`.vtt`/`.srt` with `language` and MIME `type`), `<podcast:chapters>` (`application/json+chapters`), and `<podcast:value>` / `<podcast:valueRecipient>` (programmable revenue splits and tipping).

## 3. Observed Core vs. Topical Partition Signals (Part A)
- **Universal Across Every Surveyed Object:** Submitting/authoring identity, immutable creation timestamp & content hash, optional 3-tier composable text (`~100–144` char title/headline, `~140–300` char short post/summary hook, `~2,200–10,000+` char body/description), outbound media/preview references with MIME + byte size + visual/duration hints (`alt`, `width x height`, `duration_ms`), typed backward lineage edges (`reply`, `quote`, `repost`/`crosspost`, `parent`/`series`), author tags/communities, orthogonal spoiler flag + disaggregated sensitivity axes (`sexual`, `violent/graphic`, `profanity/offensive`), and append-only social/financial interactions (votes, reactions, comments, tips).
- **Topical / Vertical-Specific:** Multi-bitrate ABR HLS/DASH master segment tables, EIDR/ISRC external registry codes, multi-choice poll option schemas (`social.poll`), podcast JSON chapter cue sheets, and live rolling broadcast segment cursors (`StreamChannel`).
