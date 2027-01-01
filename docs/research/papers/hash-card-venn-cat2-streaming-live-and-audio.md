# Primary-Source Evidence Capture: Category 2 — Streaming, Live Broadcast, Audio, and Podcast Platforms

- **Evidence ID:** `E-HC-VENN-02`
- **Research Area / Question:** `hash-card` / `Q-TOP-PLATFORM-VENN-SURVEY`
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (MovieLabs MDDF/MEC/MMC specifications, IETF RFC 8216 / ISO MPEG-DASH / W3C WebVTT standards, Twitch Helix API, Spotify Web API, and Apple Podcasts / Podcasting 2.0 RSS specifications examined via `search_web`)

---

## 1. Video Streaming, ABR Manifests, and Live Broadcast Schemas

### 1.1 Netflix / MovieLabs MDDF (`Common Metadata`, `MEC`, `MMC`) & ABR / Timed-Text Delivery (`HLS`, `MPEG-DASH`, `WebVTT`)
- **Source Identity & Version:** MovieLabs Digital Distribution Framework (`https://movielabs.com/production-technology/mddf/`): Common Metadata (`TR-META-CM`, `md` namespace), Media Entertainment Core (`TR-META-MEC`, `mdmec-v2.xx.xsd`), Media Manifest Core (`TR-META-MMC`), and Common Ratings (`mdcr`); paired with IETF `RFC 8216` (HTTP Live Streaming `.m3u8`, `https://www.rfc-editor.org/rfc/rfc8216`), `ISO/IEC 23009-1` (MPEG-DASH `.mpd`), and W3C `WebVTT` (`https://www.w3.org/TR/webvtt1/`).
- **Examined Fields & Structural Separation:**
  - **Descriptive Catalog Profile (`MEC` / `mdmec`):** Strictly decouples descriptive storefront metadata from media binaries and commercial deal terms:
    - Localized display titles: `<TitleDisplayUnlimited>`, `<TitleAlternate>`.
    - Tiered localized synopses: `<Summary100>` (short ~100-char card blurb), `<Summary400>` (medium ~400-char detail synopsis), and `<SummaryParagraph>` (long-form synopsis).
    - Artwork pointers: `<ArtReference>` keyed by resolution, aspect ratio (e.g., 16:9 boxart, 2:3 poster, hero background), and BCP 47 language.
    - Technical & classification properties: `<RunLength>` (ISO 8601 duration, e.g., `PT1H30M0S`), `<ReleaseYear>`/`<ReleaseDate>`, `<Genre>`, `<OriginalLanguage>`, `<People>` (cast/crew contributor credits and roles), and regional `<RatingSet>` (`mdcr`: rating authority MPAA/TVPG/BBFC, rating value, and content-reason descriptors).
    - Episodic hierarchy: `<WorkType>` + `<Parent relationshipType="isseasonof" | "isepisodeof">` linking `<Episode>` (with ordinal `<EpisodeNumber>`) -> `<Season>` (`<SeasonNumber>`) -> `<Series>` / `<Group>`.
  - **Asset & Playback Packaging (`MMC`, `HLS` `RFC 8216`, `MPEG-DASH`, `WebVTT`):**
    - `MMC` binds descriptive metadata IDs to physical audio, video, and subtitle track inventories.
    - `HLS` (`RFC 8216` `.m3u8`) splits Master Playlists (enumerating bitrate/codec variants and `#EXT-X-MEDIA:TYPE=AUDIO|SUBTITLES` tracks) from Media Playlists (enumerating `.ts` / CMAF `.m4s` segments; VOD playlists terminate with `#EXT-X-ENDLIST`, whereas live broadcasts omit `#EXT-X-ENDLIST` over a sliding segment window).
    - `MPEG-DASH` (`.mpd`) organizes `Period -> AdaptationSet (video/audio/text) -> Representation (bitrate/codec) -> SegmentTemplate`.
    - `WebVTT` (`.vtt`) and `TTML` (`stpp`/`wvtt`) carry time-aligned subtitle, caption, and chapter cue tracks referenced from the ABR manifest rather than inlined in the catalog title record.

### 1.2 Twitch Helix API (`Channels`, `Streams`, `Videos`)
- **Source Identity & Version:** Twitch Developer Helix API Reference (`https://dev.twitch.tv/docs/api/reference`: `Modify Channel Information`, `Get Streams`, `Get Videos`).
- **Examined Fields & Limits:**
  - `title` (`PATCH /helix/channels`, `GET /helix/streams`): active broadcast headline, **strict maximum `140` characters** (non-empty; returns HTTP `400 Bad Request` above 140 characters).
  - `game_id` / `game_name`: topical category identifier; `broadcaster_language`: ISO 639-1 language tag.
  - `tags`: customizable string array, **maximum `10` tags**, each **maximum `25` characters** (alphanumeric without spaces/special characters).
  - `content_classification_labels` (`CCL`s): multi-axis array of `{ id, is_enabled }` objects replacing the **deprecated** single boolean `is_mature` (which Twitch now hardcodes to `false` on `/helix/streams`). Official CCL axes include `SexualThemes`, `ViolentGraphic`, `ProfanityVulgarity`, `DrugsIntoxication`, `Gambling`, and `DebatedSocialIssuesAndPolitics`.
  - **Live Stream vs. Archived VOD Separation:** `/helix/streams` exposes ephemeral live session state (`id`, `user_id`, `started_at`, `thumbnail_url`, `viewer_count`), whereas `/helix/videos` exposes static archived VODs/highlights/clips (`id`, `stream_id` linking backward to the live broadcast, `title`, `description`, `created_at`, `published_at`, `url`, `thumbnail_url`, `duration`).

---

## 2. Music Streaming and Open Podcasting Schemas

### 2.1 Spotify Web API (`Track`, `Album`, `Episode`, `Show` Objects)
- **Source Identity & Version:** Spotify Web API Reference (`https://developer.spotify.com/documentation/web-api/reference/get-track`, `get-an-album`, `get-an-episode`).
- **Examined Fields & Limits:**
  - **`Track` Object:** `id`, `uri` (`spotify:track:...`), `name` (track title), `artists[]` (ordered contributor references), `album` (parent `Album` reference), `disc_number` (`int`), `track_number` (`int`), `duration_ms` (`int`), `explicit` (`bool`: `true` if explicit lyrics), `preview_url` (nullable URL to a `30`-second MP3 sample), `external_ids` (`{ isrc, ean, upc }`, noted as deprecated in recent third-party Web API access tiers while remaining core to DSP ingestion), `available_markets[]`.
  - **`Album` Object:** `id`, `album_type` (`album | single | compilation`), `total_tracks`, `name`, `release_date` + `release_date_precision` (`year | month | day`), `images[]` (`{ url, height, width }` cover art), `artists[]`, `tracks` (paged `Track` items), `copyrights[]` (`C` copyright / `P` phonogram performance copyright), `external_ids` (`{ isrc, ean, upc }`), `genres[]`, `label`.
  - **`Episode` Object (Podcasts):** `id`, `name`, `description` (plain text) & `html_description`, `duration_ms`, `explicit: bool`, `audio_preview_url` (nullable `30`-second MP3 preview URL), `images[]`, `languages[]` (BCP 47), `release_date`, `show` (parent `Show` container).

### 2.2 Apple Podcasts RSS 2.0 (`itunes:*`) & Podcasting 2.0 (`podcast:*`)
- **Source Identity & Version:** Apple Podcasts RSS Feed Requirements (`http://www.itunes.com/dtds/podcast-1.0.dtd`, `https://podcasters.apple.com/support/823-podcast-requirements`) and Podcasting 2.0 Namespace Specification (`https://podcastindex.org/namespace/1.0`, `https://github.com/Podcastindex-org/podcast-namespace`).
- **Examined Fields & Limits:**
  - **Core RSS 2.0 & `itunes:*` Elements:**
    - `<title>`: show or episode title.
    - `<itunes:subtitle>`: brief single-line synopsis, historically bounded at **`~255` characters**.
    - `<description>` / `<itunes:summary>`: long-form episode/show notes, recommended **`<= 4,000` characters/bytes** on Apple Podcasts.
    - `<enclosure url="..." length="..." type="..."/>`: mandatory outbound media locator binding `url` (HTTP/HTTPS URI), `length` (exact payload length in bytes), and `type` (RFC 6838 MIME type such as `audio/mpeg`, `audio/mp4`, `video/mp4`).
    - `<guid>`: permanent item identifier; `<pubDate>`: RFC 2822 publication timestamp; `<itunes:image href="..."/>`: cover artwork URL (`1400x1400` to `3000x3000` px); `<itunes:duration>`: runtime in seconds or `HH:MM:SS`; `<itunes:explicit>`: `"true"` / `"false"`; `<itunes:category>`: topical directory taxonomy; `<itunes:season>`, `<itunes:episode>`, `<itunes:episodeType>` (`full | trailer | bonus`).
  - **Podcasting 2.0 (`podcast:*`) Extensions:**
    - `<podcast:guid>`: UUIDv5 permanent cross-directory show/item identifier.
    - `<podcast:transcript url="..." type="text/vtt|application/srt|application/json" language="..."/>`: external timed-text transcript locator.
    - `<podcast:chapters url="..." type="application/json+chapters"/>`: external chapter-markers manifest locator.
    - `<podcast:person role="..." group="..." img="..." href="...">`: structured host/guest/editor contributor credits.
    - `<podcast:value>` / `<podcast:valueRecipient>`: "Value-for-Value" streaming microtransaction payment split recipients (analogous to protocol-level `VoucherChannelEscrow` / `RevenueSplit` hooks).
    - `<podcast:alternateEnclosure>`: multi-bitrate / multi-transport (including BitTorrent/IPFS/WebTorrent) media locators with cryptographic integrity hashes.

