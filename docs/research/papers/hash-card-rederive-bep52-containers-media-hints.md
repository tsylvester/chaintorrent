# Primary-Source Capture: BitTorrent v2 BEP-52 Reference-Nested Containers, Magnet/URI Schemes, & Zero-Swarm Media Hints

**Capture Context:** Blind re-derivation (`research-rederive`) for the `hash-card` research area.
**Primary Sources Examined:**
- BitTorrent Enhancement Proposal `BEP-52`: *The BitTorrent Protocol Specification v2* (`bittorrent.org/beps/bep_0052.html`): `file tree` dictionary, per-file `pieces root` Merkle trees, `piece layers`, and `urn:btmh:` multihash magnet URIs.
- BitTorrent `BEP-19` (*WebSeed — HTTP/FTP Seeding*) and Magnet URI Scheme (`magnet:?xt=...&dn=...&xl=...&tr=...&ws=...&xs=...`).
- IETF `RFC 3986` (*Uniform Resource Identifier (URI): Generic Syntax*) (`rfc-editor.org/rfc/rfc3986`) and IETF `RFC 6838` (*Media Type Specifications and Registration Procedures*) (`rfc-editor.org/rfc/rfc6838`).
- Evan Wallace, *ThumbHash: A very compact representation of a placeholder for an image* (`evanw.github.io/thumbhash/`), and Wolt, *BlurHash* (`blurha.sh` / Base83 DCT encoding).

## 1. BitTorrent v2 `BEP-52` Per-File Merkle Trees & Reference-Nested Containers

### 1.1 `BEP-52` `file tree` Mechanics
- **Per-File Merkle Isolation:** Unlike BitTorrent v1 (which concatenated all files in a torrent into a single cross-file byte stream, destroying per-file content hashes at file boundaries), `BEP-52` builds an independent binary Merkle tree for each file (`pieces root`), storing paths in a lexicographically UTF-8-sorted `file tree` map where file leaves carry `length` and `pieces root` (omitted/empty for `0`-byte files) while intermediate tree levels transfer separately via `piece layers`.
- **Cross-Swarm File Deduplication:** Because every file's Merkle root is computed purely over that file's own byte stream (`CT-MERKLE-512-4K-V1` `4 KiB`-leaf Bao-isomorphic `cSHAKE256-512` tree in ChainTorrent, matching `cryptography.md` Option C1), an identical file referenced across multiple containers shares the exact same `64 B` root and swarms independently across peers.

### 1.2 Outer-Free (`p == 0`) / Inner-Priced (`p > 0`) Reference-Nested Container Construction
- **Why Byte-Embedding Fails Entitlement Separation:** Embedding free preview bytes and encrypted priced payload bytes inside a single monolithically encrypted byte stream either blocks unentitled browsers from reading previews or forces outer decryption keys to expose inner bytes (`cryptography.md` Reference Nesting invariant: *"An outer entitlement authorizes decryption of outer ciphertext only"*).
- **Reference-Nested Member Table:** An outer `HashCardV1` (zero-priced `p == 0` free-access discovery container) carries a sorted, deterministic reference-nested member manifest where each member entry binds:
  1. `viewer_role`: closed `L0` enum (`ThumbnailOrCover`, `SampleOrTrailer`, `DegradedOrSubsetPreview`, `Demo`, `PricedPayload`, `AuxiliaryAsset` such as captions/README);
  2. `content_ref`: `Public(asset_root_64B)` (for unencrypted/publicly verifiable `$0.00` previews, covers, trailers, Chapter 1 samples, or 480p/watermarked degraded subsets) or `Confidential(ciphertext_root_64B)` (for separately encrypted, independently entitled `Keyed`/`Absent` priced payloads such as 4K/8K raw archives, full games, or full albums);
  3. `logical_bytes: u64`, `media_type` (`RFC 6838`), optional relative UTF-8 path, optional `member_card_id: Option<Digest64>`, and optional external fallback URIs.

## 2. Magnet-First Scheme-Extensible Outbound Media References (`RFC 3986` & `RFC 6838`)
- **Magnet URI & `BEP-19` WebSeed Alignment:** Standard magnet URIs combine content-hash topics (`xt=urn:btmh:...` in BitTorrent v2; `xt=urn:ct:merkle512-4k:<hex>` or native 64-byte root in ChainTorrent) with display name (`dn`), exact byte length (`xl`), and optional `BEP-19` HTTP/HTTPS web seeds (`ws=https://...`) or exact sources (`xs=`) without introducing raw `ip:port` socket addresses into Layer-1 state (`BX09`, `BS20`).
- **Open `RFC 3986` URI Admission:** Representing each outbound reference with a primary content-addressed swarm root (`Option<ContentObjectRefV1>`) PLUS a bounded list of validated `RFC 3986` URI strings (`magnet:`, `ct:`, `https:`, `http:`, `ipfs:`, or future schemes, forbidding raw `javascript:`/`data:` injection and raw IPv4/IPv6 literal tracker sockets on Layer 1) honors `P-MAGNET-FIRST-OPEN-SCHEME-POSTURE` and `R-OUTBOUND-MEDIA-REFS` while keeping bulk binaries strictly off-chain (`P-BULK-MEDIA-OFF-CHAIN`).

## 3. Zero-Swarm Pre-Fetch Media Hints (`ThumbHash` vs. `BlurHash` & Accessibility Metadata)
- **Raw Binary `ThumbHash` Advantage in `BS33`:** `ThumbHash` packs average RGBA color, true aspect ratio, alpha transparency flag, and quantized 2D DCT luminance/chrominance coefficients into **21 to 25 raw bytes** (`<= 32` bytes), whereas `BlurHash` omits alpha and aspect ratio and uses custom ASCII Base83 encoding (~20–30 chars).
- **Preserved Non-Breaking `L0` Media-Hint Seam (`P-SURVEYED-MEDIA-HINT-DISCLOSURE-AND-VERTICAL-SEAMS`):** Attaching an optional bounded `MediaPreviewHintV1` (`width_px: Option<u32>`, `height_px: Option<u32>`, `duration_ms: Option<u64>`, `alt_text: Option<BoundedUtf8<1000>>`, and `placeholder: Option<VisualPlaceholderV1>` admitting `ThumbHash(BoundedBytes<32>)` or `BlurHashAscii(BoundedAscii<64>)`) directly on each outbound media/member reference lets a block or feed viewer render layout boxes, aspect-accurate blurred color placeholders, video/audio durations, and screen-reader `alt` descriptions immediately from the `HashCard` with **zero swarm piece fetches**.
