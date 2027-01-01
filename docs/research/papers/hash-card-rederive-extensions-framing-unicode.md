# Primary-Source Capture: Open Extension Association, Schema Identification, & Deterministic Unicode Bounds

**Capture Context:** Blind re-derivation (`research-rederive`) for the `hash-card` research area.
**Primary Sources Examined:**
- AT Protocol (`atproto.com`) Specification: *Namespaced Identifiers (NSID)*, *Lexicon Schema Language*, *DNS `_lexicon` Authority Resolution*, and `com.atproto.repo.strongRef`.
- Open Container Initiative (`opencontainers.org`) *OCI Image Specification v1.1* & *OCI Distribution Specification v1.1*: `subject` descriptor, `artifactType`, and the `GET /v2/<name>/referrers/<digest>` Referrers API.
- W3C Recommendation: *ActivityPub* & *ActivityStreams 2.0* (`w3.org/TR/activitypub/`), *JSON-LD 1.1* (`w3.org/TR/json-ld11/`), and IETF `RFC 8288` (*Web Linking* & IANA Link Relation Registry).
- The Unicode Consortium (`unicode.org`): *The Unicode Standard* (UTF-8 encoding form & Unicode Scalar Values `U+0000..=U+D7FF`, `U+E000..=U+10FFFF`) and *Unicode Standard Annex #29 (UAX #29): Unicode Text Segmentation* (Extended Grapheme Clusters & cross-version stability limits).

## 1. Open Extension Association & Schema Identification Architectures

### 1.1 OCI Image & Distribution Specification v1.1 (`subject`, `artifactType`, Referrers API)
- **Outside-In Attachment Without Subject Mutation:** Prior to OCI v1.1, attaching SBOMs, signatures, or vulnerability scans required mutating indices or tag-suffix hacks. OCI v1.1 leaves the base image manifest completely unchanged and immutable: companion artifacts carry a `subject` descriptor (`digest`, `size`, `mediaType`) pointing backward to the base manifest digest, plus a top-level `artifactType` identifier.
- **Typed Discovery (`Referrers API`):** Indexers and registries expose `GET /v2/<name>/referrers/<digest>?artifactType=...`, returning all companion artifacts referencing the subject digest. New `artifactType` schemas deploy independently without altering the core OCI manifest parser or invalidating the subject's content hash.

### 1.2 AT Protocol (`NSID`, Lexicons, & `strongRef`)
- **Decentralized Collision-Free Naming (`NSID`):** Reverse-DNS domain authority + lowerCamelCase name segment (e.g., `app.bsky.feed.post`), optionally verifiable via `_lexicon.<reversed-domain>` DNS TXT pointers to a publisher DID, eliminating central enum registries.
- **Immutable Cross-Record Binding (`strongRef`):** Companion records (likes, reposts, replies, third-party annotations, and sidecar lexicons) bind to a target object via `com.atproto.repo.strongRef` (`uri` + cryptographic hash `cid`), ensuring annotations never dangle or attach to a silently mutated payload.

### 1.3 W3C ActivityPub / JSON-LD vs. Canonical Binary Framing (`BS33`)
- **Why JSON-LD `@context` Fails `L0` Wire Framing:** ActivityPub achieves open extensibility via JSON-LD `@context` URI expansion. However, JSON-LD requires context document resolution or RDF dataset canonicalization (`URDNA2015`), admits multiple non-canonical surface serializations for the same graph, and has unbounded dynamic structure—violating `BS33` deterministic single-pass binary framing and `L0` zero-network / `wasm32-unknown-unknown` constraints.
- **IETF `RFC 8288` Web Linking:** Models typed directed relations via `(target_uri, rel, type/media_type)`, demonstrating that a small closed set of structural relation kinds paired with standard IANA `RFC 6838` media types cleanly separates transport links from vertical schemas.

## 2. Deterministic Unicode Text Bounds in Consensus & `L0` Types

### 2.1 Why `UAX #29` Grapheme Cluster Counting Fails Consensus Determinism
- **Unbounded Bytes per Grapheme:** `UAX #29` explicitly warns that Extended Grapheme Clusters have no upper bound in underlying code points or UTF-8 bytes (combining mark chains and ZWJ emoji sequences can span dozens of bytes per user-perceived character). Bluesky therefore pairs `maxGraphemes: 300` with a hard `maxLength: 3000` UTF-8 byte cap.
- **Cross-Version Non-Determinism:** `UAX #29` segmentation tables change across Unicode Standard releases (e.g., Unicode 14 -> 15 -> 16 updates to Indic conjuncts `GB9c` and emoji ZWJ sequences). Two nodes or `wasm32` viewers compiled against different Unicode table revisions can compute different grapheme counts for identical UTF-8 byte sequences, breaking consensus validation determinism and pulling table crates into `L0`.

### 2.2 Invariant Dual `(Unicode Scalar Values, UTF-8 Bytes)` Bounds
- **Version-Invariant Definition:** UTF-8 validity and Unicode Scalar Values (`U+0000..=U+D7FF` and `U+E000..=U+10FFFF`, i.e., Rust `core::str` and `str::chars().count()`) have been frozen and permanently invariant since RFC 3629 / Unicode 4.0, requiring zero external crates in `no_std` / `wasm32-unknown-unknown` Rust.
- **Tight 4-Bytes-Per-Scalar Envelope:** Because every Unicode Scalar Value encodes to `1..=4` UTF-8 bytes:
  - Tier 1 (`title` / headline): `<= 144` Unicode scalar values AND `<= 576` UTF-8 bytes (single-line; forbids `\r`, `\n`, `U+0000`, and C0/C1 control codes).
  - Tier 2 (`summary` / microblog post): `<= 288` Unicode scalar values AND `<= 1,152` UTF-8 bytes (admits `\n`, forbids `\r`, `U+0000`, and non-whitespace C0/C1 controls).
  - Tier 3 (`body` / long-form text): `<= 10,000` Unicode scalar values AND `<= 40,000` UTF-8 bytes (admits `\n` and `\t`, forbids `\r`, `U+0000`, and other C0/C1 controls).
- **Layer-3 UX Alignment:** Layer-3 editors may display `UAX #29` grapheme counters and normalize keyboard input to Unicode `NFC` before submission while `L0` enforces the exact version-invariant `(max_scalars, max_utf8_bytes)` predicate over canonical as-submitted UTF-8 bytes.

## 3. Architectural Synthesis Against `directionality.md` and `closed-set-matches.md`
- **Zero Generalized Plugin Bags Inside `HashCardV1`:** Under `directionality.md` (conceptual directionality removal test), `HashCardV1` holds zero vertical enum and zero generalized extension-blob map. Instead, topical extensions attach **outside-in** via `MetaRefV1` (`CT-METAREF-V1`, an independent `L0` signed typed referrer record pointing `refs_64B -> card_id_64B` with `schema_nsid = "<reverse-dns>@v<N>"`) and, for `L1-CT` encrypted deployments, via `L1-CT`'s own `EncryptedDeploymentRecordV1` referencing `card_id_64B` / `subject_root_64B`.
- **Exhaustive Closed-Set Matching Per Consumer Crate:** Boundary decoders narrow wire `schema_nsid` ASCII text (not a closed set under `closed-set-matches.md`) into each consumer crate's own strictly closed, exhaustive Rust `enum` (zero `#[non_exhaustive]`, zero `_ =>` wildcard arms), preserving `1.x` additive-only `L0` stability (`public-api-and-semver.md`).
