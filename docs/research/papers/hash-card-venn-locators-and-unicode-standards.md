# Primary-Source Evidence Capture: Outbound Media Locator, Swarm Magnet, URI, Media-Type, and Unicode Determinism Standards

- **Evidence ID:** `E-HC-VENN-06`
- **Research Area / Question:** `hash-card` / `Q-TOP-PLATFORM-VENN-SURVEY`
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (BitTorrent `BEP-9` & `BEP-52`, IETF `RFC 3986`, `RFC 6838`, `RFC 5646` / `BCP 47`, Unicode `UAX #15`, `UAX #29`, Unicode Character Encoding Stability Policies, and Rust `wasm32` `no_std` table footprints examined via `search_web`)

---

## 1. Outbound Media Locator, Magnet/Swarm, URI, Media-Type, and Language-Tag Standards

### 1.1 BitTorrent `BEP-9` (Metadata Exchange / Magnet URIs) & `BEP-52` (BitTorrent Protocol v2)
- **Source Identity & Version:** BitTorrent Enhancement Proposals `BEP-9` (*Extension for Peers to Send Metadata Files*, `https://www.bittorrent.org/beps/bep_0009.html`) and `BEP-52` (*The BitTorrent Protocol Specification v2*, `https://www.bittorrent.org/beps/bep_0052.html`).
- **Examined Syntax & Parameters:**
  - **`BEP-9` Magnet Link Format:** `magnet:?xt=urn:btih:<info-hash>&dn=<display-name>&tr=<tracker-url>&x.pe=<peer-address>`
    - `xt` (*exact topic*): in BitTorrent v1, `urn:btih:<40-char-hex-or-32-char-base32-sha1>`.
    - `tr` (*tracker*): optional tracker announce URL(s); `dn` (*display name*): optional human hint.
    - `x.pe` (*peer address*): volatile direct peer IP and port literal (`<ip>:<port>`, e.g., `&x.pe=1.2.3.4:6881`) intended for ephemeral off-chain bootstrapping without DHT/tracker round-trips.
    - Standard Magnet / WebSeed extensions (`BEP-19`): `ws` (*web seed* HTTP/FTP base URL) and `as` (*acceptable source* direct mirror URL), plus `xl` (*exact length* in bytes).
  - **`BEP-52` BitTorrent v2 Merkle Trees & `urn:btmh:` Multihash:**
    - Replaces flat v1 SHA-1 piece lists with per-file binary SHA-256 Merkle trees (`16 KiB` leaf blocks), enabling independent block verification and cross-torrent file deduplication.
    - Replaces `urn:btih:` with **`urn:btmh:<multihash-hex>`** (*BitTorrent Multi-Hash*), prefixed by self-describing varint algorithm code + digest byte length (`0x12` = `sha2-256`, `0x20` = `32` bytes -> `1220` + `64` hex chars = `68` hex chars total; hybrid torrents carry both `xt=urn:btih:...` and `xt=urn:btmh:1220...`).

### 1.2 IETF `RFC 3986` (URI Generic Syntax), `RFC 6838` (Media Types), and `RFC 5646` (`BCP 47` Language Tags)
- **Source Identity & Version:** IETF STD 66 / `RFC 3986` (*Uniform Resource Identifier (URI): Generic Syntax*, Jan 2005, `https://www.rfc-editor.org/rfc/rfc3986`), `RFC 6838` (*Media Type Specifications and Registration Procedures*, Jan 2013, `https://www.rfc-editor.org/rfc/rfc6838`), and `BCP 47` / `RFC 5646` (*Tags for Identifying Languages*, Sep 2009, `https://www.rfc-editor.org/rfc/rfc5646`).
- **Examined Grammar & Bounds:**
  - **`RFC 3986` §3.1 & §3.2:**
    - `URI = scheme ":" hier-part [ "?" query ] [ "#" fragment ]`
    - `scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )` (canonical form is lowercase ASCII; open extensible registry governed by IANA / `RFC 7595`).
    - `host = IP-literal / IPv4address / reg-name` (explicitly separates raw `IP-literal` `[IPv6]` and dotted-quad `IPv4address` from DNS `reg-name`).
  - **`RFC 6838` §4.2 (Naming Requirements):**
    - `type-name = restricted-name`, `subtype-name = restricted-name`
    - `restricted-name = restricted-name-first *126restricted-name-chars` (`restricted-name-first = ALPHA / DIGIT`; `restricted-name-chars = ALPHA / DIGIT / "!" / "#" / "$" / "&" / "-" / "^" / "_" / "." / "+"`).
    - Each of `type-name` and `subtype-name` permits **at most `127` ASCII characters** (`255` characters maximum for `type "/" subtype`), with `RFC 6838` §4.2 noting that names `SHOULD` be limited to `64` characters each.
  - **`RFC 5646` (`BCP 47`) §2.1 & §4.4.1 (Length Considerations):**
    - Subtags consist of ASCII `[A-Za-z0-9]` separated by `-`, with individual subtags bounded at **`<= 8` characters**.
    - While the theoretical ABNF grammar has no hard upper length when arbitrary extension/private-use subtags chain, `RFC 5646` §4.4.1 mandates that fixed-buffer protocols **MUST accommodate language tags of at least `35` ASCII characters** (and recommends `64` bytes when practical without truncation).

---

## 2. Unicode Normalization, Text Segmentation, Stability Policies, and `wasm32` `no_std` Footprints

### 2.1 Unicode `UAX #15` (Normalization Forms) & Unicode Character Encoding Stability Policies
- **Source Identity & Version:** Unicode Standard Annex #15 (*Unicode Normalization Forms*, `https://www.unicode.org/reports/tr15/`) and *Unicode Character Encoding Stability Policies* (`https://www.unicode.org/policies/stability_policy.html`).
- **Examined Rules & Cross-Version Determinism Limits:**
  - **NFC Canonical Composition (`UAX #15`):** Canonical decomposition followed by canonical composition; "stable code points" (`Canonical_Combining_Class == 0` with `NFC_Quick_Check == Yes`) never compose backward or change under concatenation.
  - **Normalization Stability Policy — Assigned vs. Unassigned Code Points:**
    - If a string contains **only characters already assigned** in a given version of Unicode ($\ge 3.1$) and is normalized to NFC/NFD under that version, it is **guaranteed** to remain normalized under all subsequent versions of Unicode (assigned characters' Canonical Combining Classes and decomposition mappings are immutable once assigned).
    - **Explicit Exclusion for Unassigned Code Points:** The Unicode Stability Policy explicitly states that normalization stability guarantees **apply only to assigned characters**. Code points that are *unassigned* in Unicode version $V$ can be assigned a non-zero Canonical Combining Class (`ccc > 0`) or decomposition mapping in Unicode version $V+1$; therefore, a string containing unassigned code points that passes `is_nfc()` under version $V$ is **not guaranteed** to pass `is_nfc()` under version $V+1$.

### 2.2 Unicode `UAX #29` (Extended Grapheme Clusters) & Emoji ZWJ Version Volatility
- **Source Identity & Version:** Unicode Standard Annex #29 (*Unicode Text Segmentation*, `https://www.unicode.org/reports/tr29/`) and Unicode Technical Standard #51 (*Unicode Emoji*, `https://www.unicode.org/reports/tr51/`).
- **Examined Rules & Cross-Version Drift:**
  - **Extended Grapheme Clusters:** Approximate user-perceived visual characters (base character + combining marks, Hangul syllable sequences, regional indicator flag pairs, Indic conjuncts, and `U+200D` Zero-Width Joiner Emoji ZWJ sequences). Grapheme boundaries are invariant between canonically equivalent NFD and NFC representations *within the same Unicode version*.
  - **Cross-Version Boundary Evolution:** Unlike core encoding assignments, **`UAX #29` segmentation rules and derived `GraphemeBreakProperty.txt` / `InCB` tables are NOT immutable across Unicode versions**. Recent Unicode releases altered grapheme cluster counts on identical UTF-8 byte sequences—for example, introducing rule `GB9c` (`InCB = Consonant` + `Extend`/`Linker` Indic conjunct segmentation in Unicode 15.1) and expanding `Extended_Pictographic` / Recommended Emoji ZWJ sequences across UTS #51 releases. Two parsers compiled against different Unicode table versions can therefore compute different `graphemes(true).count()` totals on the exact same UTF-8 string.

### 2.3 Rust `no_std` + `wasm32-unknown-unknown` Unicode Crate Binary Footprints
- **Source Identity & Version:** Rust `core::str` (`RFC 3629` UTF-8 validation), `unicode-rs/unicode-segmentation` (`crates.io/crates/unicode-segmentation`), `unicode-rs/unicode-normalization` (`crates.io/crates/unicode-normalization`), and Unicode Consortium `ICU4X` (`github.com/unicode-org/icu4x`: `icu_normalizer`, `icu_segmenter`).
- **Examined `wasm32-unknown-unknown` (`no_std`, size-optimized) Footprints:**
  - `core::str::from_utf8` + `str::chars()`: **`0 KB` external lookup tables** (`O(n)` UTF-8 state machine enforcing `RFC 3629` `1..=4` byte scalar encoding, rejecting surrogate halves `U+D800..=U+DFFF` and code points `> U+10FFFF`, completely invariant across all past and future Unicode versions).
  - `unicode-segmentation` (`UAX #29`): **`~40 KB – 70 KB`** compiled Wasm footprint (`~66 KB` hardcoded Unicode property tables statically linked into the binary, tied to the crate's packaged Unicode version).
  - `unicode-normalization` (`UAX #15`): **`~50 KB – 90 KB`** compiled Wasm footprint (statically baked canonical decomposition and composition mapping tables).
  - `icu4x` (`icu_normalizer` / `icu_segmenter`): **`~30 KB – 60 KB`** engine code plus **`~9 KB – 18 KB`** per baked/blob data payload (`icu_provider`), designed for modular locale/Unicode data loading outside foundation wire crates.

