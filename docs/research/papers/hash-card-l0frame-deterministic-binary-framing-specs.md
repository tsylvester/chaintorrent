# Primary-Source Evidence Capture — Deterministic Binary Framing, Canonical CBOR Profiles, `google.protobuf.Any`, and TLS 1.3 Typed Opaque Extensions

- **Capture Date:** `2027-01-01`
- **Research Area:** `hash-card`
- **Question:** `Q-L0-FRAMING-AND-DEPLOYMENT-REMEDIATION` (Step 6 — bridging `I-TOPICAL-EXTENSION-ASSOCIATION-SEAM` and `I-L0-HASHCARD-TO-L1CT-DEPLOYMENT-SEAM`)
- **Evidence ID Supported:** `E-HC-L0-03`
- **Overall Evidence Level:** `reviewed` (normative deterministic binary serialization rules, map-key ordering divergences, non-canonicity warnings, and typed-extension wire framing examined directly from IETF RFCs, IPLD specs, and official Protocol Buffers documentation)

---

## 1. IETF `RFC 8949` (§4.2) Deterministic CBOR and IPLD `DAG-CBOR`

### 1.1 Primary Source Identity and Version
- **Sources Examined:**
  1. *IETF `RFC 8949` (STD 94) — Concise Binary Object Representation (CBOR)* (C. Bormann & P. Hoffman, December 2020, Internet Standard, obsoleting `RFC 7049`; `https://www.rfc-editor.org/rfc/rfc8949`, §§4.1, 4.2, 4.2.1, 4.2.2, 4.2.3).
  2. *IPLD Specification — `DAG-CBOR` Codec* (`https://ipld.io/specs/codecs/dag-cbor/spec/`, live specification).
- **Passages Examined:** §4.1 Preferred Serialization, §4.2.1 Core Deterministic Encoding Requirements, §4.2.3 Length-First Map Key Ordering (legacy `RFC 7049` canonical CBOR compatibility), indefinite-length container prohibition, and IEEE 754 floating-point canonicalization differences between `RFC 8949` §4.2.1 and IPLD `DAG-CBOR`.
- **Evidence Level:** `reviewed`.

### 1.2 Sourced Specification Facts and Cross-Profile Divergence Hazards
1. **Core Deterministic Encoding Requirements (`RFC 8949` §§4.1, 4.2.1):**
   - **Preferred Shortest Integer & Length Widths:** Major types `0`–`5` and `7` must encode argument integers and byte/array/map lengths in the shortest possible CBOR width (`0..=23` immediate, `24..=255` 1-byte `uint8`, `256..=65535` 2-byte `uint16`, `65536..=2^32-1` 4-byte `uint32`, `2^32..=2^64-1` 8-byte `uint64`); non-minimal zero-padded integer headers are non-canonical.
   - **Definite-Length Only:** Indefinite-length byte strings, text strings, arrays, and maps (`0x5f`, `0x7f`, `0x9f`, `0xbf`...`0xff`) are strictly forbidden.
   - **Duplicate Map Keys Forbidden:** CBOR maps (Major Type 5) must contain no duplicate keys.
2. **Two Incompatible Deterministic Map-Key Sorting Rules (`RFC 8949` §4.2.1 vs. §4.2.3):**
   - **`RFC 8949` §4.2.1 (Bytewise Lexicographic Order):** Map keys are sorted strictly by the unsigned bytewise lexicographic comparison (`memcmp`) of their deterministic CBOR encodings. Because CBOR string headers prepend the string length (`0x61` for 1-byte string `"b"`, `0x62` for 2-byte string `"aa"`), shorter strings of the same major type sort first up to length `23`, *except* across major-type boundaries or width transitions.
   - **`RFC 8949` §4.2.3 (Length-First Order — Legacy `RFC 7049` / FIDO CTAP2 / IPLD `DAG-CBOR`):** Map keys are sorted *first* by the total byte length of their deterministic CBOR key encoding and *then* bytewise lexicographically among equal-length keys. Libraries implementing `RFC 8949` §4.2.1 (`ciborium`/CDE) and libraries implementing §4.2.3 (`DAG-CBOR` / CTAP2) emit **different canonical byte sequences and different hashes** on mixed-length keys (whereas fixed-index positional `FieldFrame` schemas require zero runtime map-key string serialization or sorting).
3. **Floating-Point Canonicalization Divergence (`RFC 8949` §4.2.1 vs. IPLD `DAG-CBOR`):**
   - `RFC 8949` §4.2.1 requires narrowing floats to the shortest lossless IEEE 754 width (`binary16` `0xf9`, `binary32` `0xfa`, or `binary64` `0xfb`, e.g., quiet `NaN` -> `0xf97e00`).
   - IPLD `DAG-CBOR` *forbids* `binary16`/`binary32` narrowing (requiring all permitted floats to be 64-bit `binary64` `0xfb`) and *forbids* `NaN`, `Infinity`, and `-Infinity` altogether (while ATProto bans floats completely). Fixed-integer positional binary framing avoids all IEEE 754 width, `-0.0`, and `NaN`-payload ambiguities by construction.

---

## 2. Protocol Buffers — `google.protobuf.Any` and Non-Canonical Wire Serialization

### 2.1 Primary Source Identity and Version
- **Sources Examined:**
  1. *Protocol Buffers Well-Known Types — `google/protobuf/any.proto`* (`https://protobuf.dev/reference/protobuf/google.protobuf/#any` and `https://github.com/protocolbuffers/protobuf/blob/main/src/google/protobuf/any.proto`).
  2. *Protocol Buffers Programming Guides — Proto Serialization Is Not Canonical* (`https://protobuf.dev/programming-guides/serialization-not-canonical/`).
- **Passages Examined:** `message Any { string type_url = 1; bytes value = 2; }`, `type.googleapis.com/<packagename>.<messagename>` URL convention, deterministic vs. canonical serialization disclaimer, unknown-field ordering, non-minimal varints, and double-serialization pitfalls.
- **Evidence Level:** `reviewed`.

### 2.2 Sourced Specification Facts and Consensus-Determinism Pitfalls
1. **`google.protobuf.Any` Envelope Definition (`any.proto`):**
   - Wraps an arbitrary serialized message inside two wire fields: `string type_url = 1;` (conventionally `"type.googleapis.com/<full.message.Name>"`, though arbitrary URL prefixes are syntactically accepted) and `bytes value = 2;` (opaque serialized bytes of the inner message).
2. **Official Non-Canonicity Warning (`protobuf.dev/programming-guides/serialization-not-canonical/`):**
   - Official Protocol Buffers documentation explicitly warns that **Protobuf wire serialization is never canonical** and **must not be hashed or signed directly** as a content-addressed digest across independent implementations or versions:
     - Even with runtime "deterministic" flags enabled (which only sort map keys within a single build), serialized byte output may change across programming languages, library releases, field-serialization orderings, unknown-field preservation/re-emission, and non-minimal base-128 varints or repeated-field concatenations ("last one wins" scalar merging).
   - **Double-Serialization & Unvalidated Inner-Byte Smuggling in `Any`:**
     - `Any.value` stores pre-serialized opaque bytes: an outer parser without the inner schema cannot reject non-canonical varints, duplicate tags, trailing garbage, or invalid field values inside `Any.value`.
     - Variations in `type_url` host prefixes (e.g., `type.googleapis.com/foo.Bar` vs. `/foo.Bar` vs. `https://example.com/foo.Bar`) produce distinct outer hashes for identical logical types unless a single normalized identifier grammar (such as reverse-DNS `NSID` without scheme/host prefix variance) is enforced at the boundary.
   - **Official Recommendation for Cryptographic Signing/Hashing:** Store and sign **exact canonical raw payload bytes** alongside an explicit normalized type/version tag rather than re-serializing parsed Protobuf or `Any` messages before hashing.

---

## 3. IETF TLS 1.3 (`RFC 8446` §4.2) — Typed Opaque Extension Framing and Central Registry Trade-Offs

### 3.1 Primary Source Identity and Version
- **Source Examined:** *IETF `RFC 8446` — The Transport Layer Security (TLS) Protocol Version 1.3* (E. Rescorla, August 2018, Proposed Standard; `https://www.rfc-editor.org/rfc/rfc8446`, Section 4.2 *Extensions*).
- **Passages Examined:** `Extension` presentation-language wire struct (`ExtensionType`, `opaque extension_data<0..2^16-1>`), ordering exemptions, duplicate-extension fatal-alert mandate, and IANA `TLS ExtensionType Values` 16-bit integer registry governance.
- **Evidence Level:** `reviewed`.

### 3.2 Sourced Specification Facts
1. **Bounded Length-Prefixed Extension Frame (`RFC 8446` §4.2):**
   - TLS 1.3 frames extensions as a 2-byte big-endian type tag followed by a 2-byte big-endian byte length (`0..=65,535`) and exact `extension_data` payload bytes:
     `struct { ExtensionType extension_type; opaque extension_data<0..2^16-1>; } Extension;`
   - **Strict Duplicate Rejection:** `RFC 8446` §4.2 mandates: *"There MUST NOT be more than one extension of the same type in a given extension block."* Any duplicate `extension_type` aborts parsing immediately with a fatal `illegal_parameter` alert, preventing first-wins vs. last-wins parser-differential attacks.
   - **Bounded Skip / Fail-Closed Context Rules:** A length-prefixed `extension_data` envelope bounds parser memory to `<= 64 KiB` per extension and permits `O(1)` skipping of unrecognized extensions only where the enclosing message explicitly permits unknown extensions (e.g., `ClientHello`), while rejecting unsolicited extensions in responses (`ServerHello`, `EncryptedExtensions`, `Certificate`) with `unsupported_extension`.
2. **Central 16-Bit Integer Registry Bottleneck:**
   - Because `ExtensionType` is a flat 16-bit integer (`0..=65,535`), collision avoidance across independent implementers requires a **centralized IANA registry** (or ad-hoc private-use code points prone to collision), contrasting with DNS-delegated reverse-domain `NSID` strings (`RFC 8288` §2.2 / ATProto `NSID`) where any domain owner mints globally collision-free identifiers with zero central registry or `L0` enum amendment.

---

## 4. BitTorrent v2 (`BEP 52`) — Hierarchical `file tree` and Per-File `pieces root` Reference Nesting

### 4.1 Primary Source Identity and Version
- **Source Examined:** *BitTorrent Enhancement Proposal `BEP 52` — The BitTorrent Protocol Specification v2* (`https://www.bittorrent.org/beps/bep_0052.html`, `info` dictionary `file tree` and per-file `pieces root` Merkle tree specification).
- **Passages Examined:** `file tree` nested path dictionary layout, `""` leaf attribute sentinel, `length` integer and 32-byte `pieces root` per-file Merkle root (`16 KiB` leaf blocks, zero-padded power-of-two balancing, empty-file root omission), cross-torrent file-level swarm deduplication, and selective per-file verification.
- **Evidence Level:** `reviewed`.

### 4.2 Sourced Specification Facts
1. **Per-File Independent Merkle Roots (`file tree` & `pieces root`):**
   - Unlike BitTorrent v1 (`BEP 3`), which concatenates all files in a multi-file torrent into one contiguous byte stream hashed across file boundaries (preventing piece sharing when a file is repackaged into another torrent), `BEP 52` replaces flat `files` lists with a hierarchical `file tree` dictionary whose leaves (`""` key) carry each file's exact byte `length` and independent Merkle **`pieces root`**.
2. **Cross-Container Swarm Deduplication and Selective Member Retrieval:**
   - Because each member file's Merkle root depends strictly on that file's own bytes starting at offset `0` (independent of sibling files or container ordering), identical files referenced across distinct containers (e.g., standalone release vs. deluxe bundle, or shared preview/demo + full payload containers) share the exact same Merkle root and swarm piece pool.
   - Clients can selectively fetch and cryptographically verify individual member files (such as a small preview, cover, or demo) by their own `pieces root` without downloading multi-gigabyte sibling payloads in the same container.
