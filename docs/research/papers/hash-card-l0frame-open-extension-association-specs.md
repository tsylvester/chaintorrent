# Primary-Source Evidence Capture — Open Extension Association, Reverse-DNS Schema Identifiers, Referrer Subject Graphs, and Context/Link Semantics

- **Capture Date:** `2027-01-01`
- **Research Area:** `hash-card`
- **Question:** `Q-L0-FRAMING-AND-DEPLOYMENT-REMEDIATION` (Step 6 — bridging `I-TOPICAL-EXTENSION-ASSOCIATION-SEAM` and `I-L0-HASHCARD-TO-L1CT-DEPLOYMENT-SEAM`)
- **Evidence IDs Supported:** `E-HC-L0-01`, `E-HC-L0-02`
- **Overall Evidence Level:** `reviewed` (normative grammars, structural association schemas, open-vs-closed union rules, referrer index protocols, and canonicalization/security properties examined directly from official specification documents)

---

## 1. AT Protocol (`atproto`) — Namespaced Identifiers (`NSID`), Lexicon `$type` Unions, and `DAG-CBOR` Data Model

### 1.1 Primary Source Identity and Version
- **Sources Examined:**
  1. *AT Protocol Specification — Namespaced Identifiers (NSIDs)* (`https://atproto.com/specs/nsid`, live protocol specification).
  2. *AT Protocol Specification — Lexicon Schema Language* (`https://atproto.com/specs/lexicon`, live protocol specification).
  3. *AT Protocol Specification — Data Model* (`https://atproto.com/specs/data-model`, live protocol specification).
- **Passages Examined:** NSID syntax, segment character/length bounds, case-sensitivity rules, and reference regular expression; Lexicon `record`/`object`/`union` definitions, `$type` discriminator requirement, and `closed: false` vs. `closed: true` union evolution rules; Data Model `DAG-CBOR` deterministic binary hashing rules, floating-point prohibition, and reserved `$`-prefixed keys (`$type`, `$bytes`, `$link`).
- **Evidence Level:** `reviewed`.

### 1.2 Sourced Specification Facts
1. **NSID Reverse-DNS Structure and Length Bounds (`atproto.com/specs/nsid`):**
   - An `NSID` is an ASCII-only string consisting of a reverse domain-name authority (`>= 2` dot-separated labels) followed by a dot (`.`) and a single terminal `name` segment (`>= 3` total segments; e.g., `com.atproto.sync.getRecord` or `app.bsky.feed.post`).
   - **Total and Authority Length Caps:** Maximum overall `NSID` length is **`317` ASCII characters** (`253` max characters for the reverse-DNS domain authority including dots + `1` separating dot + `63` max characters for the final `name` segment).
   - **Domain Authority Segments (all segments before the final segment):**
     - Must contain at least `2` segments separated by ASCII `.`.
     - Each segment is `1..=63` characters from `[a-z0-9-]` (case-insensitive on intake; **must be normalized to lowercase ASCII `a-z`** in canonical form).
     - No segment may start or end with a hyphen (`-`).
     - The first segment (top-level domain) **cannot start with a numeric digit (`0-9`)**; subsequent authority segments may start with a digit.
   - **Final Segment (`name`):**
     - `1..=63` ASCII letters and digits only (`[a-zA-Z0-9]`).
     - **Case-sensitive** (must not be case-folded; follows ASCII `camelCase` convention).
     - **Hyphens (`-`) are forbidden** in the final segment, and the **first character cannot be a digit (`0-9`)**.
   - **Official Reference Validation Regex:**
     `/^[a-zA-Z]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+(\.[a-zA-Z]([a-zA-Z0-9]{0,62})?)$/` (paired with lowercase authority normalization and `<= 253`-char authority / `<= 317`-char total length check).
2. **Lexicon `$type` Discriminators and Open vs. Closed Unions (`atproto.com/specs/lexicon`):**
   - Top-level repository records and all variant objects inside a `union` **must carry a `"$type"` string field** identifying the validating Lexicon schema via its `NSID` (plus an optional `#defName` fragment when referencing a non-`main` sub-definition; `#main` is never appended in `$type`).
   - Union variants may reference only `object` or `record` definitions (never primitives, arrays, or nested unions).
   - **Open Unions (`closed: false` or omitted — Lexicon default):** Future schema revisions may append new `$type` variants to `refs` without breaking existing consumers. Conformant validators encountering an unrecognized `$type` in an open union retain/ignore the unknown object gracefully rather than hard-failing record parsing. An empty open union (`refs: []`, `closed: false`) is valid and accepts any `$type`-tagged object.
   - **Closed Unions (`closed: true`):** The variant set is permanently fixed; adding or removing variants in future schema revisions is prohibited, and an empty closed union (`refs: []`, `closed: true`) is invalid.
3. **ATProto Deterministic `DAG-CBOR` Data Model (`atproto.com/specs/data-model`):**
   - While HTTP/JSON is used at XRPC API surfaces (`$bytes` base64 objects, `$link` CID strings), cryptographic signing and content-addressed CIDs serialize over **IPLD `DAG-CBOR`** (definite-length containers, minimal integer encodings, canonical sorted string map keys, CBOR Tag `42` binary CIDs, rejecting superfluous/trailing bytes).
   - **Explicit Floating-Point Ban:** ATProto **forbids all floating-point values** in both JSON and CBOR records because cross-platform/hardware float deserialization, rounding, `NaN` payloads, `±Infinity`, and `-0.0` introduce byte-level hash non-determinism; fractional values must use scaled integers, strings, or fixed byte layouts.
   - **`$`-Prefix Reservation:** All map keys beginning with `$` (`$type`, `$bytes`, `$link`) are reserved for protocol data-model semantics.

---

## 2. Open Container Initiative (OCI) — Image Format & Distribution Specifications `v1.1.0` (`artifactType`, `subject`, and `/referrers/`)

### 2.1 Primary Source Identity and Version
- **Sources Examined:**
  1. *OCI Image Format Specification*, Version `v1.1.0` (finalized February 15, 2024; `https://github.com/opencontainers/image-spec/blob/v1.1.0/manifest.md` and `descriptor.md`).
  2. *OCI Distribution Specification*, Version `v1.1.0` (finalized February 15, 2024; `https://github.com/opencontainers/distribution-spec/blob/v1.1.0/spec.md`, Referrers API).
- **Passages Examined:** Image Manifest `artifactType` and `subject` descriptor fields, `application/vnd.oci.empty.v1+json` empty configuration descriptor convention, `OCI-Subject` HTTP response header on manifest push, and `GET /v2/<name>/referrers/<digest>?artifactType=...` OCI Image Index discovery response.
- **Evidence Level:** `reviewed`.

### 2.2 Sourced Specification Facts
1. **Zero-Mutation Outside-In `subject` Association (`image-spec` `v1.1.0` `manifest.md`):**
   - To attach open-ended supply-chain and domain artifacts (SBOMs, `in-toto` attestations, signatures, vulnerability scans, Helm charts) to an existing immutable image or artifact **without modifying or re-hashing the target manifest**, OCI `v1.1.0` adds an optional top-level **`subject`** property (an OCI Content Descriptor `{ "mediaType": "...", "digest": "sha256:...", "size": 7682 }`) on the *referencing* child manifest pointing backward to the *referenced* target digest.
   - The target subject manifest contains **zero forward pointers, zero extension slots, and zero knowledge** of present or future referrer artifacts. Multiple independent parties (original publisher, CI build service, third-party security auditor) can attach referrers before or years after the target manifest is published while the target digest remains bit-for-bit unchanged.
2. **Explicit `artifactType` Classification and `application/vnd.oci.empty.v1+json`:**
   - Top-level `artifactType` (RFC 6838 media-type string) declares the logical schema/type of the referrer artifact independently of `config.mediaType`.
   - Non-container referrer manifests that do not carry a container runtime configuration set `config` to the canonical 2-byte (`{}`) empty JSON descriptor (`mediaType: "application/vnd.oci.empty.v1+json"`, `size: 2`, `digest: "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"`), placing their typed payload blobs in `layers[]` and declaring their schema in `artifactType`.
3. **Referrers Index Discovery Protocol (`distribution-spec` `v1.1.0`):**
   - When a manifest containing a `subject` field is pushed (`PUT /v2/<name>/manifests/<reference>`), a `v1.1.0`-conformant registry indexes the backward edge `(subject.digest -> referrer_descriptor)` and returns the HTTP response header `OCI-Subject: <subject.digest>` confirming registration.
   - Clients discover attached extensions via `GET /v2/<name>/referrers/<digest>` (optionally filtered by `?artifactType=<mediaType>`), receiving an `application/vnd.oci.image.index.v1+json` document whose `manifests[]` array lists matching referrer descriptors (`mediaType`, `digest`, `size`, `artifactType`, `annotations`), enabling `O(1)` selective retrieval of only the extension types a given consumer understands.

---

## 3. W3C ActivityPub, JSON-LD 1.1 `@context` Extensions, and RDF Dataset Canonicalization (`RDFC-1.0` / `URDNA2015`)

### 3.1 Primary Source Identity and Version
- **Sources Examined:**
  1. *W3C Recommendation — ActivityPub* (January 23, 2018; `https://www.w3.org/TR/activitypub/`).
  2. *W3C Recommendation — JSON-LD 1.1: A JSON-based Serialization for Linked Data* (July 16, 2020; `https://www.w3.org/TR/json-ld11/`, Security Considerations & Context Processing).
  3. *W3C Recommendation — RDF Dataset Canonicalization (`RDFC-1.0`)* (May 21, 2024; `https://www.w3.org/TR/rdf-canon/`, formalizing `URDNA2015` blank-node canonicalization and poison-graph complexity bounds).
- **Passages Examined:** JSON-LD `@context` term-to-IRI expansion and remote HTTP(S) context dereferencing; ActivityPub federated extension injection and origin-trust boundaries; `RDFC-1.0` (`URDNA2015`) N-Quads graph canonicalization, blank-node permutation recursion, and CPU denial-of-service ("poison graph") security considerations.
- **Evidence Level:** `reviewed`.

### 3.2 Sourced Specification Facts and Documented Canonicalization / Security Pitfalls
1. **Dynamic `@context` Expansion and Remote Context Hijacking (`TOCTOU` & `SSRF`):**
   - In ActivityPub / ActivityStreams 2.0, extensions add terms to a JSON object alongside an inline or URL-referenced JSON-LD `@context` mapping short keys (e.g., `"sensitive"`, `"publicKeyPem"`) to full IRIs.
   - If a verifier or node dereferences remote `@context` URLs at parse or signature-verification time, three documented hazards arise (`JSON-LD 1.1` Security Considerations):
     - **Remote Context Mutation / Hijacking (`TOCTOU` & IP-Cloaking):** A third-party context server can alter term-to-IRI mappings after signing (or serve distinct contexts by requester IP/User-Agent), silently redefining security-critical fields or collapsing distinct extension properties.
     - **Server-Side Request Forgery (`SSRF`) & Availability Coupling:** Arbitrary `@context` URLs trigger outbound HTTP fetches to loopback/internal hosts or slow-loris endpoints, breaking offline/air-gapped deterministic consensus verification.
     - **Property Smuggling Across Context Compaction:** In federated ActivityPub servers mixing plain JSON accessors with JSON-LD expansion, crafted `@context` definitions can shadow core vocabulary terms (such as `sec:publicKeyPem` or actor authority URIs) so naive JSON readers and RDF-expanded verifiers interpret the same byte payload differently.
2. **Combinatorial `RDFC-1.0` / `URDNA2015` Canonicalization DoS ("Poison Graphs"):**
   - Signing or content-addressing an open JSON-LD graph requires expanding JSON-LD to RDF triples/quads and canonicalizing via W3C `RDFC-1.0` (`URDNA2015`) into deterministic N-Quads.
   - Because unlabeled/blank RDF nodes have no intrinsic identifiers, `RDFC-1.0` computes canonical blank-node labels via hash-based degree partitioning and recursive $n$-tuple permutation search over isomorphic subgraphs.
   - As documented directly in W3C `RDFC-1.0` Security Considerations, adversarially symmetric interconnected blank-node graphs (**"poison graphs"**) trigger exponential combinatorial recursion, forcing implementations to abort after arbitrary work/timeout limits—making unbounded `RDFC-1.0` unsuitable for deterministic consensus-critical `L0` wire decoding where every validator must reach identical accept/reject decisions without wall-clock timeouts.

---

## 4. IETF `RFC 8288` — Web Linking (`context`, `target`, and Extension Relation URIs)

### 4.1 Primary Source Identity and Version
- **Source Examined:** *IETF `RFC 8288` — Web Linking* (M. Nottingham, October 2017, Proposed Standard, obsoleting `RFC 5988`; `https://www.rfc-editor.org/rfc/rfc8288`).
- **Passages Examined:** Section 2 (*LinkModel*: link context, link relation type, link target, target attributes), Section 2.1 (*Registered Relation Types* vs. Section 2.2 *Extension Relation Types*), and Section 3 (*Link Serialization in HTTP Headers*, `anchor` override).
- **Evidence Level:** `reviewed`.

### 4.2 Sourced Specification Facts
1. **Formal Three-Tuple Link Model (`RFC 8288` §2):**
   - Every typed link is a tuple `(Link Context IRI, Link Relation Type, Link Target IRI, Optional Target Attributes)` asserting a typed directional relationship between the context resource and target resource (`anchor` overrides the default context when serialized separately from the context representation).
2. **Two-Tier Relation Type Namespace (`RFC 8288` §§2.1–2.2):**
   - **Registered Relation Types (§2.1):** Lowercase ASCII tokens (`LOALPHA *( LOALPHA / DIGIT / "." / "-" )`, e.g., `alternate`, `canonical`, `author`, `describes`, `item`, `collection`) coordinated through the central IANA Link Relations Registry.
   - **Extension Relation Types (§2.2):** Applications requiring custom link relations without central IANA registration **must** identify them using a **URI** under the defining party's authority.
   - **No Automatic Dereferencing & Exact String Comparison (§2.2):** `RFC 8288` §2.2 explicitly mandates that clients **SHOULD NOT automatically dereference** extension relation URIs during routine processing (avoiding availability coupling, SSRF, and origin DDoS) and compares extension relation types strictly as character-by-character case-insensitive strings (recommending all-lowercase canonical spellings) rather than live network lookups.
