# Primary-Source Evidence Capture: Categories 7 & 8 — Package/Container/Model Registries, Publishing, and Web Bundle Standards

- **Evidence ID:** `E-HC-VENN-05`
- **Research Area / Question:** `hash-card` / `Q-TOP-PLATFORM-VENN-SURVEY`
- **Fetch Date:** `2027-01-01`
- **Evidence Level:** `reviewed` (npm, Cargo/crates.io, Python Core Metadata 2.4 / PEP 639 / PEP 691 / PEP 740, OCI Image & Distribution Specs v1.1.0, Hugging Face Hub, ECMA-427 PURL, in-toto / SLSA v1, OpenSSF OSV, Substack, MediaWiki MCR, arXiv / Crossref / CrossMark, OpenGraph, Schema.org `CreativeWork`, IETF Web Bundles, and W3C Web Application Manifest examined via `search_web`)

---

## 1. Category 7 — Package, Container, and Model Registries & Supply-Chain Schemas

### 1.1 npm Registry Packument & `package.json`
- **Source Identity & Version:** npm CLI `package.json` Documentation (`https://docs.npmjs.com/cli/v10/configuring-npm/package-json`) and npm Registry Packument Metadata Schema (`https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md`).
- **Examined Fields & Limits:**
  - `name`: lowercase URL-safe package coordinate (including `@scope/` prefix), **hard maximum `214` characters**.
  - `version` (SemVer), `description` (plain-text search blurb), `keywords` (`string[]`), `license` (SPDX expression or `SEE LICENSE IN <filename>`), `author` / `contributors`, `repository`, `readme` (Markdown long-form text).
  - Dependency maps: `dependencies`, `devDependencies`, `peerDependencies`, `optionalDependencies`.
  - Per-version `dist` block in packument: `dist.tarball` (HTTPS `.tgz` URL), `dist.integrity` (W3C Subresource Integrity `sha512-<base64>`), `dist.shasum` (legacy SHA-1), `dist.unpackedSize`, `dist.fileCount`, `dist.signatures` / `dist.attestations` (Sigstore / SLSA provenance bundle URL).
  - Lifecycle status: optional `deprecated` warning string on affected version object.

### 1.2 crates.io / Cargo (`Cargo.toml` Manifest vs. Sparse Registry Index)
- **Source Identity & Version:** The Cargo Book — *The Manifest Format* & *Registry Index* (`https://doc.rust-lang.org/cargo/reference/manifest.html`, `https://doc.rust-lang.org/cargo/reference/registry-index.html`) and `rust-lang/crates.io` Validation Rules.
- **Examined Fields & Structural Split:**
  - **`Cargo.toml` `[package]` Metadata (Stored in `.crate` & Web DB, Excluded from Sparse Index Row):**
    - `name`: ASCII alphanumeric/`-`/`_`, **maximum `64` characters**.
    - `description`: mandatory plain-text summary on `crates.io` (Markdown unsupported; concise summary blurb).
    - `readme`: path to long-form Markdown/text README bundled in `.crate`.
    - `keywords`: **at most `5` keywords**, each **at most `20` ASCII characters** (`[A-Za-z0-9_-+]`, starting alphanumeric).
    - `categories`: **at most `5` slugs** matching `crates.io/category_slugs`.
    - `license` (SPDX 2.1+ expression) or `license-file` (path to custom/bespoke license file inside `.crate`).
  - **Cargo Sparse Index NDJSON Row (Minimal Dependency-Resolution Critical Path):**
    - Contains strictly `name`, `vers` (SemVer), `deps[]` (`{ name, req, features, optional, default_features, target, kind, registry, package }`), `cksum` (hex SHA-256 of `.crate` archive), `features` map, `yanked: bool`, `links`, and `rust_version` (`description`, `keywords`, `categories`, and `license` are omitted from the index row to keep resolution compact).

### 1.3 PyPI (Python Core Metadata 2.4 / PEP 639, PEP 691 JSON Simple API, PEP 740 Attestations)
- **Source Identity & Version:** Python Packaging User Guide — *Core metadata specifications* v2.4 (`https://packaging.python.org/en/latest/specifications/core-metadata/`, incorporating `PEP 639`), `PEP 691` (`https://peps.python.org/pep-0691/`), and `PEP 740` (`https://peps.python.org/pep-0740/`).
- **Examined Fields & Limits:**
  - `Metadata-Version: 2.4`, `Name`, `Version`.
  - `Summary`: **mandatory single-line plain-text summary** (no hard character count in spec, **strictly forbids newline characters `\r`/`\n`** under RFC 822 header framing; typically `< 100`–`150` chars in PyPI UI).
  - `Description` + `Description-Content-Type` (`text/plain`, `text/x-rst`, `text/markdown`): full long-form project README body.
  - `License-Expression` (PEP 639 valid SPDX expression, replacing unstructured `License` and `License ::` classifiers) + multiple-use `License-File` paths bundled under `.dist-info/licenses/`.
  - `Keywords`, `Author`/`Maintainer`, `Classifier`, `Project-URL`, multiple-use `Requires-Dist` (with PEP 508 environment markers and extras).
  - **PEP 691 & PEP 740 Index Layer:** `files[]` entries carry `filename`, `url`, `hashes` (`{ "sha256": "..." }`), `requires-python`, `yanked` (`false` or non-empty reason string), and `provenance` URL pointing to detached PEP 740 Sigstore/SLSA digital attestations.

### 1.4 OCI Image & Artifact Manifests v1.1.0 (`image-spec` & `distribution-spec` Referrers)
- **Source Identity & Version:** Open Container Initiative `opencontainers/image-spec` v1.1.0 (`https://github.com/opencontainers/image-spec/blob/v1.1.0/manifest.md`) and `distribution-spec` v1.1.0 Referrers API.
- **Examined Fields & Outside-In Association Seam:**
  - `schemaVersion: 2`, `mediaType: "application/vnd.oci.image.manifest.v1+json"`.
  - `artifactType` (optional RFC 6838 media-type string): identifies non-container artifact payloads (SBOMs, signatures, Helm charts, Wasm components) when `config` uses `application/vnd.oci.empty.v1+json` (`2`-byte `{}`).
  - `config` (required Descriptor `{ mediaType, digest, size }`) and `layers[]` (required ordered array of Descriptors `{ mediaType, digest, size, urls?, annotations? }`).
  - `subject` (optional Descriptor `{ mediaType, digest, size }`): **outside-in directional back-pointer** attaching detached signatures, SBOMs, or vulnerability scans to an immutable target manifest without modifying the target manifest or its digest; indexed by registries under `GET /v2/<name>/referrers/<digest>`.
  - `annotations`: optional `map<string, string>` (`org.opencontainers.image.title`, `description`, `created`, `authors`, `licenses`, `revision`, `source`).

### 1.5 Hugging Face Hub Cards, ECMA-427 (`PURL`), `in-toto` / SLSA v1, and OpenSSF OSV
- **Source Identity & Version:** Hugging Face Hub Model & Dataset Card YAML Specification (`https://huggingface.co/docs/hub/model-cards`), Ecma International **ECMA-427** *Package-URL (PURL) Specification* (`https://ecma-international.org/publications-and-standards/standards/ecma-427/`, `https://github.com/package-url/purl-spec`), `in-toto` Attestation Framework Statement v1 (`https://in-toto.io/Statement/v1`) + SLSA Provenance v1 (`https://slsa.dev/provenance/v1`), and OpenSSF OSV Schema (`https://ossf.github.io/osv-schema/`).
- **Examined Fields & Structures:**
  - **Hugging Face Cards:** `README.md` pairing Markdown documentation with YAML frontmatter: `license` (SPDX or custom OpenRAIL), `language` (ISO 639 / BCP 47 array), `tags[]`, `pipeline_tag` (task classification), `library_name`, `base_model` (parent model lineage), `datasets[]` (training/eval dataset edges), `safetensors` weight format indicator, and `gated` (`false | auto | manual` access wall) over Git + Git-LFS SHA-256 weight blobs.
  - **ECMA-427 (`PURL`):** Canonical 7-part / 5-coordinate software identifier `pkg:type/namespace/name@version?qualifiers#subpath` (`scheme = "pkg"`, required `type`, optional `namespace`, required `name`, optional `version`, optional key-value `qualifiers` such as `arch`, `distro`, `checksum`, `repository_url`, and optional internal `subpath`).
  - **`in-toto` Statement v1 + SLSA Provenance v1:** Detached signed envelope `{ "_type": "https://in-toto.io/Statement/v1", "subject": [{ "name", "digest": { "sha256" / "sha512": "..." } }], "predicateType": "https://slsa.dev/provenance/v1", "predicate": { "buildDefinition", "runDetails" } }`.
  - **OpenSSF OSV Schema:** Detached vulnerability advisory `{ "schema_version", "id", "published", "modified", "withdrawn"?, "summary", "details", "severity": [CVSS], "affected": [{ "package": { "ecosystem", "name", "purl" }, "ranges": [{ "type": "SEMVER"|"ECOSYSTEM"|"GIT", "events": [{ "introduced" }, { "fixed"|"last_affected" }] }] }] }`.

---

## 2. Category 8 — Publishing, Scholarly, Web Graph, and Web Bundle Schemas

### 2.1 Substack Newsletter & Podcast Publication Schema
- **Source Identity & Version:** Substack Post / Publication Editor & RSS Metadata Constraints (`https://support.substack.com/`).
- **Examined Fields & Limits:**
  - `title`: primary post headline and default email subject line, **maximum `100` characters**.
  - `subtitle`: secondary dek/hook rendered beneath headline and on preview cards, **maximum `250` characters**.
  - `body`: HTML / Markdown long-form article text, **hard editor ceiling `1,000,000` characters** (with ~`102 KB` Gmail clipping advisory).
  - `audience` (`everyone | only_paid | only_founding`) & `paywall` break marker separating free preview lead from subscriber-gated body.
  - `cover_image` (hero/social preview URL), optional audio/video podcast `enclosure`, `tags` / section categories, author / co-author bylines, and `canonical_url` slug (`<= 255` characters).

### 2.2 Wikipedia / MediaWiki (`Multi-Content Revisions` MCR & `CommentStore`)
- **Source Identity & Version:** MediaWiki 1.32+ Multi-Content Revisions (`revision`, `slots`, `content`, `comment` tables) & Core REST API (`/v1/page/`, `https://www.mediawiki.org/wiki/Multi-Content_Revisions`, `https://www.mediawiki.org/wiki/Manual:Revision_table`).
- **Examined Fields & Limits:**
  - `revision` table: immutable `rev_id`, `rev_page` (`page_id`), `rev_parent_id` (backward revision DAG link), `rev_actor` (contributor), `rev_timestamp`, `rev_minor_edit`, `rev_deleted` (RevisionDelete visibility bitmask), `rev_sha1` (composite content hash), and `rev_comment_id`.
  - Edit summary (`comment` table / UI validation): **capped at `500` Unicode codepoints** at the application boundary (stored in a `65,535`-byte `BLOB` column so multibyte UTF-8 never truncates mid-codepoint).
  - `slots` & `content` tables: map `(slot_revision_id, slot_role_id [e.g., "main"]) -> slot_content_id` (`content_size` in bytes, `content_sha1`, `content_model` e.g. `wikitext`/`json`, `content_address`), inheriting unchanged slots from `rev_parent_id` via `slot_origin`; categories live in normalized `categorylinks`.

### 2.3 arXiv OAI-PMH / Submission Schema & Crossref Deposit Schema 5.3.1+ (`CrossMark`)
- **Source Identity & Version:** arXiv Submission & OAI-PMH v2.0 Metadata Specification (`https://info.arxiv.org/help/prep.html`, `https://info.arxiv.org/help/oaipmh.html`) and Crossref XML Deposit Schema v5.3.1+ & CrossMark Retraction Guidelines (`https://www.crossref.org/documentation/schema-library/`, `https://www.crossref.org/documentation/crossmark/`).
- **Examined Fields & Limits:**
  - **arXiv:** `arXiv` identifier + immutable version (`v1`, `v2`, ...), required `title` (non-all-caps), separated `authors` + affiliations/`ORCID`, **`abstract` with a hard maximum of `1,920` characters** (minimum `20` characters; submissions exceeding 1,920 characters are rejected), optional `comments` (page/figure count, conference venue), primary & secondary subject `categories` (e.g., `cs.CR`), optional `doi` & `journal-ref`, mandatory irrevocable distribution `license` URI, and downloadable PDF + TeX source archive.
  - **Crossref & CrossMark:** Core bibliographic metadata (`ISO 26324` `DOI`, titles, contributors with `ORCID`, JATS `<abstract>`), structured `<citation_list>` (combining resolved `<doi>` links with unstructured bibliographic `<unstructured_citation>` strings), and `<crossmark>` editorial lifecycle updates — where **retractions and corrections are published as separate DOI-assigned records linking backward via `<updates type="retraction" ...>` to the original immutable DOI**.

### 2.4 The Open Graph Protocol (`ogp.me`) & Schema.org (`CreativeWork`)
- **Source Identity & Version:** The Open Graph Protocol (`https://ogp.me/`) and Schema.org `CreativeWork` Vocabulary (`https://schema.org/CreativeWork`).
- **Examined Fields:**
  - **Open Graph Basic & Optional Properties:** Four mandatory basic tags `og:title`, `og:type` (`website`, `article`, `video.movie`, `music.song`, `book`, etc.), `og:image` (preview thumbnail URL + optional `width`, `height`, `type`, `alt`), and `og:url` (canonical ID URL); plus optional `og:description` (1–2 sentence blurb), `og:audio`, `og:video`, `og:locale` (default `en_US`), `og:determiner`, and `og:site_name`.
  - **Schema.org `CreativeWork`:** `name` / `headline` (Tier 1 title), `alternativeHeadline` / `abstract` (Tier 2 subtitle/summary), `description` / `text` (Tier 3 body), `author` & `contributor` (`Person`/`Organization`), `datePublished` & `dateModified`, `inLanguage` (BCP 47), `keywords`, `encoding` / `associatedMedia` (`MediaObject` with `contentUrl`, `contentSize`, `encodingFormat`), `thumbnailUrl`, `license` (`URL`/`CreativeWork`), `contentRating` (`Rating`/`Text`, e.g. `"MPAA PG-13"`), `spatialCoverage` (`Place`), `temporalCoverage` (ISO 8601 interval), `isPartOf` / `hasPart` (hierarchical containment), and `citation`.

### 2.5 IETF Web Packaging (`Web Bundles` `.wbn`), W3C Web Application Manifest, and `WebsitePackage`
- **Source Identity & Version:** IETF Web Packaging *Web Bundles* (`draft-ietf-wpack-bundled-responses`, CBOR `.wbn` format, `https://datatracker.ietf.org/doc/draft-ietf-wpack-bundled-responses/`), W3C *Web Application Manifest* (`https://www.w3.org/TR/appmanifest/`), and ChainTorrent Deferred Layer-3 `UA-02.4` `WebsitePackage` (`docs/research/application-deferred-requirements.md`).
- **Examined Fields & Structure:**
  - **IETF Web Bundle (`.wbn`):** CBOR top-level container carrying magic bytes, format version, `primaryURL` (default entrypoint URL inside bundle), `section-lengths` random-access directory, `index` section mapping internal `Content-Location` paths + HTTP content-negotiation headers to response byte offsets/lengths, and optional `manifest` section pointer.
  - **W3C Web App Manifest (`.webmanifest`):** JSON descriptor binding `name`, `short_name`, `description`, `start_url` (launch entrypoint), `scope` (navigation containment prefix), `display` (`fullscreen | standalone | minimal-ui | browser`), `icons[]` (`src`, `sizes`, `type`), `screenshots[]`, and `categories[]`.
  - **ChainTorrent `UA-02.4` `WebsitePackage`:** Multi-resource tree manifest packaging static `HTML/CSS/JS/media` and sandboxed user-space `WASM` dynamic web apps behind a root `CT-MERKLE-512-4K-V1` commitment, served locally via `chaintorrentd` gateway (`X-Distributed-Available`, paid `blockchain://` checkout redirect, and `/my/*` encrypted personal vault).

