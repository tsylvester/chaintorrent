//! Package-host member identifier (`PackageHostIdentifier`: `npm`), namespace and package-name identifier, pre-parse request size ceiling, client-evidence alias (`PR-02`) and portable zero-metadata-store packument (`PR-09`) form descriptors, boundary product wrappers, and member declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], and [`protocol_products::merkle_commitment`].
//!
//! This foundational family-declaration folder sits at the root of `package-host-port` with zero process-boundary or concrete/adapter dependencies and owns the typed loopback registry protocol identifiers, validated npm namespace/package-name/semver/integrity/canonical-host value types, pre-parse inbound byte-ceiling enforcement (`XA-01`), read-only least-authority capability bounds (`XA-02`), fail-closed client-evidence alias lookup forms and selection rules (`PR-02`), portable zero-metadata-store packument forms and synthesis rules (`PR-09`), additive-versioned private canonical product wrappers, stage plan parameters, and member declarations consumed across sibling `package-host-port` folders, `ingest-port`, `adapter-package-host-npm`, `plan-orchestrator`, and `settings-catalogue`.
//!
//! Requirements:
//! - `XA-01`
//! - `XA-02`
//! - `PR-01`
//! - `PR-02`
//! - `PR-09`
//!
//! Architectural surface and owned types:
//! - Width, length, ceiling, and `KMAC256` customization constants:
//!   - Framing and fixed-width digest constants: `ENCODING_VERSION_TAG_BYTES` (`1`, leading nonzero `u8` `PackageHostEncodingVersion` wire tag ahead of every product wrapper's canonical byte frame without multi-byte endian ambiguity), `NAMESPACE_ID_BYTE_LENGTH` (`32`, fixed `bytes32` on-chain `AliasRecord` namespace-identifier width), and `INTEGRITY_SHA512_BYTE_LENGTH` (`64`, `512`-bit W3C Subresource Integrity `sha512` digest width matching npm lockfile `integrity` and upstream `name@version:integrity` release attestations), reusing `BYTES64_IDENTIFIER_BYTES` (`64`) from [`protocol_products::deployment_identity`] and `MERKLE_ROOT_BYTE_LENGTH` (`64`) from [`protocol_products::merkle_commitment`].
//!   - Pre-parse loopback request bounds (`XA-01`, `XA-02`): `MIN_PRE_PARSE_REQUEST_CEILING_BYTES` (`256`, accommodating minimal read-only `GET /-/ping` and scoped `GET /@scope%2fname` request lines and host headers) and `MAX_PRE_PARSE_REQUEST_CEILING_BYTES` (`65_536`, `64 KiB` upper ceiling bounding untrusted loopback HTTP request lines and headers ahead of UTF-8 or route parsing because read-only `GET`/`HEAD` registry endpoints carry zero request body).
//!   - Package-name, semver, dist-tag, SRI, and canonical-host text bounds (`PR-01`, `PR-09`, `XA-01`): `MIN_PACKAGE_NAME_BYTES` (`1`) and `MAX_PACKAGE_NAME_BYTES` (`214`, matching the npm registry package-name length ceiling), `MIN_PACKAGE_VERSION_BYTES` (`5`, shortest `"0.0.0"`) and `MAX_PACKAGE_VERSION_BYTES` (`256`, bounding SemVer 2.0.0 prerelease and build-metadata strings), `MIN_DIST_TAG_BYTES` (`1`) and `MAX_DIST_TAG_BYTES` (`128`), `MAX_SRI_INTEGRITY_STRING_BYTES` (`128`, enclosing `"sha512-"` plus `88`-character padded RFC 4648 Base64), `MIN_CANONICAL_REGISTRY_HOST_BYTES` (`11`, shortest `"https://a.b"`) and `MAX_CANONICAL_REGISTRY_HOST_BYTES` (`256`), and `MAX_CANONICAL_TARBALL_URL_BYTES` (`1_024`, enclosing `<canonical_host>/<package>/-/<unscoped>-<version>.tgz`).
//!   - Alias payload ceilings (`PR-02`, `XA-01`): `MAX_ALIAS_CANDIDATE_ENTRIES` (`64`, bounding append-only ledger alias entries evaluated per `name@version` lookup), `MAX_TRUSTED_SOURCE_KEYS` (`32`, bounding client-trusted `SourceKey` commitments per lookup), `MAX_ALIAS_SIGNATURE_BYTES` (`512`, enclosing `ECDSA P-256`/`P-384` and post-quantum release-statement signatures), and `MAX_CLIENT_EVIDENCE_ALIAS_ENCODED_BYTES` (`131_072`, `128 KiB` outer `ClientEvidenceAliasProduct` frame ceiling).
//!   - Packument and loopback payload ceilings (`PR-01`, `PR-09`, `XA-01`): `MAX_PACKAGE_JSON_BYTES` (`65_536`, `64 KiB` per decrypted tarball `package.json` manifest), `MAX_PACKUMENT_VERSIONS` (`128`), `MAX_PACKUMENT_DIST_TAGS` (`64`), `MAX_PORTABLE_PACKUMENT_ENCODED_BYTES` (`524_288`, `512 KiB` outer `PortablePackumentProduct` frame ceiling), `MAX_TARBALL_RESPONSE_BYTES` (`262_144`, `256 KiB` inline verified tarball payload ceiling on `LoopbackRegistryProduct`), and `MAX_LOOPBACK_REGISTRY_ENCODED_BYTES` (`786_432`, `768 KiB` outer `LoopbackRegistryProduct` frame ceiling enclosing either an assembled `PortablePackumentProduct` or an inline verified tarball response plus framing headers).
//!   - Secret-safe fingerprinting bounds: `PRODUCT_FINGERPRINT_HEADER_BYTES` (`2`, `[product_kind_tag, form_descriptor.wire_code()]`), `MAX_PRODUCT_FINGERPRINT_DESCRIPTOR_PARAM_BYTES` (`6`, fixed-width canonical form-descriptor parameter bytes appended per `(product_kind_tag, form_descriptor.wire_code())` so unequal products differing only in carried descriptor fields never collide), and `PRODUCT_FINGERPRINT_LENGTH_PREFIX_BYTES` (`4`, target-width-independent `u32` little-endian length prefix).
//!     `MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES` (`32_768`, `32 KiB` caller context ceiling so worst-case `819_216`-byte public transcript `2 + 6 + 4 + 32_768 + 4 + 786_432` fits strictly inside `MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH` `1_048_576` from [`boundary_wrappers::idempotency_primitives`] while `caller_context` fits strictly inside `MAX_DIGEST_CONTEXT_BYTE_LENGTH` `65_536` from [`boundary_wrappers::secret_wrapper`]), `PACKAGE_HOST_FINGERPRINT_CUSTOMIZATION` (`b"chaintorrent.package-host.fingerprint.v1"`), and `PACKAGE_HOST_SECRET_DIGEST_CUSTOMIZATION` (`b"chaintorrent.package-host.secret-digest.v1"`).
//! - Closed member, encoding-version, namespace, protocol, evidence, portability, slot, and posture identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, PackageHostDeclarationError>`, delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zeroed or uninitialized framing bytes never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (`TryFrom<u8>`):
//!   - `PackageHostDomain` (`PackageHostDomainAdmissionReturn`; `Domain`, `MemberIdentifier`, `EncodingVersion`, `Namespace`, `HttpMethod`, `AuthorityScope`, `AliasEvidencePolicy`, `AliasEvidenceKind`, `MetadataStorePolicy`, `DistTagsTrustClass`, `UpstreamAvailability`, `IntegrityAlgorithm`, `OperationKind`, `InputSlot`, `OutputSlot`, `InheritedProperty`, `CrossSlotRelation`, `InnerSelection`, `EffectPosture`, `CrashRepetition`, wire codes `1_u8..=20_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `PackageHostIdentifier` (`PackageHostIdentifierAdmissionReturn`; `Npm`, spelling `"npm"`, wire code `1_u8`) identifying the selectable package-host family member (`PR-01`).
//!   - `PackageHostEncodingVersion` (`PackageHostEncodingVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8`) identifying the additive private canonical encoding version prepended ahead of every owned boundary product wrapper's byte frame (`XA-01`).
//!   - `PackageNamespaceIdentifier` (`PackageNamespaceIdentifierAdmissionReturn`; `Npm`, spelling `"npm"`, wire code `1_u8`, shared with `ingest-port`), exposing `const fn namespace_id_bytes32(self) -> [u8; NAMESPACE_ID_BYTE_LENGTH]` returning the fixed non-zero `32`-byte domain tag `*b"chaintorrent.namespace.npm\0\0\0\0\0\0"` keying append-only ledger `AliasRecord` lookups without deriving any asset identity from a package name (`PR-01`, `PR-02`).
//!   - `LoopbackHttpMethod` (`LoopbackHttpMethodAdmissionReturn`; `Get`, `Head`, spellings `"get"` and `"head"`, wire codes `1_u8` and `2_u8`) restricting loopback registry requests to read-only verbs and refusing write verbs (`PUT`, `POST`, `DELETE`, `PATCH`) fail-closed (`XA-02`, `PR-01`).
//!   - `PackageHostAuthorityScope` (`PackageHostAuthorityScopeAdmissionReturn`; `ReadOnlyResolutionAndCasServe`, spelling `"read_only_resolution_and_cas_serve"`, wire code `1_u8`) confining loopback callers strictly to package resolution and verified CAS serving with zero custody, decrypted-credential, piece-group-key, transfer, key-export, settings-mutation, or binding authority (`XA-02`).
//!   - `AliasEvidencePolicy` (`AliasEvidencePolicyAdmissionReturn`; `SignedStatementOrDecryptedIntegrity`, `SignedStatementOnly`, spellings `"signed_statement_or_decrypted_integrity"` and `"signed_statement_only"`, wire codes `1_u8` and `2_u8`, carrying zero unverified or peer-testimony variant so loosened alias selection is unrepresentable) and `AliasEvidenceKind` (`AliasEvidenceKindAdmissionReturn`; `VerifiedSignedStatement`, `VerifiedDecryptedIntegrity`, spellings `"verified_signed_statement"` and `"verified_decrypted_integrity"`, wire codes `1_u8` and `2_u8`, ordered with signed-statement provenance ahead of decrypted-root integrity comparison and exposing `const fn satisfies_policy(self, policy: AliasEvidencePolicy) -> bool`) (`PR-02`).
//!   - `MetadataStorePolicy` (`MetadataStorePolicyAdmissionReturn`; `ZeroLocalMetadataStore`, spelling `"zero_local_metadata_store"`, wire code `1_u8`), `DistTagsTrustClass` (`DistTagsTrustClassAdmissionReturn`; `BestEffortMutableSourceState`, spelling `"best_effort_mutable_source_state"`, wire code `1_u8`), `UpstreamRegistryAvailability` (`UpstreamRegistryAvailabilityAdmissionReturn`; `Available`, `Outage`, spellings `"available"` and `"outage"`, wire codes `1_u8` and `2_u8`), and `IntegrityAlgorithmIdentifier` (`IntegrityAlgorithmIdentifierAdmissionReturn`; `Sha512`, spelling `"sha512"`, wire code `1_u8`) (`PR-02`, `PR-09`).
//!   - `PackageHostOperationKind` (`PackageHostOperationKindAdmissionReturn`; `ServeLoopbackRequest`, `ResolveClientEvidenceAlias`, `SynthesizePortablePackument`, wire codes `1_u8..=3_u8`), `PackageHostInputSlot` (`PackageHostInputSlotAdmissionReturn`; `LoopbackInboundRequest`, `AliasLookupQuery`, `PackumentSynthesisInput`, wire codes `1_u8..=3_u8`, exposing `const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor>` returning `None` over [`boundary_wrappers::single_use_wrapper`]), and `PackageHostOutputSlot` (`PackageHostOutputSlotAdmissionReturn`; `LoopbackOutboundResponse`, `AliasResolutionRecord`, `AssembledPortablePackument`, wire codes `1_u8..=3_u8`).
//!   - `PackageHostInheritedProperty` (`PackageHostInheritedPropertyAdmissionReturn`; `Namespace`, `AuthorityScope`, `EvidencePolicy`, `MetadataStorePolicy`, `DistTagsTrustClass`, `UpstreamAvailability`, `CommitmentScheme`, `DeploymentIdForm`, wire codes `1_u8..=8_u8`) and `PackageHostCrossSlotRelation` (`PackageHostCrossSlotRelationAdmissionReturn`; `NamespaceAgreement`, `AuthorityScopeAgreement`, `PlaintextCtMerkle512CommitmentAgreement`, `CanonicalDeploymentIdFormAgreement`, `EvidencePolicyAgreement`, `ZeroMetadataStorePortabilityAgreement`, wire codes `1_u8..=6_u8`).
//!   - `PackageHostInnerSelection` (`PackageHostInnerSelectionAdmissionReturn`; `Hashing`, `Storage`, `Cas`, spellings `"hashing"`, `"storage"`, and `"cas"`, wire codes `1_u8..=3_u8`, confining inner family selections strictly to the acyclic upstream ports `hashing-port`, `storage-port`, and `cas-port` with zero cycle into `resolution-stage-port` and zero custody, credential, transfer, or settings authority under `XA-02`), `PackageHostEffectPosture` (`PackageHostEffectPostureAdmissionReturn`; `ReadOnlyNonIrreversible`, spelling `"read_only_non_irreversible"`, wire code `1_u8`, exposing `const fn performs_irreversible_effect(self) -> bool` returning `false`), and `PackageHostCrashRepetition` (`PackageHostCrashRepetitionAdmissionReturn`; `SafeReadOnlyRepeatable`, spelling `"safe_read_only_repeatable"`, wire code `1_u8`).
//! - Validated value objects (private fields, `try_new` boundary constructors with zero hidden production defaults, typed infallible constructors from validated state where invariants hold by construction, and derived total `Ord`):
//!   - `PreParseRequestCeiling` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): holds private `max_bytes: u32` in `MIN_PRE_PARSE_REQUEST_CEILING_BYTES..=MAX_PRE_PARSE_REQUEST_CEILING_BYTES`, constructed via `PreParseRequestCeiling::try_new(params: PreParseRequestCeilingConstructorParams) -> PreParseRequestCeilingReturn`, exposing `const fn max_bytes(self) -> u32` and `admit_raw_bytes<'a>(&self, raw_bytes: &'a [u8]) -> RawRequestBytesAdmissionReturn<'a>` (`Result<&'a [u8], PackageHostDeclarationError>`) refusing empty (`0`-byte) or oversized (`> usize::try_from(self.max_bytes)`) inbound loopback request bytes before any UTF-8 or HTTP parsing (`XA-01`, `XA-02`).
//!   - `PackageName` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): canonical npm package name (`MIN_PACKAGE_NAME_BYTES..=MAX_PACKAGE_NAME_BYTES`) constructed via `PackageName::try_new(params: PackageNameConstructorParams) -> PackageNameReturn`, admitting unscoped `<name>` and scoped `@<scope>/<name>` lowercase `[a-z0-9._-]` segments while refusing leading `.` or `_`, `.` or `..` segments, empty scope or name segments, uppercase, whitespace, control bytes, `%`, `\`, `:`, `?`, `#`, and extra `/` slashes (`PR-01`, `XA-01`), exposing `as_str(&self) -> &str`, `scope(&self) -> Option<&str>`, `unscoped_name(&self) -> &str`, and `const fn namespace(&self) -> PackageNamespaceIdentifier` (`PackageNamespaceIdentifier::Npm`).
//!   - `PackageVersion` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), paired with closed `PackageVersionReleaseRank` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Prerelease`, `Stable`, `ALL`, `name`, `wire_code` `1_u8`, `2_u8`) and `SemverPreIdentifier` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `Numeric(u64)`, `Alphanumeric(String)`):
//!     Constructed via `PackageVersion::try_new(params: PackageVersionConstructorParams) -> PackageVersionReturn` over `MIN_PACKAGE_VERSION_BYTES..=MAX_PACKAGE_VERSION_BYTES` as canonical SemVer 2.0.0 (`<major>.<minor>.<patch>[-<prerelease>][+<build>]` with overflow-checked `u64` numeric identifiers and no leading zeros on multi-digit numeric tokens).
//!     Stores private `(major, minor, patch, release_rank, prerelease_identifiers, build_metadata, canonical_text)` in that field order so derived `Ord` matches SemVer 2.0.0 §11 precedence (`Prerelease < Stable`, `Numeric(u64) < Alphanumeric(String)`, integer numeric comparison) without a hand-written `Ord` implementation, and exposes `major`, `minor`, `patch`, `is_prerelease`, `prerelease_identifiers`, `build_metadata`, and `as_str`.
//!   - `PackageAliasKey` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): holds private `(namespace: PackageNamespaceIdentifier, package_name: PackageName, version: PackageVersion)`, constructed at untrusted text boundaries via `PackageAliasKey::try_new(params: PackageAliasKeyConstructorParams) -> PackageAliasKeyReturn` (splitting `"<name>@<version>"` or `"@<scope>/<name>@<version>"` at the last `@` after byte `0`) and from validated values via infallible `PackageAliasKey::from_validated(params: ValidatedPackageAliasKeyParams) -> Self`, exposing `namespace`, `package_name`, `version`, and `opaque_key_string(&self) -> String` (`"<package_name>@<version>"`, `PR-01`, `PR-02`, `PR-09`).
//!   - `DistTagName` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): constructed via `DistTagName::try_new(params: DistTagNameConstructorParams) -> DistTagNameReturn` over `MIN_DIST_TAG_BYTES..=MAX_DIST_TAG_BYTES`, admitting ASCII `[a-zA-Z0-9._-]` not starting with `.` or `-` and refusing any string that `PackageVersion::try_new` admits as a valid SemVer version (preventing `dist-tags` from shadowing exact version specifiers in npm resolution, `PR-09`), exposing `as_str(&self) -> &str`.
//!   - `PackageIntegrityDigest` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): holds private `(algorithm: IntegrityAlgorithmIdentifier, digest_bytes: [u8; INTEGRITY_SHA512_BYTE_LENGTH])` refusing `[0_u8; 64]`, constructed via `PackageIntegrityDigest::try_new(params: PackageIntegrityDigestConstructorParams) -> PackageIntegrityDigestReturn` or `PackageIntegrityDigest::try_from_sri_str(sri: &str) -> PackageIntegrityDigestReturn` (validating `"sha512-<base64>"` within `1..=MAX_SRI_INTEGRITY_STRING_BYTES` via checked RFC 4648 §4 Base64 decoding to `64` non-zero bytes), exposing `const fn algorithm(&self) -> IntegrityAlgorithmIdentifier`, `const fn as_bytes(&self) -> &[u8; INTEGRITY_SHA512_BYTE_LENGTH]`, and `to_sri_string(&self) -> String` (`PR-02`, `PR-09`, `XA-01`).
//!   - `CanonicalRegistryHost` and `CanonicalTarballUrl` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     - `CanonicalRegistryHost::try_new(params: CanonicalRegistryHostConstructorParams) -> CanonicalRegistryHostReturn` enforces `"https://<dns-host>"` within `MIN_CANONICAL_REGISTRY_HOST_BYTES..=MAX_CANONICAL_REGISTRY_HOST_BYTES` over at least two dot-separated non-empty lowercase `[a-z0-9-]` DNS labels with no leading or trailing `-`, a final TLD label containing at least one `[a-z]` letter (refusing numeric IPv4 literals such as `127.0.0.1`), a final label unequal to `"localhost"` or `"local"`, and zero `:port`, `@`, `/`, `?`, or `#` delimiters so committed lockfiles carry no loopback address or machine-specific port (`PR-09`).
//!     - `CanonicalTarballUrl` exposes infallible `from_host_and_alias(params: CanonicalTarballUrlFromAliasParams<'_>) -> Self` (`"<canonical_host>/<package_name>/-/<unscoped_name>-<version>.tgz"`) and boundary `try_new(params: CanonicalTarballUrlConstructorParams) -> CanonicalTarballUrlReturn` verifying exact canonical-host and tarball-path agreement within `MAX_CANONICAL_TARBALL_URL_BYTES`, plus `as_str`, `canonical_host`, and `alias_key`.
//!   - `SignedAliasStatement`, `AliasStatementRecord`, `CompetingAssetRoots`, and `LoopbackRegistryRoute`:
//!     - `SignedAliasStatement` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holds private non-zero `source_key_id: [u8; BYTES64_IDENTIFIER_BYTES]`, `covered_alias: PackageAliasKey`, `covered_integrity: PackageIntegrityDigest`, and `signature_bytes: Vec<u8>` (`1..=MAX_ALIAS_SIGNATURE_BYTES`), constructed via `SignedAliasStatement::try_new(params: SignedAliasStatementConstructorParams) -> SignedAliasStatementReturn` (exposing `source_key_id`, `covered_alias`, `covered_integrity`, `signature_bytes`) and wrapped in closed `AliasStatementRecord` (`SignedStatement(SignedAliasStatement)`, `RecordedAbsence`).
//!     - `CompetingAssetRoots` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holds private non-empty `roots: BTreeSet<CtMerkle512Root>` (`1..=MAX_ALIAS_CANDIDATE_ENTRIES`, `1` minimum so both a single unverified alias entry lacking client evidence and multi-registrant competing roots fail closed in canonical `CtMerkle512Root` order from [`protocol_products::merkle_commitment`] independent of ledger registration order, `PR-02`), constructed via `CompetingAssetRoots::try_new(params: CompetingAssetRootsConstructorParams) -> CompetingAssetRootsReturn` and exposing `roots(&self) -> &BTreeSet<CtMerkle512Root>`.
//!     - `LoopbackRegistryRoute` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `ReadinessPing`, `Packument { package_name: PackageName }`, `Tarball { alias_key: PackageAliasKey }`) parsed via `LoopbackRegistryRoute::try_from_request_target(request_target: &str) -> LoopbackRegistryRouteReturn` admitting `/-/ping`, `/<package>` (decoding `%2f`/`%2F` strictly once in scoped `@scope%2fname` targets while refusing `?`, `#`, arbitrary percent escapes, and path traversal), and `/<package>/-/<unscoped>-<version>.tgz` (requiring `<unscoped> == package_name.unscoped_name()`, `PR-01`, `XA-01`, `XA-02`).
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), whose parameters are fixed exclusively by member declarations and plan parameters (zero payload-derived properties), each exposing `const fn wire_code(self) -> u8` (`0_u8` reserved), `const fn namespace(self) -> PackageNamespaceIdentifier`, and `const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor>` returning `None` over [`boundary_wrappers::single_use_wrapper`]:
//!   - `LoopbackRegistryFormDescriptor`: `InboundRequest { namespace: PackageNamespaceIdentifier, authority_scope: PackageHostAuthorityScope, pre_parse_ceiling: PreParseRequestCeiling }` (`wire_code == 1_u8`) and `OutboundResponse { namespace: PackageNamespaceIdentifier, authority_scope: PackageHostAuthorityScope }` (`wire_code == 2_u8`) (`PR-01`, `XA-01`, `XA-02`).
//!   - `ClientEvidenceAliasFormDescriptor`: `LookupQuery { namespace: PackageNamespaceIdentifier, evidence_policy: AliasEvidencePolicy, commitment_scheme: CommitmentSchemeId, deployment_id_form: DeploymentIdFormDescriptor }` (`wire_code == 1_u8`) and `ResolutionRecord { namespace: PackageNamespaceIdentifier, evidence_policy: AliasEvidencePolicy, commitment_scheme: CommitmentSchemeId, deployment_id_form: DeploymentIdFormDescriptor }` (`wire_code == 2_u8`), enforcing Option C1 `CommitmentSchemeId::CtMerkle512_4kV1` (`PlaintextRootDisclosureMode::Public`) from [`protocol_products::merkle_commitment`] and `DeploymentIdFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`] (`PR-02`).
//!   - `PortablePackumentFormDescriptor`: `SynthesisInput { namespace: PackageNamespaceIdentifier, metadata_store_policy: MetadataStorePolicy, dist_tags_trust: DistTagsTrustClass, upstream_availability: UpstreamRegistryAvailability, commitment_scheme: CommitmentSchemeId, deployment_id_form: DeploymentIdFormDescriptor }` (`wire_code == 1_u8`) and `AssembledPackument { namespace: PackageNamespaceIdentifier, metadata_store_policy: MetadataStorePolicy, dist_tags_trust: DistTagsTrustClass, upstream_availability: UpstreamRegistryAvailability, commitment_scheme: CommitmentSchemeId, deployment_id_form: DeploymentIdFormDescriptor }` (`wire_code == 2_u8`) (`PR-09`).
//! - Owned boundary product wrappers (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!   Each wrapper keeps `form_descriptor` and `1`-byte `PackageHostEncodingVersion::V1`-prefixed deterministic big-endian length-framed `canonical_bytes: Vec<u8>` in private fields (using checked `checked_add`, `checked_sub`, `u32::try_from`, and `usize::try_from` within its `MAX_*_ENCODED_BYTES` ceiling), is constructed via `try_new`, and is validated via `decode_receipt` (enforcing descriptor equality, non-empty encoding, `PackageHostEncodingVersion::V1` wire tag, exact frame bounds, domain invariants, and canonical `V1` re-encoding byte equality).
//!   Each wrapper also exposes `fingerprint(&self, params: ProductFingerprintParams<'_>) -> ProductFingerprintReturn` (`Result<InputFingerprint, PackageHostDeclarationError>` over `ProductFingerprintParams<'a> { pub secret: Option<&'a SecretWrapper>, pub digest_key: &'a [u8], pub context: &'a [u8] }`), delegating to `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`] and `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`] under distinct per-product tags `1_u8..=3_u8`:
//!   - `LoopbackRegistryProduct` (`LoopbackRegistryProductConstructorParams`, `DecodeLoopbackRegistryParams`, `LoopbackRegistryTryNewReturn`, `DecodeLoopbackRegistryReturn`): encodes and decodes `LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView { pub method: LoopbackHttpMethod, pub route: LoopbackRegistryRoute, pub raw_byte_length: u32 })` (plus `LoopbackRegistryProduct::try_from_raw_request(params: RawLoopbackRequestParams<'_>) -> LoopbackRegistryTryNewReturn` running `pre_parse_ceiling.admit_raw_bytes` ahead of HTTP request-line parsing) and `LoopbackRegistryView::OutboundResponse(LoopbackOutboundResponseView)` (`ReadinessAck { namespace, authority_scope }`, `PackumentServed { package_name, packument: PortablePackumentProduct }`, or `TarballServed { alias_key, asset_root: CtMerkle512Root, deployment_id: DeploymentId, integrity: PackageIntegrityDigest, tarball_bytes: Vec<u8> }` bounded to `1..=MAX_TARBALL_RESPONSE_BYTES`).
//!   - `ClientEvidenceAliasProduct` (`ClientEvidenceAliasProductConstructorParams`, `DecodeClientEvidenceAliasParams`, `ClientEvidenceAliasTryNewReturn`, `DecodeClientEvidenceAliasReturn`):
//!     - Encodes and decodes `ClientEvidenceAliasView::LookupQuery(AliasLookupQueryView { pub alias_key: PackageAliasKey, pub ledger_candidates: Vec<LedgerAliasCandidate>, pub client_evidence: ClientHeldAliasEvidence })` (`LedgerAliasCandidate { pub asset_root: CtMerkle512Root, pub deployment_id: DeploymentId, pub statement: AliasStatementRecord }` bounded to `0..=MAX_ALIAS_CANDIDATE_ENTRIES`; `ClientHeldAliasEvidence { pub lockfile_integrity: Option<PackageIntegrityDigest>, pub verified_source_key_ids: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>, pub decrypted_root_integrities: BTreeMap<CtMerkle512Root, PackageIntegrityDigest> }` bounded to `0..=MAX_TRUSTED_SOURCE_KEYS` and `0..=MAX_ALIAS_CANDIDATE_ENTRIES`, refusing `[0_u8; 64]` source keys).
//!     - Encodes and decodes `ClientEvidenceAliasView::ResolutionRecord(AliasResolutionRecordView)` (`AbsentFromLedger { alias_key }` or `SelectedByClientEvidence { alias_key, asset_root, deployment_id, evidence_kind }` enforcing `evidence_kind.satisfies_policy(evidence_policy)`), paired with deterministic `AliasLookupQueryView::evaluate_candidates(&self, params: EvaluateAliasCandidatesParams) -> AliasCandidateEvaluationReturn` (`EvaluateAliasCandidatesParams { pub namespace: PackageNamespaceIdentifier, pub evidence_policy: AliasEvidencePolicy }`, `Result<AliasResolutionRecordView, PackageHostDeclarationError>`, selecting strictly on independent client-held evidence with zero dependence on ledger registration order and failing closed with `CompetingAssetRoots` whenever evidence is absent or matches multiple distinct roots, `PR-02`).
//!   - `PortablePackumentProduct` (`PortablePackumentProductConstructorParams`, `DecodePortablePackumentParams`, `PortablePackumentTryNewReturn`, `DecodePortablePackumentReturn`):
//!     - Encodes and decodes `PortablePackumentView::SynthesisInput(PackumentSynthesisInputView { pub package_name: PackageName, pub canonical_registry_host: CanonicalRegistryHost, pub decryptable_versions: BTreeMap<PackageVersion, PackumentVersionInput>, pub source_dist_tags: BTreeMap<DistTagName, PackageVersion> })` (`PackumentVersionInput { pub asset_root: CtMerkle512Root, pub deployment_id: DeploymentId, pub integrity: PackageIntegrityDigest, pub package_json_bytes: Vec<u8>, pub statement: AliasStatementRecord }`) and `PortablePackumentView::AssembledPackument(AssembledPackumentView { pub package_name: PackageName, pub canonical_registry_host: CanonicalRegistryHost, pub versions: BTreeMap<PackageVersion, PackumentVersionRecord>, pub dist_tags: BTreeMap<DistTagName, PackageVersion> })` (`1..=MAX_PACKUMENT_VERSIONS`, `0..=MAX_PACKUMENT_DIST_TAGS`).
//!     - Enforces `PackumentVersionRecord { pub asset_root: CtMerkle512Root, pub deployment_id: DeploymentId, pub integrity: PackageIntegrityDigest, pub canonical_tarball_url: CanonicalTarballUrl, pub package_json_bytes: Vec<u8>, pub statement: AliasStatementRecord }` with valid UTF-8 trimmed `{...}` JSON object `package_json_bytes` in `1..=MAX_PACKAGE_JSON_BYTES` from the decrypted tarball, exact `CanonicalTarballUrl::from_host_and_alias` portability, matching `AliasStatementRecord` coverage, and `dist_tags` target membership in `versions`.
//!       Paired with deterministic `PackumentSynthesisInputView::synthesize_portable_packument(&self, params: SynthesizePortablePackumentParams) -> SynthesizePortablePackumentReturn` (`SynthesizePortablePackumentParams { pub namespace: PackageNamespaceIdentifier, pub upstream_availability: UpstreamRegistryAvailability }`, `Result<PortablePackumentProduct, PackageHostDeclarationError>`, pruning non-decryptable `source_dist_tags` targets as best-effort mutable source state during `UpstreamRegistryAvailability::Outage` and refusing dangling `source_dist_tags` targets under `UpstreamRegistryAvailability::Available`, `PR-09`).
//! - Stage plan parameters, slot form bundles, explicit output inheritance, and member declaration:
//!   - `PackageHostStagePlanParams { pub operation_kind: PackageHostOperationKind, pub namespace: PackageNamespaceIdentifier, pub authority_scope: PackageHostAuthorityScope, pub pre_parse_ceiling: PreParseRequestCeiling, pub evidence_policy: AliasEvidencePolicy, pub metadata_store_policy: MetadataStorePolicy, pub dist_tags_trust: DistTagsTrustClass, pub upstream_availability: UpstreamRegistryAvailability, pub commitment_scheme: CommitmentSchemeId, pub deployment_id_form: DeploymentIdFormDescriptor }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `PackageHostInputFormBundle { pub loopback_request: LoopbackRegistryFormDescriptor, pub alias_lookup: ClientEvidenceAliasFormDescriptor, pub packument_input: PortablePackumentFormDescriptor }`, `PackageHostOutputFormBundle { pub loopback_response: LoopbackRegistryFormDescriptor, pub alias_resolution: ClientEvidenceAliasFormDescriptor, pub assembled_packument: PortablePackumentFormDescriptor }`, and `PackageHostOutputInheritance { pub output_slot: PackageHostOutputSlot, pub property: PackageHostInheritedProperty, pub source_input_slot: PackageHostInputSlot }`, all deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, and `Hash`.
//!   - `PackageHostMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Constructed via `PackageHostMemberDeclaration::try_new(params: PackageHostMemberDeclarationConstructorParams) -> PackageHostMemberDeclarationReturn`, validating `identifier`, `namespace`, `authority_scope` (`ReadOnlyResolutionAndCasServe`), `min_pre_parse_ceiling <= max_pre_parse_ceiling`, non-empty `admitted_evidence_policies: BTreeSet<AliasEvidencePolicy>`, non-empty `admitted_upstream_availabilities: BTreeSet<UpstreamRegistryAvailability>` covering both `Available` and `Outage` (`PR-09`), universal Option C1 `accepted_commitment_schemes == {CtMerkle512_4kV1}` under `PlaintextRootDisclosureMode::Public`, `accepted_deployment_id_forms == {CanonicalBytes64}`, `metadata_store_policy == ZeroLocalMetadataStore`, and `dist_tags_trust == BestEffortMutableSourceState`.
//!     - Also validates `declared_single_use_slot_forms: BTreeMap<PackageHostInputSlot, Option<SingleUseFormDescriptor>>` carrying `None` for every `PackageHostInputSlot` (`XA-02`), complete `output_inheritances: BTreeSet<PackageHostOutputInheritance>`, `cross_slot_relations: BTreeSet<PackageHostCrossSlotRelation>`, `fixed_inner_selections: BTreeSet<PackageHostInnerSelection>`, `effect_posture == ReadOnlyNonIrreversible` (`performs_irreversible_effect() == false`), `crash_repetition == SafeReadOnlyRepeatable`, `can_raise_post_admission_refusal == true` (`refusal_can_follow_irreversible_effect() == false`), and `admits_execution_key(&self, key: &ExecutionStageIdempotencyKey) -> bool` over `ExecutionStageIdempotencyKey` and `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`].
//! - Secret-free uniquely owned thread-safe error `PackageHostDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Inner dependency, version, and identifier refusals: `SecretWrapper(SecretWrapperError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, `DeploymentIdentity(DeploymentIdentityError)`, `MerkleCommitment(MerkleCommitmentError)` (each surfaced unchanged via `Error::source` with distinguishing-noun variant names and zero shared enum prefix or suffix), `EmptyProductEncoding`, `UnsupportedEncodingVersion { wire_code: u8 }`, `ProductEncodingExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `MalformedCanonicalFrame`, `NonCanonicalReencoding`, `UnknownIdentifierName { domain: PackageHostDomain, unrecognized_name: String }`, `UnknownWireCode { domain: PackageHostDomain, wire_code: u8 }`, `FingerprintContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, and `FingerprintTranscriptOverflow`.
//!   - Pre-parse ceiling, grammar, and route refusals: `PreParseCeilingOutOfBounds { attempted_bytes: u32, min_bytes: u32, max_bytes: u32 }`, `EmptyRawRequest`, `RawRequestExceedsPreParseCeiling { actual_bytes: usize, ceiling_bytes: u32 }`, `MalformedHttpRequestLine`, `InvalidPackageName { byte_length: usize }`, `InvalidPackageVersion { byte_length: usize }`, `InvalidPackageAliasSpecifier { byte_length: usize }`, `InvalidDistTagName { byte_length: usize }`, `AllZeroIntegrityDigest`, `InvalidSriIntegrity { byte_length: usize }`, `InvalidCanonicalRegistryHost { byte_length: usize }`, `InvalidCanonicalTarballUrl { byte_length: usize }`, `InvalidLoopbackRegistryRoute { byte_length: usize }`, and `InvalidTarballPayloadLength { actual_bytes: usize, max_bytes: usize }`.
//!   - Alias and form-mismatch refusals: `AllZeroSourceKeyId`, `InvalidAliasSignatureLength { actual_bytes: usize, max_bytes: usize }`, `EmptyCompetingRoots`, `TooManyAliasCandidates { actual_count: usize, max_count: usize }`, `TooManyTrustedSourceKeys { actual_count: usize, max_count: usize }`, `AliasStatementKeyMismatch { expected_alias: PackageAliasKey, covered_alias: PackageAliasKey }`, `AliasEvidenceViolatesPolicy { policy: AliasEvidencePolicy, evidence_kind: AliasEvidenceKind }`, `CompetingOrUnverifiedAliasRoots { alias_key: PackageAliasKey, competing_roots: CompetingAssetRoots }`, `FormDescriptorMismatch`, `ViewDoesNotMatchForm`, and `PublicPlaintextRequiresCtMerkle512 { actual_scheme: CommitmentSchemeId }`.
//!   - Packument and declaration refusals: `EmptyPackumentVersions`, `TooManyPackumentVersions { actual_count: usize, max_count: usize }`, `TooManyPackumentDistTags { actual_count: usize, max_count: usize }`, `InvalidTarballPackageJson { byte_length: usize }`, `TarballUrlMismatch`, `AliasStatementIntegrityMismatch`, `DistTagReferencesMissingVersion { dist_tag: DistTagName, referenced_version: PackageVersion }`, `InvertedDeclarationCeilingRange { min_bytes: u32, max_bytes: u32 }`, `LeastAuthorityForbidsSingleUseSlot { slot: PackageHostInputSlot, forbidden_form: SingleUseFormDescriptor }`, and `IncompleteMemberDeclaration`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for every owned value struct, view struct, `*ConstructorParams`, `Decode*Params`, `EvaluateAliasCandidatesParams`, `SynthesizePortablePackumentParams`, `CanonicalTarballUrlFromAliasParams`, `RawLoopbackRequestParams`, and `ProductFingerprintParams` (taking handed borrows ahead of `Overrides`), `PackageHostStagePlanParams`, `PackageHostInputFormBundle`, `PackageHostOutputFormBundle`, `PackageHostOutputInheritance`, `PackageHostMemberDeclarationConstructorParams` + `build_package_host_member_declaration`, and valid product instances (`build_loopback_registry_product`, `build_client_evidence_alias_product`, `build_portable_packument_product`).
//!   - Multi-sample deterministic seeded `proptest` form builders (`arb_loopback_registry_product`, `build_loopback_registry_form_samples`, `arb_client_evidence_alias_product`, `build_client_evidence_alias_form_samples`, `arb_portable_packument_product`, `build_portable_packument_form_samples`) and shrinking malformed-encoding `proptest` generators (`arb_malformed_loopback_registry_product`, `arb_malformed_client_evidence_alias_product`, `arb_malformed_portable_packument_product`).
//!   - Four-slot conformance runner `run_package_host_declaration_form_conformance(deps: &PackageHostFormConformanceDeps, params: PackageHostFormConformanceParams, payload: PackageHostFormConformancePayload) -> PackageHostFormConformanceReturn` replaying persisted `PackageHostFormRegressionCase` fixtures ahead of seeded `proptest` samples across closed `PackageHostFormConformanceCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `RegressionFixtureReplay`, `ValidFormRoundTrip`, `CanonicalReencodingDeterminism`, `MalformedEncodingRefusal`, `ALL`, `name`).
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/declaration.rs` in `packages/package-host-port/fuzz` exercising only the public and `test-support` surface across all closed identifier `try_from_name` / `try_from_wire_code` admissions, `PreParseRequestCeiling::admit_raw_bytes`, `LoopbackRegistryProduct::try_from_raw_request`, `LoopbackRegistryRoute::try_from_request_target`, `PackageName::try_new`, `PackageVersion::try_new`, `PackageAliasKey::try_new`, `DistTagName::try_new`, `PackageIntegrityDigest::try_from_sri_str`, `CanonicalRegistryHost::try_new`, `CanonicalTarballUrl::try_new`, and `decode_receipt` on `LoopbackRegistryProduct`, `ClientEvidenceAliasProduct`, and `PortablePackumentProduct`, seeded from `arb_malformed_*` with reduced failing inputs persisted as `PackageHostFormRegressionCase` fixtures replayed by the unit tests (`XA-01`).
//!
//! Branches (canonical closed-set ordering across all identifiers, form descriptors, plan-parameter bundles, and conformance checks):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members across the parameterless protocol and posture identifiers (`PackageHostDomain`, `PackageHostIdentifier`, `PackageHostEncodingVersion`, `PackageNamespaceIdentifier`, `LoopbackHttpMethod`, `PackageHostAuthorityScope`, `AliasEvidencePolicy`, `AliasEvidenceKind`, `MetadataStorePolicy`, `DistTagsTrustClass`, `UpstreamRegistryAvailability`, `IntegrityAlgorithmIdentifier`, `PackageHostOperationKind`, `PackageHostInputSlot`, `PackageHostOutputSlot`, `PackageHostInheritedProperty`, `PackageHostCrossSlotRelation`, `PackageHostInnerSelection`, `PackageHostEffectPosture`, `PackageHostCrashRepetition`, `PackageVersionReleaseRank`, and `#[cfg(any(test, feature = "test-support"))]` `PackageHostFormConformanceCheck`) are compared via `PartialOrd`/`Ord` or inserted into `BTreeSet`.
//!   Also covers comparisons across distinct variants and field values of the parameterized form descriptors and slot/plan bundles (`LoopbackRegistryFormDescriptor`, `ClientEvidenceAliasFormDescriptor`, `PortablePackumentFormDescriptor`, `PackageHostStagePlanParams`, `PackageHostInputFormBundle`, `PackageHostOutputFormBundle`, `PackageHostOutputInheritance`).
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending declaration and `wire_code` order matching its `ALL` slice and orders parameterized descriptors and bundles deterministically by variant then fields in declared order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero `wire_code` values and deterministic descriptor ordering.
//!
//! Branches (closed-set identifier `name`, `try_from_name`, `wire_code`, `try_from_wire_code`, `namespace_id_bytes32`, `satisfies_policy`, `single_use_form_descriptor`, and `performs_irreversible_effect`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed identifier variant or form descriptor is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target closed identifier's `ALL` slice.
//!   Decision: total comparison over `ALL` selects the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target closed identifier's `ALL` slice (including write HTTP verbs such as `"put"`, `"post"`, `"delete"`, or `"patch"` on `LoopbackHttpMethod`).
//!   Decision: spelling scan exhausts `ALL` without match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(PackageHostDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target closed identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target closed identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code check refuses unrecognized code fail-closed.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(PackageHostDeclarationError::UnknownWireCode { domain, wire_code })`.
//! - `BRANCH-EVIDENCE-KIND-SATISFIES-POLICY`: Condition: `self == AliasEvidenceKind::VerifiedSignedStatement` under any `AliasEvidencePolicy`, or `self == AliasEvidenceKind::VerifiedDecryptedIntegrity` under `AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity`.
//!   Decision: exhaustive `match` admits independent client-held evidence satisfying `policy`.
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-EVIDENCE-KIND-REFUSED-BY-STRICT-POLICY`: Condition: `self == AliasEvidenceKind::VerifiedDecryptedIntegrity` and `policy == AliasEvidencePolicy::SignedStatementOnly`.
//!   Decision: exhaustive `match` enforces stricter local signed-statement-only policy (`PR-02`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-NAMESPACE-AND-POSTURE-PROJECTIONS`: Condition: `PackageNamespaceIdentifier::namespace_id_bytes32`, `PackageHostInputSlot::single_use_form_descriptor`, `*FormDescriptor::namespace`, `*FormDescriptor::single_use_form_descriptor`, or `PackageHostEffectPosture::performs_irreversible_effect` is queried.
//!   Decision: projects `PackageNamespaceIdentifier::Npm` onto fixed non-zero `32`-byte `*b"chaintorrent.namespace.npm\0\0\0\0\0\0"`, every slot and form descriptor's `single_use_form_descriptor` onto `None` (`XA-02`), each form descriptor's `namespace` onto its declared `PackageNamespaceIdentifier`, and `ReadOnlyNonIrreversible` onto `false`.
//!   Dependency: none.
//!   Outcome: returns the exact `32`-byte namespace tag, `None`, `PackageNamespaceIdentifier`, or `false`.
//!
//! Branches (`PreParseRequestCeiling::try_new`, `max_bytes`, and `admit_raw_bytes`):
//! - `BRANCH-PRE-PARSE-CEILING-OUT-OF-BOUNDS`: Condition: `params.max_bytes < MIN_PRE_PARSE_REQUEST_CEILING_BYTES` (`256`) or `params.max_bytes > MAX_PRE_PARSE_REQUEST_CEILING_BYTES` (`65_536`).
//!   Decision: rejects under-sized or over-ceiling pre-parse request byte bound.
//!   Dependency: none.
//!   Outcome: returns `Err(PackageHostDeclarationError::PreParseCeilingOutOfBounds { attempted_bytes: params.max_bytes, min_bytes: MIN_PRE_PARSE_REQUEST_CEILING_BYTES, max_bytes: MAX_PRE_PARSE_REQUEST_CEILING_BYTES })`.
//! - `BRANCH-PRE-PARSE-CEILING-VALID`: Condition: `params.max_bytes` lies within `MIN_PRE_PARSE_REQUEST_CEILING_BYTES..=MAX_PRE_PARSE_REQUEST_CEILING_BYTES`.
//!   Decision: seals `params.max_bytes` into `PreParseRequestCeiling`, readable via `max_bytes(self)`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PreParseRequestCeiling)`.
//! - `BRANCH-ADMIT-RAW-BYTES-EMPTY`: Condition: `raw_bytes.is_empty()`.
//!   Decision: refuses `0`-byte loopback request intake before any UTF-8 or HTTP parsing.
//!   Dependency: none.
//!   Outcome: returns `Err(PackageHostDeclarationError::EmptyRawRequest)`.
//! - `BRANCH-ADMIT-RAW-BYTES-EXCEEDS-CEILING`: Condition: `!raw_bytes.is_empty()` and `u32::try_from(raw_bytes.len())` fails or exceeds `self.max_bytes`.
//!   Decision: refuses oversized untrusted loopback request bytes ahead of parsing (`XA-01`, `XA-02`).
//!   Dependency: `u32::try_from`.
//!   Outcome: returns `Err(PackageHostDeclarationError::RawRequestExceedsPreParseCeiling { actual_bytes: raw_bytes.len(), ceiling_bytes: self.max_bytes })`.
//! - `BRANCH-ADMIT-RAW-BYTES-WITHIN-CEILING`: Condition: `!raw_bytes.is_empty()` and `u32::try_from(raw_bytes.len())` succeeds with value `<= self.max_bytes`.
//!   Decision: admits the borrowed byte slice within the declared pre-parse ceiling without copying.
//!   Dependency: `u32::try_from`.
//!   Outcome: returns `Ok(raw_bytes)`.
//!
//! Branches (`PackageName::try_new`, `as_str`, `scope`, `unscoped_name`, and `namespace`):
//! - `BRANCH-PACKAGE-NAME-INVALID`: Condition: `params.name` has byte length outside `MIN_PACKAGE_NAME_BYTES..=MAX_PACKAGE_NAME_BYTES` (`1..=214`), begins with `.` or `_`, equals `.` or `..`, carries an `@` scope lacking a single separating `/` or non-empty scope/package segments, or contains any byte outside lowercase `[a-z0-9._-]` within its segment(s).
//!   Decision: rejects malformed, uppercase, percent-escaped, or path-traversing package name at the boundary (`PR-01`, `XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(PackageHostDeclarationError::InvalidPackageName { byte_length: params.name.len() })`.
//! - `BRANCH-PACKAGE-NAME-VALID-UNSCOPED-OR-SCOPED`: Condition: `params.name` lies within `1..=MAX_PACKAGE_NAME_BYTES` and conforms to canonical unscoped `<name>` or scoped `@<scope>/<name>` lowercase `[a-z0-9._-]` syntax without leading `.` or `_`.
//!   Decision: seals `PackageName` and exposes `as_str`, `scope` (`None` on unscoped, `Some(scope)` without `@` on scoped), `unscoped_name`, and `PackageNamespaceIdentifier::Npm`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PackageName)`.
//!
//! Branches (`PackageVersion::try_new`, SemVer projections, and derived SemVer `Ord`):
//! - `BRANCH-PACKAGE-VERSION-INVALID`: Condition: `params.version` has byte length outside `MIN_PACKAGE_VERSION_BYTES..=MAX_PACKAGE_VERSION_BYTES` (`5..=256`), lacks three dot-separated `<major>.<minor>.<patch>` decimal integers, contains leading zeros on multi-digit numeric identifiers, overflows `u64`, or carries empty or non-`[0-9A-Za-z-]` prerelease or build-metadata identifiers.
//!   Decision: rejects malformed or overflowing SemVer 2.0.0 string at the boundary.
//!   Dependency: none.
//!   Outcome: returns `Err(PackageHostDeclarationError::InvalidPackageVersion { byte_length: params.version.len() })`.
//! - `BRANCH-PACKAGE-VERSION-VALID-AND-SEMVER-ORDER`: Condition: `params.version` is a canonical SemVer 2.0.0 string within `5..=MAX_PACKAGE_VERSION_BYTES`.
//!   Decision: parses `(major, minor, patch)`, assigns `PackageVersionReleaseRank::Prerelease` when `-<prerelease>` is present else `PackageVersionReleaseRank::Stable`, classifies each prerelease token into `SemverPreIdentifier::Numeric(u64)` or `SemverPreIdentifier::Alphanumeric(String)`, and seals private fields so derived `Ord` matches SemVer 2.0.0 §11 precedence with deterministic build-metadata tie-breaking.
//!   Dependency: none.
//!   Outcome: returns `Ok(PackageVersion)`.
//!
//! Branches (`PackageAliasKey::try_new`, `from_validated`, and projections):
//! - `BRANCH-ALIAS-KEY-INVALID-SPECIFIER`: Condition: `params.specifier` lacks a separating `@` after byte `0` or either split half fails `PackageName::try_new` or `PackageVersion::try_new`.
//!   Decision: refuses malformed `<package_name>@<version>` specifier (`PR-01`, `PR-02`).
//!   Dependency: `PackageName::try_new`, `PackageVersion::try_new`.
//!   Outcome: returns `Err(PackageHostDeclarationError::InvalidPackageAliasSpecifier { byte_length: params.specifier.len() })` when `@` is missing after byte `0`, or propagates `InvalidPackageName` / `InvalidPackageVersion` unchanged.
//! - `BRANCH-ALIAS-KEY-VALID-AND-INFALLIBLE`: Condition: `PackageAliasKey::try_new` receives valid `<package_name>@<version>` text, or `PackageAliasKey::from_validated` receives already-validated `(namespace, package_name, version)`.
//!   Decision: seals `(namespace, package_name, version)` without redundant runtime checks on `from_validated` and renders `"<package_name>@<version>"` from `opaque_key_string`.
//!   Dependency: `PackageName::try_new` and `PackageVersion::try_new` on `try_new`; none on `from_validated`.
//!   Outcome: returns `Ok(PackageAliasKey)` from `try_new` or `PackageAliasKey` directly from `from_validated`.
//!
//! Branches (`DistTagName::try_new` and `as_str`):
//! - `BRANCH-DIST-TAG-NAME-INVALID-OR-SEMVER-COLLISION`: Condition: `params.tag` has byte length outside `MIN_DIST_TAG_BYTES..=MAX_DIST_TAG_BYTES` (`1..=128`), starts with `.` or `-`, contains bytes outside `[a-zA-Z0-9._-]`, or passes `PackageVersion::try_new` as a valid SemVer version.
//!   Decision: rejects malformed dist-tag or SemVer-colliding dist-tag name (`PR-09`).
//!   Dependency: `PackageVersion::try_new`.
//!   Outcome: returns `Err(PackageHostDeclarationError::InvalidDistTagName { byte_length: params.tag.len() })`.
//! - `BRANCH-DIST-TAG-NAME-VALID`: Condition: `params.tag` lies within `1..=MAX_DIST_TAG_BYTES`, matches `[a-zA-Z0-9._-]` without leading `.` or `-`, and is not a valid `PackageVersion`.
//!   Decision: seals `DistTagName` and exposes `as_str`.
//!   Dependency: `PackageVersion::try_new`.
//!   Outcome: returns `Ok(DistTagName)`.
//!
//! Branches (`PackageIntegrityDigest::try_new`, `try_from_sri_str`, and `to_sri_string`):
//! - `BRANCH-INTEGRITY-DIGEST-ALL-ZERO-REFUSED`: Condition: `params.digest_bytes == [0_u8; INTEGRITY_SHA512_BYTE_LENGTH]` (or decoded SRI `sha512-` Base64 payload is `[0_u8; 64]`).
//!   Decision: refuses degenerate all-zero `512`-bit integrity digest.
//!   Dependency: none.
//!   Outcome: returns `Err(PackageHostDeclarationError::AllZeroIntegrityDigest)`.
//! - `BRANCH-INTEGRITY-DIGEST-INVALID-SRI`: Condition: `sri` is empty, exceeds `MAX_SRI_INTEGRITY_STRING_BYTES` (`128`), lacks the `"sha512-"` prefix, or carries non-canonical RFC 4648 §4 Base64 or a decoded byte length unequal to `INTEGRITY_SHA512_BYTE_LENGTH` (`64`).
//!   Decision: rejects malformed W3C Subresource Integrity string fail-closed (`PR-02`, `XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(PackageHostDeclarationError::InvalidSriIntegrity { byte_length: sri.len() })`.
//! - `BRANCH-INTEGRITY-DIGEST-VALID-AND-SRI-ROUNDTRIP`: Condition: `params.digest_bytes != [0_u8; 64]` on `try_new`, or `sri` decodes cleanly to `64` non-zero bytes under `"sha512-"` on `try_from_sri_str`.
//!   Decision: constructs `PackageIntegrityDigest` and formats canonical padded `"sha512-<88-char-base64>"` in `to_sri_string`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PackageIntegrityDigest)` whose `to_sri_string()` round-trips through `try_from_sri_str`.
//!
//! Branches (`CanonicalRegistryHost::try_new` and `CanonicalTarballUrl::from_host_and_alias` / `try_new`):
//! - `BRANCH-CANONICAL-HOST-REFUSED-NON-PORTABLE-OR-MALFORMED`: Condition: `params.origin` lies outside `MIN_CANONICAL_REGISTRY_HOST_BYTES..=MAX_CANONICAL_REGISTRY_HOST_BYTES` (`11..=256`), lacks `"https://"`, contains `:port`, `@`, `/`, `?`, `#`, or bracketed IPv6, has fewer than two dot-separated non-empty lowercase `[a-z0-9-]` labels, has leading or trailing `-` on any label, lacks an `[a-z]` letter in the final TLD label (including IPv4 literals such as `127.0.0.1`), or ends in `"localhost"` or `"local"`.
//!   Decision: refuses non-HTTPS, loopback, local, or port-bearing registry host so machine-specific endpoints never leak into `dist.tarball` or committed lockfiles (`PR-09`, `XA-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(PackageHostDeclarationError::InvalidCanonicalRegistryHost { byte_length: params.origin.len() })`.
//! - `BRANCH-CANONICAL-HOST-VALID`: Condition: `params.origin` is a portable canonical `"https://<dns-host>"` origin satisfying all label and non-loopback invariants.
//!   Decision: seals `CanonicalRegistryHost` and exposes `as_str`.
//!   Dependency: none.
//!   Outcome: returns `Ok(CanonicalRegistryHost)`.
//! - `BRANCH-CANONICAL-TARBALL-URL-MISMATCH-OR-MALFORMED`: Condition: `params.url` on `CanonicalTarballUrl::try_new` is empty, exceeds `MAX_CANONICAL_TARBALL_URL_BYTES` (`1_024`), fails `CanonicalRegistryHost::try_new` on its origin prefix, or differs from `"<canonical_host>/<package_name>/-/<unscoped_name>-<version>.tgz"`.
//!   Decision: refuses non-canonical, port-bearing, or mismatched tarball URL (`PR-09`).
//!   Dependency: `CanonicalRegistryHost::try_new`, `PackageName::try_new`, `PackageVersion::try_new`.
//!   Outcome: returns `Err(PackageHostDeclarationError::InvalidCanonicalTarballUrl { byte_length: params.url.len() })`.
//! - `BRANCH-CANONICAL-TARBALL-URL-VALID-AND-INFALLIBLE`: Condition: `CanonicalTarballUrl::from_host_and_alias` receives validated `(canonical_host, alias_key)`, or `CanonicalTarballUrl::try_new` receives an exact canonical `"<canonical_host>/<package_name>/-/<unscoped_name>-<version>.tgz"` URL within `MAX_CANONICAL_TARBALL_URL_BYTES`.
//!   Decision: seals `(canonical_host, alias_key, url)` ensuring lockfile portability across machines and loopback ports (`PR-09`).
//!   Dependency: `PackageName::unscoped_name`.
//!   Outcome: returns `CanonicalTarballUrl` directly from `from_host_and_alias` or `Ok(CanonicalTarballUrl)` from `try_new`.
//!
//! Branches (`SignedAliasStatement::try_new`, `CompetingAssetRoots::try_new`, and `LoopbackRegistryRoute::try_from_request_target`):
//! - `BRANCH-SIGNED-STATEMENT-REFUSED`: Condition: `params.source_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES]` or `params.signature_bytes.len()` lies outside `1..=MAX_ALIAS_SIGNATURE_BYTES` (`1..=512`).
//!   Decision: rejects all-zero source key identifier or empty/oversized signature buffer.
//!   Dependency: none.
//!   Outcome: returns `Err(PackageHostDeclarationError::AllZeroSourceKeyId)` or `Err(PackageHostDeclarationError::InvalidAliasSignatureLength { actual_bytes: params.signature_bytes.len(), max_bytes: MAX_ALIAS_SIGNATURE_BYTES })`.
//! - `BRANCH-SIGNED-STATEMENT-VALID`: Condition: `params.source_key_id != [0_u8; 64]` and `params.signature_bytes.len()` lies within `1..=MAX_ALIAS_SIGNATURE_BYTES`.
//!   Decision: seals `SignedAliasStatement` ready for `AliasStatementRecord::SignedStatement`.
//!   Dependency: none.
//!   Outcome: returns `Ok(SignedAliasStatement)`.
//! - `BRANCH-COMPETING-ROOTS-BOUNDS-REFUSED`: Condition: `params.roots.is_empty()` or `params.roots.len() > MAX_ALIAS_CANDIDATE_ENTRIES` (`64`).
//!   Decision: refuses empty competing-root set or root set exceeding `MAX_ALIAS_CANDIDATE_ENTRIES`.
//!   Dependency: none.
//!   Outcome: returns `Err(PackageHostDeclarationError::EmptyCompetingRoots)` or `Err(PackageHostDeclarationError::TooManyAliasCandidates { actual_count: params.roots.len(), max_count: MAX_ALIAS_CANDIDATE_ENTRIES })`.
//! - `BRANCH-COMPETING-ROOTS-VALID`: Condition: `params.roots.len()` lies within `1..=MAX_ALIAS_CANDIDATE_ENTRIES`.
//!   Decision: seals `BTreeSet<CtMerkle512Root>` in deterministic ascending `CtMerkle512Root` order (`PR-02`).
//!   Dependency: none.
//!   Outcome: returns `Ok(CompetingAssetRoots)`.
//! - `BRANCH-LOOPBACK-ROUTE-REFUSED`: Condition: `request_target` lacks a leading `/`, contains `?`, `#`, `\`, control bytes, path-traversal segments, or percent escapes other than a single `%2f`/`%2F` separator inside a scoped `@<scope>%2f<name>` package segment, targets a write/admin/custody endpoint, or carries a `/-/<unscoped>-<version>.tgz` filename whose `<unscoped>` prefix disagrees with `package_name.unscoped_name()`.
//!   Decision: refuses unrecognized, mutating, or non-canonical loopback registry path (`PR-01`, `XA-01`, `XA-02`).
//!   Dependency: `PackageName::try_new`, `PackageVersion::try_new`.
//!   Outcome: returns `Err(PackageHostDeclarationError::InvalidLoopbackRegistryRoute { byte_length: request_target.len() })`.
//! - `BRANCH-LOOPBACK-ROUTE-VALID`: Condition: `request_target` equals `"/-/ping"`, `"/<package>"` (including `"/@<scope>%2f<name>"`), or `"/<package>/-/<unscoped>-<version>.tgz"` with matching `<unscoped>` and valid `PackageName` / `PackageVersion`.
//!   Decision: classifies the read-only loopback target into `ReadinessPing`, `Packument`, or `Tarball`.
//!   Dependency: `PackageName::try_new`, `PackageVersion::try_new`, `PackageAliasKey::from_validated`.
//!   Outcome: returns `Ok(LoopbackRegistryRoute)`.
//!
//! Branches (`LoopbackRegistryProduct::try_from_raw_request`, `try_new`, `form_descriptor`, and `decode_receipt`):
//! - `BRANCH-LOOPBACK-PRODUCT-RAW-REQUEST-PRE-PARSE-OR-LINE-REFUSAL`: Condition: `LoopbackRegistryProduct::try_from_raw_request` receives `params.form_descriptor` other than `InboundRequest`, `pre_parse_ceiling.admit_raw_bytes(params.raw_bytes)` fails (`EmptyRawRequest` or `RawRequestExceedsPreParseCeiling`), or the admitted byte slice is invalid UTF-8, lacks `<METHOD> <TARGET> HTTP/1.1` request-line framing with an uppercase ASCII `[A-Z]+` HTTP `<METHOD>` token, uses a non-read-only HTTP verb (`UnknownIdentifierName` after ASCII-lowercasing `<METHOD>` into `LoopbackHttpMethod::try_from_name`), or fails `LoopbackRegistryRoute::try_from_request_target`.
//!   Decision: enforces `PreParseRequestCeiling::admit_raw_bytes` ahead of UTF-8 or HTTP parsing, requires an uppercase ASCII `[A-Z]+` RFC 9110 `<METHOD>` token normalized to lowercase for `LoopbackHttpMethod::try_from_name`, and validates `LoopbackRegistryRoute` (`XA-01`, `XA-02`, `PR-01`).
//!   Dependency: `PreParseRequestCeiling::admit_raw_bytes`, `LoopbackHttpMethod::try_from_name`, `LoopbackRegistryRoute::try_from_request_target`.
//!   Outcome: returns `Err(PackageHostDeclarationError)` (`ViewDoesNotMatchForm`, `EmptyRawRequest`, `RawRequestExceedsPreParseCeiling`, `MalformedHttpRequestLine`, `UnknownIdentifierName`, or `InvalidLoopbackRegistryRoute`).
//! - `BRANCH-LOOPBACK-PRODUCT-ENCODE-VALIDATION-REFUSAL`: Condition: on `LoopbackRegistryProduct::try_new`, `params.view` arm disagrees with `params.form_descriptor`, `InboundRequest` has `raw_byte_length == 0` or `raw_byte_length > pre_parse_ceiling.max_bytes()`, `OutboundResponse` `ReadinessAck` disagrees on `(namespace, authority_scope)`, `PackumentServed` embeds a `PortablePackumentProduct` whose `form_descriptor()` is not `AssembledPackument` with matching `namespace` or whose decoded `package_name` disagrees, `TarballServed` has `alias_key.namespace() != namespace`, `tarball_bytes.len()` outside `1..=MAX_TARBALL_RESPONSE_BYTES`, or `deployment_id.decode_receipt` fails, or checked encoded length exceeds `MAX_LOOPBACK_REGISTRY_ENCODED_BYTES`.
//!   Decision: rejects mismatched form/view metadata, out-of-bounds lengths, invalid `DeploymentId`, or over-ceiling frames before wrapping.
//!   Dependency: `DeploymentId::decode_receipt` from [`protocol_products::deployment_identity`], `PortablePackumentProduct::decode_receipt`, `usize::checked_add`.
//!   Outcome: returns `Err(PackageHostDeclarationError)` (carrying `DeploymentIdentityError` unchanged where raised).
//! - `BRANCH-LOOPBACK-PRODUCT-ENCODE-VALID`: Condition: `params.view` (or parsed `try_from_raw_request` view) satisfies all form, ceiling, route, `PortablePackumentProduct`, `CtMerkle512Root`, and `DeploymentId` invariants within `MAX_LOOPBACK_REGISTRY_ENCODED_BYTES`.
//!   Decision: serializes the canonical length-prefixed frame via checked `u32::try_from` and `usize::checked_add`, prepends `PackageHostEncodingVersion::V1.wire_code()` (`1_u8`), and seals `(form_descriptor, canonical_bytes)` (`form_descriptor(&self)` returning `self.form_descriptor`).
//!   Dependency: `PackageHostEncodingVersion::wire_code`, `DeploymentId::decode_receipt`, `CtMerkle512Root::as_bytes` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Ok(LoopbackRegistryProduct)`.
//! - `BRANCH-LOOPBACK-PRODUCT-DECODE-VERSION-OR-FRAME-REFUSAL`: Condition: `self.form_descriptor != params.accepted_form`, `self.canonical_bytes.is_empty()`, `self.canonical_bytes.len() > MAX_LOOPBACK_REGISTRY_ENCODED_BYTES`, `PackageHostEncodingVersion::try_from_wire_code(self.canonical_bytes[0])` fails, or `&self.canonical_bytes[ENCODING_VERSION_TAG_BYTES..]` is truncated, has trailing bytes, or carries unrecognized inner arm tags.
//!   Decision: refuses mismatched descriptor, empty/over-ceiling buffer, unsupported encoding version (`0_u8` or `2_u8..=u8::MAX`), or malformed frame ahead of view projection (`XA-01`).
//!   Dependency: `PackageHostEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(PackageHostDeclarationError)` (`FormDescriptorMismatch`, `EmptyProductEncoding`, `ProductEncodingExceedsMaximum`, `UnsupportedEncodingVersion`, or `MalformedCanonicalFrame`).
//! - `BRANCH-LOOPBACK-PRODUCT-DECODE-DOMAIN-OR-CANONICAL-REFUSAL`: Condition: `V1` frame decodes structurally, and any nested `LoopbackHttpMethod`, `LoopbackRegistryRoute`, `CtMerkle512Root::try_new`, `DeploymentId::try_new`, `PackageIntegrityDigest::try_new`, `PortablePackumentProduct::decode_receipt`, ceiling/tarball bound, or canonical `V1` re-encoding byte-equality check fails.
//!   Decision: enforces every domain invariant and canonical `V1` re-encoding equality, propagating `MerkleCommitmentError` and `DeploymentIdentityError` unchanged.
//!   Dependency: `CtMerkle512Root::try_new` from [`protocol_products::merkle_commitment`], `DeploymentId::try_new` from [`protocol_products::deployment_identity`], `PortablePackumentProduct::decode_receipt`.
//!   Outcome: returns `Err(PackageHostDeclarationError)`.
//! - `BRANCH-LOOPBACK-PRODUCT-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form`, `self.canonical_bytes` carries `PackageHostEncodingVersion::V1`, all domain and nested product checks pass, and canonical `V1` re-encoding equals `self.canonical_bytes`.
//!   Decision: projects the validated fields into `LoopbackRegistryView` exposing only the properties `params.accepted_form` declares.
//!   Dependency: `CtMerkle512Root::try_new`, `DeploymentId::try_new`, `PortablePackumentProduct::decode_receipt`.
//!   Outcome: returns `Ok(LoopbackRegistryView)`.
//!
//! Branches (`ClientEvidenceAliasProduct::try_new`, `form_descriptor`, `decode_receipt`, and `AliasLookupQueryView::evaluate_candidates`):
//! - `BRANCH-ALIAS-PRODUCT-ENCODE-VALIDATION-REFUSAL`: Condition: `params.form_descriptor` carries `commitment_scheme != CommitmentSchemeId::CtMerkle512_4kV1`, `params.view` arm disagrees with `params.form_descriptor`, `alias_key.namespace() != params.form_descriptor.namespace()`, `ledger_candidates.len() > MAX_ALIAS_CANDIDATE_ENTRIES`, `verified_source_key_ids.len() > MAX_TRUSTED_SOURCE_KEYS` or contains `[0_u8; 64]`, `decrypted_root_integrities.len() > MAX_ALIAS_CANDIDATE_ENTRIES`, any candidate's `deployment_id.decode_receipt` fails or `SignedStatement` `covered_alias != alias_key`, `SelectedByClientEvidence` carries `!evidence_kind.satisfies_policy(evidence_policy)`, or encoded length exceeds `MAX_CLIENT_EVIDENCE_ALIAS_ENCODED_BYTES`.
//!   Decision: enforces Option C1 `CtMerkle512_4kV1`, namespace and alias-statement binding, collection bounds, policy satisfaction, and `DeploymentId` validity ahead of serialization (`PR-02`, `XA-01`).
//!   Dependency: `DeploymentId::decode_receipt` from [`protocol_products::deployment_identity`], `AliasEvidenceKind::satisfies_policy`.
//!   Outcome: returns `Err(PackageHostDeclarationError)`.
//! - `BRANCH-ALIAS-PRODUCT-ENCODE-VALID`: Condition: `params.form_descriptor` and `params.view` satisfy all Option C1, namespace, candidate, evidence-policy, and ceiling invariants.
//!   Decision: encodes the `PackageHostEncodingVersion::V1`-prefixed canonical byte frame (`BTreeSet` and `BTreeMap` fields iterating in deterministic `Ord` order) and seals `(form_descriptor, canonical_bytes)`.
//!   Dependency: `PackageHostEncodingVersion::wire_code`, `DeploymentId::decode_receipt`, `CtMerkle512Root::as_bytes`.
//!   Outcome: returns `Ok(ClientEvidenceAliasProduct)`.
//! - `BRANCH-ALIAS-PRODUCT-DECODE-REFUSAL`: Condition: `self.form_descriptor != params.accepted_form`, `params.accepted_form` violates `CtMerkle512_4kV1`, `self.canonical_bytes` is empty, exceeds `MAX_CLIENT_EVIDENCE_ALIAS_ENCODED_BYTES`, or has an unsupported `PackageHostEncodingVersion` wire code, frame decoding or non-ascending set/map key order fails, `CtMerkle512Root::try_new` or `DeploymentId::try_new` fails, policy/alias-key checks fail, or canonical `V1` re-encoding differs from `self.canonical_bytes`.
//!   Decision: fails closed on any wire, version, root, deployment-id, policy, or canonical-order violation, surfacing `MerkleCommitmentError` and `DeploymentIdentityError` unchanged.
//!   Dependency: `PackageHostEncodingVersion::try_from_wire_code`, `CtMerkle512Root::try_new`, `DeploymentId::try_new`.
//!   Outcome: returns `Err(PackageHostDeclarationError)`.
//! - `BRANCH-ALIAS-PRODUCT-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form`, `self.canonical_bytes` carries `PackageHostEncodingVersion::V1`, all candidate/evidence/policy invariants hold, and canonical `V1` re-encoding matches `self.canonical_bytes`.
//!   Decision: projects the validated payload into `ClientEvidenceAliasView`.
//!   Dependency: `CtMerkle512Root::try_new`, `DeploymentId::try_new`.
//!   Outcome: returns `Ok(ClientEvidenceAliasView)`.
//! - `BRANCH-EVALUATE-ALIAS-EMPTY-LEDGER-ABSENT`: Condition: `self.ledger_candidates.is_empty()` and `self.alias_key.namespace() == params.namespace` with `self.client_evidence` within bounds and free of `[0_u8; 64]` source keys.
//!   Decision: classifies an unrecorded `name@version` alias as absent from the ledger so resolution routes to First Finder intake (`PR-02`).
//!   Dependency: none.
//!   Outcome: returns `Ok(AliasResolutionRecordView::AbsentFromLedger { alias_key: self.alias_key.clone() })`.
//! - `BRANCH-EVALUATE-ALIAS-CANDIDATE-INVARIANT-REFUSAL`: Condition: `self.alias_key.namespace() != params.namespace`, `self.ledger_candidates.len() > MAX_ALIAS_CANDIDATE_ENTRIES`, `self.client_evidence` violates bounds or zero-key checks, any candidate's `deployment_id.decode_receipt` fails under `DeploymentIdFormDescriptor::CanonicalBytes64`, or any `SignedStatement` carries `covered_alias != self.alias_key`.
//!   Decision: rejects malformed candidate or evidence state ahead of root selection (`PR-02`, `XA-01`).
//!   Dependency: `DeploymentId::decode_receipt`.
//!   Outcome: returns `Err(PackageHostDeclarationError)`.
//! - `BRANCH-EVALUATE-ALIAS-COMPETING-OR-UNVERIFIED-REFUSAL`: Condition: `self.ledger_candidates` is non-empty and valid, and independent client-held evidence under `params.evidence_policy` selects either `0` candidates or candidates spanning `2` or more distinct `CtMerkle512Root` values.
//!   Decision: collects all candidate roots (when `0` match) or all evidence-matched distinct roots (when `>= 2` match) into `CompetingAssetRoots` (`BTreeSet<CtMerkle512Root>`) and refuses deterministically independent of ledger registration order or peer testimony (`PR-02`).
//!   Dependency: `CompetingAssetRoots::try_new`, `AliasEvidenceKind::satisfies_policy`.
//!   Outcome: returns `Err(PackageHostDeclarationError::CompetingOrUnverifiedAliasRoots { alias_key, competing_roots })`.
//! - `BRANCH-EVALUATE-ALIAS-UNIQUELY-EVIDENCED-ROOT`: Condition: `self.ledger_candidates` is non-empty and valid, and independent client-held evidence under `params.evidence_policy` (`SignedStatement` verified under `verified_source_key_ids` and agreeing with `lockfile_integrity` when `Some`, or `RecordedAbsence` admitted under `SignedStatementOrDecryptedIntegrity` whose `decrypted_root_integrities.get(&asset_root)` equals `Some(&expected_lockfile_integrity)`) selects candidates sharing exactly one `CtMerkle512Root`.
//!   Decision: selects that unique `CtMerkle512Root` together with the minimum `AliasEvidenceKind` under `Ord` (`VerifiedSignedStatement` ahead of `VerifiedDecryptedIntegrity`) and the `DeploymentId` having the lexicographically smallest canonical `64`-byte `DeploymentIdView.bytes` across matched candidates, eliminating all dependence on ledger registration order (`PR-02`).
//!   Dependency: `DeploymentId::decode_receipt`, `AliasEvidenceKind::satisfies_policy`.
//!   Outcome: returns `Ok(AliasResolutionRecordView::SelectedByClientEvidence { alias_key, asset_root, deployment_id, evidence_kind })`.
//!
//! Branches (`PortablePackumentProduct::try_new`, `form_descriptor`, `decode_receipt`, and `PackumentSynthesisInputView::synthesize_portable_packument`):
//! - `BRANCH-PACKUMENT-PRODUCT-ENCODE-VALIDATION-REFUSAL`: Condition: `params.form_descriptor` carries `commitment_scheme != CommitmentSchemeId::CtMerkle512_4kV1`, `params.view` arm disagrees with `params.form_descriptor`, version map is empty or exceeds `MAX_PACKUMENT_VERSIONS`, dist-tag map exceeds `MAX_PACKUMENT_DIST_TAGS`, any version entry fails `DeploymentId::decode_receipt`, carries non-UTF-8 / non-JSON-object / out-of-bounds `package_json_bytes` (`1..=MAX_PACKAGE_JSON_BYTES`), disagrees with `SignedStatement` `(covered_alias, covered_integrity)`, or (on `AssembledPackument`) carries `canonical_tarball_url != CanonicalTarballUrl::from_host_and_alias` or a `dist_tags` entry referencing a missing `PackageVersion`, or encoded length exceeds `MAX_PORTABLE_PACKUMENT_ENCODED_BYTES`.
//!   Decision: rejects non-portable tarball URLs, invalid `package.json` slices, dangling dist-tags, or out-of-bounds maps before encoding (`PR-09`, `XA-01`).
//!   Dependency: `DeploymentId::decode_receipt`, `CanonicalTarballUrl::from_host_and_alias`.
//!   Outcome: returns `Err(PackageHostDeclarationError)`.
//! - `BRANCH-PACKUMENT-PRODUCT-ENCODE-VALID`: Condition: `params.form_descriptor` and `params.view` satisfy all zero-metadata-store, `CtMerkle512_4kV1`, `DeploymentId`, `package.json`, `CanonicalTarballUrl`, and `dist-tags` invariants within `MAX_PORTABLE_PACKUMENT_ENCODED_BYTES`.
//!   Decision: serializes `BTreeMap` entries in canonical ascending `PackageVersion` and `DistTagName` order behind `PackageHostEncodingVersion::V1.wire_code()`.
//!   Dependency: `PackageHostEncodingVersion::wire_code`, `DeploymentId::decode_receipt`, `CtMerkle512Root::as_bytes`.
//!   Outcome: returns `Ok(PortablePackumentProduct)`.
//! - `BRANCH-PACKUMENT-PRODUCT-DECODE-REFUSAL`: Condition: `self.form_descriptor != params.accepted_form`, `params.accepted_form` violates `CtMerkle512_4kV1`, `self.canonical_bytes` is empty, exceeds `MAX_PORTABLE_PACKUMENT_ENCODED_BYTES`, or carries an unsupported version wire code, frame decoding or non-ascending `BTreeMap` key order fails, nested root/deployment/tarball-URL/`package.json`/dist-tag checks fail, or canonical `V1` re-encoding disagrees with `self.canonical_bytes`.
//!   Decision: fails closed on any portability, version, framing, or domain violation.
//!   Dependency: `PackageHostEncodingVersion::try_from_wire_code`, `CtMerkle512Root::try_new`, `DeploymentId::try_new`, `CanonicalTarballUrl::from_host_and_alias`.
//!   Outcome: returns `Err(PackageHostDeclarationError)`.
//! - `BRANCH-PACKUMENT-PRODUCT-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form`, `self.canonical_bytes` carries `PackageHostEncodingVersion::V1`, all domain and portability checks succeed, and canonical `V1` re-encoding matches `self.canonical_bytes`.
//!   Decision: constructs `PortablePackumentView` exposing only the properties `params.accepted_form` declares (`PR-09`).
//!   Dependency: `CtMerkle512Root::try_new`, `DeploymentId::try_new`.
//!   Outcome: returns `Ok(PortablePackumentView)`.
//! - `BRANCH-SYNTHESIZE-PACKUMENT-AVAILABLE-DANGLING-DIST-TAG-REFUSAL`: Condition: `PackumentSynthesisInputView::synthesize_portable_packument` runs with `self.package_name.namespace() != params.namespace`, `self.decryptable_versions` empty or exceeding `MAX_PACKUMENT_VERSIONS`, `self.source_dist_tags.len() > MAX_PACKUMENT_DIST_TAGS` (checked ahead of `Outage` dist-tag pruning), `params.upstream_availability == UpstreamRegistryAvailability::Available` with `self.source_dist_tags` mapping a `DistTagName` to a `PackageVersion` absent from `self.decryptable_versions`, or any version entry or encoded packument failing `PortablePackumentProduct::try_new`.
//!   Decision: refuses namespace mismatch, out-of-bounds version or source dist-tag collections (ahead of `Outage` pruning), inconsistent online dist-tag mapping, or invalid version/encoding fail-closed (`PR-09`, `XA-01`).
//!   Dependency: `PortablePackumentProduct::try_new`.
//!   Outcome: returns `Err(PackageHostDeclarationError::DistTagReferencesMissingVersion { dist_tag, referenced_version })` (or `ViewDoesNotMatchForm`, `EmptyPackumentVersions`, `TooManyPackumentVersions`, `TooManyPackumentDistTags`, `ProductEncodingExceedsMaximum`, or the triggered version-entry validation error).
//! - `BRANCH-SYNTHESIZE-PACKUMENT-OUTAGE-OR-AVAILABLE-SUCCESS`: Condition: `self.package_name.namespace() == params.namespace`, `self.decryptable_versions` (`1..=MAX_PACKUMENT_VERSIONS`) and `self.source_dist_tags` (`0..=MAX_PACKUMENT_DIST_TAGS`) pass validation, and either `params.upstream_availability == Available` with all `self.source_dist_tags` targets present in `self.decryptable_versions` or `params.upstream_availability == Outage` (where `self.source_dist_tags` entries targeting non-decryptable versions are pruned under `DistTagsTrustClass::BestEffortMutableSourceState`).
//!   Decision: derives every version's `CanonicalTarballUrl` on `self.canonical_registry_host` via `CanonicalTarballUrl::from_host_and_alias` with zero local metadata store and encodes `PortablePackumentProduct` under `PortablePackumentFormDescriptor::AssembledPackument` (`namespace: params.namespace`, `upstream_availability: params.upstream_availability`, `PR-09`).
//!   Dependency: `CanonicalTarballUrl::from_host_and_alias`, `PortablePackumentProduct::try_new`.
//!   Outcome: returns `Ok(PortablePackumentProduct)`.
//!
//! Branches (`LoopbackRegistryProduct::fingerprint`, `ClientEvidenceAliasProduct::fingerprint`, and `PortablePackumentProduct::fingerprint`):
//! - `BRANCH-PRODUCT-FINGERPRINT-CONTEXT-OR-TRANSCRIPT-REFUSAL`: Condition: `params.context.len() > MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES` (`32_768`), or checked `u32::try_from` / `usize::checked_add` transcript sizing overflows.
//!   Decision: rejects oversized caller context or overflowing transcript dimensions ahead of sponge evaluation.
//!   Dependency: `u32::try_from`, `usize::checked_add`.
//!   Outcome: returns `Err(PackageHostDeclarationError::FingerprintContextExceedsMaximum { actual_bytes: params.context.len(), max_bytes: MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES })` or `Err(PackageHostDeclarationError::FingerprintTranscriptOverflow)`.
//! - `BRANCH-PRODUCT-FINGERPRINT-SECRET-OR-IDEMPOTENCY-REFUSAL`: Condition: `params.context.len() <= MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES` and `params.digest_key` is empty or exceeds `MAX_DIGEST_KEY_BYTE_LENGTH` (`1_024`), causing `SecretWrapper::keyed_digest` (when `params.secret` is `Some`) or `InputFingerprint::from_components` (when `params.secret` is `None`) to refuse.
//!   Decision: carries `SecretWrapperError` or `IdempotencyPrimitiveError` unchanged without exposing raw secret bytes or private `canonical_bytes`.
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(PackageHostDeclarationError::SecretWrapper(error))` or `Err(PackageHostDeclarationError::IdempotencyPrimitive(error))`.
//! - `BRANCH-PRODUCT-FINGERPRINT-SUCCESS`: Condition: `params.context.len() <= MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES` and `params.digest_key` lies within `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
//!   Decision: frames injective public transcript `[product_kind_tag, self.form_descriptor.wire_code()] || descriptor_param_bytes || context_len_u32.to_le_bytes() || params.context || encoding_len_u32.to_le_bytes() || self.canonical_bytes` (`product_kind_tag` in `1_u8..=3_u8`, with fixed-width `descriptor_param_bytes` of up to `MAX_PRODUCT_FINGERPRINT_DESCRIPTOR_PARAM_BYTES` encoding every carried form-descriptor field's wire code plus `pre_parse_ceiling.max_bytes().to_le_bytes()` on `InboundRequest`), optionally computes `SecretWrapper::keyed_digest` under `PACKAGE_HOST_SECRET_DIGEST_CUSTOMIZATION`, and finalizes `InputFingerprint::from_components` under `PACKAGE_HOST_FINGERPRINT_CUSTOMIZATION`.
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(InputFingerprint)`.
//!
//! Branches (`PackageHostMemberDeclaration::try_new` and `admits_execution_key`):
//! - `BRANCH-MEMBER-DECLARATION-LEAST-AUTHORITY-SINGLE-USE-REFUSAL`: Condition: any `(slot, maybe_form)` entry in `params.declared_single_use_slot_forms` carries `Some(forbidden_form)`.
//!   Decision: enforces `XA-02` least-authority isolation by refusing any package-host member declaration claiming single-use secret custody or presence-confirmation nonce authority.
//!   Dependency: none.
//!   Outcome: returns `Err(PackageHostDeclarationError::LeastAuthorityForbidsSingleUseSlot { slot, forbidden_form })`.
//! - `BRANCH-MEMBER-DECLARATION-BOUNDS-OR-POLICY-REFUSAL`: Condition: `params.declared_single_use_slot_forms` carries only `None`, and `params.min_pre_parse_ceiling > params.max_pre_parse_ceiling`, `params.accepted_commitment_schemes` contains any scheme other than `CommitmentSchemeId::CtMerkle512_4kV1` or is empty, `params.accepted_deployment_id_forms` is empty, `params.admitted_evidence_policies` is empty, `params.admitted_upstream_availabilities` lacks `Available` or `Outage`, `params.declared_single_use_slot_forms` omits any `PackageHostInputSlot::ALL` member, `params.output_inheritances` or `params.cross_slot_relations` is empty, or `!params.can_raise_post_admission_refusal`.
//!   Decision: refuses inverted ceiling bounds, non-`CtMerkle512_4kV1` plaintext root schemes, missing `PR-09` outage capability, or incomplete declaration sets ahead of fold admission.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns `Err(PackageHostDeclarationError)` (`InvertedDeclarationCeilingRange`, `PublicPlaintextRequiresCtMerkle512`, or `IncompleteMemberDeclaration`).
//! - `BRANCH-MEMBER-DECLARATION-VALID-AND-EXECUTION-KEY`: Condition: `params` satisfies all ceiling, Option C1 `CtMerkle512_4kV1`, `XA-02` `None`-only single-use slot map, `PR-02` evidence-policy, `PR-09` availability/portability, inheritance, relation, and `ReadOnlyNonIrreversible` posture invariants, and `admits_execution_key(&self, key)` inspects an `ExecutionStageIdempotencyKey` (narrowed from `StageIdempotencyKey` in [`boundary_wrappers::idempotency_primitives`]).
//!   Decision: seals `PackageHostMemberDeclaration` (`performs_irreversible_effect() == false`, `refusal_can_follow_irreversible_effect() == false`) and admits `ExecutionIdempotencyScopeKind::StageExecution` and `ExecutionIdempotencyScopeKind::InnerFamilyCall` while refusing `SagaCompensation` and `SagaFinalizer` because a read-only non-irreversible package host owns neither compensation nor finalizer stages.
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(PackageHostMemberDeclaration)`, with `admits_execution_key` returning `true` on `StageExecution` / `InnerFamilyCall` and `false` on `SagaCompensation` / `SagaFinalizer`.
//!
//! Branches (`PackageHostDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `PackageHostDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings, wire codes, byte lengths, `PackageAliasKey::opaque_key_string`, `CompetingAssetRoots`, `SingleUseFormDescriptor`, or inner `SecretWrapperError`, `IdempotencyPrimitiveError`, `DeploymentIdentityError`, and `MerkleCommitmentError` messages with zero raw secret bytes.
//!   Dependency: `<Identifier>::name`, `SingleUseFormDescriptor::fmt`, `SecretWrapperError::fmt`, `IdempotencyPrimitiveError::fmt`, `DeploymentIdentityError::fmt`, `MerkleCommitmentError::fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `SecretWrapper(inner)`, `IdempotencyPrimitive(inner)`, `DeploymentIdentity(inner)`, or `MerkleCommitment(inner)`.
//!   Decision: exhaustive `match` surfaces the carried dependency error reference unchanged as `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any local validation, pre-parse ceiling, route, alias, packument, or declaration variant of `PackageHostDeclarationError`.
//!   Decision: exhaustive `match` reports zero underlying callee error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `proptest` form builders, malformed-encoding generators, and `run_package_host_declaration_form_conformance`):
//! - `BRANCH-PROPTEST-VALID-FORM-BUILDERS`: Condition: caller requests `proptest` strategies or deterministic seeded sample batches for `LoopbackRegistryFormDescriptor`, `ClientEvidenceAliasFormDescriptor`, or `PortablePackumentFormDescriptor`.
//!   Decision: generates valid `PackageHostEncodingVersion::V1`-prefixed products exclusively through `LoopbackRegistryProduct::try_new`, `ClientEvidenceAliasProduct::try_new`, and `PortablePackumentProduct::try_new` covering every closed descriptor variant, scoped and unscoped `PackageName` extremes, SemVer prerelease/build orderings, `Available` and `Outage` packuments, and seeded interior ranges.
//!   Dependency: `LoopbackRegistryProduct::try_new`, `ClientEvidenceAliasProduct::try_new`, `PortablePackumentProduct::try_new`.
//!   Outcome: returns `BoxedStrategy` or `Vec` of valid product instances that pass `decode_receipt`.
//! - `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS`: Condition: caller requests shrinking malformed-encoding `proptest` strategies under a valid descriptor for `LoopbackRegistryProduct`, `ClientEvidenceAliasProduct`, or `PortablePackumentProduct`.
//!   Decision: composes empty encodings, unsupported `PackageHostEncodingVersion` wire codes (`0_u8`, `2_u8..=u8::MAX`), truncated/trailing/over-ceiling byte frames, non-ascending set/map keys, write HTTP verbs, path-traversing routes, malformed SemVer/SRI strings, all-zero `CtMerkle512Root` / `DeploymentId` payloads, loopback/port-bearing `dist.tarball` URLs, and dangling `dist-tags` wrapped under valid form descriptors (`XA-01`).
//!   Dependency: none.
//!   Outcome: returns `BoxedStrategy` emitting shrinking malformed product instances refused by `decode_receipt`.
//! - `BRANCH-FORM-CONFORMANCE-VIOLATION`: Condition: persisted `PackageHostFormRegressionCase` replay or seeded `proptest` execution in `run_package_host_declaration_form_conformance` encounters a valid-form sample rejected by `decode_receipt`, a non-deterministic canonical re-encoding, or a malformed-encoding sample accepted by `decode_receipt`.
//!   Decision: replays persisted regression fixtures ahead of new seeded samples, shrinks the failing case, and returns a typed conformance error naming the violated `PackageHostFormConformanceCheck`.
//!   Dependency: `LoopbackRegistryProduct::decode_receipt`, `ClientEvidenceAliasProduct::decode_receipt`, `PortablePackumentProduct::decode_receipt`.
//!   Outcome: returns `Err(PackageHostFormConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-SUCCESS`: Condition: every persisted regression fixture, boundary sample, and seeded `proptest` sample across all closed variants of `LoopbackRegistryFormDescriptor`, `ClientEvidenceAliasFormDescriptor`, and `PortablePackumentFormDescriptor` passes `decode_receipt` round-trip conformance and every shrinking malformed-encoding sample fails `decode_receipt`.
//!   Decision: records total verified conformance cases across all three product wrappers.
//!   Dependency: `LoopbackRegistryProduct::decode_receipt`, `ClientEvidenceAliasProduct::decode_receipt`, `PortablePackumentProduct::decode_receipt`.
//!   Outcome: returns `Ok(PackageHostFormConformanceSuccessReturn { cases_verified })`.

mod codec;
mod declarations;
mod error;
mod fingerprint;
mod identifiers;
mod interface;
mod interface_error;
mod interface_identifiers;
mod interface_products;
mod interface_values;
mod product_alias;
mod product_loopback;
mod product_packument;
mod values_integrity_and_routes;
mod values_names;

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_declarations;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_products;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_samples;
#[cfg(any(test, feature = "test-support"))]
mod mock_values;
#[cfg(any(test, feature = "test-support"))]
mod mock_views;

#[cfg(test)]
mod test_alias;
#[cfg(test)]
mod test_declaration_errors_and_conformance;
#[cfg(test)]
mod test_identifiers_and_values;
#[cfg(test)]
mod test_loopback_and_alias;
#[cfg(test)]
mod test_packument_and_fingerprint;
#[cfg(test)]
mod test_values;

pub use interface::{
    AliasCandidateEvaluationReturn, AliasEvidenceKind, AliasEvidenceKindAdmissionReturn,
    AliasEvidencePolicy, AliasEvidencePolicyAdmissionReturn, AliasLookupQueryView,
    AliasResolutionRecordView, AliasStatementRecord, AssembledPackumentView, CanonicalRegistryHost,
    CanonicalRegistryHostConstructorParams, CanonicalRegistryHostReturn, CanonicalTarballUrl,
    CanonicalTarballUrlConstructorParams, CanonicalTarballUrlFromAliasParams,
    CanonicalTarballUrlReturn, ClientEvidenceAliasFormDescriptor, ClientEvidenceAliasProduct,
    ClientEvidenceAliasProductConstructorParams, ClientEvidenceAliasTryNewReturn,
    ClientEvidenceAliasView, ClientHeldAliasEvidence, CompetingAssetRoots,
    CompetingAssetRootsConstructorParams, CompetingAssetRootsReturn,
    DecodeClientEvidenceAliasParams, DecodeClientEvidenceAliasReturn, DecodeLoopbackRegistryParams,
    DecodeLoopbackRegistryReturn, DecodePortablePackumentParams, DecodePortablePackumentReturn,
    DistTagName, DistTagNameConstructorParams, DistTagNameReturn, DistTagsTrustClass,
    DistTagsTrustClassAdmissionReturn, ENCODING_VERSION_TAG_BYTES, EvaluateAliasCandidatesParams,
    INTEGRITY_SHA512_BYTE_LENGTH, IntegrityAlgorithmIdentifier,
    IntegrityAlgorithmIdentifierAdmissionReturn, LedgerAliasCandidate, LoopbackHttpMethod,
    LoopbackHttpMethodAdmissionReturn, LoopbackInboundRequestView, LoopbackOutboundResponseView,
    LoopbackRegistryFormDescriptor, LoopbackRegistryProduct,
    LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute, LoopbackRegistryRouteReturn,
    LoopbackRegistryTryNewReturn, LoopbackRegistryView, MAX_ALIAS_CANDIDATE_ENTRIES,
    MAX_ALIAS_SIGNATURE_BYTES, MAX_CANONICAL_REGISTRY_HOST_BYTES, MAX_CANONICAL_TARBALL_URL_BYTES,
    MAX_CLIENT_EVIDENCE_ALIAS_ENCODED_BYTES, MAX_DIST_TAG_BYTES,
    MAX_LOOPBACK_REGISTRY_ENCODED_BYTES, MAX_PACKAGE_JSON_BYTES, MAX_PACKAGE_NAME_BYTES,
    MAX_PACKAGE_VERSION_BYTES, MAX_PACKUMENT_DIST_TAGS, MAX_PACKUMENT_VERSIONS,
    MAX_PORTABLE_PACKUMENT_ENCODED_BYTES, MAX_PRE_PARSE_REQUEST_CEILING_BYTES,
    MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES, MAX_PRODUCT_FINGERPRINT_DESCRIPTOR_PARAM_BYTES,
    MAX_SRI_INTEGRITY_STRING_BYTES, MAX_TARBALL_RESPONSE_BYTES, MAX_TRUSTED_SOURCE_KEYS,
    MIN_CANONICAL_REGISTRY_HOST_BYTES, MIN_DIST_TAG_BYTES, MIN_PACKAGE_NAME_BYTES,
    MIN_PACKAGE_VERSION_BYTES, MIN_PRE_PARSE_REQUEST_CEILING_BYTES, MetadataStorePolicy,
    MetadataStorePolicyAdmissionReturn, NAMESPACE_ID_BYTE_LENGTH,
    PACKAGE_HOST_FINGERPRINT_CUSTOMIZATION, PACKAGE_HOST_SECRET_DIGEST_CUSTOMIZATION,
    PRODUCT_FINGERPRINT_HEADER_BYTES, PRODUCT_FINGERPRINT_LENGTH_PREFIX_BYTES, PackageAliasKey,
    PackageAliasKeyConstructorParams, PackageAliasKeyReturn, PackageHostAuthorityScope,
    PackageHostAuthorityScopeAdmissionReturn, PackageHostCrashRepetition,
    PackageHostCrashRepetitionAdmissionReturn, PackageHostCrossSlotRelation,
    PackageHostCrossSlotRelationAdmissionReturn, PackageHostDeclarationError, PackageHostDomain,
    PackageHostDomainAdmissionReturn, PackageHostEffectPosture,
    PackageHostEffectPostureAdmissionReturn, PackageHostEncodingVersion,
    PackageHostEncodingVersionAdmissionReturn, PackageHostIdentifier,
    PackageHostIdentifierAdmissionReturn, PackageHostInheritedProperty,
    PackageHostInheritedPropertyAdmissionReturn, PackageHostInnerSelection,
    PackageHostInnerSelectionAdmissionReturn, PackageHostInputFormBundle, PackageHostInputSlot,
    PackageHostInputSlotAdmissionReturn, PackageHostMemberDeclaration,
    PackageHostMemberDeclarationConstructorParams, PackageHostMemberDeclarationReturn,
    PackageHostOperationKind, PackageHostOperationKindAdmissionReturn, PackageHostOutputFormBundle,
    PackageHostOutputInheritance, PackageHostOutputSlot, PackageHostOutputSlotAdmissionReturn,
    PackageHostStagePlanParams, PackageIntegrityDigest, PackageIntegrityDigestConstructorParams,
    PackageIntegrityDigestReturn, PackageName, PackageNameConstructorParams, PackageNameReturn,
    PackageNamespaceIdentifier, PackageNamespaceIdentifierAdmissionReturn, PackageVersion,
    PackageVersionConstructorParams, PackageVersionReleaseRank, PackageVersionReturn,
    PackumentSynthesisInputView, PackumentVersionInput, PackumentVersionRecord,
    PortablePackumentFormDescriptor, PortablePackumentProduct,
    PortablePackumentProductConstructorParams, PortablePackumentTryNewReturn,
    PortablePackumentView, PreParseRequestCeiling, PreParseRequestCeilingConstructorParams,
    PreParseRequestCeilingReturn, ProductFingerprintParams, ProductFingerprintReturn,
    RawLoopbackRequestParams, RawRequestBytesAdmissionReturn, SemverPreIdentifier,
    SignedAliasStatement, SignedAliasStatementConstructorParams, SignedAliasStatementReturn,
    SynthesizePortablePackumentParams, SynthesizePortablePackumentReturn,
    UpstreamRegistryAvailability, UpstreamRegistryAvailabilityAdmissionReturn,
    ValidatedPackageAliasKeyParams,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    AliasLookupQueryViewOverrides, AssembledPackumentViewOverrides,
    CanonicalRegistryHostConstructorParamsOverrides, CanonicalTarballUrlConstructorParamsOverrides,
    CanonicalTarballUrlFromAliasParamsOverrides,
    ClientEvidenceAliasProductConstructorParamsOverrides, ClientHeldAliasEvidenceOverrides,
    CompetingAssetRootsConstructorParamsOverrides, DecodeClientEvidenceAliasParamsOverrides,
    DecodeLoopbackRegistryParamsOverrides, DecodePortablePackumentParamsOverrides,
    DistTagNameConstructorParamsOverrides, EvaluateAliasCandidatesParamsOverrides,
    LedgerAliasCandidateOverrides, LoopbackInboundRequestViewOverrides,
    LoopbackRegistryProductConstructorParamsOverrides, PackageAliasKeyConstructorParamsOverrides,
    PackageHostFormConformanceCheck, PackageHostFormConformanceDeps,
    PackageHostFormConformanceError, PackageHostFormConformanceParams,
    PackageHostFormConformanceParamsOverrides, PackageHostFormConformancePayload,
    PackageHostFormConformancePayloadOverrides, PackageHostFormConformanceReturn,
    PackageHostFormConformanceSuccessReturn, PackageHostFormProductSample,
    PackageHostFormRegressionCase, PackageHostInputFormBundleOverrides,
    PackageHostMemberDeclarationConstructorParamsOverrides, PackageHostOutputFormBundleOverrides,
    PackageHostOutputInheritanceOverrides, PackageHostStagePlanParamsOverrides,
    PackageIntegrityDigestConstructorParamsOverrides, PackageNameConstructorParamsOverrides,
    PackageVersionConstructorParamsOverrides, PackumentSynthesisInputViewOverrides,
    PackumentVersionInputOverrides, PackumentVersionRecordOverrides,
    PortablePackumentProductConstructorParamsOverrides,
    PreParseRequestCeilingConstructorParamsOverrides, ProductFingerprintParamsOverrides,
    RawLoopbackRequestParamsOverrides, SignedAliasStatementConstructorParamsOverrides,
    SynthesizePortablePackumentParamsOverrides, ValidatedPackageAliasKeyParamsOverrides,
    arb_client_evidence_alias_product, arb_loopback_registry_product,
    arb_malformed_client_evidence_alias_product, arb_malformed_loopback_registry_product,
    arb_malformed_portable_packument_product, arb_portable_packument_product,
    build_alias_lookup_query_view, build_assembled_packument_view, build_canonical_registry_host,
    build_canonical_registry_host_constructor_params, build_canonical_tarball_url,
    build_canonical_tarball_url_constructor_params, build_canonical_tarball_url_from_alias_params,
    build_client_evidence_alias_form_samples, build_client_evidence_alias_product,
    build_client_evidence_alias_product_constructor_params, build_client_held_alias_evidence,
    build_competing_asset_roots, build_competing_asset_roots_constructor_params,
    build_decode_client_evidence_alias_params, build_decode_loopback_registry_params,
    build_decode_portable_packument_params, build_dist_tag_name,
    build_dist_tag_name_constructor_params, build_evaluate_alias_candidates_params,
    build_ledger_alias_candidate, build_loopback_inbound_request_view,
    build_loopback_registry_form_samples, build_loopback_registry_product,
    build_loopback_registry_product_constructor_params, build_package_alias_key,
    build_package_alias_key_constructor_params, build_package_host_form_conformance_params,
    build_package_host_form_conformance_payload, build_package_host_input_form_bundle,
    build_package_host_member_declaration,
    build_package_host_member_declaration_constructor_params,
    build_package_host_output_form_bundle, build_package_host_output_inheritance,
    build_package_host_stage_plan_params, build_package_integrity_digest,
    build_package_integrity_digest_constructor_params, build_package_name,
    build_package_name_constructor_params, build_package_version,
    build_package_version_constructor_params, build_packument_synthesis_input_view,
    build_packument_version_input, build_packument_version_record,
    build_portable_packument_form_samples, build_portable_packument_product,
    build_portable_packument_product_constructor_params, build_pre_parse_request_ceiling,
    build_pre_parse_request_ceiling_constructor_params, build_product_fingerprint_params,
    build_raw_loopback_request_params, build_signed_alias_statement,
    build_signed_alias_statement_constructor_params, build_synthesize_portable_packument_params,
    build_validated_package_alias_key_params, persisted_package_host_form_regression_cases,
    run_package_host_declaration_form_conformance,
};
