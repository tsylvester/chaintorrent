//! Upstream ingest member identifier (`IngestIdentifier`: `npm`), bounded upstream tarball and `ECDSA P-256` release-attestation intake form descriptors (`LC08`, `S30`), boundary product wrappers, and member declarations over [`package_host_port::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`boundary_wrappers::idempotency_primitives`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], and [`protocol_products::key_commitment`].
//!
//! This foundational family-declaration folder sits at the root of `ingest-port` with zero process-boundary or concrete/adapter dependencies and owns the typed upstream ingest source identifier (`IngestIdentifier::Npm`), bounded upstream tarball byte-ceiling and call-budget value types (`FF-01`), governance-published `ECDSA P-256` / `P-384` `SourceKey` and `name@version:integrity` release-attestation verification records (`FF-01`, `PC-02`, `LC08`, `S30`), zero-maintainer-commitment First Finder escrow source-provenance records (`PC-02`), additive-versioned private canonical product wrappers, stage plan parameters, and member declarations consumed across sibling `ingest-port` folders, `adapter-ingest-npm`, `first-finder-stage-port`, `resolution-stage-port`, `publish-stage-port`, `plan-orchestrator`, and `settings-catalogue`.
//!
//! Requirements:
//! - `FF-01`
//! - `PC-02`
//! - `LC08`
//! - `S30`
//!
//! Architectural surface and owned types:
//! - Width, ceiling, deadline, retry, signature, and `KMAC256` customization constants:
//!   - Reused framing, digest, and public-key width constants: `ENCODING_VERSION_TAG_BYTES` (`1`) and `BYTES64_IDENTIFIER_BYTES` (`64`) from [`protocol_products::deployment_identity`]; `MERKLE_ROOT_BYTE_LENGTH` (`64`) from [`protocol_products::merkle_commitment`]; `INTEGRITY_SHA512_BYTE_LENGTH` (`64`), `MAX_CANONICAL_TARBALL_URL_BYTES` (`1_024`), `MAX_ALIAS_SIGNATURE_BYTES` (`512`), `MAX_TRUSTED_SOURCE_KEYS` (`32`), and `MAX_ALIAS_CANDIDATE_ENTRIES` (`64`) from [`package_host_port::declaration`]; and `ECDSA_P256_COMPRESSED_PUBLIC_KEY_BYTES` (`33`), `ECDSA_P256_UNCOMPRESSED_PUBLIC_KEY_BYTES` (`65`), `ECDSA_P384_COMPRESSED_PUBLIC_KEY_BYTES` (`49`), and `ECDSA_P384_UNCOMPRESSED_PUBLIC_KEY_BYTES` (`97`) from [`protocol_products::key_commitment`].
//!   - Upstream tarball response byte ceilings (`FF-01`): `MIN_UPSTREAM_TARBALL_CEILING_BYTES` (`1_024`, `1 KiB` floor accommodating minimal gzipped single-file npm `.tgz` archives) and `MAX_UPSTREAM_TARBALL_CEILING_BYTES` (`524_288`, `512 KiB` pre-allocation ceiling bounding untrusted upstream HTTP tarball bodies before buffering or CAS commit while enclosing `262_144`-byte inline loopback responses and multi-module npm tarballs).
//!   - Process-boundary deadline and bounded retry settings bounds (`FF-01`): `MIN_INGEST_DEADLINE_MILLIS` (`100`, `100 ms` floor preventing degenerate zero-budget timeouts across `RFC 10024` TLS 1.3 handshakes), `MAX_INGEST_DEADLINE_MILLIS` (`120_000`, `120 s` ceiling bounding worst-case upstream fetch latency), `MAX_INGEST_RETRY_ATTEMPTS` (`5`, bounding total attempts including the initial try on declared transient failures), `MIN_INGEST_RETRY_BACKOFF_MILLIS` (`25`, `25 ms` floor preventing tight busy-loop retries), and `MAX_INGEST_RETRY_BACKOFF_MILLIS` (`30_000`, `30 s` ceiling bounding single-step retry delay strictly below `MAX_INGEST_DEADLINE_MILLIS`).
//!   - Release-attestation preimage and signature bounds (`FF-01`, `LC08`, `S30`): `MIN_ECDSA_SIGNATURE_BYTES` (`64`, raw fixed-width `r || s` `ECDSA P-256` width), `MAX_INGEST_ATTESTATION_SIGNATURE_BYTES` (`128`, enclosing `64`-byte raw and `70..=72`-byte ASN.1 DER `ECDSA P-256` signatures plus `96`-byte raw and `102..=104`-byte ASN.1 DER `ECDSA P-384` signatures within `MAX_ALIAS_SIGNATURE_BYTES` `512`), and `MAX_ATTESTATION_STATEMENT_PREIMAGE_BYTES` (`640`, enclosing worst-case `567`-byte canonical `"<package_name>@<version>:sha512-<88-char-base64>"` statements with headroom).
//!   - Product canonical frame ceilings: `MAX_UPSTREAM_TARBALL_ENCODED_BYTES` (`557_056`, `544 KiB` outer `UpstreamTarballProduct` frame ceiling enclosing `MAX_UPSTREAM_TARBALL_CEILING_BYTES` `524_288` plus canonical alias, URL, `TlsProfileDescriptor`, `CtMerkle512Root`, `PackageIntegrityDigest`, and length-prefix framing), `MAX_RELEASE_ATTESTATION_ENCODED_BYTES` (`65_536`, `64 KiB` outer `ReleaseAttestationProduct` frame ceiling enclosing up to `MAX_TRUSTED_SOURCE_KEYS` `32` `PublishedSourceKey` records and `HandshakeKeyCommitment` metadata), and `MAX_ESCROW_PROVENANCE_ENCODED_BYTES` (`98_304`, `96 KiB` outer `EscrowProvenanceProduct` frame ceiling enclosing `DeploymentId`, `ParameterSetDigest`, `ReleaseAttestationProduct`, and up to `MAX_ALIAS_CANDIDATE_ENTRIES` `64` superseded dead roots).
//!   - Secret-safe fingerprinting bounds: `PRODUCT_FINGERPRINT_HEADER_BYTES` (`2`, `[product_kind_tag, form_descriptor.wire_code()]`), `MAX_PRODUCT_FINGERPRINT_DESCRIPTOR_PARAM_BYTES` (`25`, fixed-width canonical form-descriptor parameter bytes encoding every carried closed-set wire code and `u32`/`u64`/`u8` bound field in little-endian width per `(product_kind_tag, form_descriptor.wire_code())` so products differing only in carried descriptor parameters never collide), and `PRODUCT_FINGERPRINT_LENGTH_PREFIX_BYTES` (`4`, target-width-independent `u32` little-endian length prefix).
//!     `MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES` (`32_768`, `32 KiB` caller context ceiling so worst-case `589_859`-byte public transcript `2 + 25 + 4 + 32_768 + 4 + 557_056` fits strictly inside `MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH` `1_048_576` from [`boundary_wrappers::idempotency_primitives`] while `caller_context` fits strictly inside `MAX_DIGEST_CONTEXT_BYTE_LENGTH` `65_536` from [`boundary_wrappers::secret_wrapper`]), `INGEST_FINGERPRINT_CUSTOMIZATION` (`b"chaintorrent.ingest.fingerprint.v1"`), and `INGEST_SECRET_DIGEST_CUSTOMIZATION` (`b"chaintorrent.ingest.secret-digest.v1"`).
//! - Closed member, encoding-version, attestation-policy, mutability, retry, escrow-posture, slot, and effect identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str) -> <Identifier>AdmissionReturn` (`Result<<Identifier>, IngestDeclarationError>`, delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zeroed or uninitialized framing bytes never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8) -> <Identifier>AdmissionReturn` (`TryFrom<u8>`):
//!   - `IngestDomain` (`IngestDomainAdmissionReturn`; `Domain`, `MemberIdentifier`, `EncodingVersion`, `AttestationSchemePolicy`, `AttestationPresenceKind`, `MutabilityPosture`, `TransientFailureKind`, `EscrowAuthorityPosture`, `OperationKind`, `InputSlot`, `OutputSlot`, `InheritedProperty`, `CrossSlotRelation`, `InnerSelection`, `EffectPosture`, `CrashRepetition`, wire codes `1_u8..=16_u8`) typing unknown-spelling and unknown-wire-code refusals without holding closed-set domain names as text.
//!   - `IngestIdentifier` (`IngestIdentifierAdmissionReturn`; `Npm`, spelling `"npm"`, wire code `1_u8` matching on-chain `SourceKey.sourceId`, exposing `const fn namespace(self) -> PackageNamespaceIdentifier` returning `PackageNamespaceIdentifier::Npm` from [`package_host_port::declaration`]) identifying the selectable upstream ingest family member preserved across alias entries, escrow provenance, job state, comparisons, and refusals (`FF-01`, `PC-02`).
//!   - `IngestEncodingVersion` (`IngestEncodingVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8`) identifying the additive private canonical encoding version prepended ahead of every owned boundary product wrapper's byte frame.
//!   - `IngestAttestationSchemePolicy` (`IngestAttestationSchemePolicyAdmissionReturn`; `EcdsaP256Only`, `EcdsaP256OrP384`, spellings `"ecdsa_p256_only"` and `"ecdsa_p256_or_p384"`, wire codes `1_u8` and `2_u8`, exposing `const fn admits_signature_scheme(self, scheme_id: SignatureSchemeId) -> bool` over `SignatureSchemeId` from [`protocol_products::key_commitment`]) confining upstream registry `SourceKey` verification to `SignatureSchemeId::EcdsaP256` on `Base` (`RIP-7212`) or `{EcdsaP256, EcdsaP384}` on `Chain_PQ` (`0x0B` contract-only `p256Verify`/`p384Verify`) and refusing protocol-owned handshake/anchor schemes on this external ecosystem signing-residual surface (`LC08`, `S30`).
//!   - `AttestationPresenceKind` (`AttestationPresenceKindAdmissionReturn`; `VerifiedSignature`, `RecordedAbsence`, spellings `"verified_signature"` and `"recorded_absence"`, wire codes `1_u8` and `2_u8`, carrying zero unverified-signature variant so forged or unchecked signatures cannot be represented as admitted outcomes) (`FF-01`, `PC-02`).
//!   - `TarballMutabilityPosture` (`TarballMutabilityPostureAdmissionReturn`; `ImmutableBytesRequired`, spelling `"immutable_bytes_required"`, wire code `1_u8`), `IngestTransientFailureKind` (`IngestTransientFailureKindAdmissionReturn`; `ConnectTimeout`, `ReadDeadlineElapsed`, `UpstreamRateLimited`, `UpstreamGatewayUnavailable`, spellings `"connect_timeout"`, `"read_deadline_elapsed"`, `"upstream_rate_limited"`, `"upstream_gateway_unavailable"`, wire codes `1_u8..=4_u8`, naming the sole upstream failures eligible for bounded retry so `404` absence, oversized payloads, digest mismatches, and forged signatures never retry), and `EscrowAuthorityPosture` (`EscrowAuthorityPostureAdmissionReturn`; `ZeroMaintainerCommitmentNoPublisherGrant`, spelling `"zero_maintainer_commitment_no_publisher_grant"`, wire code `1_u8`) (`FF-01`, `PC-02`).
//!   - `IngestOperationKind` (`IngestOperationKindAdmissionReturn`; `FetchUpstreamTarball`, `VerifyReleaseAttestation`, `BindEscrowProvenance`, spellings `"fetch_upstream_tarball"`, `"verify_release_attestation"`, `"bind_escrow_provenance"`, wire codes `1_u8..=3_u8`), `IngestInputSlot` (`IngestInputSlotAdmissionReturn`; `TarballFetchRequest`, `AttestationVerificationQuery`, `EscrowProvenanceBindingInput`, wire codes `1_u8..=3_u8`, exposing `const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor>` returning `None` over [`boundary_wrappers::single_use_wrapper`]), and `IngestOutputSlot` (`IngestOutputSlotAdmissionReturn`; `VerifiedUpstreamTarball`, `ValidatedReleaseAttestation`, `EscrowProvenanceRecord`, wire codes `1_u8..=3_u8`).
//!   - `IngestInheritedProperty` (`IngestInheritedPropertyAdmissionReturn`; `SourceIdentifier`, `Namespace`, `AttestationSchemePolicy`, `TarballCeiling`, `DeadlineBudget`, `MutabilityPosture`, `TlsTransportProfile`, `CommitmentScheme`, `DeploymentIdForm`, `ParameterSetForm`, `AuthorityPosture`, wire codes `1_u8..=11_u8`) and `IngestCrossSlotRelation` (`IngestCrossSlotRelationAdmissionReturn`; `SourceAndNamespaceAlignment`, `AttestationSchemePolicyAlignment`, `PlaintextCtMerkle512CommitmentAlignment`, `TarballDigestToAttestationBinding`, `WebPkiZeroRttRejectingTlsBinding`, `CanonicalDeploymentAndParameterSetForms`, `ZeroMaintainerCommitmentEscrowPosture`, wire codes `1_u8..=7_u8`).
//!   - `IngestInnerSelection` (`IngestInnerSelectionAdmissionReturn`; `Hashing`, `Signature`, spellings `"hashing"` and `"signature"`, wire codes `1_u8` and `2_u8`, confining inner family selections strictly to `hashing-port` and `signature-port` with zero cycle into `package-host-port`, `cas-port`, or `*-stage-port` and zero custody, credential, or chain-write authority), `IngestEffectPosture` (`IngestEffectPostureAdmissionReturn`; `ReadOnlyNonIrreversible`, spelling `"read_only_non_irreversible"`, wire code `1_u8`, exposing `const fn performs_irreversible_effect(self) -> bool` returning `false`), and `IngestCrashRepetition` (`IngestCrashRepetitionAdmissionReturn`; `SafeReadOnlyRepeatable`, spelling `"safe_read_only_repeatable"`, wire code `1_u8`).
//! - Validated value objects (private fields, `try_new` boundary constructors with zero hidden production defaults, typed infallible constructors where invariants hold by construction, checked integer arithmetic, and derived total `Ord`):
//!   - `UpstreamTarballSizeCeiling` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     Holds private `max_bytes: u32` in `MIN_UPSTREAM_TARBALL_CEILING_BYTES..=MAX_UPSTREAM_TARBALL_CEILING_BYTES`, constructed via `UpstreamTarballSizeCeiling::try_new(params: UpstreamTarballSizeCeilingConstructorParams) -> UpstreamTarballSizeCeilingReturn`, exposing `const fn max_bytes(self) -> u32` and `admit_tarball_bytes<'a>(&self, params: AdmitTarballBytesParams<'a>) -> TarballBytesAdmissionReturn<'a>` (`AdmitTarballBytesParams<'a> { pub raw_bytes: &'a [u8], pub declared_content_length: Option<u64> }`, `Result<&'a [u8], IngestDeclarationError>`) refusing empty (`0`-byte), oversized (`> u64::from(self.max_bytes)`), or truncated/over-read (`declared_content_length != Some(u64::try_from(raw_bytes.len()))`) upstream HTTP tarball bodies before buffering or CAS commit (`FF-01`).
//!   - `IngestCallBudget` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     Holds private `deadline_millis: u64` (`MIN_INGEST_DEADLINE_MILLIS..=MAX_INGEST_DEADLINE_MILLIS`), `max_attempts: u8` (`1..=MAX_INGEST_RETRY_ATTEMPTS`), and `base_backoff_millis: u64` (`MIN_INGEST_RETRY_BACKOFF_MILLIS..=MAX_INGEST_RETRY_BACKOFF_MILLIS`, requiring `base_backoff_millis <= deadline_millis` whenever `max_attempts > 1`), constructed via `IngestCallBudget::try_new(params: IngestCallBudgetConstructorParams) -> IngestCallBudgetReturn` and exposing `const fn deadline_millis(self) -> u64`, `const fn max_attempts(self) -> u8`, and `const fn base_backoff_millis(self) -> u64` (`FF-01`).
//!   - `PublishedSourceKey` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     Holds private `(source_id: IngestIdentifier, scheme_id: SignatureSchemeId, key_id: [u8; BYTES64_IDENTIFIER_BYTES], public_key_bytes: Vec<u8>, active_from_unix_millis: u64, revoked_at_unix_millis: Option<u64>)` matching the governance-updated `SourceKey` table (`LC08`, `PC-02`, `S30`).
//!     Constructed via `PublishedSourceKey::try_new(params: PublishedSourceKeyConstructorParams) -> PublishedSourceKeyReturn` enforcing `IngestAttestationSchemePolicy::EcdsaP256OrP384.admits_signature_scheme(params.scheme_id)`, non-zero `params.key_id`, canonical non-zero `SEC1` point widths (`{33, 65}` on `EcdsaP256`; `{49, 97}` on `EcdsaP384`) via `SignatureSchemeId::frame_commitment_preimage` and `HandshakeKeyCommitment::try_new` (`HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner`) from [`protocol_products::key_commitment`], `active_from_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS` from [`boundary_wrappers::idempotency_primitives`], and `revoked_at >= active_from_unix_millis` when `Some`.
//!     Exposes `source_id`, `scheme_id`, `key_id`, `public_key_bytes`, `active_from_unix_millis`, `revoked_at_unix_millis`, `commitment_preimage(&self) -> KeyCommitmentPreimageReturn`, `to_handshake_key_commitment(&self) -> HandshakeKeyCommitmentTryNewReturn`, and `is_active_at(&self, observed_at_unix_millis: u64) -> bool`.
//!   - `AttestationStatementPreimage` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     Holds private `(alias_key: PackageAliasKey, covered_integrity: PackageIntegrityDigest, canonical_statement: String)` representing the exact `"<package_name>@<version>:<sri_integrity>"` release-attestation message signed by upstream npm registry keys (`FF-01`, `LC08`), constructed from validated values via infallible `AttestationStatementPreimage::from_alias_and_integrity(params: AttestationStatementFromPartsParams) -> Self` and at untrusted text boundaries via `AttestationStatementPreimage::try_new(params: AttestationStatementConstructorParams) -> AttestationStatementReturn` over `1..=MAX_ATTESTATION_STATEMENT_PREIMAGE_BYTES` delegating to `PackageAliasKey::try_new` and `PackageIntegrityDigest::try_from_sri_str` from [`package_host_port::declaration`], exposing `alias_key`, `covered_integrity`, `as_str`, and `as_bytes`.
//!   - `CandidateUpstreamAttestation` and `UpstreamReleaseAttestation` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!     `CandidateUpstreamAttestation` (`Signed { scheme_id: SignatureSchemeId, signed_statement: SignedAliasStatement, signature_verified_by_cryptography: bool }`, `Absent`) carries untrusted upstream signature intake alongside the cryptographic verification verdict from `signature-port`, while `UpstreamReleaseAttestation` (`VerifiedSignature { scheme_id: SignatureSchemeId, signed_statement: SignedAliasStatement }`, `RecordedAbsence`) seals validated outcomes over `SignedAliasStatement` and `AliasStatementRecord` from [`package_host_port::declaration`], exposing `const fn presence_kind(&self) -> AttestationPresenceKind` and `to_alias_statement_record(&self) -> AliasStatementRecord` (`FF-01`, `PC-02`, `LC08`, `S30`).
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), whose parameters are fixed exclusively by member declarations and plan parameters (zero payload-derived properties), each exposing `const fn wire_code(self) -> u8` (`0_u8` reserved), `const fn source_id(self) -> IngestIdentifier`, `const fn namespace(self) -> PackageNamespaceIdentifier`, and `const fn single_use_form_descriptor(self) -> Option<SingleUseFormDescriptor>` returning `None` over [`boundary_wrappers::single_use_wrapper`]:
//!   - `UpstreamTarballFormDescriptor`: `FetchRequest { source_id: IngestIdentifier, namespace: PackageNamespaceIdentifier, tarball_ceiling: UpstreamTarballSizeCeiling, call_budget: IngestCallBudget, mutability_posture: TarballMutabilityPosture, tls_profile_form: TlsProfileDescriptorFormDescriptor }` (`wire_code == 1_u8`) and `VerifiedTarball { source_id: IngestIdentifier, namespace: PackageNamespaceIdentifier, tarball_ceiling: UpstreamTarballSizeCeiling, mutability_posture: TarballMutabilityPosture, commitment_scheme: CommitmentSchemeId }` (`wire_code == 2_u8`), enforcing `TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint` (`0-RTT`-rejecting WebPKI TLS 1.3) from [`protocol_products::key_commitment`] and Option C1 `CommitmentSchemeId::CtMerkle512_4kV1` (`PlaintextRootDisclosureMode::Public`) from [`protocol_products::merkle_commitment`] (`FF-01`).
//!   - `ReleaseAttestationFormDescriptor`: `VerificationQuery { source_id: IngestIdentifier, namespace: PackageNamespaceIdentifier, scheme_policy: IngestAttestationSchemePolicy, commitment_scheme: CommitmentSchemeId }` (`wire_code == 1_u8`) and `ValidatedAttestation { source_id: IngestIdentifier, namespace: PackageNamespaceIdentifier, scheme_policy: IngestAttestationSchemePolicy, commitment_scheme: CommitmentSchemeId }` (`wire_code == 2_u8`) (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   - `EscrowProvenanceFormDescriptor`: `BindingInput { source_id: IngestIdentifier, namespace: PackageNamespaceIdentifier, scheme_policy: IngestAttestationSchemePolicy, commitment_scheme: CommitmentSchemeId, deployment_id_form: DeploymentIdFormDescriptor, parameter_set_form: ParameterSetDigestFormDescriptor, authority_posture: EscrowAuthorityPosture }` (`wire_code == 1_u8`) and `EscrowRecord { source_id: IngestIdentifier, namespace: PackageNamespaceIdentifier, scheme_policy: IngestAttestationSchemePolicy, commitment_scheme: CommitmentSchemeId, deployment_id_form: DeploymentIdFormDescriptor, parameter_set_form: ParameterSetDigestFormDescriptor, authority_posture: EscrowAuthorityPosture }` (`wire_code == 2_u8`), enforcing `DeploymentIdFormDescriptor::CanonicalBytes64` and `ParameterSetDigestFormDescriptor::CanonicalBytes64` from [`protocol_products::deployment_identity`] (`PC-02`).
//! - Owned boundary product wrappers (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!   Each wrapper keeps `form_descriptor` and `1`-byte `IngestEncodingVersion::V1`-prefixed deterministic big-endian length-framed `canonical_bytes: Vec<u8>` in private fields (using checked `checked_add`, `checked_sub`, `u32::try_from`, and `usize::try_from` within its `MAX_*_ENCODED_BYTES` ceiling), is constructed via `try_new`, and is validated via `decode_receipt` (enforcing descriptor equality, non-empty encoding, `IngestEncodingVersion::V1` wire tag, exact frame bounds, domain invariants, and canonical `V1` re-encoding byte equality).
//!   Each wrapper also exposes `fingerprint(&self, params: IngestProductFingerprintParams<'_>) -> IngestProductFingerprintReturn` (`Result<InputFingerprint, IngestDeclarationError>` over `IngestProductFingerprintParams<'a> { pub secret: Option<&'a SecretWrapper>, pub digest_key: &'a [u8], pub context: &'a [u8] }`), delegating to `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`] and `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`] under distinct per-product tags `1_u8..=3_u8`:
//!   - `UpstreamTarballProduct` (`UpstreamTarballProductConstructorParams`, `DecodeUpstreamTarballParams`, `UpstreamTarballTryNewReturn`, `DecodeUpstreamTarballReturn`):
//!     - Encodes and decodes `UpstreamTarballView::FetchRequest(TarballFetchRequestView { pub alias_key: PackageAliasKey, pub canonical_tarball_url: CanonicalTarballUrl, pub expected_lockfile_integrity: Option<PackageIntegrityDigest>, pub tls_profile: TlsProfileDescriptor })` (validating canonical URL agreement and `tls_profile.decode_receipt` under `TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint` so `0-RTT`-enabled or classical-only profiles fail closed) and `UpstreamTarballView::VerifiedTarball(VerifiedUpstreamTarballView { pub alias_key: PackageAliasKey, pub canonical_tarball_url: CanonicalTarballUrl, pub asset_root: CtMerkle512Root, pub integrity: PackageIntegrityDigest, pub tarball_bytes: Vec<u8> })` (extracting zero metadata from inside `tarball_bytes`, `FF-01`).
//!     - Paired with `TarballFetchRequestView::admit_fetched_tarball(&self, params: AdmitFetchedTarballParams<'_>) -> AdmitFetchedTarballReturn` (`AdmitFetchedTarballParams<'a> { pub source_id: IngestIdentifier, pub namespace: PackageNamespaceIdentifier, pub tarball_ceiling: UpstreamTarballSizeCeiling, pub declared_content_length: Option<u64>, pub raw_tarball_bytes: &'a [u8], pub computed_asset_root: CtMerkle512Root, pub computed_integrity: PackageIntegrityDigest }`, `Result<UpstreamTarballProduct, IngestDeclarationError>`) validating `tarball_ceiling.admit_tarball_bytes`, `expected_lockfile_integrity` equality when `Some`, and `tls_profile` hygiene before wrapping `VerifiedTarball` (`FF-01`).
//!   - `ReleaseAttestationProduct` (`ReleaseAttestationProductConstructorParams`, `DecodeReleaseAttestationParams`, `ReleaseAttestationTryNewReturn`, `DecodeReleaseAttestationReturn`):
//!     - Encodes and decodes `ReleaseAttestationView::VerificationQuery(AttestationVerificationQueryView { pub alias_key: PackageAliasKey, pub asset_root: CtMerkle512Root, pub tarball_integrity: PackageIntegrityDigest, pub observed_at_unix_millis: u64, pub published_source_keys: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], PublishedSourceKey>, pub candidate_attestation: CandidateUpstreamAttestation })` (`0..=MAX_TRUSTED_SOURCE_KEYS`) and `ReleaseAttestationView::ValidatedAttestation(ValidatedReleaseAttestationView { pub alias_key: PackageAliasKey, pub asset_root: CtMerkle512Root, pub tarball_integrity: PackageIntegrityDigest, pub statement_preimage: AttestationStatementPreimage, pub attestation: UpstreamReleaseAttestation, pub verifying_key_commitment: Option<HandshakeKeyCommitment> })`.
//!     - Paired with deterministic `AttestationVerificationQueryView::evaluate_attestation(&self, params: EvaluateAttestationParams) -> EvaluateAttestationReturn` (`EvaluateAttestationParams { pub source_id: IngestIdentifier, pub namespace: PackageNamespaceIdentifier, pub scheme_policy: IngestAttestationSchemePolicy }`, `Result<ReleaseAttestationProduct, IngestDeclarationError>`), refusing forged signatures, genuine signatures over a different `PackageAliasKey` or different `PackageIntegrityDigest`, disallowed schemes, and unknown, scheme-mismatched, inactive, or revoked `PublishedSourceKey`s while admitting missing upstream signatures as `UpstreamReleaseAttestation::RecordedAbsence` (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   - `EscrowProvenanceProduct` (`EscrowProvenanceProductConstructorParams`, `DecodeEscrowProvenanceParams`, `EscrowProvenanceTryNewReturn`, `DecodeEscrowProvenanceReturn`):
//!     - Encodes and decodes `EscrowProvenanceView::BindingInput(EscrowProvenanceInputView { pub deployment_id: DeploymentId, pub escrow_parameter_set: ParameterSetDigest, pub canonical_tarball_url: CanonicalTarballUrl, pub validated_attestation: ReleaseAttestationProduct, pub superseded_dead_roots: BTreeSet<CtMerkle512Root> })` and `EscrowProvenanceView::EscrowRecord(EscrowProvenanceRecordView { pub deployment_id: DeploymentId, pub asset_root: CtMerkle512Root, pub alias_key: PackageAliasKey, pub canonical_tarball_url: CanonicalTarballUrl, pub tarball_integrity: PackageIntegrityDigest, pub attestation: UpstreamReleaseAttestation, pub escrow_parameter_set: ParameterSetDigest, pub superseded_dead_roots: BTreeSet<CtMerkle512Root> })` (`0..=MAX_ALIAS_CANDIDATE_ENTRIES`, refusing `superseded_dead_roots.contains(&asset_root)`).
//!     - Paired with deterministic `EscrowProvenanceInputView::bind_escrow_provenance(&self, params: BindEscrowProvenanceParams) -> BindEscrowProvenanceReturn` (`BindEscrowProvenanceParams { pub source_id: IngestIdentifier, pub namespace: PackageNamespaceIdentifier, pub scheme_policy: IngestAttestationSchemePolicy }`, `Result<EscrowProvenanceProduct, IngestDeclarationError>`), recording source provenance, verified attestation or recorded absence, and escrow parameter set with zero commitment to any maintainer identity and zero finder publisher rights while admitting coexisting escrow deployments and corrective registrations past dead roots (`PC-02`).
//! - Stage plan parameters, slot form bundles, explicit output inheritance, and member declaration:
//!   - `IngestStagePlanParams { pub operation_kind: IngestOperationKind, pub source_id: IngestIdentifier, pub namespace: PackageNamespaceIdentifier, pub scheme_policy: IngestAttestationSchemePolicy, pub tarball_ceiling: UpstreamTarballSizeCeiling, pub call_budget: IngestCallBudget, pub mutability_posture: TarballMutabilityPosture, pub tls_profile_form: TlsProfileDescriptorFormDescriptor, pub commitment_scheme: CommitmentSchemeId, pub deployment_id_form: DeploymentIdFormDescriptor, pub parameter_set_form: ParameterSetDigestFormDescriptor, pub authority_posture: EscrowAuthorityPosture }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`).
//!   - `IngestInputFormBundle { pub tarball_fetch: UpstreamTarballFormDescriptor, pub attestation_query: ReleaseAttestationFormDescriptor, pub escrow_binding: EscrowProvenanceFormDescriptor }`, `IngestOutputFormBundle { pub verified_tarball: UpstreamTarballFormDescriptor, pub validated_attestation: ReleaseAttestationFormDescriptor, pub escrow_record: EscrowProvenanceFormDescriptor }`, and `IngestOutputInheritance { pub output_slot: IngestOutputSlot, pub property: IngestInheritedProperty, pub source_input_slot: IngestInputSlot }`, all deriving `Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, and `Hash`.
//!   - `IngestMemberDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`):
//!     - Constructed via `IngestMemberDeclaration::try_new(params: IngestMemberDeclarationConstructorParams) -> IngestMemberDeclarationReturn`, validating `identifier.namespace() == namespace`, non-empty `admitted_scheme_policies: BTreeSet<IngestAttestationSchemePolicy>`, `min_tarball_ceiling <= max_tarball_ceiling`, `MIN_INGEST_DEADLINE_MILLIS <= min_deadline_millis <= max_deadline_millis <= MAX_INGEST_DEADLINE_MILLIS`, `max_retry_attempts` in `1..=MAX_INGEST_RETRY_ATTEMPTS`, `transient_retry_failures: BTreeSet<IngestTransientFailureKind>` (non-empty whenever `max_retry_attempts > 1`), `mutability_posture == ImmutableBytesRequired`, `accepted_tls_profile_forms == {WebPkiBrowserEndpoint}`, universal Option C1 `accepted_commitment_schemes == {CtMerkle512_4kV1}` under `PlaintextRootDisclosureMode::Public`, `accepted_deployment_id_forms == {CanonicalBytes64}`, `accepted_parameter_set_forms == {CanonicalBytes64}`, and `authority_posture == ZeroMaintainerCommitmentNoPublisherGrant`.
//!     - Also validates `declared_single_use_slot_forms: BTreeMap<IngestInputSlot, Option<SingleUseFormDescriptor>>` covering every `IngestInputSlot::ALL` variant with `None` (least-authority read-only ingest holds zero single-use secret, credential, or `SingleUseDeploymentId` custody), non-empty `output_inheritances: BTreeSet<IngestOutputInheritance>`, non-empty `cross_slot_relations: BTreeSet<IngestCrossSlotRelation>`, `fixed_inner_selections: BTreeSet<IngestInnerSelection>`, `effect_posture == ReadOnlyNonIrreversible` (`performs_irreversible_effect() == false`), `crash_repetition == SafeReadOnlyRepeatable`, `can_raise_post_admission_refusal == true` (`refusal_can_follow_irreversible_effect() == false`), and `admits_execution_key(&self, key: &ExecutionStageIdempotencyKey) -> bool` over `ExecutionStageIdempotencyKey` and `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`].
//! - Secret-free uniquely owned thread-safe error `IngestDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Inner dependency, version, and identifier refusals: `PackageHostDeclaration(PackageHostDeclarationError)`, `SecretWrapper(SecretWrapperError)`, `IdempotencyPrimitive(IdempotencyPrimitiveError)`, `DeploymentIdentity(DeploymentIdentityError)`, `MerkleCommitment(MerkleCommitmentError)`, `KeyCommitment(KeyCommitmentError)` (each surfaced unchanged via `Error::source` with distinguishing-noun variant names and zero shared enum prefix or suffix), `EmptyProductEncoding`, `UnsupportedEncodingVersion { wire_code: u8 }`, `ProductEncodingExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `MalformedCanonicalFrame`, `NonCanonicalReencoding`, `UnknownIdentifierName { domain: IngestDomain, unrecognized_name: String }`, `UnknownWireCode { domain: IngestDomain, wire_code: u8 }`, `FingerprintContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, and `FingerprintTranscriptOverflow`.
//!   - Tarball ceiling, call-budget, and fetch-intake refusals: `TarballCeilingOutOfBounds { attempted_bytes: u32, min_bytes: u32, max_bytes: u32 }`, `EmptyTarballPayload`, `TarballExceedsCeiling { actual_bytes: u64, ceiling_bytes: u32 }`, `TarballContentLengthMismatch { declared_content_length: u64, actual_bytes: u64 }`, `DeadlineOutOfBounds { attempted_millis: u64, min_millis: u64, max_millis: u64 }`, `RetryAttemptsOutOfBounds { attempted_count: u8, max_count: u8 }`, `RetryBackoffOutOfBounds { attempted_millis: u64, min_millis: u64, max_millis: u64, deadline_millis: u64 }`, `CanonicalTarballUrlDisagreesWithAlias`, `TarballIntegrityMismatch`, and `InvalidUpstreamTlsProfileForm { actual_form: TlsProfileDescriptorFormDescriptor }`.
//!   - Source-key and release-attestation refusals: `DisallowedAttestationScheme { policy: IngestAttestationSchemePolicy, scheme_id: SignatureSchemeId }`, `AllZeroSourceKeyId`, `AllZeroSourcePublicKey`, `ZeroSourceKeyActivationTimestamp`, `RevocationPrecedesActivation { active_from_unix_millis: u64, revoked_at_unix_millis: u64 }`, `TooManyPublishedSourceKeys { actual_count: usize, max_count: usize }`, `SourceKeyMapIdMismatch`, `SourceKeySourceMismatch { expected_source: IngestIdentifier, actual_source: IngestIdentifier }`, `InvalidAttestationStatementPreimage { byte_length: usize }`, `InvalidAttestationSignatureLength { actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, `AttestationAliasMismatch { expected_alias: PackageAliasKey, covered_alias: PackageAliasKey }`, and `AttestationIntegrityMismatch`.
//!   - Attestation-verification and escrow-provenance refusals: `ZeroObservationTimestamp`, `UnknownPublishedSourceKey { source_key_id: [u8; BYTES64_IDENTIFIER_BYTES] }`, `SourceKeySchemeMismatch { expected_scheme: SignatureSchemeId, actual_scheme: SignatureSchemeId }`, `InactiveOrRevokedSourceKey { observed_at_unix_millis: u64, active_from_unix_millis: u64, revoked_at_unix_millis: Option<u64> }`, `ForgedOrInvalidAttestationSignature`, `RecordedAbsenceCarriesKeyCommitment`, `VerifiedSignatureMissingKeyCommitment`, `VerifyingKeyCommitmentMismatch`, `TooManySupersededDeadRoots { actual_count: usize, max_count: usize }`, and `LiveAssetRootListedAsDead { asset_root: CtMerkle512Root }`.
//!   - Form, Option C1, and member-declaration refusals: `FormDescriptorMismatch`, `ViewDoesNotMatchForm`, `SourceNamespaceMismatch { source_id: IngestIdentifier, namespace: PackageNamespaceIdentifier }`, `PublicPlaintextRequiresCtMerkle512 { actual_scheme: CommitmentSchemeId }`, `InvertedDeclarationTarballCeilingRange { min_bytes: u32, max_bytes: u32 }`, `InvertedDeclarationDeadlineRange { min_millis: u64, max_millis: u64 }`, `LeastAuthorityForbidsSingleUseSlot { slot: IngestInputSlot, forbidden_form: SingleUseFormDescriptor }`, and `IncompleteMemberDeclaration`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Standard `<Type>Overrides` and `build_<type>` builders for every owned value struct, view struct, `*ConstructorParams`, `Decode*Params`, `EvaluateAttestationParams`, `BindEscrowProvenanceParams`, `AdmitTarballBytesParams`, `AdmitFetchedTarballParams`, and `IngestProductFingerprintParams` (taking handed borrows ahead of `Overrides`), `IngestStagePlanParams`, `IngestInputFormBundle`, `IngestOutputFormBundle`, `IngestOutputInheritance`, `IngestMemberDeclarationConstructorParams` + `build_ingest_member_declaration`, and valid product instances (`build_upstream_tarball_product`, `build_release_attestation_product`, `build_escrow_provenance_product`).
//!   - Multi-sample deterministic seeded `proptest` form builders (`arb_upstream_tarball_product`, `build_upstream_tarball_form_samples`, `arb_release_attestation_product`, `build_release_attestation_form_samples`, `arb_escrow_provenance_product`, `build_escrow_provenance_form_samples`) and shrinking malformed-encoding `proptest` generators (`arb_malformed_upstream_tarball_product`, `arb_malformed_release_attestation_product`, `arb_malformed_escrow_provenance_product`).
//!   - Four-slot conformance runner `run_ingest_declaration_form_conformance(deps: &IngestFormConformanceDeps, params: IngestFormConformanceParams, payload: IngestFormConformancePayload) -> IngestFormConformanceReturn` replaying persisted `IngestFormRegressionCase` fixtures ahead of seeded `proptest` samples across closed `IngestFormConformanceCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`; `RegressionFixtureReplay`, `ValidFormRoundTrip`, `CanonicalReencodingDeterminism`, `MalformedEncodingRefusal`, `ALL`, `name`).
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/declaration.rs` in `packages/ingest-port/fuzz` exercising only the public and `test-support` surface across all closed identifier `try_from_name` / `try_from_wire_code` admissions, `UpstreamTarballSizeCeiling::admit_tarball_bytes`, `IngestCallBudget::try_new`, `PublishedSourceKey::try_new`, `AttestationStatementPreimage::try_new`, and `decode_receipt` on `UpstreamTarballProduct`, `ReleaseAttestationProduct`, and `EscrowProvenanceProduct`, seeded from `arb_malformed_*` with reduced failing inputs persisted as `IngestFormRegressionCase` fixtures replayed by the unit tests (`FF-01`, `PC-02`, `LC08`, `S30`).
//!
//! Branches (canonical closed-set ordering across all identifiers, form descriptors, plan-parameter bundles, and conformance checks):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members across the parameterless source, policy, and posture identifiers (`IngestDomain`, `IngestIdentifier`, `IngestEncodingVersion`, `IngestAttestationSchemePolicy`, `AttestationPresenceKind`, `TarballMutabilityPosture`, `IngestTransientFailureKind`, `EscrowAuthorityPosture`, `IngestOperationKind`, `IngestInputSlot`, `IngestOutputSlot`, `IngestInheritedProperty`, `IngestCrossSlotRelation`, `IngestInnerSelection`, `IngestEffectPosture`, `IngestCrashRepetition`, and `#[cfg(any(test, feature = "test-support"))]` `IngestFormConformanceCheck`) are compared via `PartialOrd`/`Ord` or inserted into `BTreeSet`.
//!   Also covers comparisons across distinct variants and field values of the parameterized form descriptors and slot/plan bundles (`UpstreamTarballFormDescriptor`, `ReleaseAttestationFormDescriptor`, `EscrowProvenanceFormDescriptor`, `IngestStagePlanParams`, `IngestInputFormBundle`, `IngestOutputFormBundle`, `IngestOutputInheritance`).
//!   Decision: derived `Ord` ranks every parameterless closed set in strictly ascending declaration and `wire_code` order matching its `ALL` slice and orders parameterized descriptors and bundles deterministically by variant then fields in declared order.
//!   Dependency: `Ord::cmp`.
//!   Outcome: `ALL` and `BTreeSet` iteration orders match identically with strictly ascending nonzero `wire_code` values and deterministic descriptor ordering.
//!
//! Branches (closed-set identifier `name`, `try_from_name`, `wire_code`, `try_from_wire_code`, `namespace`, `admits_signature_scheme`, `single_use_form_descriptor`, `performs_irreversible_effect`, `presence_kind`, and `to_alias_statement_record`):
//! - `BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE`: Condition: any closed identifier variant or form descriptor is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and distinct nonzero `u8` wire code.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static spelling or nonzero `u8` wire code.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one spelling in the target closed identifier's `ALL` slice.
//!   Decision: total comparison over `ALL` selects the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target closed identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(IngestDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in the target closed identifier's `ALL` slice.
//!   Decision: exhaustive `match` maps `wire_code` to its owning variant.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`: Condition: boundary `wire_code` matches no variant in the target closed identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code check refuses unrecognized code fail-closed.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(IngestDeclarationError::UnknownWireCode { domain, wire_code })`.
//! - `BRANCH-ATTESTATION-POLICY-ADMITS-SCHEME`: Condition: `self == IngestAttestationSchemePolicy::EcdsaP256Only` with `scheme_id == SignatureSchemeId::EcdsaP256`, or `self == IngestAttestationSchemePolicy::EcdsaP256OrP384` with `scheme_id` in `{SignatureSchemeId::EcdsaP256, SignatureSchemeId::EcdsaP384}`.
//!   Decision: exhaustive `match` admits the external upstream registry attestation curve under the policy's chain-verifier capability (`LC08`, `S30`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-ATTESTATION-POLICY-REFUSES-DISALLOWED-SCHEME`: Condition: `self == IngestAttestationSchemePolicy::EcdsaP256Only` with `scheme_id != SignatureSchemeId::EcdsaP256` (including `EcdsaP384`), or `self == IngestAttestationSchemePolicy::EcdsaP256OrP384` with `scheme_id` in `{MlDsa87, MlDsa65, CompositeMlDsa87EcdsaP384Sha512, CompositeMlDsa65EcdsaP384Sha512, Ed25519, Secp256k1}`.
//!   Decision: exhaustive `match` excludes unconfigured curves and protocol-owned handshake/anchor schemes from upstream registry `SourceKey` verification (`LC08`, `S30`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-SOURCE-NAMESPACE-AND-POSTURE-PROJECTIONS`: Condition: `IngestIdentifier::namespace`, `IngestInputSlot::single_use_form_descriptor`, `*FormDescriptor::source_id`, `*FormDescriptor::namespace`, `*FormDescriptor::single_use_form_descriptor`, `IngestEffectPosture::performs_irreversible_effect`, `UpstreamReleaseAttestation::presence_kind`, or `UpstreamReleaseAttestation::to_alias_statement_record` is queried.
//!   Decision: projects `IngestIdentifier::Npm` onto `PackageNamespaceIdentifier::Npm`, every slot and form descriptor's `single_use_form_descriptor` onto `None`, each descriptor's `(source_id, namespace)` onto its declared identifiers, `ReadOnlyNonIrreversible` onto `false`, and `UpstreamReleaseAttestation` onto its matching `AttestationPresenceKind` and `AliasStatementRecord` (`SignedStatement` or `RecordedAbsence`).
//!   Dependency: none.
//!   Outcome: returns the exact typed identifier, `None`, `false`, `AttestationPresenceKind`, or `AliasStatementRecord`.
//!
//! Branches (`UpstreamTarballSizeCeiling::try_new`, `max_bytes`, and `admit_tarball_bytes`):
//! - `BRANCH-TARBALL-CEILING-OUT-OF-BOUNDS`: Condition: `params.max_bytes < MIN_UPSTREAM_TARBALL_CEILING_BYTES` (`1_024`) or `params.max_bytes > MAX_UPSTREAM_TARBALL_CEILING_BYTES` (`524_288`).
//!   Decision: rejects under-sized or over-ceiling upstream tarball byte bound.
//!   Dependency: none.
//!   Outcome: returns `Err(IngestDeclarationError::TarballCeilingOutOfBounds { attempted_bytes: params.max_bytes, min_bytes: MIN_UPSTREAM_TARBALL_CEILING_BYTES, max_bytes: MAX_UPSTREAM_TARBALL_CEILING_BYTES })`.
//! - `BRANCH-TARBALL-CEILING-VALID`: Condition: `params.max_bytes` lies within `MIN_UPSTREAM_TARBALL_CEILING_BYTES..=MAX_UPSTREAM_TARBALL_CEILING_BYTES`.
//!   Decision: seals `params.max_bytes` into `UpstreamTarballSizeCeiling`, readable via `max_bytes(self)`.
//!   Dependency: none.
//!   Outcome: returns `Ok(UpstreamTarballSizeCeiling)`.
//! - `BRANCH-ADMIT-TARBALL-BYTES-EMPTY`: Condition: `params.raw_bytes.is_empty()` and `params.declared_content_length.is_none_or(|declared| declared == 0)`.
//!   Decision: refuses `0`-byte upstream tarball payload before CAS commit or registration (`FF-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(IngestDeclarationError::EmptyTarballPayload)`.
//! - `BRANCH-ADMIT-TARBALL-BYTES-EXCEEDS-CEILING`: Condition: `params.declared_content_length` is `Some(declared)` with `declared > u64::from(self.max_bytes)`, or `u64::try_from(params.raw_bytes.len())` fails or exceeds `u64::from(self.max_bytes)`.
//!   Decision: refuses oversized upstream tarball header or body past `self.max_bytes` ahead of downstream processing (`FF-01`).
//!   Dependency: `u64::try_from`.
//!   Outcome: returns `Err(IngestDeclarationError::TarballExceedsCeiling { actual_bytes, ceiling_bytes: self.max_bytes })`.
//! - `BRANCH-ADMIT-TARBALL-BYTES-CONTENT-LENGTH-MISMATCH`: Condition: `u64::try_from(params.raw_bytes.len())` succeeds within `0..=u64::from(self.max_bytes)` and `params.declared_content_length` is `Some(declared)` within `0..=u64::from(self.max_bytes)` where `declared != actual_bytes` (including truncated `0`-byte bodies under non-zero `Content-Length`).
//!   Decision: refuses truncated or over-read upstream HTTP tarball transfer before hashing or CAS commit (`FF-01`).
//!   Dependency: `u64::try_from`.
//!   Outcome: returns `Err(IngestDeclarationError::TarballContentLengthMismatch { declared_content_length: declared, actual_bytes })`.
//! - `BRANCH-ADMIT-TARBALL-BYTES-VALID`: Condition: `!params.raw_bytes.is_empty()`, `u64::try_from(params.raw_bytes.len())` succeeds with `actual_bytes <= u64::from(self.max_bytes)`, and `params.declared_content_length` is `None` or `Some(actual_bytes)`.
//!   Decision: admits the immutable borrowed tarball slice within the declared byte ceiling without copying (`FF-01`).
//!   Dependency: `u64::try_from`.
//!   Outcome: returns `Ok(params.raw_bytes)`.
//!
//! Branches (`IngestCallBudget::try_new` and projections):
//! - `BRANCH-CALL-BUDGET-DEADLINE-OUT-OF-BOUNDS`: Condition: `params.deadline_millis < MIN_INGEST_DEADLINE_MILLIS` (`100`) or `params.deadline_millis > MAX_INGEST_DEADLINE_MILLIS` (`120_000`).
//!   Decision: rejects zero, sub-floor, or unbounded process-boundary deadline (`FF-01`).
//!   Dependency: none.
//!   Outcome: returns `Err(IngestDeclarationError::DeadlineOutOfBounds { attempted_millis: params.deadline_millis, min_millis: MIN_INGEST_DEADLINE_MILLIS, max_millis: MAX_INGEST_DEADLINE_MILLIS })`.
//! - `BRANCH-CALL-BUDGET-ATTEMPTS-OR-BACKOFF-REFUSED`: Condition: `params.deadline_millis` lies within bounds, and either `params.max_attempts == 0` or `params.max_attempts > MAX_INGEST_RETRY_ATTEMPTS` (`5`), or `params.base_backoff_millis` lies outside `MIN_INGEST_RETRY_BACKOFF_MILLIS..=MAX_INGEST_RETRY_BACKOFF_MILLIS` (`25..=30_000`), or `params.max_attempts > 1` with `params.base_backoff_millis > params.deadline_millis`.
//!   Decision: rejects zero or excessive retry attempts or retry backoff incompatible with the call deadline.
//!   Dependency: none.
//!   Outcome: returns `Err(IngestDeclarationError::RetryAttemptsOutOfBounds { attempted_count: params.max_attempts, max_count: MAX_INGEST_RETRY_ATTEMPTS })` or `Err(IngestDeclarationError::RetryBackoffOutOfBounds { attempted_millis: params.base_backoff_millis, min_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS, max_millis: MAX_INGEST_RETRY_BACKOFF_MILLIS, deadline_millis: params.deadline_millis })`.
//! - `BRANCH-CALL-BUDGET-VALID`: Condition: `params.deadline_millis`, `params.max_attempts`, and `params.base_backoff_millis` satisfy all declared deadline and retry bounds.
//!   Decision: seals `IngestCallBudget` and exposes `deadline_millis`, `max_attempts`, and `base_backoff_millis`.
//!   Dependency: none.
//!   Outcome: returns `Ok(IngestCallBudget)`.
//!
//! Branches (`PublishedSourceKey::try_new`, `commitment_preimage`, `to_handshake_key_commitment`, and `is_active_at`):
//! - `BRANCH-SOURCE-KEY-DISALLOWED-SCHEME-OR-ZERO-REFUSED`: Condition: `!IngestAttestationSchemePolicy::EcdsaP256OrP384.admits_signature_scheme(params.scheme_id)`, `params.key_id == [0_u8; BYTES64_IDENTIFIER_BYTES]`, or `params.public_key_bytes.iter().all(|byte| *byte == 0_u8)` (when non-empty).
//!   Decision: refuses non-`P-256`/`P-384` schemes (`LC08`, `S30`), all-zero `64`-byte `key_id`, or all-zero public-key slices ahead of commitment framing.
//!   Dependency: `IngestAttestationSchemePolicy::admits_signature_scheme`.
//!   Outcome: returns `Err(IngestDeclarationError::DisallowedAttestationScheme { policy: IngestAttestationSchemePolicy::EcdsaP256OrP384, scheme_id: params.scheme_id })`, `Err(IngestDeclarationError::AllZeroSourceKeyId)`, or `Err(IngestDeclarationError::AllZeroSourcePublicKey)`.
//! - `BRANCH-SOURCE-KEY-KEY-COMMITMENT-OR-SEC1-REFUSED`: Condition: `params.scheme_id` is `EcdsaP256` or `EcdsaP384` with non-zero `params.key_id`, and `params.scheme_id.frame_commitment_preimage(&params.public_key_bytes)` or `HandshakeKeyCommitment::try_new` (`HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner`) fails (empty public key, out-of-bounds byte length, or interior non-`SEC1` byte width outside `{33, 65}` for `EcdsaP256` or `{49, 97}` for `EcdsaP384`).
//!   Decision: delegates canonical elliptic-curve `SEC1` width and `HandshakeKeyCommitment` validation to [`protocol_products::key_commitment`] and carries `KeyCommitmentError` unchanged (`LC08`).
//!   Dependency: `SignatureSchemeId::frame_commitment_preimage`, `HandshakeKeyCommitment::try_new` from [`protocol_products::key_commitment`].
//!   Outcome: returns `Err(IngestDeclarationError::KeyCommitment(error))`.
//! - `BRANCH-SOURCE-KEY-TIMESTAMP-OR-REVOCATION-REFUSED`: Condition: scheme, `key_id`, and `SEC1` `public_key_bytes` validate, and `params.active_from_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS` (`1`) or `params.revoked_at_unix_millis` is `Some(revoked_at)` with `revoked_at < params.active_from_unix_millis`.
//!   Decision: refuses zero activation timestamp or revocation timestamp preceding activation.
//!   Dependency: none.
//!   Outcome: returns `Err(IngestDeclarationError::ZeroSourceKeyActivationTimestamp)` or `Err(IngestDeclarationError::RevocationPrecedesActivation { active_from_unix_millis: params.active_from_unix_millis, revoked_at_unix_millis: revoked_at })`.
//! - `BRANCH-SOURCE-KEY-VALID-AND-ACTIVITY-WINDOW`: Condition: `params` satisfies `EcdsaP256`/`EcdsaP384` policy, non-zero `key_id`, canonical `SEC1` `public_key_bytes`, and valid activation/revocation timestamps.
//!   Decision: seals `PublishedSourceKey`, exposes `commitment_preimage` and `to_handshake_key_commitment`, and evaluates `is_active_at(observed_at_unix_millis)` as `observed_at_unix_millis >= self.active_from_unix_millis && self.revoked_at_unix_millis.is_none_or(|revoked_at| observed_at_unix_millis < revoked_at)`.
//!   Dependency: `SignatureSchemeId::frame_commitment_preimage`, `HandshakeKeyCommitment::try_new` from [`protocol_products::key_commitment`].
//!   Outcome: returns `Ok(PublishedSourceKey)` with `is_active_at` returning `true` solely within `[active_from_unix_millis, revoked_at_unix_millis)`.
//!
//! Branches (`AttestationStatementPreimage::from_alias_and_integrity`, `try_new`, `as_str`, and `as_bytes`):
//! - `BRANCH-STATEMENT-PREIMAGE-INVALID`: Condition: `params.statement` on `AttestationStatementPreimage::try_new` is empty, exceeds `MAX_ATTESTATION_STATEMENT_PREIMAGE_BYTES` (`640`), lacks a single `:` delimiter separating `<alias_specifier>` and `<sri_integrity>`, fails `PackageAliasKey::try_new` or `PackageIntegrityDigest::try_from_sri_str`, or differs from canonical `format!("{}:{}", alias_key.opaque_key_string(), covered_integrity.to_sri_string())`.
//!   Decision: rejects malformed or non-canonical `"<name>@<version>:<sri_integrity>"` release-attestation preimage, propagating `PackageHostDeclarationError` unchanged where raised (`FF-01`).
//!   Dependency: `PackageAliasKey::try_new`, `PackageIntegrityDigest::try_from_sri_str` from [`package_host_port::declaration`].
//!   Outcome: returns `Err(IngestDeclarationError::InvalidAttestationStatementPreimage { byte_length: params.statement.len() })` or `Err(IngestDeclarationError::PackageHostDeclaration(error))`.
//! - `BRANCH-STATEMENT-PREIMAGE-VALID-AND-INFALLIBLE`: Condition: `AttestationStatementPreimage::from_alias_and_integrity` receives validated `(alias_key, covered_integrity)`, or `AttestationStatementPreimage::try_new` receives canonical `"<name>@<version>:sha512-<88-char-base64>"` text within `MAX_ATTESTATION_STATEMENT_PREIMAGE_BYTES`.
//!   Decision: seals `(alias_key, covered_integrity, canonical_statement)` and exposes `alias_key`, `covered_integrity`, `as_str`, and `as_bytes` (`FF-01`, `LC08`).
//!   Dependency: `PackageAliasKey::opaque_key_string`, `PackageIntegrityDigest::to_sri_string` from [`package_host_port::declaration`].
//!   Outcome: returns `AttestationStatementPreimage` directly from `from_alias_and_integrity` or `Ok(AttestationStatementPreimage)` from `try_new`.
//!
//! Branches (`UpstreamTarballProduct::try_new`, `form_descriptor`, `decode_receipt`, and `TarballFetchRequestView::admit_fetched_tarball`):
//! - `BRANCH-TARBALL-PRODUCT-ENCODE-VALIDATION-REFUSAL`: Condition: `params.form_descriptor.source_id().namespace() != params.form_descriptor.namespace()`, `params.view` arm disagrees with `params.form_descriptor`, `alias_key.namespace() != params.form_descriptor.namespace()`, `canonical_tarball_url` disagrees with `CanonicalTarballUrl::from_host_and_alias` over `(canonical_tarball_url.canonical_host(), &alias_key)` via `CanonicalTarballUrlFromAliasParams`, `FetchRequest` carries `tls_profile_form != TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint` or fails `tls_profile.decode_receipt`, `VerifiedTarball` carries `commitment_scheme != CommitmentSchemeId::CtMerkle512_4kV1` or `tarball_bytes.len()` outside `1..=usize::try_from(tarball_ceiling.max_bytes())`, or checked encoded length exceeds `MAX_UPSTREAM_TARBALL_ENCODED_BYTES`.
//!   Decision: enforces source-namespace agreement, canonical URL portability, `0-RTT`-rejecting WebPKI TLS 1.3 profile validation, Option C1 `CtMerkle512_4kV1`, and pre-commit byte ceilings ahead of serialization (`FF-01`).
//!   Dependency: `CanonicalTarballUrl::from_host_and_alias` from [`package_host_port::declaration`], `TlsProfileDescriptor::decode_receipt` from [`protocol_products::key_commitment`], `usize::checked_add`.
//!   Outcome: returns `Err(IngestDeclarationError)` (carrying `KeyCommitmentError` unchanged where raised).
//! - `BRANCH-TARBALL-PRODUCT-ENCODE-VALID`: Condition: `params.form_descriptor` and `params.view` satisfy all source-namespace, canonical-URL, `WebPkiBrowserEndpoint` TLS 1.3, Option C1 `CtMerkle512_4kV1`, and tarball-ceiling invariants within `MAX_UPSTREAM_TARBALL_ENCODED_BYTES`.
//!   Decision: serializes the canonical big-endian length-framed payload via checked `u32::try_from` and `usize::checked_add`, prepends `IngestEncodingVersion::V1.wire_code()` (`1_u8`), and seals `(form_descriptor, canonical_bytes)` (`form_descriptor(&self)` returning `self.form_descriptor`).
//!   Dependency: `IngestEncodingVersion::wire_code`, `TlsProfileDescriptor::decode_receipt` from [`protocol_products::key_commitment`], `CtMerkle512Root::as_bytes` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Ok(UpstreamTarballProduct)`.
//! - `BRANCH-TARBALL-PRODUCT-DECODE-VERSION-OR-FRAME-REFUSAL`: Condition: `self.form_descriptor != params.accepted_form`, `params.accepted_form` violates `source_id.namespace() == namespace`, `FetchRequest` `tls_profile_form == TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint`, or `VerifiedTarball` `commitment_scheme == CommitmentSchemeId::CtMerkle512_4kV1`, `self.canonical_bytes.is_empty()`, `self.canonical_bytes.len() > MAX_UPSTREAM_TARBALL_ENCODED_BYTES`, `IngestEncodingVersion::try_from_wire_code(self.canonical_bytes[0])` fails, or `&self.canonical_bytes[ENCODING_VERSION_TAG_BYTES..]` is truncated, has trailing bytes, or carries unrecognized inner arm tags.
//!   Decision: refuses mismatched or non-compliant descriptor, empty/over-ceiling buffer, unsupported encoding version (`0_u8` or `2_u8..=u8::MAX`), or malformed frame ahead of view projection.
//!   Dependency: `IngestEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(IngestDeclarationError)` (`FormDescriptorMismatch`, `SourceNamespaceMismatch`, `InvalidUpstreamTlsProfileForm`, `PublicPlaintextRequiresCtMerkle512`, `EmptyProductEncoding`, `ProductEncodingExceedsMaximum`, `UnsupportedEncodingVersion`, or `MalformedCanonicalFrame`).
//! - `BRANCH-TARBALL-PRODUCT-DECODE-DOMAIN-OR-CANONICAL-REFUSAL`: Condition: `V1` frame decodes structurally, and any nested `PackageAliasKey::try_new`, `CanonicalTarballUrl::try_new`, `PackageIntegrityDigest::try_new`, `TlsProfileDescriptor::try_new` / `decode_receipt`, `CtMerkle512Root::try_new`, tarball byte-ceiling bound, or canonical `V1` re-encoding byte-equality check fails.
//!   Decision: enforces every domain invariant and canonical `V1` re-encoding equality, propagating `PackageHostDeclarationError`, `KeyCommitmentError`, and `MerkleCommitmentError` unchanged.
//!   Dependency: `PackageAliasKey::try_new`, `CanonicalTarballUrl::try_new`, `PackageIntegrityDigest::try_new` from [`package_host_port::declaration`], `TlsProfileDescriptor::decode_receipt` from [`protocol_products::key_commitment`], `CtMerkle512Root::try_new` from [`protocol_products::merkle_commitment`].
//!   Outcome: returns `Err(IngestDeclarationError)`.
//! - `BRANCH-TARBALL-PRODUCT-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form` (satisfying source-namespace, `WebPkiBrowserEndpoint`, and `CtMerkle512_4kV1` invariants), `self.canonical_bytes` carries `IngestEncodingVersion::V1`, all domain and nested product checks pass, and canonical `V1` re-encoding equals `self.canonical_bytes`.
//!   Decision: projects the validated fields into `UpstreamTarballView` exposing only the properties `params.accepted_form` declares (`FF-01`).
//!   Dependency: `TlsProfileDescriptor::decode_receipt`, `CtMerkle512Root::try_new`.
//!   Outcome: returns `Ok(UpstreamTarballView)`.
//! - `BRANCH-ADMIT-FETCHED-TARBALL-REFUSAL`: Condition: `TarballFetchRequestView::admit_fetched_tarball` runs with `params.source_id.namespace() != params.namespace`, `self.alias_key.namespace() != params.namespace`, `self.canonical_tarball_url` disagreeing with `CanonicalTarballUrl::from_host_and_alias` over `(self.canonical_tarball_url.canonical_host(), &self.alias_key)` via `CanonicalTarballUrlFromAliasParams`, `self.tls_profile.decode_receipt` failing under `WebPkiBrowserEndpoint`, `params.tarball_ceiling.admit_tarball_bytes` failing (empty, truncated, over-read, or over-ceiling response), or `self.expected_lockfile_integrity` being `Some(expected)` with `expected != params.computed_integrity`.
//!   Decision: refuses malformed request metadata, truncated or oversized upstream HTTP responses, or lockfile `sha512` digest mismatches before CAS commit or registration (`FF-01`).
//!   Dependency: `UpstreamTarballSizeCeiling::admit_tarball_bytes`, `TlsProfileDescriptor::decode_receipt`, `CanonicalTarballUrl::from_host_and_alias`.
//!   Outcome: returns `Err(IngestDeclarationError)` (`SourceNamespaceMismatch`, `CanonicalTarballUrlDisagreesWithAlias`, `KeyCommitment`, `EmptyTarballPayload`, `TarballExceedsCeiling`, `TarballContentLengthMismatch`, or `TarballIntegrityMismatch`).
//! - `BRANCH-ADMIT-FETCHED-TARBALL-VALID`: Condition: request metadata and `WebPkiBrowserEndpoint` TLS profile validate, `params.tarball_ceiling.admit_tarball_bytes` admits `params.raw_tarball_bytes`, and `self.expected_lockfile_integrity` is `None` or `Some(params.computed_integrity)`.
//!   Decision: wraps the immutable tarball bytes as-is with `params.computed_asset_root` (`CtMerkle512Root`) and `params.computed_integrity` inside `UpstreamTarballProduct` under `UpstreamTarballFormDescriptor::VerifiedTarball`, extracting nothing from inside `params.raw_tarball_bytes` (`FF-01`).
//!   Dependency: `UpstreamTarballSizeCeiling::admit_tarball_bytes`, `UpstreamTarballProduct::try_new`.
//!   Outcome: returns `Ok(UpstreamTarballProduct)`.
//!
//! Branches (`ReleaseAttestationProduct::try_new`, `form_descriptor`, `decode_receipt`, and `AttestationVerificationQueryView::evaluate_attestation`):
//! - `BRANCH-ATTESTATION-PRODUCT-ENCODE-VALIDATION-REFUSAL`:
//!   Condition: `params.form_descriptor` violates `source_id.namespace() == namespace` or `commitment_scheme == CommitmentSchemeId::CtMerkle512_4kV1`, `params.view` arm disagrees with `params.form_descriptor`, or `alias_key.namespace() != params.form_descriptor.namespace()`.
//!   Also triggers when `VerificationQuery` has `observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`, `published_source_keys.len() > MAX_TRUSTED_SOURCE_KEYS`, a map entry whose key disagrees with `source_key.key_id()` or whose `source_id`/`scheme_id` violates `(source_id, scheme_policy)`, or a `CandidateUpstreamAttestation::Signed` signature length outside `MIN_ECDSA_SIGNATURE_BYTES..=MAX_INGEST_ATTESTATION_SIGNATURE_BYTES`, when `ValidatedAttestation` violates `statement_preimage` canonicality, `(covered_alias, covered_integrity)` binding, `scheme_policy`, signature length, or `verifying_key_commitment` presence/agreement (`Some` matching `(scheme_id, source_key_id)` under `AnySchemeSigner` on `VerifiedSignature`, `None` on `RecordedAbsence`), or when encoded length exceeds `MAX_RELEASE_ATTESTATION_ENCODED_BYTES`.
//!   Decision: enforces Option C1 `CtMerkle512_4kV1`, `LC08`/`S30` `IngestAttestationSchemePolicy`, `SourceKey` table invariants, `name@version:integrity` binding, and `HandshakeKeyCommitment` consistency ahead of serialization (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `IngestAttestationSchemePolicy::admits_signature_scheme`, `AttestationStatementPreimage::from_alias_and_integrity`, `HandshakeKeyCommitment::decode_receipt` from [`protocol_products::key_commitment`].
//!   Outcome: returns `Err(IngestDeclarationError)`.
//! - `BRANCH-ATTESTATION-PRODUCT-ENCODE-VALID`: Condition: `params.form_descriptor` and `params.view` satisfy all Option C1, namespace, `IngestAttestationSchemePolicy`, `PublishedSourceKey`, `AttestationStatementPreimage`, and `HandshakeKeyCommitment` invariants within `MAX_RELEASE_ATTESTATION_ENCODED_BYTES`.
//!   Decision: encodes the `IngestEncodingVersion::V1`-prefixed canonical byte frame (`BTreeMap` entries iterating in deterministic ascending `[u8; 64]` key order) and seals `(form_descriptor, canonical_bytes)`.
//!   Dependency: `IngestEncodingVersion::wire_code`, `HandshakeKeyCommitment::decode_receipt`, `CtMerkle512Root::as_bytes`.
//!   Outcome: returns `Ok(ReleaseAttestationProduct)`.
//! - `BRANCH-ATTESTATION-PRODUCT-DECODE-REFUSAL`: Condition: `self.form_descriptor != params.accepted_form`, `params.accepted_form` violates `source_id.namespace() == namespace` or `CtMerkle512_4kV1`, `self.canonical_bytes` is empty, exceeds `MAX_RELEASE_ATTESTATION_ENCODED_BYTES`, or carries an unsupported `IngestEncodingVersion` wire code, frame decoding or non-ascending `BTreeMap` key order fails, nested `PackageAliasKey`, `CtMerkle512Root`, `PackageIntegrityDigest`, `PublishedSourceKey`, `SignedAliasStatement`, `AttestationStatementPreimage`, or `HandshakeKeyCommitment` checks fail, or canonical `V1` re-encoding differs from `self.canonical_bytes`.
//!   Decision: fails closed on any wire, version, `SourceKey`, `LC08` scheme-policy, preimage, or canonical-order violation, surfacing `PackageHostDeclarationError`, `MerkleCommitmentError`, and `KeyCommitmentError` unchanged.
//!   Dependency: `IngestEncodingVersion::try_from_wire_code`, `CtMerkle512Root::try_new`, `PublishedSourceKey::try_new`, `SignedAliasStatement::try_new`, `HandshakeKeyCommitment::decode_receipt`.
//!   Outcome: returns `Err(IngestDeclarationError)`.
//! - `BRANCH-ATTESTATION-PRODUCT-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form`, `self.canonical_bytes` carries `IngestEncodingVersion::V1`, all `SourceKey`, preimage, and attestation invariants hold, and canonical `V1` re-encoding matches `self.canonical_bytes`.
//!   Decision: projects the validated payload into `ReleaseAttestationView`.
//!   Dependency: `CtMerkle512Root::try_new`, `PublishedSourceKey::try_new`, `HandshakeKeyCommitment::decode_receipt`.
//!   Outcome: returns `Ok(ReleaseAttestationView)`.
//! - `BRANCH-EVALUATE-ATTESTATION-QUERY-METADATA-REFUSAL`: Condition: `params.source_id.namespace() != params.namespace`, `self.alias_key.namespace() != params.namespace`, `self.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS`, `self.published_source_keys.len() > MAX_TRUSTED_SOURCE_KEYS`, or any `self.published_source_keys` entry disagrees with `source_key.key_id()`, `source_key.source_id() == params.source_id`, or `params.scheme_policy.admits_signature_scheme(source_key.scheme_id())`.
//!   Decision: refuses malformed query metadata, zero observation timestamp, or inconsistent/oversized `PublishedSourceKey` tables ahead of candidate attestation evaluation (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `IngestAttestationSchemePolicy::admits_signature_scheme`, `PublishedSourceKey::key_id`, `PublishedSourceKey::source_id`, `PublishedSourceKey::scheme_id`.
//!   Outcome: returns `Err(IngestDeclarationError)` (`SourceNamespaceMismatch`, `ZeroObservationTimestamp`, `TooManyPublishedSourceKeys`, `SourceKeyMapIdMismatch`, `SourceKeySourceMismatch`, or `DisallowedAttestationScheme`).
//! - `BRANCH-EVALUATE-ATTESTATION-RECORDED-ABSENCE`: Condition: `self.candidate_attestation == CandidateUpstreamAttestation::Absent` and `self` satisfies `(params.source_id, params.namespace, params.scheme_policy)`, `self.observed_at_unix_millis >= MIN_ISSUED_AT_UNIX_MILLIS`, and `self.published_source_keys` bounds.
//!   Decision: records the missing upstream signature explicitly as `UpstreamReleaseAttestation::RecordedAbsence` (`verifying_key_commitment: None`) without fabricating a signature (`FF-01`, `PC-02`).
//!   Dependency: `AttestationStatementPreimage::from_alias_and_integrity`, `ReleaseAttestationProduct::try_new`.
//!   Outcome: returns `Ok(ReleaseAttestationProduct)` under `ReleaseAttestationFormDescriptor::ValidatedAttestation`.
//! - `BRANCH-EVALUATE-ATTESTATION-ALIAS-OR-DIGEST-MISMATCH-REFUSAL`: Condition: `self.candidate_attestation` is `CandidateUpstreamAttestation::Signed { scheme_id, signed_statement, .. }` with valid query metadata and admitted `scheme_id` and signature length, and `signed_statement.covered_alias() != &self.alias_key` or `signed_statement.covered_integrity() != self.tarball_integrity`.
//!   Decision: refuses a release attestation signed over a different `name@version` or a genuine signature covering a different `sha512` integrity digest (`FF-01`, `PC-02`).
//!   Dependency: `SignedAliasStatement::covered_alias`, `SignedAliasStatement::covered_integrity` from [`package_host_port::declaration`].
//!   Outcome: returns `Err(IngestDeclarationError::AttestationAliasMismatch { expected_alias, covered_alias })` or `Err(IngestDeclarationError::AttestationIntegrityMismatch)`.
//! - `BRANCH-EVALUATE-ATTESTATION-SOURCE-KEY-OR-SCHEME-REFUSAL`: Condition: `self.candidate_attestation` is `Signed { scheme_id, signed_statement, .. }` with valid query metadata, and either `!params.scheme_policy.admits_signature_scheme(scheme_id)` or `signed_statement.signature_bytes().len()` lies outside `MIN_ECDSA_SIGNATURE_BYTES..=MAX_INGEST_ATTESTATION_SIGNATURE_BYTES`, or — after `(covered_alias, covered_integrity)` matches `(self.alias_key, self.tarball_integrity)` — `self.published_source_keys.get(signed_statement.source_key_id())` is `None`, `source_key.scheme_id() != scheme_id`, or `!source_key.is_active_at(self.observed_at_unix_millis)`.
//!   Decision: refuses disallowed signature schemes (`LC08`, `S30`), out-of-bounds signature widths, unpublished `source_key_id`s, scheme mismatches, and not-yet-active or revoked `PublishedSourceKey`s (`PC-02`, `LC08`).
//!   Dependency: `IngestAttestationSchemePolicy::admits_signature_scheme`, `PublishedSourceKey::is_active_at`.
//!   Outcome: returns `Err(IngestDeclarationError)` (`DisallowedAttestationScheme`, `InvalidAttestationSignatureLength`, `UnknownPublishedSourceKey`, `SourceKeySchemeMismatch`, or `InactiveOrRevokedSourceKey`).
//! - `BRANCH-EVALUATE-ATTESTATION-FORGED-SIGNATURE-REFUSAL`: Condition: `self.candidate_attestation` is `Signed { scheme_id, signed_statement, signature_verified_by_cryptography: false }` after passing `scheme_policy`, `(alias_key, tarball_integrity)` binding, and active `PublishedSourceKey` lookup.
//!   Decision: fails closed on a forged or cryptographically invalid `ECDSA P-256` / `P-384` signature before CAS commit or registration (`FF-01`, `PC-02`, `LC08`).
//!   Dependency: none.
//!   Outcome: returns `Err(IngestDeclarationError::ForgedOrInvalidAttestationSignature)`.
//! - `BRANCH-EVALUATE-ATTESTATION-VERIFIED-SIGNATURE-SUCCESS`: Condition: `self.candidate_attestation` is `Signed { scheme_id, signed_statement, signature_verified_by_cryptography: true }` matching `(self.alias_key, self.tarball_integrity)`, `params.scheme_policy`, signature length bounds, and an active `PublishedSourceKey` in `self.published_source_keys`.
//!   Decision: derives `verifying_key_commitment` via `source_key.to_handshake_key_commitment()`, seals `UpstreamReleaseAttestation::VerifiedSignature { scheme_id, signed_statement }`, and encodes `ReleaseAttestationProduct` under `ReleaseAttestationFormDescriptor::ValidatedAttestation` (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: `PublishedSourceKey::to_handshake_key_commitment`, `AttestationStatementPreimage::from_alias_and_integrity`, `ReleaseAttestationProduct::try_new`.
//!   Outcome: returns `Ok(ReleaseAttestationProduct)`.
//!
//! Branches (`EscrowProvenanceProduct::try_new`, `form_descriptor`, `decode_receipt`, and `EscrowProvenanceInputView::bind_escrow_provenance`):
//! - `BRANCH-ESCROW-PROVENANCE-ENCODE-VALIDATION-REFUSAL`:
//!   Condition: `params.form_descriptor` violates `source_id.namespace() == namespace` or `commitment_scheme == CommitmentSchemeId::CtMerkle512_4kV1`, `params.view` arm disagrees with `params.form_descriptor`, `deployment_id.decode_receipt` fails under `DeploymentIdFormDescriptor::CanonicalBytes64`, `escrow_parameter_set.decode_receipt` fails under `ParameterSetDigestFormDescriptor::CanonicalBytes64`, or `superseded_dead_roots.len() > MAX_ALIAS_CANDIDATE_ENTRIES`.
//!   Also triggers when `BindingInput` embeds a `validated_attestation` failing `ReleaseAttestationProduct::decode_receipt` under `ValidatedAttestation` for `(source_id, namespace, scheme_policy)` or disagreeing on `canonical_tarball_url` / `superseded_dead_roots.contains(&asset_root)`, when `EscrowRecord` violates `alias_key.namespace() == namespace`, `canonical_tarball_url` portability, `scheme_policy`, signature length, `VerifiedSignature` `(covered_alias, covered_integrity)` agreement with `(alias_key, tarball_integrity)`, or `superseded_dead_roots.contains(&asset_root)`, or when encoded length exceeds `MAX_ESCROW_PROVENANCE_ENCODED_BYTES`.
//!   Decision: enforces `DeploymentId` and `ParameterSetDigest` conformance, canonical URL agreement, `VerifiedSignature` alias/digest binding, dead-root non-self-poisoning (`!superseded_dead_roots.contains(&asset_root)`), and `EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant` ahead of serialization (`FF-01`, `PC-02`).
//!   Dependency: `DeploymentId::decode_receipt` and `ParameterSetDigest::decode_receipt` from [`protocol_products::deployment_identity`], `CanonicalTarballUrl::from_host_and_alias` from [`package_host_port::declaration`], `ReleaseAttestationProduct::decode_receipt`.
//!   Outcome: returns `Err(IngestDeclarationError)` (carrying `DeploymentIdentityError` unchanged where raised).
//! - `BRANCH-ESCROW-PROVENANCE-ENCODE-VALID`: Condition: `params.form_descriptor` and `params.view` satisfy all `DeploymentId`, `ParameterSetDigest`, `CtMerkle512Root`, canonical-URL, `IngestAttestationSchemePolicy`, dead-root separation, and zero-maintainer-commitment invariants within `MAX_ESCROW_PROVENANCE_ENCODED_BYTES`.
//!   Decision: serializes `BTreeSet<CtMerkle512Root>` in deterministic ascending `Ord` order behind `IngestEncodingVersion::V1.wire_code()` (`1_u8`) with zero maintainer-identity or publisher-grant fields (`PC-02`).
//!   Dependency: `IngestEncodingVersion::wire_code`, `DeploymentId::decode_receipt`, `ParameterSetDigest::decode_receipt`, `CtMerkle512Root::as_bytes`.
//!   Outcome: returns `Ok(EscrowProvenanceProduct)`.
//! - `BRANCH-ESCROW-PROVENANCE-DECODE-REFUSAL`: Condition: `self.form_descriptor != params.accepted_form`, `params.accepted_form` violates `source_id.namespace() == namespace` or `CtMerkle512_4kV1`, `self.canonical_bytes` is empty, exceeds `MAX_ESCROW_PROVENANCE_ENCODED_BYTES`, or carries an unsupported `IngestEncodingVersion` wire code, frame decoding or non-ascending `BTreeSet<CtMerkle512Root>` order fails, nested `DeploymentId::try_new`, `ParameterSetDigest::try_new`, `CtMerkle512Root::try_new`, `CanonicalTarballUrl::from_host_and_alias`, `ReleaseAttestationProduct::decode_receipt`, `VerifiedSignature` `(covered_alias, covered_integrity)` binding, or dead-root separation checks fail, or canonical `V1` re-encoding disagrees with `self.canonical_bytes`.
//!   Decision: fails closed on any framing, version, `DeploymentId`, `ParameterSetDigest`, `CtMerkle512Root`, or `PC-02` dead-root / provenance violation.
//!   Dependency: `IngestEncodingVersion::try_from_wire_code`, `DeploymentId::try_new` and `ParameterSetDigest::try_new` from [`protocol_products::deployment_identity`], `CtMerkle512Root::try_new` from [`protocol_products::merkle_commitment`], `ReleaseAttestationProduct::decode_receipt`.
//!   Outcome: returns `Err(IngestDeclarationError)`.
//! - `BRANCH-ESCROW-PROVENANCE-DECODE-VALID`: Condition: `self.form_descriptor == params.accepted_form`, `self.canonical_bytes` carries `IngestEncodingVersion::V1`, all domain and `PC-02` zero-maintainer-commitment invariants hold, and canonical `V1` re-encoding equals `self.canonical_bytes`.
//!   Decision: constructs `EscrowProvenanceView` exposing only the properties `params.accepted_form` declares (`PC-02`).
//!   Dependency: `DeploymentId::try_new`, `ParameterSetDigest::try_new`, `CtMerkle512Root::try_new`, `ReleaseAttestationProduct::decode_receipt`.
//!   Outcome: returns `Ok(EscrowProvenanceView)`.
//! - `BRANCH-BIND-ESCROW-PROVENANCE-REFUSAL`: Condition: `EscrowProvenanceInputView::bind_escrow_provenance` runs with `params.source_id.namespace() != params.namespace`, `self.deployment_id.decode_receipt` or `self.escrow_parameter_set.decode_receipt` failing under `CanonicalBytes64`, `self.validated_attestation.decode_receipt` failing under `ReleaseAttestationFormDescriptor::ValidatedAttestation { source_id: params.source_id, namespace: params.namespace, scheme_policy: params.scheme_policy, commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1 }`, `self.canonical_tarball_url` disagreeing with `CanonicalTarballUrl::from_host_and_alias` over `(self.canonical_tarball_url.canonical_host(), &alias_key)` via `CanonicalTarballUrlFromAliasParams`, `self.superseded_dead_roots.len() > MAX_ALIAS_CANDIDATE_ENTRIES`, or `self.superseded_dead_roots.contains(&asset_root)`.
//!   Decision: refuses mismatched provenance URLs, invalid `DeploymentId` / `ParameterSetDigest` products, unvalidated attestations, or self-contradictory dead-root sets (`PC-02`).
//!   Dependency: `DeploymentId::decode_receipt`, `ParameterSetDigest::decode_receipt`, `ReleaseAttestationProduct::decode_receipt`, `CanonicalTarballUrl::from_host_and_alias`.
//!   Outcome: returns `Err(IngestDeclarationError)` (`SourceNamespaceMismatch`, `DeploymentIdentity`, `CanonicalTarballUrlDisagreesWithAlias`, `TooManySupersededDeadRoots`, `LiveAssetRootListedAsDead`, or the triggered attestation decode refusal).
//! - `BRANCH-BIND-ESCROW-PROVENANCE-SUCCESS`: Condition: `params.source_id.namespace() == params.namespace`, `self.deployment_id`, `self.escrow_parameter_set`, and `self.validated_attestation` pass receipt validation, `self.canonical_tarball_url` matches `alias_key`, and `self.superseded_dead_roots` (`0..=MAX_ALIAS_CANDIDATE_ENTRIES`) excludes the live `asset_root`.
//!   Decision: binds `(deployment_id, asset_root, alias_key, canonical_tarball_url, tarball_integrity, attestation, escrow_parameter_set, superseded_dead_roots)` into `EscrowProvenanceProduct` under `EscrowProvenanceFormDescriptor::EscrowRecord` with zero commitment to any maintainer identity and zero finder publisher rights (`PC-02`).
//!   Dependency: `ReleaseAttestationProduct::decode_receipt`, `EscrowProvenanceProduct::try_new`.
//!   Outcome: returns `Ok(EscrowProvenanceProduct)`.
//!
//! Branches (`UpstreamTarballProduct::fingerprint`, `ReleaseAttestationProduct::fingerprint`, and `EscrowProvenanceProduct::fingerprint`):
//! - `BRANCH-PRODUCT-FINGERPRINT-CONTEXT-OR-TRANSCRIPT-REFUSAL`: Condition: `params.context.len() > MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES` (`32_768`), or checked `u32::try_from` / `usize::checked_add` transcript sizing overflows.
//!   Decision: rejects oversized caller context or overflowing transcript dimensions ahead of sponge evaluation.
//!   Dependency: `u32::try_from`, `usize::checked_add`.
//!   Outcome: returns `Err(IngestDeclarationError::FingerprintContextExceedsMaximum { actual_bytes: params.context.len(), max_bytes: MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES })` or `Err(IngestDeclarationError::FingerprintTranscriptOverflow)`.
//! - `BRANCH-PRODUCT-FINGERPRINT-SECRET-OR-IDEMPOTENCY-REFUSAL`: Condition: `params.context.len() <= MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES` and `params.digest_key` is empty or exceeds `MAX_DIGEST_KEY_BYTE_LENGTH` (`1_024`), causing `SecretWrapper::keyed_digest` (when `params.secret` is `Some`) or `InputFingerprint::from_components` (when `params.secret` is `None`) to refuse.
//!   Decision: carries `SecretWrapperError` or `IdempotencyPrimitiveError` unchanged without exposing raw secret bytes or private `canonical_bytes`.
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Err(IngestDeclarationError::SecretWrapper(error))` or `Err(IngestDeclarationError::IdempotencyPrimitive(error))`.
//! - `BRANCH-PRODUCT-FINGERPRINT-SUCCESS`: Condition: `params.context.len() <= MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES` and `params.digest_key` lies within `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
//!   Decision: frames injective public transcript `[product_kind_tag, self.form_descriptor.wire_code()] || descriptor_param_bytes || context_len_u32.to_le_bytes() || params.context || encoding_len_u32.to_le_bytes() || self.canonical_bytes` (`product_kind_tag` in `1_u8..=3_u8`, with fixed-width `descriptor_param_bytes` of up to `MAX_PRODUCT_FINGERPRINT_DESCRIPTOR_PARAM_BYTES` `25` encoding every carried closed-set wire code plus `tarball_ceiling.max_bytes().to_le_bytes()` and `call_budget` little-endian bounds), optionally computes `SecretWrapper::keyed_digest` under `INGEST_SECRET_DIGEST_CUSTOMIZATION`, and finalizes `InputFingerprint::from_components` under `INGEST_FINGERPRINT_CUSTOMIZATION`.
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], `InputFingerprint::from_components` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(InputFingerprint)`.
//!
//! Branches (`IngestMemberDeclaration::try_new`, `refusal_can_follow_irreversible_effect`, and `admits_execution_key`):
//! - `BRANCH-MEMBER-DECLARATION-LEAST-AUTHORITY-SINGLE-USE-REFUSAL`: Condition: any `(slot, maybe_form)` entry in `params.declared_single_use_slot_forms` carries `Some(forbidden_form)`.
//!   Decision: enforces least-authority isolation by refusing any upstream ingest member declaration claiming single-use secret, credential, or `SingleUseDeploymentId` custody.
//!   Dependency: none.
//!   Outcome: returns `Err(IngestDeclarationError::LeastAuthorityForbidsSingleUseSlot { slot, forbidden_form })`.
//! - `BRANCH-MEMBER-DECLARATION-BOUNDS-OR-POLICY-REFUSAL`:
//!   Condition: `params.declared_single_use_slot_forms` carries only `None`, and `params.identifier.namespace() != params.namespace`, `params.min_tarball_ceiling > params.max_tarball_ceiling`, `params.min_deadline_millis < MIN_INGEST_DEADLINE_MILLIS`, `params.max_deadline_millis > MAX_INGEST_DEADLINE_MILLIS`, `params.min_deadline_millis > params.max_deadline_millis`, `params.max_retry_attempts == 0`, `params.max_retry_attempts > MAX_INGEST_RETRY_ATTEMPTS`, or `params.max_retry_attempts > 1 && params.transient_retry_failures.is_empty()`.
//!   Also triggers when `params.admitted_scheme_policies` is empty, `params.accepted_tls_profile_forms != BTreeSet::from([TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint])`, `params.accepted_commitment_schemes` contains any scheme other than `CommitmentSchemeId::CtMerkle512_4kV1` or is empty, `params.accepted_deployment_id_forms` or `params.accepted_parameter_set_forms` is empty, `params.declared_single_use_slot_forms` omits any `IngestInputSlot::ALL` member, `params.output_inheritances` or `params.cross_slot_relations` is empty, or `!params.can_raise_post_admission_refusal`.
//!   Decision: refuses source-namespace mismatches, inverted tarball-ceiling or deadline ranges, unconfigured retry policies, non-`WebPkiBrowserEndpoint` TLS forms, non-`CtMerkle512_4kV1` plaintext root schemes, or incomplete declaration sets ahead of fold admission.
//!   Dependency: `Ord::cmp`.
//!   Outcome: returns `Err(IngestDeclarationError)` (`SourceNamespaceMismatch`, `InvertedDeclarationTarballCeilingRange`, `DeadlineOutOfBounds`, `InvertedDeclarationDeadlineRange`, `RetryAttemptsOutOfBounds`, `InvalidUpstreamTlsProfileForm`, `PublicPlaintextRequiresCtMerkle512`, or `IncompleteMemberDeclaration`).
//! - `BRANCH-MEMBER-DECLARATION-VALID-AND-EXECUTION-KEY`: Condition: `params` satisfies all source-namespace, tarball-ceiling, deadline, retry, `LC08`/`S30` `IngestAttestationSchemePolicy`, `WebPkiBrowserEndpoint` TLS 1.3, Option C1 `CtMerkle512_4kV1`, `None`-only single-use slot map, `PC-02` zero-maintainer-commitment posture, inheritance, relation, and `ReadOnlyNonIrreversible` invariants, and `admits_execution_key(&self, key)` inspects an `ExecutionStageIdempotencyKey` (narrowed from `StageIdempotencyKey` in [`boundary_wrappers::idempotency_primitives`]).
//!   Decision: seals `IngestMemberDeclaration` (`performs_irreversible_effect() == false`, `refusal_can_follow_irreversible_effect() == false`) and admits `ExecutionIdempotencyScopeKind::StageExecution` and `ExecutionIdempotencyScopeKind::InnerFamilyCall` while refusing `SagaCompensation` and `SagaFinalizer` because a read-only non-irreversible upstream ingest port owns neither compensation nor finalizer stages.
//!   Dependency: `ExecutionStageIdempotencyKey::execution_scope_kind` from [`boundary_wrappers::idempotency_primitives`].
//!   Outcome: returns `Ok(IngestMemberDeclaration)`, with `admits_execution_key` returning `true` on `StageExecution` / `InnerFamilyCall` and `false` on `SagaCompensation` / `SagaFinalizer`.
//!
//! Branches (`IngestDeclarationError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `IngestDeclarationError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings, wire codes, byte lengths, deadlines, `PackageAliasKey::opaque_key_string`, `SingleUseFormDescriptor`, or inner `PackageHostDeclarationError`, `SecretWrapperError`, `IdempotencyPrimitiveError`, `DeploymentIdentityError`, `MerkleCommitmentError`, and `KeyCommitmentError` messages with zero raw secret bytes.
//!   Dependency: `<Identifier>::name`, `SingleUseFormDescriptor::fmt`, `PackageHostDeclarationError::fmt`, `SecretWrapperError::fmt`, `IdempotencyPrimitiveError::fmt`, `DeploymentIdentityError::fmt`, `MerkleCommitmentError::fmt`, `KeyCommitmentError::fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `self` is `PackageHostDeclaration(inner)`, `SecretWrapper(inner)`, `IdempotencyPrimitive(inner)`, `DeploymentIdentity(inner)`, `MerkleCommitment(inner)`, or `KeyCommitment(inner)`.
//!   Decision: exhaustive `match` surfaces the carried dependency error reference unchanged as `std::error::Error::source`.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)`.
//! - `BRANCH-ERROR-SOURCE-NONE`: Condition: `self` is any local validation, tarball-ceiling, deadline, source-key, attestation, escrow-provenance, or member-declaration variant of `IngestDeclarationError`.
//!   Decision: exhaustive `match` reports zero underlying callee error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`#[cfg(any(test, feature = "test-support"))]` `proptest` form builders, malformed-encoding generators, and `run_ingest_declaration_form_conformance`):
//! - `BRANCH-PROPTEST-VALID-FORM-BUILDERS`: Condition: caller requests `proptest` strategies or deterministic seeded sample batches for `UpstreamTarballFormDescriptor`, `ReleaseAttestationFormDescriptor`, or `EscrowProvenanceFormDescriptor`.
//!   Decision: generates valid `IngestEncodingVersion::V1`-prefixed products exclusively through `UpstreamTarballProduct::try_new`, `ReleaseAttestationProduct::try_new`, and `EscrowProvenanceProduct::try_new` covering every closed descriptor variant, scoped and unscoped `PackageAliasKey` extremes, `EcdsaP256` and `EcdsaP384` `SEC1` compressed/uncompressed `PublishedSourceKey`s, `VerifiedSignature` and `RecordedAbsence` attestations, coexisting and dead-root-superseding `EscrowProvenanceProduct` records, and seeded interior ranges.
//!   Dependency: `UpstreamTarballProduct::try_new`, `ReleaseAttestationProduct::try_new`, `EscrowProvenanceProduct::try_new`.
//!   Outcome: returns `BoxedStrategy` or `Vec` of valid product instances that pass `decode_receipt`.
//! - `BRANCH-PROPTEST-MALFORMED-ENCODING-GENERATORS`: Condition: caller requests shrinking malformed-encoding `proptest` strategies under a valid descriptor for `UpstreamTarballProduct`, `ReleaseAttestationProduct`, or `EscrowProvenanceProduct`.
//!   Decision: composes empty encodings, unsupported `IngestEncodingVersion` wire codes (`0_u8`, `2_u8..=u8::MAX`), truncated/trailing/over-ceiling byte frames, non-ascending set/map keys, `0-RTT`-enabled or `PinnedMlDsa87Channel` TLS profiles, disallowed non-`P-256`/`P-384` signature schemes, non-`SEC1` public-key widths, mismatched `name@version:integrity` preimages, all-zero `CtMerkle512Root` / `DeploymentId` / `ParameterSetDigest` payloads, and dead-root sets containing the live `asset_root` wrapped under valid form descriptors (`FF-01`, `PC-02`, `LC08`, `S30`).
//!   Dependency: none.
//!   Outcome: returns `BoxedStrategy` emitting shrinking malformed product instances refused by `decode_receipt`.
//! - `BRANCH-FORM-CONFORMANCE-VIOLATION`: Condition: persisted `IngestFormRegressionCase` replay or seeded `proptest` execution in `run_ingest_declaration_form_conformance` encounters a valid-form sample rejected by `decode_receipt`, a non-deterministic canonical re-encoding, or a malformed-encoding sample accepted by `decode_receipt`.
//!   Decision: replays persisted regression fixtures ahead of new seeded samples, shrinks the failing case, and returns a typed conformance error naming the violated `IngestFormConformanceCheck`.
//!   Dependency: `UpstreamTarballProduct::decode_receipt`, `ReleaseAttestationProduct::decode_receipt`, `EscrowProvenanceProduct::decode_receipt`.
//!   Outcome: returns `Err(IngestFormConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-SUCCESS`: Condition: every persisted regression fixture, boundary sample, and seeded `proptest` sample across all closed variants of `UpstreamTarballFormDescriptor`, `ReleaseAttestationFormDescriptor`, and `EscrowProvenanceFormDescriptor` passes `decode_receipt` round-trip conformance and every shrinking malformed-encoding sample fails `decode_receipt`.
//!   Decision: records total verified conformance cases across all three product wrappers.
//!   Dependency: `UpstreamTarballProduct::decode_receipt`, `ReleaseAttestationProduct::decode_receipt`, `EscrowProvenanceProduct::decode_receipt`.
//!   Outcome: returns `Ok(IngestFormConformanceSuccessReturn { cases_verified })`.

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
mod product_attestation;
mod product_escrow;
mod product_tarball;
mod values;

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
mod mock_proptest_primitives;
#[cfg(any(test, feature = "test-support"))]
mod mock_samples;
#[cfg(any(test, feature = "test-support"))]
mod mock_values;
#[cfg(any(test, feature = "test-support"))]
mod mock_views;

#[cfg(test)]
mod test_attestation_and_escrow;
#[cfg(test)]
mod test_errors_and_conformance;
#[cfg(test)]
mod test_fingerprint_declaration_errors_conformance;
#[cfg(test)]
mod test_identifiers_and_values;
#[cfg(test)]
mod test_source_keys_and_preimages;
#[cfg(test)]
mod test_tarball_product;

pub use interface::{
    AdmitFetchedTarballParams, AdmitFetchedTarballReturn, AdmitTarballBytesParams,
    AttestationPresenceKind, AttestationPresenceKindAdmissionReturn,
    AttestationStatementConstructorParams, AttestationStatementFromPartsParams,
    AttestationStatementPreimage, AttestationStatementReturn, AttestationVerificationQueryView,
    BindEscrowProvenanceParams, BindEscrowProvenanceReturn, CandidateUpstreamAttestation,
    DecodeEscrowProvenanceParams, DecodeEscrowProvenanceReturn, DecodeReleaseAttestationParams,
    DecodeReleaseAttestationReturn, DecodeUpstreamTarballParams, DecodeUpstreamTarballReturn,
    EscrowAuthorityPosture, EscrowAuthorityPostureAdmissionReturn, EscrowProvenanceFormDescriptor,
    EscrowProvenanceInputView, EscrowProvenanceProduct, EscrowProvenanceProductConstructorParams,
    EscrowProvenanceRecordView, EscrowProvenanceTryNewReturn, EscrowProvenanceView,
    EvaluateAttestationParams, EvaluateAttestationReturn, INGEST_FINGERPRINT_CUSTOMIZATION,
    INGEST_SECRET_DIGEST_CUSTOMIZATION, IngestAttestationSchemePolicy,
    IngestAttestationSchemePolicyAdmissionReturn, IngestCallBudget,
    IngestCallBudgetConstructorParams, IngestCallBudgetReturn, IngestCrashRepetition,
    IngestCrashRepetitionAdmissionReturn, IngestCrossSlotRelation,
    IngestCrossSlotRelationAdmissionReturn, IngestDeclarationError, IngestDomain,
    IngestDomainAdmissionReturn, IngestEffectPosture, IngestEffectPostureAdmissionReturn,
    IngestEncodingVersion, IngestEncodingVersionAdmissionReturn, IngestIdentifier,
    IngestIdentifierAdmissionReturn, IngestInheritedProperty,
    IngestInheritedPropertyAdmissionReturn, IngestInnerSelection,
    IngestInnerSelectionAdmissionReturn, IngestInputFormBundle, IngestInputSlot,
    IngestInputSlotAdmissionReturn, IngestMemberDeclaration,
    IngestMemberDeclarationConstructorParams, IngestMemberDeclarationReturn, IngestOperationKind,
    IngestOperationKindAdmissionReturn, IngestOutputFormBundle, IngestOutputInheritance,
    IngestOutputSlot, IngestOutputSlotAdmissionReturn, IngestProductFingerprintParams,
    IngestProductFingerprintReturn, IngestStagePlanParams, IngestTransientFailureKind,
    IngestTransientFailureKindAdmissionReturn, MAX_ATTESTATION_STATEMENT_PREIMAGE_BYTES,
    MAX_ESCROW_PROVENANCE_ENCODED_BYTES, MAX_INGEST_ATTESTATION_SIGNATURE_BYTES,
    MAX_INGEST_DEADLINE_MILLIS, MAX_INGEST_RETRY_ATTEMPTS, MAX_INGEST_RETRY_BACKOFF_MILLIS,
    MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES, MAX_PRODUCT_FINGERPRINT_DESCRIPTOR_PARAM_BYTES,
    MAX_RELEASE_ATTESTATION_ENCODED_BYTES, MAX_UPSTREAM_TARBALL_CEILING_BYTES,
    MAX_UPSTREAM_TARBALL_ENCODED_BYTES, MIN_ECDSA_SIGNATURE_BYTES, MIN_INGEST_DEADLINE_MILLIS,
    MIN_INGEST_RETRY_BACKOFF_MILLIS, MIN_UPSTREAM_TARBALL_CEILING_BYTES,
    PRODUCT_FINGERPRINT_HEADER_BYTES, PRODUCT_FINGERPRINT_LENGTH_PREFIX_BYTES, PublishedSourceKey,
    PublishedSourceKeyConstructorParams, PublishedSourceKeyReturn,
    ReleaseAttestationFormDescriptor, ReleaseAttestationProduct,
    ReleaseAttestationProductConstructorParams, ReleaseAttestationTryNewReturn,
    ReleaseAttestationView, TarballBytesAdmissionReturn, TarballFetchRequestView,
    TarballMutabilityPosture, TarballMutabilityPostureAdmissionReturn, UpstreamReleaseAttestation,
    UpstreamTarballFormDescriptor, UpstreamTarballProduct, UpstreamTarballProductConstructorParams,
    UpstreamTarballSizeCeiling, UpstreamTarballSizeCeilingConstructorParams,
    UpstreamTarballSizeCeilingReturn, UpstreamTarballTryNewReturn, UpstreamTarballView,
    ValidatedReleaseAttestationView, VerifiedUpstreamTarballView,
};

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    AdmitFetchedTarballParamsOverrides, AdmitTarballBytesParamsOverrides,
    AttestationStatementConstructorParamsOverrides, AttestationStatementFromPartsParamsOverrides,
    AttestationVerificationQueryViewOverrides, BindEscrowProvenanceParamsOverrides,
    DecodeEscrowProvenanceParamsOverrides, DecodeReleaseAttestationParamsOverrides,
    DecodeUpstreamTarballParamsOverrides, EscrowProvenanceInputViewOverrides,
    EscrowProvenanceProductConstructorParamsOverrides, EscrowProvenanceRecordViewOverrides,
    EvaluateAttestationParamsOverrides, IngestCallBudgetConstructorParamsOverrides,
    IngestFormConformanceCheck, IngestFormConformanceDeps, IngestFormConformanceError,
    IngestFormConformanceParams, IngestFormConformanceParamsOverrides,
    IngestFormConformancePayload, IngestFormConformancePayloadOverrides,
    IngestFormConformanceReturn, IngestFormConformanceSuccessReturn, IngestFormProductSample,
    IngestFormRegressionCase, IngestInputFormBundleOverrides,
    IngestMemberDeclarationConstructorParamsOverrides, IngestOutputFormBundleOverrides,
    IngestOutputInheritanceOverrides, IngestProductFingerprintParamsOverrides,
    IngestStagePlanParamsOverrides, PublishedSourceKeyConstructorParamsOverrides,
    ReleaseAttestationProductConstructorParamsOverrides, TarballFetchRequestViewOverrides,
    UpstreamTarballProductConstructorParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, ValidatedReleaseAttestationViewOverrides,
    VerifiedUpstreamTarballViewOverrides, arb_escrow_provenance_product,
    arb_malformed_escrow_provenance_product, arb_malformed_release_attestation_product,
    arb_malformed_upstream_tarball_product, arb_release_attestation_product,
    arb_upstream_tarball_product, build_admit_fetched_tarball_params,
    build_admit_tarball_bytes_params, build_attestation_statement_constructor_params,
    build_attestation_statement_from_parts_params, build_attestation_statement_preimage,
    build_attestation_verification_query_view, build_bind_escrow_provenance_params,
    build_decode_escrow_provenance_params, build_decode_release_attestation_params,
    build_decode_upstream_tarball_params, build_escrow_provenance_form_samples,
    build_escrow_provenance_input_view, build_escrow_provenance_product,
    build_escrow_provenance_product_constructor_params, build_escrow_provenance_record_view,
    build_evaluate_attestation_params, build_ingest_call_budget,
    build_ingest_call_budget_constructor_params, build_ingest_form_conformance_params,
    build_ingest_form_conformance_payload, build_ingest_input_form_bundle,
    build_ingest_member_declaration, build_ingest_member_declaration_constructor_params,
    build_ingest_output_form_bundle, build_ingest_output_inheritance,
    build_ingest_product_fingerprint_params, build_ingest_stage_plan_params,
    build_published_source_key, build_published_source_key_constructor_params,
    build_release_attestation_form_samples, build_release_attestation_product,
    build_release_attestation_product_constructor_params, build_tarball_fetch_request_view,
    build_upstream_tarball_form_samples, build_upstream_tarball_product,
    build_upstream_tarball_product_constructor_params, build_upstream_tarball_size_ceiling,
    build_upstream_tarball_size_ceiling_constructor_params,
    build_validated_release_attestation_view, build_verified_upstream_tarball_view,
    persisted_ingest_form_regression_cases, run_ingest_declaration_form_conformance,
};
