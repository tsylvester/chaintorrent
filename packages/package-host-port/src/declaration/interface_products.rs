//! Public boundary product wrappers, typed views, fingerprinting parameters, stage plan bundles, and member declaration types for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::InputFingerprint;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, CtMerkle512Root};

use super::interface_error::PackageHostDeclarationError;
use super::interface_identifiers::{
    AliasEvidenceKind, AliasEvidencePolicy, DistTagsTrustClass, LoopbackHttpMethod,
    MetadataStorePolicy, PackageHostAuthorityScope, PackageHostCrashRepetition,
    PackageHostCrossSlotRelation, PackageHostEffectPosture, PackageHostIdentifier,
    PackageHostInheritedProperty, PackageHostInnerSelection, PackageHostInputSlot,
    PackageHostOperationKind, PackageHostOutputSlot, PackageNamespaceIdentifier,
    UpstreamRegistryAvailability,
};
use super::interface_values::{
    AliasStatementRecord, CanonicalRegistryHost, CanonicalTarballUrl,
    ClientEvidenceAliasFormDescriptor, DistTagName, LoopbackRegistryFormDescriptor,
    LoopbackRegistryRoute, PackageAliasKey, PackageIntegrityDigest, PackageName, PackageVersion,
    PortablePackumentFormDescriptor, PreParseRequestCeiling,
};

/// Shared secret-safe fingerprinting parameters consumed by `fingerprint` on all three product wrappers.
#[derive(Clone, Copy, Debug)]
pub struct ProductFingerprintParams<'a> {
    /// Optional secret wrapper bound into the composite fingerprint via `SecretWrapper::keyed_digest`.
    pub secret: Option<&'a SecretWrapper>,
    /// Keying material bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: &'a [u8],
    /// Caller context transcript bounded to `0..=MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm return type for `<Product>::fingerprint`.
pub type ProductFingerprintReturn = Result<InputFingerprint, PackageHostDeclarationError>;

/// Decoded inbound read-only loopback HTTP request view (`PR-01`, `XA-01`, `XA-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopbackInboundRequestView {
    /// Admitted read-only HTTP verb (`GET` or `HEAD`).
    pub method: LoopbackHttpMethod,
    /// Validated read-only loopback registry route.
    pub route: LoopbackRegistryRoute,
    /// Admitted inbound raw byte length (`1..=pre_parse_ceiling.max_bytes()`).
    pub raw_byte_length: u32,
}

/// Decoded outbound loopback HTTP response view (`PR-01`, `PR-09`, `XA-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoopbackOutboundResponseView {
    /// Readiness probe response for `/-/ping`.
    ReadinessAck {
        /// Package namespace served by the host.
        namespace: PackageNamespaceIdentifier,
        /// Read-only authority scope enforced by the host.
        authority_scope: PackageHostAuthorityScope,
    },
    /// Assembled portable packument response for `/<package>`.
    PackumentServed {
        /// Canonical npm package name served.
        package_name: PackageName,
        /// Validated assembled portable packument product.
        packument: PortablePackumentProduct,
    },
    /// Verified tarball payload response for `/<package>/-/<unscoped>-<version>.tgz`.
    TarballServed {
        /// Canonical `(namespace, package_name, version)` alias key served.
        alias_key: PackageAliasKey,
        /// Verified Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root.
        asset_root: CtMerkle512Root,
        /// Canonical `64`-byte deployment identifier.
        deployment_id: DeploymentId,
        /// Verified W3C SRI `sha512` tarball integrity digest.
        integrity: PackageIntegrityDigest,
        /// Inline verified tarball bytes bounded to `1..=MAX_TARBALL_RESPONSE_BYTES`.
        tarball_bytes: Vec<u8>,
    },
}

/// Closed typed view projected by [`LoopbackRegistryProduct::decode_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LoopbackRegistryView {
    /// Inbound loopback HTTP request arm.
    InboundRequest(LoopbackInboundRequestView),
    /// Outbound loopback HTTP response arm.
    OutboundResponse(LoopbackOutboundResponseView),
}

/// Form-encoder constructor parameters for [`LoopbackRegistryProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopbackRegistryProductConstructorParams {
    /// Closed bounded form descriptor for the product.
    pub form_descriptor: LoopbackRegistryFormDescriptor,
    /// Typed inbound request or outbound response view matching `form_descriptor`.
    pub view: LoopbackRegistryView,
}

/// Untrusted raw loopback request intake parameters for [`LoopbackRegistryProduct::try_from_raw_request`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawLoopbackRequestParams<'a> {
    /// Must be [`LoopbackRegistryFormDescriptor::InboundRequest`].
    pub form_descriptor: LoopbackRegistryFormDescriptor,
    /// Untrusted inbound loopback HTTP request bytes admitted through `pre_parse_ceiling` ahead of parsing.
    pub raw_bytes: &'a [u8],
}

/// Receipt-decoder parameters for [`LoopbackRegistryProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeLoopbackRegistryParams {
    /// Accepted form descriptor required to match the product's carried descriptor.
    pub accepted_form: LoopbackRegistryFormDescriptor,
}

/// Owned loopback npm registry boundary product pairing [`LoopbackRegistryFormDescriptor`] with a private `V1`-versioned canonical byte frame.
///
/// # Examples
///
/// ```
/// // Covers: XA-01, XA-02, PR-01, BRANCH-LOOPBACK-PRODUCT-ENCODE-VALID, BRANCH-LOOPBACK-PRODUCT-DECODE-VALID
/// // Contract: LoopbackRegistryProduct::try_from_raw_request admits a read-only GET /-/ping request within ceiling and round-trips through decode_receipt.
/// // Arrange: InboundRequest form descriptor with 512-byte ceiling and valid HTTP/1.1 GET /-/ping bytes.
/// // Act: construct via try_from_raw_request and decode via decode_receipt.
/// // Assert: decoded view carries LoopbackHttpMethod::Get, LoopbackRegistryRoute::ReadinessPing, and exact byte length.
/// use package_host_port::declaration::{
///     DecodeLoopbackRegistryParams, LoopbackHttpMethod, LoopbackInboundRequestView,
///     LoopbackRegistryFormDescriptor, LoopbackRegistryProduct, LoopbackRegistryRoute,
///     LoopbackRegistryView, PackageHostAuthorityScope, PackageHostDeclarationError,
///     PackageNamespaceIdentifier, PreParseRequestCeiling, PreParseRequestCeilingConstructorParams,
///     RawLoopbackRequestParams,
/// };
///
/// // Arrange
/// let ceiling = PreParseRequestCeiling::try_new(PreParseRequestCeilingConstructorParams {
///     max_bytes: 512,
/// })?;
/// let form = LoopbackRegistryFormDescriptor::InboundRequest {
///     namespace: PackageNamespaceIdentifier::Npm,
///     authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
///     pre_parse_ceiling: ceiling,
/// };
/// let raw = b"GET /-/ping HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
///
/// // Act
/// let product = LoopbackRegistryProduct::try_from_raw_request(RawLoopbackRequestParams {
///     form_descriptor: form,
///     raw_bytes: raw,
/// })?;
/// let view = product.decode_receipt(DecodeLoopbackRegistryParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(
///     view,
///     LoopbackRegistryView::InboundRequest(LoopbackInboundRequestView {
///         method: LoopbackHttpMethod::Get,
///         route: LoopbackRegistryRoute::ReadinessPing,
///         raw_byte_length: 41,
///     })
/// );
/// # Ok::<(), PackageHostDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopbackRegistryProduct {
    pub(super) form_descriptor: LoopbackRegistryFormDescriptor,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Two-arm return type for [`LoopbackRegistryProduct::try_new`] and [`LoopbackRegistryProduct::try_from_raw_request`].
pub type LoopbackRegistryTryNewReturn =
    Result<LoopbackRegistryProduct, PackageHostDeclarationError>;

/// Two-arm return type for [`LoopbackRegistryProduct::decode_receipt`].
pub type DecodeLoopbackRegistryReturn = Result<LoopbackRegistryView, PackageHostDeclarationError>;

/// Append-only ledger alias candidate entry evaluated during client-evidence alias lookup (`PR-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerAliasCandidate {
    /// Candidate Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Candidate canonical `64`-byte deployment identifier.
    pub deployment_id: DeploymentId,
    /// Optional signed upstream release statement or recorded absence.
    pub statement: AliasStatementRecord,
}

/// Independent client-held evidence used to select a unique asset root without trusting ledger registration order (`PR-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHeldAliasEvidence {
    /// Optional lockfile W3C SRI `sha512` integrity expected by the client.
    pub lockfile_integrity: Option<PackageIntegrityDigest>,
    /// Client-trusted non-zero `64`-byte `SourceKey` commitments (`0..=MAX_TRUSTED_SOURCE_KEYS`).
    pub verified_source_key_ids: BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Verified decrypted-root integrity map keyed by `CtMerkle512Root` (`0..=MAX_ALIAS_CANDIDATE_ENTRIES`).
    pub decrypted_root_integrities: BTreeMap<CtMerkle512Root, PackageIntegrityDigest>,
}

/// Decoded client-evidence alias lookup query view (`PR-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliasLookupQueryView {
    /// Target `(namespace, package_name, version)` alias key.
    pub alias_key: PackageAliasKey,
    /// Ledger candidates bounded to `0..=MAX_ALIAS_CANDIDATE_ENTRIES`.
    pub ledger_candidates: Vec<LedgerAliasCandidate>,
    /// Independent client-held evidence for fail-closed selection.
    pub client_evidence: ClientHeldAliasEvidence,
}

/// Parameters consumed by [`AliasLookupQueryView::evaluate_candidates`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EvaluateAliasCandidatesParams {
    /// Declared package namespace expected to match `alias_key.namespace()`.
    pub namespace: PackageNamespaceIdentifier,
    /// Fail-closed client-evidence policy governing candidate selection.
    pub evidence_policy: AliasEvidencePolicy,
}

/// Decoded client-evidence alias resolution outcome view (`PR-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AliasResolutionRecordView {
    /// No ledger entry exists for `alias_key`; route to First Finder intake.
    AbsentFromLedger {
        /// Unrecorded alias key.
        alias_key: PackageAliasKey,
    },
    /// Independent client-held evidence uniquely selected `asset_root`.
    SelectedByClientEvidence {
        /// Resolved alias key.
        alias_key: PackageAliasKey,
        /// Uniquely selected Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root.
        asset_root: CtMerkle512Root,
        /// Deterministically chosen canonical `DeploymentId` for `asset_root`.
        deployment_id: DeploymentId,
        /// Strongest qualifying client-held evidence kind under `Ord`.
        evidence_kind: AliasEvidenceKind,
    },
}

/// Two-arm return type for [`AliasLookupQueryView::evaluate_candidates`].
pub type AliasCandidateEvaluationReturn =
    Result<AliasResolutionRecordView, PackageHostDeclarationError>;

/// Closed typed view projected by [`ClientEvidenceAliasProduct::decode_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientEvidenceAliasView {
    /// Alias lookup query arm.
    LookupQuery(AliasLookupQueryView),
    /// Alias resolution record arm.
    ResolutionRecord(AliasResolutionRecordView),
}

/// Form-encoder constructor parameters for [`ClientEvidenceAliasProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientEvidenceAliasProductConstructorParams {
    /// Closed bounded form descriptor for the product.
    pub form_descriptor: ClientEvidenceAliasFormDescriptor,
    /// Typed lookup query or resolution record view matching `form_descriptor`.
    pub view: ClientEvidenceAliasView,
}

/// Receipt-decoder parameters for [`ClientEvidenceAliasProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeClientEvidenceAliasParams {
    /// Accepted form descriptor required to match the product's carried descriptor.
    pub accepted_form: ClientEvidenceAliasFormDescriptor,
}

/// Owned client-evidence alias boundary product pairing [`ClientEvidenceAliasFormDescriptor`] with a private `V1`-versioned canonical byte frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientEvidenceAliasProduct {
    pub(super) form_descriptor: ClientEvidenceAliasFormDescriptor,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Two-arm return type for [`ClientEvidenceAliasProduct::try_new`].
pub type ClientEvidenceAliasTryNewReturn =
    Result<ClientEvidenceAliasProduct, PackageHostDeclarationError>;

/// Two-arm return type for [`ClientEvidenceAliasProduct::decode_receipt`].
pub type DecodeClientEvidenceAliasReturn =
    Result<ClientEvidenceAliasView, PackageHostDeclarationError>;

/// Per-version decryptable tarball input consumed during zero-metadata-store packument synthesis (`PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackumentVersionInput {
    /// Verified Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Canonical `64`-byte deployment identifier.
    pub deployment_id: DeploymentId,
    /// Verified W3C SRI `sha512` tarball integrity digest.
    pub integrity: PackageIntegrityDigest,
    /// Valid UTF-8 trimmed `{...}` `package.json` manifest bytes bounded to `1..=MAX_PACKAGE_JSON_BYTES`.
    pub package_json_bytes: Vec<u8>,
    /// Signed upstream release statement or recorded absence.
    pub statement: AliasStatementRecord,
}

/// Decoded zero-metadata-store packument synthesis input view (`PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackumentSynthesisInputView {
    /// Canonical npm package name.
    pub package_name: PackageName,
    /// Portable canonical HTTPS registry origin used to derive `dist.tarball` URLs.
    pub canonical_registry_host: CanonicalRegistryHost,
    /// Decryptable version map bounded to `1..=MAX_PACKUMENT_VERSIONS`.
    pub decryptable_versions: BTreeMap<PackageVersion, PackumentVersionInput>,
    /// Upstream mutable `dist-tags` map bounded to `0..=MAX_PACKUMENT_DIST_TAGS`.
    pub source_dist_tags: BTreeMap<DistTagName, PackageVersion>,
}

/// Parameters consumed by [`PackumentSynthesisInputView::synthesize_portable_packument`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SynthesizePortablePackumentParams {
    /// Declared package namespace expected to match `package_name.namespace()`.
    pub namespace: PackageNamespaceIdentifier,
    /// Upstream registry availability mode governing dangling `dist-tags` pruning vs refusal.
    pub upstream_availability: UpstreamRegistryAvailability,
}

/// Two-arm return type for [`PackumentSynthesisInputView::synthesize_portable_packument`].
pub type SynthesizePortablePackumentReturn =
    Result<PortablePackumentProduct, PackageHostDeclarationError>;

/// Per-version assembled portable packument record (`PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackumentVersionRecord {
    /// Verified Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Canonical `64`-byte deployment identifier.
    pub deployment_id: DeploymentId,
    /// Verified W3C SRI `sha512` tarball integrity digest.
    pub integrity: PackageIntegrityDigest,
    /// Portable canonical tarball URL derived via [`CanonicalTarballUrl::from_host_and_alias`].
    pub canonical_tarball_url: CanonicalTarballUrl,
    /// Valid UTF-8 trimmed `{...}` `package.json` manifest bytes bounded to `1..=MAX_PACKAGE_JSON_BYTES`.
    pub package_json_bytes: Vec<u8>,
    /// Signed upstream release statement or recorded absence.
    pub statement: AliasStatementRecord,
}

/// Decoded assembled portable packument view (`PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssembledPackumentView {
    /// Canonical npm package name.
    pub package_name: PackageName,
    /// Portable canonical HTTPS registry origin.
    pub canonical_registry_host: CanonicalRegistryHost,
    /// Assembled version records bounded to `1..=MAX_PACKUMENT_VERSIONS`.
    pub versions: BTreeMap<PackageVersion, PackumentVersionRecord>,
    /// Validated `dist-tags` referencing keys present in `versions` (`0..=MAX_PACKUMENT_DIST_TAGS`).
    pub dist_tags: BTreeMap<DistTagName, PackageVersion>,
}

/// Closed typed view projected by [`PortablePackumentProduct::decode_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortablePackumentView {
    /// Synthesis input arm.
    SynthesisInput(PackumentSynthesisInputView),
    /// Assembled portable packument arm.
    AssembledPackument(AssembledPackumentView),
}

/// Form-encoder constructor parameters for [`PortablePackumentProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortablePackumentProductConstructorParams {
    /// Closed bounded form descriptor for the product.
    pub form_descriptor: PortablePackumentFormDescriptor,
    /// Typed synthesis input or assembled packument view matching `form_descriptor`.
    pub view: PortablePackumentView,
}

/// Receipt-decoder parameters for [`PortablePackumentProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodePortablePackumentParams {
    /// Accepted form descriptor required to match the product's carried descriptor.
    pub accepted_form: PortablePackumentFormDescriptor,
}

/// Owned portable zero-metadata-store packument boundary product pairing [`PortablePackumentFormDescriptor`] with a private `V1`-versioned canonical byte frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortablePackumentProduct {
    pub(super) form_descriptor: PortablePackumentFormDescriptor,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Two-arm return type for [`PortablePackumentProduct::try_new`].
pub type PortablePackumentTryNewReturn =
    Result<PortablePackumentProduct, PackageHostDeclarationError>;

/// Two-arm return type for [`PortablePackumentProduct::decode_receipt`].
pub type DecodePortablePackumentReturn = Result<PortablePackumentView, PackageHostDeclarationError>;

/// Closed plan-parameter bundle governing a `package-host-port` DAG stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostStagePlanParams {
    /// Stage operation kind.
    pub operation_kind: PackageHostOperationKind,
    /// Target package namespace.
    pub namespace: PackageNamespaceIdentifier,
    /// Read-only least-authority scope.
    pub authority_scope: PackageHostAuthorityScope,
    /// Pre-parse inbound request byte ceiling.
    pub pre_parse_ceiling: PreParseRequestCeiling,
    /// Fail-closed client-evidence alias selection policy.
    pub evidence_policy: AliasEvidencePolicy,
    /// Zero-metadata-store portability policy.
    pub metadata_store_policy: MetadataStorePolicy,
    /// Mutable `dist-tags` trust classification.
    pub dist_tags_trust: DistTagsTrustClass,
    /// Upstream registry availability mode.
    pub upstream_availability: UpstreamRegistryAvailability,
    /// Option C1 plaintext commitment scheme.
    pub commitment_scheme: CommitmentSchemeId,
    /// Canonical `DeploymentId` form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
}

/// Input-slot form descriptor bundle for a `package-host-port` stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostInputFormBundle {
    /// Loopback inbound request form descriptor.
    pub loopback_request: LoopbackRegistryFormDescriptor,
    /// Client-evidence alias lookup query form descriptor.
    pub alias_lookup: ClientEvidenceAliasFormDescriptor,
    /// Portable packument synthesis input form descriptor.
    pub packument_input: PortablePackumentFormDescriptor,
}

/// Output-slot form descriptor bundle for a `package-host-port` stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostOutputFormBundle {
    /// Loopback outbound response form descriptor.
    pub loopback_response: LoopbackRegistryFormDescriptor,
    /// Client-evidence alias resolution record form descriptor.
    pub alias_resolution: ClientEvidenceAliasFormDescriptor,
    /// Assembled portable packument form descriptor.
    pub assembled_packument: PortablePackumentFormDescriptor,
}

/// Explicit output-slot property inheritance mapping declared by a package-host member.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostOutputInheritance {
    /// Target output slot inheriting the property.
    pub output_slot: PackageHostOutputSlot,
    /// Inherited closed property identifier.
    pub property: PackageHostInheritedProperty,
    /// Source input slot providing the inherited property.
    pub source_input_slot: PackageHostInputSlot,
}

/// Constructor parameters for [`PackageHostMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHostMemberDeclarationConstructorParams {
    /// Selectable package-host family member identifier.
    pub identifier: PackageHostIdentifier,
    /// Served package namespace identifier.
    pub namespace: PackageNamespaceIdentifier,
    /// Read-only least-authority scope.
    pub authority_scope: PackageHostAuthorityScope,
    /// Inclusive minimum pre-parse ceiling admitted by this member.
    pub min_pre_parse_ceiling: PreParseRequestCeiling,
    /// Inclusive maximum pre-parse ceiling admitted by this member.
    pub max_pre_parse_ceiling: PreParseRequestCeiling,
    /// Non-empty set of admitted client-evidence alias policies.
    pub admitted_evidence_policies: BTreeSet<AliasEvidencePolicy>,
    /// Set of admitted upstream registry availability modes (must include both `Available` and `Outage`).
    pub admitted_upstream_availabilities: BTreeSet<UpstreamRegistryAvailability>,
    /// Accepted plaintext commitment schemes (must equal `{CommitmentSchemeId::CtMerkle512_4kV1}`).
    pub accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    /// Non-empty set of accepted `DeploymentIdFormDescriptor` values.
    pub accepted_deployment_id_forms: BTreeSet<DeploymentIdFormDescriptor>,
    /// Zero-metadata-store portability policy.
    pub metadata_store_policy: MetadataStorePolicy,
    /// Mutable `dist-tags` trust classification.
    pub dist_tags_trust: DistTagsTrustClass,
    /// Single-use input-slot declaration map (must cover every `PackageHostInputSlot` with `None` under `XA-02`).
    pub declared_single_use_slot_forms:
        BTreeMap<PackageHostInputSlot, Option<SingleUseFormDescriptor>>,
    /// Non-empty set of output-slot property inheritances.
    pub output_inheritances: BTreeSet<PackageHostOutputInheritance>,
    /// Non-empty set of declared cross-slot invariants.
    pub cross_slot_relations: BTreeSet<PackageHostCrossSlotRelation>,
    /// Fixed acyclic upstream inner family selections.
    pub fixed_inner_selections: BTreeSet<PackageHostInnerSelection>,
    /// Read-only non-irreversible effect posture.
    pub effect_posture: PackageHostEffectPosture,
    /// Crash-repetition posture.
    pub crash_repetition: PackageHostCrashRepetition,
    /// Whether the member can raise post-admission refusals (must be `true`).
    pub can_raise_post_admission_refusal: bool,
}

/// Validated package-host family member declaration evaluated during DAG fold admission (`XA-01`, `XA-02`, `PR-01`, `PR-02`, `PR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageHostMemberDeclaration {
    pub(super) identifier: PackageHostIdentifier,
    pub(super) namespace: PackageNamespaceIdentifier,
    pub(super) authority_scope: PackageHostAuthorityScope,
    pub(super) min_pre_parse_ceiling: PreParseRequestCeiling,
    pub(super) max_pre_parse_ceiling: PreParseRequestCeiling,
    pub(super) admitted_evidence_policies: BTreeSet<AliasEvidencePolicy>,
    pub(super) admitted_upstream_availabilities: BTreeSet<UpstreamRegistryAvailability>,
    pub(super) accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    pub(super) accepted_deployment_id_forms: BTreeSet<DeploymentIdFormDescriptor>,
    pub(super) metadata_store_policy: MetadataStorePolicy,
    pub(super) dist_tags_trust: DistTagsTrustClass,
    pub(super) declared_single_use_slot_forms:
        BTreeMap<PackageHostInputSlot, Option<SingleUseFormDescriptor>>,
    pub(super) output_inheritances: BTreeSet<PackageHostOutputInheritance>,
    pub(super) cross_slot_relations: BTreeSet<PackageHostCrossSlotRelation>,
    pub(super) fixed_inner_selections: BTreeSet<PackageHostInnerSelection>,
    pub(super) effect_posture: PackageHostEffectPosture,
    pub(super) crash_repetition: PackageHostCrashRepetition,
    pub(super) can_raise_post_admission_refusal: bool,
}

/// Two-arm return type for [`PackageHostMemberDeclaration::try_new`].
pub type PackageHostMemberDeclarationReturn =
    Result<PackageHostMemberDeclaration, PackageHostDeclarationError>;
