//! Public boundary product wrappers, typed views, fingerprinting parameters, stage plan bundles, and member declaration types for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::InputFingerprint;
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use package_host_port::declaration::{
    CanonicalTarballUrl, PackageAliasKey, PackageIntegrityDigest, PackageNamespaceIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdFormDescriptor, ParameterSetDigest,
    ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, TlsProfileDescriptor, TlsProfileDescriptorFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, CtMerkle512Root};

use super::interface_error::IngestDeclarationError;
use super::interface_identifiers::{
    EscrowAuthorityPosture, IngestAttestationSchemePolicy, IngestCrashRepetition,
    IngestCrossSlotRelation, IngestEffectPosture, IngestIdentifier, IngestInheritedProperty,
    IngestInnerSelection, IngestInputSlot, IngestOperationKind, IngestOutputSlot,
    IngestTransientFailureKind, TarballMutabilityPosture,
};
use super::interface_values::{
    AttestationStatementPreimage, CandidateUpstreamAttestation, EscrowProvenanceFormDescriptor,
    IngestCallBudget, PublishedSourceKey, ReleaseAttestationFormDescriptor,
    UpstreamReleaseAttestation, UpstreamTarballFormDescriptor, UpstreamTarballSizeCeiling,
};

/// Shared secret-safe fingerprinting parameters consumed by `fingerprint` on all three product wrappers.
#[derive(Clone, Copy, Debug)]
pub struct IngestProductFingerprintParams<'a> {
    /// Optional secret wrapper bound into the composite fingerprint via `SecretWrapper::keyed_digest`.
    pub secret: Option<&'a SecretWrapper>,
    /// Keying material bounded to `1..=MAX_DIGEST_KEY_BYTE_LENGTH`.
    pub digest_key: &'a [u8],
    /// Caller context transcript bounded to `0..=MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES`.
    pub context: &'a [u8],
}

/// Two-arm return type for `<Product>::fingerprint`.
pub type IngestProductFingerprintReturn = Result<InputFingerprint, IngestDeclarationError>;

/// Decoded upstream tarball fetch request view (`FF-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TarballFetchRequestView {
    /// Target `(namespace, package_name, version)` alias key.
    pub alias_key: PackageAliasKey,
    /// Portable canonical HTTPS tarball URL matching `alias_key`.
    pub canonical_tarball_url: CanonicalTarballUrl,
    /// Optional client lockfile W3C SRI `sha512` integrity expected for the tarball.
    pub expected_lockfile_integrity: Option<PackageIntegrityDigest>,
    /// `0-RTT`-rejecting WebPKI TLS 1.3 transport profile descriptor.
    pub tls_profile: TlsProfileDescriptor,
}

/// Parameters consumed by [`TarballFetchRequestView::admit_fetched_tarball`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdmitFetchedTarballParams<'a> {
    /// Declared upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// Declared target package namespace.
    pub namespace: PackageNamespaceIdentifier,
    /// Declared upstream tarball response byte ceiling.
    pub tarball_ceiling: UpstreamTarballSizeCeiling,
    /// Optional HTTP `Content-Length` header value declared by upstream.
    pub declared_content_length: Option<u64>,
    /// Raw immutable upstream tarball bytes fetched from upstream.
    pub raw_tarball_bytes: &'a [u8],
    /// Computed Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root over `raw_tarball_bytes`.
    pub computed_asset_root: CtMerkle512Root,
    /// Computed W3C SRI `sha512` integrity digest over `raw_tarball_bytes`.
    pub computed_integrity: PackageIntegrityDigest,
}

/// Two-arm return type for [`TarballFetchRequestView::admit_fetched_tarball`].
pub type AdmitFetchedTarballReturn = Result<UpstreamTarballProduct, IngestDeclarationError>;

/// Decoded verified upstream tarball view carrying immutable bytes unmodified (`FF-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedUpstreamTarballView {
    /// Target `(namespace, package_name, version)` alias key.
    pub alias_key: PackageAliasKey,
    /// Portable canonical HTTPS tarball URL matching `alias_key`.
    pub canonical_tarball_url: CanonicalTarballUrl,
    /// Verified Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Verified W3C SRI `sha512` tarball integrity digest.
    pub integrity: PackageIntegrityDigest,
    /// Immutable verified tarball payload bytes bounded to `1..=tarball_ceiling.max_bytes()`.
    pub tarball_bytes: Vec<u8>,
}

/// Closed typed view projected by [`UpstreamTarballProduct::decode_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamTarballView {
    /// Upstream tarball fetch request arm.
    FetchRequest(TarballFetchRequestView),
    /// Verified upstream tarball arm.
    VerifiedTarball(VerifiedUpstreamTarballView),
}

/// Form-encoder constructor parameters for [`UpstreamTarballProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamTarballProductConstructorParams {
    /// Closed bounded form descriptor for the product.
    pub form_descriptor: UpstreamTarballFormDescriptor,
    /// Typed fetch request or verified tarball view matching `form_descriptor`.
    pub view: UpstreamTarballView,
}

/// Receipt-decoder parameters for [`UpstreamTarballProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeUpstreamTarballParams {
    /// Accepted form descriptor required to match the product's carried descriptor.
    pub accepted_form: UpstreamTarballFormDescriptor,
}

/// Owned upstream tarball boundary product pairing [`UpstreamTarballFormDescriptor`] with a private `V1`-versioned canonical byte frame (`FF-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamTarballProduct {
    pub(super) form_descriptor: UpstreamTarballFormDescriptor,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Two-arm return type for [`UpstreamTarballProduct::try_new`].
pub type UpstreamTarballTryNewReturn = Result<UpstreamTarballProduct, IngestDeclarationError>;

/// Two-arm return type for [`UpstreamTarballProduct::decode_receipt`].
pub type DecodeUpstreamTarballReturn = Result<UpstreamTarballView, IngestDeclarationError>;

/// Decoded release-attestation verification query view (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestationVerificationQueryView {
    /// Target `(namespace, package_name, version)` alias key.
    pub alias_key: PackageAliasKey,
    /// Verified Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Verified W3C SRI `sha512` tarball integrity digest.
    pub tarball_integrity: PackageIntegrityDigest,
    /// Observation timestamp in Unix milliseconds (`>= MIN_ISSUED_AT_UNIX_MILLIS`).
    pub observed_at_unix_millis: u64,
    /// Governance-published upstream `SourceKey` table keyed by `key_id` (`0..=MAX_TRUSTED_SOURCE_KEYS`).
    pub published_source_keys: BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], PublishedSourceKey>,
    /// Candidate upstream release attestation paired with cryptographic verification verdict.
    pub candidate_attestation: CandidateUpstreamAttestation,
}

/// Parameters consumed by [`AttestationVerificationQueryView::evaluate_attestation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EvaluateAttestationParams {
    /// Declared upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// Declared target package namespace.
    pub namespace: PackageNamespaceIdentifier,
    /// Declared upstream signature-scheme policy.
    pub scheme_policy: IngestAttestationSchemePolicy,
}

/// Two-arm return type for [`AttestationVerificationQueryView::evaluate_attestation`].
pub type EvaluateAttestationReturn = Result<ReleaseAttestationProduct, IngestDeclarationError>;

/// Decoded validated release-attestation view (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedReleaseAttestationView {
    /// Target `(namespace, package_name, version)` alias key.
    pub alias_key: PackageAliasKey,
    /// Verified Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Verified W3C SRI `sha512` tarball integrity digest.
    pub tarball_integrity: PackageIntegrityDigest,
    /// Canonical `"<name>@<version>:<sri_integrity>"` release-attestation preimage.
    pub statement_preimage: AttestationStatementPreimage,
    /// Sealed verified signature or explicitly recorded absence.
    pub attestation: UpstreamReleaseAttestation,
    /// Matching `AnySchemeSigner` `HandshakeKeyCommitment` on `VerifiedSignature`, or `None` on `RecordedAbsence`.
    pub verifying_key_commitment: Option<HandshakeKeyCommitment>,
}

/// Closed typed view projected by [`ReleaseAttestationProduct::decode_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReleaseAttestationView {
    /// Release-attestation verification query arm.
    VerificationQuery(AttestationVerificationQueryView),
    /// Validated release-attestation record arm.
    ValidatedAttestation(ValidatedReleaseAttestationView),
}

/// Form-encoder constructor parameters for [`ReleaseAttestationProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAttestationProductConstructorParams {
    /// Closed bounded form descriptor for the product.
    pub form_descriptor: ReleaseAttestationFormDescriptor,
    /// Typed query or validated attestation view matching `form_descriptor`.
    pub view: ReleaseAttestationView,
}

/// Receipt-decoder parameters for [`ReleaseAttestationProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeReleaseAttestationParams {
    /// Accepted form descriptor required to match the product's carried descriptor.
    pub accepted_form: ReleaseAttestationFormDescriptor,
}

/// Owned release-attestation boundary product pairing [`ReleaseAttestationFormDescriptor`] with a private `V1`-versioned canonical byte frame (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseAttestationProduct {
    pub(super) form_descriptor: ReleaseAttestationFormDescriptor,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Two-arm return type for [`ReleaseAttestationProduct::try_new`].
pub type ReleaseAttestationTryNewReturn = Result<ReleaseAttestationProduct, IngestDeclarationError>;

/// Two-arm return type for [`ReleaseAttestationProduct::decode_receipt`].
pub type DecodeReleaseAttestationReturn = Result<ReleaseAttestationView, IngestDeclarationError>;

/// Decoded First Finder escrow provenance binding input view (`PC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowProvenanceInputView {
    /// Canonical `64`-byte deployment identifier for this escrow registration.
    pub deployment_id: DeploymentId,
    /// Canonical `64`-byte escrow parameter-set digest.
    pub escrow_parameter_set: ParameterSetDigest,
    /// Portable canonical HTTPS tarball URL matching the attested alias key.
    pub canonical_tarball_url: CanonicalTarballUrl,
    /// Validated release-attestation product bound to `(alias_key, asset_root, tarball_integrity)`.
    pub validated_attestation: ReleaseAttestationProduct,
    /// Superseded dead roots bounded to `0..=MAX_ALIAS_CANDIDATE_ENTRIES` and excluding `asset_root`.
    pub superseded_dead_roots: BTreeSet<CtMerkle512Root>,
}

/// Parameters consumed by [`EscrowProvenanceInputView::bind_escrow_provenance`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BindEscrowProvenanceParams {
    /// Declared upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// Declared target package namespace.
    pub namespace: PackageNamespaceIdentifier,
    /// Declared upstream signature-scheme policy.
    pub scheme_policy: IngestAttestationSchemePolicy,
}

/// Two-arm return type for [`EscrowProvenanceInputView::bind_escrow_provenance`].
pub type BindEscrowProvenanceReturn = Result<EscrowProvenanceProduct, IngestDeclarationError>;

/// Decoded zero-maintainer-commitment First Finder escrow provenance record view (`PC-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowProvenanceRecordView {
    /// Canonical `64`-byte deployment identifier for this escrow registration.
    pub deployment_id: DeploymentId,
    /// Verified Option C1 `CT-MERKLE-512-4K-V1` plaintext asset root.
    pub asset_root: CtMerkle512Root,
    /// Target `(namespace, package_name, version)` alias key.
    pub alias_key: PackageAliasKey,
    /// Portable canonical HTTPS tarball URL matching `alias_key`.
    pub canonical_tarball_url: CanonicalTarballUrl,
    /// Verified W3C SRI `sha512` tarball integrity digest.
    pub tarball_integrity: PackageIntegrityDigest,
    /// Sealed verified signature or explicitly recorded absence.
    pub attestation: UpstreamReleaseAttestation,
    /// Canonical `64`-byte escrow parameter-set digest.
    pub escrow_parameter_set: ParameterSetDigest,
    /// Superseded dead roots bounded to `0..=MAX_ALIAS_CANDIDATE_ENTRIES` and excluding `asset_root`.
    pub superseded_dead_roots: BTreeSet<CtMerkle512Root>,
}

/// Closed typed view projected by [`EscrowProvenanceProduct::decode_receipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EscrowProvenanceView {
    /// Escrow provenance binding input arm.
    BindingInput(EscrowProvenanceInputView),
    /// Sealed First Finder escrow provenance record arm.
    EscrowRecord(EscrowProvenanceRecordView),
}

/// Form-encoder constructor parameters for [`EscrowProvenanceProduct::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowProvenanceProductConstructorParams {
    /// Closed bounded form descriptor for the product.
    pub form_descriptor: EscrowProvenanceFormDescriptor,
    /// Typed binding input or escrow record view matching `form_descriptor`.
    pub view: EscrowProvenanceView,
}

/// Receipt-decoder parameters for [`EscrowProvenanceProduct::decode_receipt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DecodeEscrowProvenanceParams {
    /// Accepted form descriptor required to match the product's carried descriptor.
    pub accepted_form: EscrowProvenanceFormDescriptor,
}

/// Owned First Finder escrow provenance boundary product pairing [`EscrowProvenanceFormDescriptor`] with a private `V1`-versioned canonical byte frame (`PC-02`).
///
/// # Examples
///
/// ```
/// // Covers: PC-02, BRANCH-ESCROW-PROVENANCE-ENCODE-VALID, BRANCH-ESCROW-PROVENANCE-DECODE-VALID
/// // Contract: EscrowProvenanceProduct encodes a zero-maintainer-commitment EscrowRecord and round-trips identically through decode_receipt.
/// // Arrange: EscrowProvenanceFormDescriptor::EscrowRecord and valid EscrowProvenanceRecordView with RecordedAbsence.
/// // Act: construct via try_new and decode via decode_receipt.
/// // Assert: decoded EscrowProvenanceView equals the input view.
/// use std::collections::BTreeSet;
/// use ingest_port::declaration::{
///     DecodeEscrowProvenanceParams, EscrowAuthorityPosture, EscrowProvenanceFormDescriptor,
///     EscrowProvenanceProduct, EscrowProvenanceProductConstructorParams,
///     EscrowProvenanceRecordView, EscrowProvenanceView, IngestAttestationSchemePolicy,
///     IngestDeclarationError, IngestIdentifier, UpstreamReleaseAttestation,
/// };
/// use package_host_port::declaration::{
///     CanonicalRegistryHost, CanonicalRegistryHostConstructorParams, CanonicalTarballUrl,
///     CanonicalTarballUrlFromAliasParams, INTEGRITY_SHA512_BYTE_LENGTH,
///     IntegrityAlgorithmIdentifier, PackageAliasKey, PackageAliasKeyConstructorParams,
///     PackageIntegrityDigest, PackageIntegrityDigestConstructorParams, PackageNamespaceIdentifier,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
///     DeploymentIdFormDescriptor, DeploymentIdView, ParameterSetDigest,
///     ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView,
/// };
/// use protocol_products::merkle_commitment::{
///     CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParams,
/// };
///
/// // Arrange
/// let alias_key = PackageAliasKey::try_new(PackageAliasKeyConstructorParams {
///     specifier: "lodash@1.0.0".to_owned(),
/// })
/// .map_err(IngestDeclarationError::PackageHostDeclaration)?;
/// let host = CanonicalRegistryHost::try_new(CanonicalRegistryHostConstructorParams {
///     origin: "https://registry.npmjs.org".to_owned(),
/// })
/// .map_err(IngestDeclarationError::PackageHostDeclaration)?;
/// let url = CanonicalTarballUrl::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
///     canonical_host: &host,
///     alias_key: &alias_key,
/// });
/// let integrity = PackageIntegrityDigest::try_new(PackageIntegrityDigestConstructorParams {
///     algorithm: IntegrityAlgorithmIdentifier::Sha512,
///     digest_bytes: [0x5A_u8; INTEGRITY_SHA512_BYTE_LENGTH],
/// })
/// .map_err(IngestDeclarationError::PackageHostDeclaration)?;
/// let asset_root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
///     bytes: [0x22_u8; 64],
/// })
/// .map_err(IngestDeclarationError::MerkleCommitment)?;
/// let deployment_id = DeploymentId::try_new(DeploymentIdConstructorParams {
///     form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
///     view: DeploymentIdView {
///         bytes: [0x11_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })
/// .map_err(IngestDeclarationError::DeploymentIdentity)?;
/// let param_set = ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///     form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     view: ParameterSetDigestView {
///         bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///     },
/// })
/// .map_err(IngestDeclarationError::DeploymentIdentity)?;
/// let form = EscrowProvenanceFormDescriptor::EscrowRecord {
///     source_id: IngestIdentifier::Npm,
///     namespace: PackageNamespaceIdentifier::Npm,
///     scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
///     commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
///     deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///     parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///     authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
/// };
/// let record_view = EscrowProvenanceRecordView {
///     deployment_id,
///     asset_root,
///     alias_key,
///     canonical_tarball_url: url,
///     tarball_integrity: integrity,
///     attestation: UpstreamReleaseAttestation::RecordedAbsence,
///     escrow_parameter_set: param_set,
///     superseded_dead_roots: BTreeSet::new(),
/// };
///
/// // Act
/// let product = EscrowProvenanceProduct::try_new(EscrowProvenanceProductConstructorParams {
///     form_descriptor: form,
///     view: EscrowProvenanceView::EscrowRecord(record_view.clone()),
/// })?;
/// let decoded = product.decode_receipt(DecodeEscrowProvenanceParams {
///     accepted_form: form,
/// })?;
///
/// // Assert
/// assert_eq!(decoded, EscrowProvenanceView::EscrowRecord(record_view));
/// # Ok::<(), IngestDeclarationError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscrowProvenanceProduct {
    pub(super) form_descriptor: EscrowProvenanceFormDescriptor,
    pub(super) canonical_bytes: Vec<u8>,
}

/// Two-arm return type for [`EscrowProvenanceProduct::try_new`].
pub type EscrowProvenanceTryNewReturn = Result<EscrowProvenanceProduct, IngestDeclarationError>;

/// Two-arm return type for [`EscrowProvenanceProduct::decode_receipt`].
pub type DecodeEscrowProvenanceReturn = Result<EscrowProvenanceView, IngestDeclarationError>;

/// Stage plan parameters governing `ingest-port` acceptance and fold projection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestStagePlanParams {
    /// Selected ingest family operation kind.
    pub operation_kind: IngestOperationKind,
    /// Selected upstream ingest source identifier.
    pub source_id: IngestIdentifier,
    /// Selected target package namespace.
    pub namespace: PackageNamespaceIdentifier,
    /// Selected upstream attestation signature-scheme policy.
    pub scheme_policy: IngestAttestationSchemePolicy,
    /// Selected upstream tarball response byte ceiling.
    pub tarball_ceiling: UpstreamTarballSizeCeiling,
    /// Selected process-boundary call deadline and retry budget.
    pub call_budget: IngestCallBudget,
    /// Selected immutable tarball mutability posture.
    pub mutability_posture: TarballMutabilityPosture,
    /// Selected `0-RTT`-rejecting WebPKI TLS 1.3 profile form.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Selected Option C1 plaintext commitment scheme (`CtMerkle512_4kV1`).
    pub commitment_scheme: CommitmentSchemeId,
    /// Selected canonical `DeploymentId` form descriptor.
    pub deployment_id_form: DeploymentIdFormDescriptor,
    /// Selected canonical `ParameterSetDigest` form descriptor.
    pub parameter_set_form: ParameterSetDigestFormDescriptor,
    /// Selected zero-maintainer-commitment escrow authority posture.
    pub authority_posture: EscrowAuthorityPosture,
}

/// Bundle of accepted input-slot form descriptors for an `ingest-port` stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestInputFormBundle {
    /// Form descriptor for [`IngestInputSlot::TarballFetchRequest`].
    pub tarball_fetch: UpstreamTarballFormDescriptor,
    /// Form descriptor for [`IngestInputSlot::AttestationVerificationQuery`].
    pub attestation_query: ReleaseAttestationFormDescriptor,
    /// Form descriptor for [`IngestInputSlot::EscrowProvenanceBindingInput`].
    pub escrow_binding: EscrowProvenanceFormDescriptor,
}

/// Bundle of produced output-slot form descriptors for an `ingest-port` stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestOutputFormBundle {
    /// Form descriptor for [`IngestOutputSlot::VerifiedUpstreamTarball`].
    pub verified_tarball: UpstreamTarballFormDescriptor,
    /// Form descriptor for [`IngestOutputSlot::ValidatedReleaseAttestation`].
    pub validated_attestation: ReleaseAttestationFormDescriptor,
    /// Form descriptor for [`IngestOutputSlot::EscrowProvenanceRecord`].
    pub escrow_record: EscrowProvenanceFormDescriptor,
}

/// Explicit output-slot property inheritance mapping an output slot's property to its source input slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestOutputInheritance {
    /// Target output slot inheriting `property`.
    pub output_slot: IngestOutputSlot,
    /// Inherited form property.
    pub property: IngestInheritedProperty,
    /// Source input slot from which `property` is projected.
    pub source_input_slot: IngestInputSlot,
}

/// Constructor parameters for [`IngestMemberDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestMemberDeclarationConstructorParams {
    /// Selectable upstream ingest member identifier.
    pub identifier: IngestIdentifier,
    /// Served package namespace (`identifier.namespace()`).
    pub namespace: PackageNamespaceIdentifier,
    /// Non-empty set of admitted upstream signature-scheme policies.
    pub admitted_scheme_policies: BTreeSet<IngestAttestationSchemePolicy>,
    /// Inclusive minimum admitted upstream tarball byte ceiling.
    pub min_tarball_ceiling: UpstreamTarballSizeCeiling,
    /// Inclusive maximum admitted upstream tarball byte ceiling.
    pub max_tarball_ceiling: UpstreamTarballSizeCeiling,
    /// Inclusive minimum admitted process-boundary deadline in milliseconds.
    pub min_deadline_millis: u64,
    /// Inclusive maximum admitted process-boundary deadline in milliseconds.
    pub max_deadline_millis: u64,
    /// Inclusive maximum admitted retry attempts (`1..=MAX_INGEST_RETRY_ATTEMPTS`).
    pub max_retry_attempts: u8,
    /// Transient upstream failures eligible for bounded retry (non-empty when `max_retry_attempts > 1`).
    pub transient_retry_failures: BTreeSet<IngestTransientFailureKind>,
    /// Immutable tarball mutability posture.
    pub mutability_posture: TarballMutabilityPosture,
    /// Accepted TLS 1.3 profile forms (must equal `{WebPkiBrowserEndpoint}`).
    pub accepted_tls_profile_forms: BTreeSet<TlsProfileDescriptorFormDescriptor>,
    /// Accepted Option C1 plaintext commitment schemes (must equal `{CtMerkle512_4kV1}`).
    pub accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    /// Accepted canonical `DeploymentId` forms (non-empty).
    pub accepted_deployment_id_forms: BTreeSet<DeploymentIdFormDescriptor>,
    /// Accepted canonical `ParameterSetDigest` forms (non-empty).
    pub accepted_parameter_set_forms: BTreeSet<ParameterSetDigestFormDescriptor>,
    /// Zero-maintainer-commitment escrow authority posture.
    pub authority_posture: EscrowAuthorityPosture,
    /// Single-use slot map covering every [`IngestInputSlot::ALL`] entry with `None`.
    pub declared_single_use_slot_forms: BTreeMap<IngestInputSlot, Option<SingleUseFormDescriptor>>,
    /// Non-empty output-slot property inheritance declarations.
    pub output_inheritances: BTreeSet<IngestOutputInheritance>,
    /// Non-empty cross-slot consistency relations.
    pub cross_slot_relations: BTreeSet<IngestCrossSlotRelation>,
    /// Acyclic fixed inner family selections (`hashing`, `signature`).
    pub fixed_inner_selections: BTreeSet<IngestInnerSelection>,
    /// Strictly read-only non-irreversible effect posture.
    pub effect_posture: IngestEffectPosture,
    /// Crash-repetition safety posture.
    pub crash_repetition: IngestCrashRepetition,
    /// Whether the member can raise post-admission refusals (must be `true`).
    pub can_raise_post_admission_refusal: bool,
}

/// Validated `ingest-port` member declaration consumed by fold acceptance (`FF-01`, `PC-02`, `LC08`, `S30`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IngestMemberDeclaration {
    pub(super) identifier: IngestIdentifier,
    pub(super) namespace: PackageNamespaceIdentifier,
    pub(super) admitted_scheme_policies: BTreeSet<IngestAttestationSchemePolicy>,
    pub(super) min_tarball_ceiling: UpstreamTarballSizeCeiling,
    pub(super) max_tarball_ceiling: UpstreamTarballSizeCeiling,
    pub(super) min_deadline_millis: u64,
    pub(super) max_deadline_millis: u64,
    pub(super) max_retry_attempts: u8,
    pub(super) transient_retry_failures: BTreeSet<IngestTransientFailureKind>,
    pub(super) mutability_posture: TarballMutabilityPosture,
    pub(super) accepted_tls_profile_forms: BTreeSet<TlsProfileDescriptorFormDescriptor>,
    pub(super) accepted_commitment_schemes: BTreeSet<CommitmentSchemeId>,
    pub(super) accepted_deployment_id_forms: BTreeSet<DeploymentIdFormDescriptor>,
    pub(super) accepted_parameter_set_forms: BTreeSet<ParameterSetDigestFormDescriptor>,
    pub(super) authority_posture: EscrowAuthorityPosture,
    pub(super) declared_single_use_slot_forms:
        BTreeMap<IngestInputSlot, Option<SingleUseFormDescriptor>>,
    pub(super) output_inheritances: BTreeSet<IngestOutputInheritance>,
    pub(super) cross_slot_relations: BTreeSet<IngestCrossSlotRelation>,
    pub(super) fixed_inner_selections: BTreeSet<IngestInnerSelection>,
    pub(super) effect_posture: IngestEffectPosture,
    pub(super) crash_repetition: IngestCrashRepetition,
    pub(super) can_raise_post_admission_refusal: bool,
}

/// Two-arm return type for [`IngestMemberDeclaration::try_new`].
pub type IngestMemberDeclarationReturn = Result<IngestMemberDeclaration, IngestDeclarationError>;
