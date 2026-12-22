//! Public constants, thirteen closed parameterless identifiers, operation form descriptors, and re-exported value, envelope, and error interfaces for [`super`].

use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;

pub use super::interface_envelopes::{
    ClaimVerifierCallContext, ClaimVerifierCallContextConstructorParams,
    ClaimVerifierCallContextReturn, ClaimVerifierOutput, ClaimVerifierOutputBody,
    ClaimVerifierPayload, ClaimVerifierPayloadBody, ClaimVoucherRequestInput,
    ClaimVoucherRequestInputConstructorParams, ClaimVoucherRequestInputError,
    ClaimVoucherRequestInputReturn, ClaimVoucherVerificationInput,
    ClaimVoucherVerificationInputConstructorParams, ClaimVoucherVerificationInputError,
    ClaimVoucherVerificationInputReturn, IssuedClaimVoucherOutput,
    IssuedClaimVoucherOutputConstructorParams, IssuedClaimVoucherOutputError,
    IssuedClaimVoucherOutputReturn, VerifiedClaimVoucherOutput,
    VerifiedClaimVoucherOutputConstructorParams, VerifiedClaimVoucherOutputError,
    VerifiedClaimVoucherOutputReturn, VerifierKeyQueryInput,
    VerifierKeyQueryInputConstructorParams, VerifierKeyQueryInputReturn, VerifierKeyQueryOutput,
    VerifierKeyQueryOutputConstructorParams, VerifierKeyQueryOutputReturn,
};
pub use super::interface_error::ClaimVerifierDeclarationError;
#[cfg(any(test, feature = "test-support"))]
pub use super::interface_error::{
    ClaimVerifierDeclarationRegressionCase, ClaimVerifierMemberDeclarationStrategy,
    ClaimVerifierPlanParamsStrategy, MalformedDeclarationInputStrategy, VerifierKeyRecordStrategy,
    VerifierKeySetStrategy, VoucherDeduplicationIdentityStrategy,
};
pub use super::interface_records::{
    CalldataVerifierPublicKey, CalldataVerifierPublicKeyConstructorParams,
    CalldataVerifierPublicKeyReturn, ClaimVerifierMemberDeclaration,
    ClaimVerifierMemberDeclarationConstructorParams, ClaimVerifierMemberDeclarationReturn,
    ClaimVerifierOperationalBounds, ClaimVerifierOperationalBoundsConstructorParams,
    ClaimVerifierOperationalBoundsReturn, ClaimVerifierPlanParams,
    ClaimVerifierPlanParamsConstructorParams, ClaimVerifierPlanParamsReturn,
    ClaimVerifierUpstreamTargetConstructorParams, ClaimVerifierUpstreamTargetDescriptor,
    ClaimVerifierUpstreamTargetReturn, VerifierKeyRecord, VerifierKeyRecordConstructorParams,
    VerifierKeyRecordReturn, VerifierKeySet, VerifierKeySetConstructorParams, VerifierKeySetReturn,
    VerifierKeyValidityWindow, VerifierKeyValidityWindowConstructorParams,
    VerifierKeyValidityWindowReturn, VoucherDeduplicationIdentity,
    VoucherDeduplicationIdentityConstructorParams, VoucherDeduplicationIdentityReturn,
};

/// Inclusive minimum covered escrow records admitted in a single claim voucher (`1`, refusing empty claim sets).
pub const MIN_COVERED_ESCROW_RECORDS: u32 = 1_u32;

/// Inclusive maximum covered escrow records admitted in a single claim voucher (`4_096`).
pub const MAX_COVERED_ESCROW_RECORDS: u32 = 4_096_u32;

/// Inclusive minimum verifier keys returned per registry query (`1`).
pub const MIN_VERIFIER_KEYS_PER_QUERY: u16 = 1_u16;

/// Inclusive maximum verifier keys returned per registry query (`256`).
pub const MAX_VERIFIER_KEYS_PER_QUERY: u16 = 256_u16;

/// Inclusive minimum ASCII byte length of an upstream package or scope identifier (`1`).
pub const MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES: usize = 1;

/// Inclusive maximum ASCII byte length of an upstream package or scope identifier (`256`).
pub const MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES: usize = 256;

/// Inclusive minimum byte length of memory-only raw verification proof material (`1`).
pub const MIN_PROOF_MATERIAL_BYTES: usize = 1;

/// Inclusive maximum byte length of memory-only raw verification proof material (`65_536`).
pub const MAX_PROOF_MATERIAL_BYTES: usize = 65_536;

/// Inclusive minimum outside-service verifier RPC call deadline in milliseconds (`100`).
pub const MIN_CALL_DEADLINE_MILLIS: u64 = 100_u64;

/// Inclusive maximum outside-service verifier RPC call deadline in milliseconds (`300_000`, five minutes).
pub const MAX_CALL_DEADLINE_MILLIS: u64 = 300_000_u64;

/// Inclusive maximum bounded transient retry attempts on non-irreversible verifier RPC calls (`5`).
pub const MAX_RETRY_ATTEMPTS: u8 = 5_u8;

/// Inclusive minimum issued claim-voucher lifetime ceiling in seconds (`60`).
pub const MIN_VOUCHER_TTL_SECONDS: u64 = 60_u64;

/// Inclusive maximum issued claim-voucher lifetime ceiling in seconds (`86_400`, 24 hours).
pub const MAX_VOUCHER_TTL_SECONDS: u64 = 86_400_u64;

/// Inclusive minimum admitted Unix timestamp in seconds (`1`, refusing uninitialized zero timestamps).
pub const MIN_UNIX_TIMESTAMP_SECONDS: u64 = 1_u64;

/// Closed domain identifier typing unknown-name and unknown-wire-code refusals across all thirteen closed identifiers in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierDomain {
    /// Domain of [`ClaimVerifierDomain`] (`"domain"`, `1`).
    Domain,
    /// Domain of [`ClaimVerifierIdentifier`] (`"member_identifier"`, `2`).
    MemberIdentifier,
    /// Domain of [`ClaimVerifierOperationKind`] (`"operation_kind"`, `3`).
    OperationKind,
    /// Domain of [`ClaimVerifierVoucherVersion`] (`"voucher_version"`, `4`).
    VoucherVersion,
    /// Domain of [`VerifierKeyStatus`] (`"verifier_key_status"`, `5`).
    VerifierKeyStatus,
    /// Domain of [`VerifierKeyFormDescriptor`] (`"verifier_key_form"`, `6`).
    VerifierKeyForm,
    /// Domain of [`VoucherReplayKeyingPolicy`] (`"replay_keying_policy"`, `7`).
    ReplayKeyingPolicy,
    /// Domain of [`ClaimSetEstablishmentPolicy`] (`"claim_set_policy"`, `8`).
    ClaimSetPolicy,
    /// Domain of [`ClaimVerifierSlotRelation`] (`"slot_relation"`, `9`).
    SlotRelation,
    /// Domain of [`ClaimVerifierFinalityMode`] (`"finality_mode"`, `10`).
    FinalityMode,
    /// Domain of [`ClaimVerifierCrashRepetitionMode`] (`"crash_repetition"`, `11`).
    CrashRepetition,
    /// Domain of [`ClaimVerifierTransientFailureKind`] (`"transient_failure"`, `12`).
    TransientFailure,
    /// Domain of [`ClaimVerifierDeclarationSetSlot`] (`"declaration_set_slot"`, `13`).
    DeclarationSetSlot,
}

/// Two-arm boundary admission return type for [`ClaimVerifierDomain`].
pub type ClaimVerifierDomainAdmissionReturn =
    Result<ClaimVerifierDomain, ClaimVerifierDeclarationError>;

/// Closed `claim-verifier-port` family member identifier (`"attestor"`, `1`), containing zero mock or test variants.
///
/// # Examples
///
/// ```
/// // Covers: PC-03, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// // Contract: ClaimVerifierIdentifier::Attestor maps to "attestor" and wire code 1_u8 and round-trips boundary admission.
/// // Arrange: ClaimVerifierIdentifier::Attestor.
/// // Act: read name and wire_code and admit via try_from_name and try_from_wire_code.
/// // Assert: spelling is "attestor", wire_code is 1_u8, and both admissions return Ok(Attestor).
/// use claim_verifier_port::declaration::{
///     ClaimVerifierDeclarationError, ClaimVerifierIdentifier,
/// };
///
/// // Arrange
/// let member = ClaimVerifierIdentifier::Attestor;
///
/// // Act
/// let by_name = ClaimVerifierIdentifier::try_from_name(member.name())?;
/// let by_code = ClaimVerifierIdentifier::try_from_wire_code(member.wire_code())?;
///
/// // Assert
/// assert_eq!(member.name(), "attestor");
/// assert_eq!(member.wire_code(), 1_u8);
/// assert_eq!(by_name, ClaimVerifierIdentifier::Attestor);
/// assert_eq!(by_code, ClaimVerifierIdentifier::Attestor);
/// # Ok::<(), ClaimVerifierDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierIdentifier {
    /// Outside-service `CT-CLAIM-VOUCHER-V1` attestor member (`"attestor"`, `1`).
    Attestor,
}

/// Two-arm boundary admission return type for [`ClaimVerifierIdentifier`].
pub type ClaimVerifierIdentifierAdmissionReturn =
    Result<ClaimVerifierIdentifier, ClaimVerifierDeclarationError>;

/// Closed operation identifier partitioning the three cohesive operations behind `IClaimVerifierPort`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierOperationKind {
    /// Request a signed `CT-CLAIM-VOUCHER-V1` claim voucher (`"request_voucher"`, `1`).
    RequestVoucher,
    /// Query registered revocable `VerifierKeys` records (`"query_keys"`, `2`).
    QueryKeys,
    /// Verify `ML-DSA-87` (+ classical on `Base`) claim-voucher signatures (`"verify_voucher"`, `3`).
    VerifyVoucher,
}

/// Two-arm boundary admission return type for [`ClaimVerifierOperationKind`].
pub type ClaimVerifierOperationKindAdmissionReturn =
    Result<ClaimVerifierOperationKind, ClaimVerifierDeclarationError>;

/// Closed claim-voucher wire schema version identifier binding `CT-CLAIM-VOUCHER-V1` framing and `ML-DSA-87` signing context (`PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: PC-03, BRANCH-VOUCHER-VERSION-AND-REPLAY-MODE
/// // Contract: ClaimVerifierVoucherVersion::CtClaimVoucherV1 binds CLAIM_VOUCHER_SCHEMA_TAG and CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT.
/// // Arrange: ClaimVerifierVoucherVersion::CtClaimVoucherV1.
/// // Act: query schema_tag() and mldsa87_signing_context().
/// // Assert: returns b"CT-CLAIM-VOUCHER-V1" and b"chaintorrent.claim-voucher.v1".
/// use claim_verifier_port::declaration::ClaimVerifierVoucherVersion;
/// use protocol_products::intent_and_voucher_forms::{
///     CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT, CLAIM_VOUCHER_SCHEMA_TAG,
/// };
///
/// // Arrange
/// let version = ClaimVerifierVoucherVersion::CtClaimVoucherV1;
///
/// // Act
/// let schema_tag = version.schema_tag();
/// let signing_context = version.mldsa87_signing_context();
///
/// // Assert
/// assert_eq!(schema_tag, CLAIM_VOUCHER_SCHEMA_TAG);
/// assert_eq!(signing_context, CLAIM_VOUCHER_MLDSA87_SIGNING_CONTEXT);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierVoucherVersion {
    /// Canonical `CT-CLAIM-VOUCHER-V1` wire schema (`"ct_claim_voucher_v1"`, `1`).
    CtClaimVoucherV1,
}

/// Two-arm boundary admission return type for [`ClaimVerifierVoucherVersion`].
pub type ClaimVerifierVoucherVersionAdmissionReturn =
    Result<ClaimVerifierVoucherVersion, ClaimVerifierDeclarationError>;

/// Closed on-chain `VerifierKeys` lifecycle status governing issuance and verification (`PC-07`).
///
/// # Examples
///
/// ```
/// // Covers: PC-07, BRANCH-KEY-STATUS-ADMIT-ISSUANCE-ACTIVE, BRANCH-KEY-STATUS-ROTATED, BRANCH-KEY-STATUS-REVOKED-UNCONDITIONAL-REFUSAL
/// // Contract: Active admits issuance and verification; Rotated forbids issuance and verifies only when allow_rotated is true; Revoked refuses unconditionally.
/// // Arrange: Active, Rotated, and Revoked VerifierKeyStatus variants.
/// // Act: evaluate admits_issuance and admits_verification(false/true) across all three variants.
/// // Assert: Active returns (true, true, true), Rotated returns (false, false, true), and Revoked returns (false, false, false).
/// use claim_verifier_port::declaration::VerifierKeyStatus;
///
/// // Arrange
/// let active = VerifierKeyStatus::Active;
/// let rotated = VerifierKeyStatus::Rotated;
/// let revoked = VerifierKeyStatus::Revoked;
///
/// // Act
/// let active_flags = (
///     active.admits_issuance(),
///     active.admits_verification(false),
///     active.admits_verification(true),
/// );
/// let rotated_flags = (
///     rotated.admits_issuance(),
///     rotated.admits_verification(false),
///     rotated.admits_verification(true),
/// );
/// let revoked_flags = (
///     revoked.admits_issuance(),
///     revoked.admits_verification(false),
///     revoked.admits_verification(true),
/// );
///
/// // Assert
/// assert_eq!(active_flags, (true, true, true));
/// assert_eq!(rotated_flags, (false, false, true));
/// assert_eq!(revoked_flags, (false, false, false));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerifierKeyStatus {
    /// Active key admitted for both voucher issuance and verification (`"active"`, `1`).
    Active,
    /// Rotated historical key forbidden from issuance and conditionally admitted for verification (`"rotated"`, `2`).
    Rotated,
    /// Revoked key unconditionally refused for both issuance and verification (`"revoked"`, `3`).
    Revoked,
}

/// Two-arm boundary admission return type for [`VerifierKeyStatus`].
pub type VerifierKeyStatusAdmissionReturn =
    Result<VerifierKeyStatus, ClaimVerifierDeclarationError>;

/// Closed verifier key form descriptor governing scheme admission across `ML-DSA-87`, `Base` classical dual keys, and bound alternate schemes (`PC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VerifierKeyFormDescriptor {
    /// Primary post-quantum `ML-DSA-87` verifier key form (`"ml_dsa_87_primary"`, `1`).
    MlDsa87Primary,
    /// Classical dual-signing key form for `Base` (`"base_dual_classical"`, `2`).
    BaseDualClassical,
    /// Extensible bound alternate scheme form registering with zero storage-layout change (`"bound_scheme_alternate"`, `3`).
    BoundSchemeAlternate,
}

/// Two-arm boundary admission return type for [`VerifierKeyFormDescriptor`].
pub type VerifierKeyFormDescriptorAdmissionReturn =
    Result<VerifierKeyFormDescriptor, ClaimVerifierDeclarationError>;

/// Closed voucher replay-keying policy enforcing explicit `VoucherNonce` deduplication independent of signature bytes (`X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum VoucherReplayKeyingPolicy {
    /// Explicit signed `VoucherNonce` keying under `ReplayKeyingModeIdentifier::VoucherIdentifier` (`"explicit_voucher_nonce"`, `1`).
    ExplicitVoucherNonce,
}

/// Two-arm boundary admission return type for [`VoucherReplayKeyingPolicy`].
pub type VoucherReplayKeyingPolicyAdmissionReturn =
    Result<VoucherReplayKeyingPolicy, ClaimVerifierDeclarationError>;

/// Closed claim-set establishment policy enforcing First-Finder-independent, commitment-free upstream verification (`PC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimSetEstablishmentPolicy {
    /// Upstream package metadata verified directly at verification time without salts or First Finder custody (`"upstream_metadata_at_verification"`, `1`).
    UpstreamMetadataAtVerification,
}

/// Two-arm boundary admission return type for [`ClaimSetEstablishmentPolicy`].
pub type ClaimSetEstablishmentPolicyAdmissionReturn =
    Result<ClaimSetEstablishmentPolicy, ClaimVerifierDeclarationError>;

/// Closed cross-slot invariant identifier enforced across fold provenance and receipt conformance checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierSlotRelation {
    /// `CAIP-2` chain namespace matches voucher form and principal width (`"namespace_matches_voucher_and_principal"`, `1`).
    NamespaceMatchesVoucherAndPrincipal,
    /// Claimant principal differs from registry contract principal (`"claimant_distinct_from_registry"`, `2`).
    ClaimantDistinctFromRegistry,
    /// Voucher `[issued_at, expires_at]` window lies within verifier key validity window (`"voucher_window_within_key_validity"`, `3`).
    VoucherWindowWithinKeyValidity,
    /// Verifier key lifecycle status admits the requested issuance or verification operation (`"key_status_admits_operation"`, `4`).
    KeyStatusAdmitsOperation,
    /// Dual-signed `Base` vouchers use distinct PQ and classical attestor `verifier_key_id` values (`"dual_voucher_distinct_attestor_keys"`, `5`).
    DualVoucherDistinctAttestorKeys,
    /// Replay and deduplication key strictly on explicit `VoucherNonce` with zero signature-byte dependence (`"explicit_nonce_deduplication"`, `6`).
    ExplicitNonceDeduplication,
}

/// Two-arm boundary admission return type for [`ClaimVerifierSlotRelation`].
pub type ClaimVerifierSlotRelationAdmissionReturn =
    Result<ClaimVerifierSlotRelation, ClaimVerifierDeclarationError>;

/// Closed finality classification declaring the strictly non-irreversible lifecycle of `claim-verifier-port`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierFinalityMode {
    /// Zero irreversible state transitions and zero `reconcile` surface (`"non_irreversible"`, `1`).
    NonIrreversible,
}

/// Two-arm boundary admission return type for [`ClaimVerifierFinalityMode`].
pub type ClaimVerifierFinalityModeAdmissionReturn =
    Result<ClaimVerifierFinalityMode, ClaimVerifierDeclarationError>;

/// Closed crash-repetition classification declaring retry behavior without durable custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierCrashRepetitionMode {
    /// Safe idempotent retry without durable idempotency-store custody (`"idempotent_without_custody"`, `1`).
    IdempotentWithoutCustody,
}

/// Two-arm boundary admission return type for [`ClaimVerifierCrashRepetitionMode`].
pub type ClaimVerifierCrashRepetitionModeAdmissionReturn =
    Result<ClaimVerifierCrashRepetitionMode, ClaimVerifierDeclarationError>;

/// Closed transient failure classification enumerating the only failure flavors eligible for bounded retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierTransientFailureKind {
    /// Outside-service RPC call exceeded deadline without reaching finality (`"transport_timeout"`, `1`).
    TransportTimeout,
    /// Outside-service attestor endpoint was temporarily unreachable (`"endpoint_unavailable"`, `2`).
    EndpointUnavailable,
    /// Outside-service attestor throttled the caller (`"rate_limited"`, `3`).
    RateLimited,
}

/// Two-arm boundary admission return type for [`ClaimVerifierTransientFailureKind`].
pub type ClaimVerifierTransientFailureKindAdmissionReturn =
    Result<ClaimVerifierTransientFailureKind, ClaimVerifierDeclarationError>;

/// Closed slot identifier naming every required non-empty closed-set field in [`ClaimVerifierPlanParams`] and [`ClaimVerifierMemberDeclaration`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierDeclarationSetSlot {
    /// `supported_operations` slot (`"operation"`, `1`).
    Operation,
    /// `accepted_voucher_versions` slot (`"voucher_version"`, `2`).
    VoucherVersion,
    /// `accepted_voucher_forms` slot (`"voucher_form"`, `3`).
    VoucherForm,
    /// `admitted_proof_classes` / `accepted_proof_classes` slot (`"proof_class"`, `4`).
    ProofClass,
    /// `accepted_caip2_namespaces` slot (`"caip2_namespace"`, `5`).
    Caip2Namespace,
    /// `accepted_principal_forms` slot (`"principal_form"`, `6`).
    PrincipalForm,
    /// `admitted_verifier_key_forms` / `accepted_verifier_key_forms` slot (`"verifier_key_form"`, `7`).
    VerifierKeyForm,
    /// `accepted_tls_profile_forms` slot (`"tls_profile_form"`, `8`).
    TlsProfileForm,
    /// `accepted_proof_material_forms` slot (`"proof_material_form"`, `9`).
    ProofMaterialForm,
    /// `slot_relations` slot (`"slot_relation"`, `10`).
    SlotRelation,
    /// `required_signature_schemes` slot (`"signature_scheme"`, `11`).
    SignatureScheme,
}

/// Two-arm boundary admission return type for [`ClaimVerifierDeclarationSetSlot`].
pub type ClaimVerifierDeclarationSetSlotAdmissionReturn =
    Result<ClaimVerifierDeclarationSetSlot, ClaimVerifierDeclarationError>;

/// Closed bounded input form descriptor for voucher issuance requests (`PC-03`, `PC-04`, `PC-06`, `XA-11`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VoucherRequestInputForm {
    /// Required closed claim-voucher wire schema version.
    pub voucher_version: ClaimVerifierVoucherVersion,
    /// Target claim-voucher form descriptor (`BaseDualSigned` or `PqPureMlDsa87`).
    pub voucher_form: ClaimVoucherFormDescriptor,
    /// Target `CAIP-2` chain namespace (`Eip155` or `ChainPq`).
    pub caip2_namespace: Caip2ChainNamespace,
    /// Principal identifier width matching `caip2_namespace`.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Admitted publisher claim-proof class.
    pub proof_class: ClaimProofClassIdentifier,
    /// Required `XA-11` `0-RTT`-rejecting TLS 1.3 transport profile form descriptor.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Required memory-only single-use `VerificationSecret` proof-material form descriptor (`PC-06`).
    pub proof_material_form: SingleUseFormDescriptor,
    /// Explicit `VoucherNonce` replay-keying policy (`X33`).
    pub replay_keying_policy: VoucherReplayKeyingPolicy,
    /// First-Finder-independent upstream claim-set establishment policy (`PC-04`).
    pub claim_set_policy: ClaimSetEstablishmentPolicy,
    /// Declared upper bound on covered escrow records (`1..=MAX_COVERED_ESCROW_RECORDS`).
    pub max_covered_records: u32,
}

/// Closed bounded input form descriptor for revocable verifier-key queries (`PC-07`, `XA-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifierKeyQueryInputForm {
    /// Target `CAIP-2` chain namespace.
    pub caip2_namespace: Caip2ChainNamespace,
    /// Principal identifier width matching `caip2_namespace`.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Required `XA-11` `0-RTT`-rejecting TLS 1.3 transport profile form descriptor.
    pub tls_profile_form: TlsProfileDescriptorFormDescriptor,
    /// Target verifier key form descriptor queried from registry state.
    pub verifier_key_form: VerifierKeyFormDescriptor,
    /// Maximum number of verifier key records returned (`1..=MAX_VERIFIER_KEYS_PER_QUERY`).
    pub max_keys_returned: u16,
}

/// Closed bounded input form descriptor for dual/post-quantum voucher verification (`PC-03`, `PC-07`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VoucherVerificationInputForm {
    /// Required closed claim-voucher wire schema version.
    pub voucher_version: ClaimVerifierVoucherVersion,
    /// Target claim-voucher form descriptor.
    pub voucher_form: ClaimVoucherFormDescriptor,
    /// Target `CAIP-2` chain namespace.
    pub caip2_namespace: Caip2ChainNamespace,
    /// Principal identifier width matching `caip2_namespace`.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Mandatory post-quantum verifier key form (`MlDsa87Primary`).
    pub pq_verifier_key_form: VerifierKeyFormDescriptor,
    /// Classical dual verifier key form (`Some(BaseDualClassical)` on `BaseDualSigned`, `None` on `PqPureMlDsa87`).
    pub classical_verifier_key_form: Option<VerifierKeyFormDescriptor>,
    /// Explicit `VoucherNonce` replay-keying policy (`X33`).
    pub replay_keying_policy: VoucherReplayKeyingPolicy,
}

/// Closed bounded sum over the three `claim-verifier-port` operation input form descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierInputFormDescriptor {
    /// Input form for [`ClaimVerifierOperationKind::RequestVoucher`].
    VoucherRequest(VoucherRequestInputForm),
    /// Input form for [`ClaimVerifierOperationKind::QueryKeys`].
    KeyQuery(VerifierKeyQueryInputForm),
    /// Input form for [`ClaimVerifierOperationKind::VerifyVoucher`].
    VoucherVerification(VoucherVerificationInputForm),
}

/// Closed bounded output form descriptor for issued claim vouchers carrying zero raw proof material (`PC-03`, `PC-04`, `PC-06`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IssuedVoucherOutputForm {
    /// Closed claim-voucher wire schema version inherited from `VoucherRequestInputForm`.
    pub voucher_version: ClaimVerifierVoucherVersion,
    /// Claim-voucher form descriptor inherited from `VoucherRequestInputForm`.
    pub voucher_form: ClaimVoucherFormDescriptor,
    /// `CAIP-2` chain namespace inherited from `VoucherRequestInputForm`.
    pub caip2_namespace: Caip2ChainNamespace,
    /// Principal identifier width inherited from `VoucherRequestInputForm`.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Publisher proof class inherited from `VoucherRequestInputForm`.
    pub proof_class: ClaimProofClassIdentifier,
    /// Explicit `VoucherNonce` replay-keying policy inherited from `VoucherRequestInputForm`.
    pub replay_keying_policy: VoucherReplayKeyingPolicy,
    /// Upstream claim-set establishment policy inherited from `VoucherRequestInputForm`.
    pub claim_set_policy: ClaimSetEstablishmentPolicy,
    /// Covered escrow record ceiling inherited from `VoucherRequestInputForm`.
    pub max_covered_records: u32,
    /// Must always be `false`: raw proof material never leaves memory-only custody (`PC-06`).
    pub exposes_raw_proof_material: bool,
}

/// Closed bounded output form descriptor for queried revocable verifier keys (`PC-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct QueriedVerifierKeysOutputForm {
    /// `CAIP-2` chain namespace inherited from `VerifierKeyQueryInputForm`.
    pub caip2_namespace: Caip2ChainNamespace,
    /// Principal identifier width inherited from `VerifierKeyQueryInputForm`.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Verifier key form descriptor inherited from `VerifierKeyQueryInputForm`.
    pub verifier_key_form: VerifierKeyFormDescriptor,
    /// Key-count ceiling inherited from `VerifierKeyQueryInputForm`.
    pub max_keys_returned: u16,
}

/// Closed bounded output form descriptor for verified claim vouchers (`PC-03`, `PC-07`, `X33`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VerifiedVoucherOutputForm {
    /// Closed claim-voucher wire schema version inherited from `VoucherVerificationInputForm`.
    pub voucher_version: ClaimVerifierVoucherVersion,
    /// Claim-voucher form descriptor inherited from `VoucherVerificationInputForm`.
    pub voucher_form: ClaimVoucherFormDescriptor,
    /// `CAIP-2` chain namespace inherited from `VoucherVerificationInputForm`.
    pub caip2_namespace: Caip2ChainNamespace,
    /// Principal identifier width inherited from `VoucherVerificationInputForm`.
    pub principal_form: PrincipalIdFormDescriptor,
    /// Mandatory post-quantum verifier key form inherited from `VoucherVerificationInputForm`.
    pub pq_verifier_key_form: VerifierKeyFormDescriptor,
    /// Optional classical dual verifier key form inherited from `VoucherVerificationInputForm`.
    pub classical_verifier_key_form: Option<VerifierKeyFormDescriptor>,
    /// Explicit `VoucherNonce` replay-keying policy inherited from `VoucherVerificationInputForm`.
    pub replay_keying_policy: VoucherReplayKeyingPolicy,
}

/// Closed bounded sum over the three `claim-verifier-port` operation output form descriptors.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVerifierOutputFormDescriptor {
    /// Output form for [`ClaimVerifierOperationKind::RequestVoucher`].
    IssuedVoucher(IssuedVoucherOutputForm),
    /// Output form for [`ClaimVerifierOperationKind::QueryKeys`].
    QueriedKeys(QueriedVerifierKeysOutputForm),
    /// Output form for [`ClaimVerifierOperationKind::VerifyVoucher`].
    VerifiedVoucher(VerifiedVoucherOutputForm),
}
