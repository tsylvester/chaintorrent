//! Uniquely owned secret-free [`ClaimVerifierDeclarationError`] surface and `test-support` strategy aliases and regression fixture for [`super`].

#[cfg(any(test, feature = "test-support"))]
use proptest::prelude::BoxedStrategy;

use boundary_wrappers::single_use_wrapper::{SingleUseCommitMode, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
};
use protocol_products::key_commitment::{
    KeyCommitmentError, SignatureSchemeId, TlsProfileDescriptorFormDescriptor,
};

use super::interface::{
    ClaimVerifierDeclarationSetSlot, ClaimVerifierDomain, VerifierKeyFormDescriptor,
    VerifierKeyStatus,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_records::{
    ClaimVerifierMemberDeclaration, ClaimVerifierPlanParams, VerifierKeyRecord, VerifierKeySet,
    VoucherDeduplicationIdentity,
};

/// Uniquely owned secret-free typed validation error for [`super`].
///
/// # Examples
///
/// ```
/// // Covers: PC-07, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// // Contract: Display renders secret-free diagnostics and std::error::Error::source delegates solely on KeyCommitment.
/// // Arrange: one leaf UnknownU8WireCode error and one wrapped KeyCommitment error.
/// // Act: format both errors via Display and inspect std::error::Error::source.
/// // Assert: Display includes canonical domain/wire metadata; source is None for leaf variants and Some for KeyCommitment.
/// use std::error::Error;
/// use claim_verifier_port::declaration::{
///     ClaimVerifierDeclarationError, ClaimVerifierDomain,
/// };
/// use protocol_products::key_commitment::KeyCommitmentError;
///
/// // Arrange
/// let leaf = ClaimVerifierDeclarationError::UnknownU8WireCode {
///     domain: ClaimVerifierDomain::VerifierKeyStatus,
///     wire_code: 0,
/// };
/// let wrapped = ClaimVerifierDeclarationError::KeyCommitment(
///     KeyCommitmentError::EmptyProductEncoding,
/// );
///
/// // Act
/// let leaf_msg = leaf.to_string();
/// let wrapped_msg = wrapped.to_string();
///
/// // Assert
/// assert!(leaf_msg.contains("verifier_key_status"));
/// assert!(leaf_msg.contains('0'));
/// assert!(leaf.source().is_none());
/// assert!(!wrapped_msg.is_empty());
/// assert!(wrapped.source().is_some());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimVerifierDeclarationError {
    /// Underlying [`KeyCommitmentError`] surfaced unchanged from `SignatureSchemeId::frame_commitment_preimage`.
    KeyCommitment(KeyCommitmentError),
    /// Boundary text matched no declared canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Closed domain owning the rejected identifier spelling.
        domain: ClaimVerifierDomain,
        /// Unrecognized boundary text supplied by the caller.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code was `0_u8` or outside the declared `1_u8..=N_u8` range of `domain`.
    UnknownU8WireCode {
        /// Closed domain owning the rejected wire code.
        domain: ClaimVerifierDomain,
        /// Unrecognized `u8` wire code supplied by the caller.
        wire_code: u8,
    },
    /// Validity window start timestamp was `0_u64`, below [`super::MIN_UNIX_TIMESTAMP_SECONDS`].
    ZeroValidityWindowStart,
    /// Validity window end timestamp was less than or equal to start timestamp.
    InvalidValidityWindowRange {
        /// Start Unix timestamp in seconds.
        valid_from_unix_seconds: u64,
        /// End Unix timestamp in seconds.
        valid_until_unix_seconds: u64,
    },
    /// All-zero `64`-byte `verifier_key_id` was refused.
    ZeroVerifierKeyId,
    /// All-zero `64`-byte `CT-KEY-COMMIT-V1` `key_commitment` was refused.
    ZeroVerifierKeyCommitment,
    /// Signature scheme is not admitted by `key_form`.
    SchemeDisallowedForKeyForm {
        /// Closed verifier key form descriptor enforcing scheme admission.
        key_form: VerifierKeyFormDescriptor,
        /// Rejected signature scheme identifier.
        scheme_id: SignatureSchemeId,
    },
    /// Verifier key set contained zero records.
    EmptyVerifierKeySet,
    /// Verifier key set exceeded [`super::MAX_VERIFIER_KEYS_PER_QUERY`].
    VerifierKeySetExceedsMaximum {
        /// Actual number of supplied records.
        actual_count: usize,
        /// Maximum permitted number of records (`256`).
        max_count: usize,
    },
    /// Duplicate `verifier_key_id` appeared in a verifier key set or across dual signing/verified keys.
    DuplicateVerifierKeyId,
    /// `CAIP-2` chain namespace disagreed with `PrincipalIdFormDescriptor` width.
    NamespacePrincipalFormMismatch {
        /// Supplied `CAIP-2` chain namespace.
        namespace: Caip2ChainNamespace,
        /// Supplied principal form descriptor.
        principal_form: PrincipalIdFormDescriptor,
    },
    /// Upstream package identifier was empty.
    EmptyUpstreamPackageIdentifier,
    /// Upstream package identifier exceeded [`super::MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES`].
    UpstreamPackageIdentifierExceedsMaximum {
        /// Actual UTF-8 byte length supplied.
        actual_bytes: usize,
        /// Maximum permitted byte length (`256`).
        max_bytes: usize,
    },
    /// Upstream package identifier contained a non-ASCII, whitespace, or control byte.
    InvalidUpstreamPackageIdentifierCharacter {
        /// Zero-based byte offset of the first disallowed byte.
        byte_offset: usize,
    },
    /// All-zero `64`-byte upstream version-specifier digest was refused.
    ZeroVersionSpecifierDigest,
    /// Covered escrow record count fell outside declared `[min_count, max_count]` bounds.
    CoveredRecordCountOutOfBounds {
        /// Actual record count supplied.
        actual_count: u32,
        /// Inclusive minimum permitted record count.
        min_count: u32,
        /// Inclusive maximum permitted record count.
        max_count: u32,
    },
    /// Calldata verifier public-key bytes were empty or all-zero.
    ZeroCalldataPublicKeyBytes {
        /// Target signature scheme for the rejected calldata public key.
        scheme_id: SignatureSchemeId,
    },
    /// Call deadline fell outside `[MIN_CALL_DEADLINE_MILLIS, MAX_CALL_DEADLINE_MILLIS]`.
    CallDeadlineOutOfBounds {
        /// Actual deadline in milliseconds.
        actual_millis: u64,
        /// Inclusive minimum deadline in milliseconds (`100`).
        min_millis: u64,
        /// Inclusive maximum deadline in milliseconds (`300_000`).
        max_millis: u64,
    },
    /// Retry attempt count exceeded [`super::MAX_RETRY_ATTEMPTS`].
    RetryAttemptsExceedMaximum {
        /// Actual retry attempt count supplied.
        actual_attempts: u8,
        /// Maximum permitted retry attempts (`5`).
        max_attempts: u8,
    },
    /// Verifier key query ceiling fell outside `[MIN_VERIFIER_KEYS_PER_QUERY, MAX_VERIFIER_KEYS_PER_QUERY]`.
    VerifierKeyQueryLimitOutOfBounds {
        /// Actual key-query limit supplied.
        actual_limit: u16,
        /// Inclusive minimum limit (`1`).
        min_limit: u16,
        /// Inclusive maximum limit (`256`).
        max_limit: u16,
    },
    /// Proof-material byte bound fell outside `[MIN_PROOF_MATERIAL_BYTES, max_bytes]`.
    ProofMaterialByteLimitOutOfBounds {
        /// Actual proof-material byte count supplied.
        actual_bytes: usize,
        /// Inclusive minimum byte length (`1`).
        min_bytes: usize,
        /// Inclusive maximum byte length.
        max_bytes: usize,
    },
    /// Upstream-target byte bound fell outside `[MIN_UPSTREAM_PACKAGE_IDENTIFIER_BYTES, MAX_UPSTREAM_PACKAGE_IDENTIFIER_BYTES]`.
    UpstreamTargetByteLimitOutOfBounds {
        /// Actual upstream-target byte ceiling supplied.
        actual_bytes: usize,
        /// Inclusive minimum byte ceiling (`1`).
        min_bytes: usize,
        /// Inclusive maximum byte ceiling (`256`).
        max_bytes: usize,
    },
    /// Voucher TTL ceiling fell outside `[MIN_VOUCHER_TTL_SECONDS, MAX_VOUCHER_TTL_SECONDS]`.
    VoucherTtlOutOfBounds {
        /// Actual voucher TTL ceiling in seconds.
        actual_seconds: u64,
        /// Inclusive minimum TTL in seconds (`60`).
        min_seconds: u64,
        /// Inclusive maximum TTL in seconds (`86_400`).
        max_seconds: u64,
    },
    /// Required closed-set slot in plan parameters or member declaration was empty.
    EmptyDeclarationSet {
        /// Exact required slot that was left empty.
        slot: ClaimVerifierDeclarationSetSlot,
    },
    /// Mandatory [`VerifierKeyFormDescriptor::MlDsa87Primary`] key form was omitted.
    MissingMandatoryMlDsa87KeyForm,
    /// Mandatory [`VerifierKeyFormDescriptor::BaseDualClassical`] key form was omitted for `Base` / `Eip155`.
    MissingClassicalDualKeyForm,
    /// Voucher form conflicted with the paired or declared `CAIP-2` namespace.
    VoucherFormNamespaceMismatch {
        /// Voucher form requiring a specific `CAIP-2` namespace.
        voucher_form: ClaimVoucherFormDescriptor,
        /// Conflicting or missing `CAIP-2` namespace.
        namespace: Caip2ChainNamespace,
    },
    /// Voucher form conflicted with the paired or declared `PrincipalIdFormDescriptor`.
    VoucherFormPrincipalMismatch {
        /// Voucher form requiring a specific principal width.
        voucher_form: ClaimVoucherFormDescriptor,
        /// Conflicting or missing principal form descriptor.
        principal_form: PrincipalIdFormDescriptor,
    },
    /// Proof-material form was not an unscoped memory-only `VerificationSecret` single-use form (`PC-06`).
    InvalidProofMaterialForm {
        /// Rejected single-use form descriptor.
        form_descriptor: SingleUseFormDescriptor,
    },
    /// Mandatory [`SignatureSchemeId::MlDsa87`] inner scheme was omitted from member declaration.
    MissingMandatoryMlDsa87Scheme,
    /// At least one classical inner signature scheme was omitted when `BaseDualSigned` is accepted.
    MissingClassicalDualScheme,
    /// Member declaration asserted `performs_irreversible_side_effect == true` on non-irreversible `claim-verifier-port`.
    IrreversibleSideEffectDisallowed,
    /// Member declaration asserted `refusal_can_follow_own_effect == true` on non-irreversible `claim-verifier-port`.
    RefusalAfterEffectDisallowed,
    /// Call execution timestamp was `0_u64`, below [`super::MIN_UNIX_TIMESTAMP_SECONDS`].
    ZeroCallTimestamp,
    /// Supplied `Caip2ChainId` namespace disagreed with the form descriptor's declared namespace.
    Caip2NamespaceMismatch {
        /// Expected `CAIP-2` chain namespace from the form descriptor.
        expected_namespace: Caip2ChainNamespace,
        /// Actual `CAIP-2` chain namespace carried by the input or output.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Supplied `PrincipalId` form disagreed with the form descriptor's declared principal form.
    PrincipalFormMismatch {
        /// Expected principal form descriptor.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual principal form descriptor.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Claimant principal matched the registry contract principal.
    ClaimantMatchesRegistryContract,
    /// All-zero `64`-byte `claimant_pq_commitment` was refused.
    ZeroClaimantPqCommitment,
    /// Supplied publisher proof class disagreed with `input_form.proof_class`.
    ProofClassMismatch {
        /// Expected proof class from the form descriptor.
        expected_class: ClaimProofClassIdentifier,
        /// Actual proof class supplied.
        actual_class: ClaimProofClassIdentifier,
    },
    /// Supplied `TlsProfileDescriptor` form disagreed with `input_form.tls_profile_form`.
    TlsProfileFormMismatch {
        /// Expected `XA-11` TLS profile form descriptor.
        expected_form: TlsProfileDescriptorFormDescriptor,
        /// Actual `XA-11` TLS profile form descriptor.
        actual_form: TlsProfileDescriptorFormDescriptor,
    },
    /// Supplied `SingleUseWrapper` proof-material form disagreed with `input_form.proof_material_form`.
    ProofMaterialFormMismatch {
        /// Expected single-use proof-material form descriptor.
        expected_form: SingleUseFormDescriptor,
        /// Actual single-use proof-material form descriptor.
        actual_form: SingleUseFormDescriptor,
    },
    /// Supplied `ClaimVoucherProduct` form disagreed with the envelope form descriptor.
    VoucherFormMismatch {
        /// Expected claim-voucher form descriptor.
        expected_form: ClaimVoucherFormDescriptor,
        /// Actual claim-voucher form descriptor.
        actual_form: ClaimVoucherFormDescriptor,
    },
    /// Verifier key form disagreed with the expected key form descriptor.
    VerifierKeyFormMismatch {
        /// Expected verifier key form descriptor.
        expected_form: VerifierKeyFormDescriptor,
        /// Actual verifier key form descriptor.
        actual_form: VerifierKeyFormDescriptor,
    },
    /// Supplied optional `filter_verifier_key_id` was all-zero.
    ZeroFilterVerifierKeyId,
    /// Classical dual key form was supplied on a pure `PqPureMlDsa87` verification or output form.
    UnexpectedClassicalDualKeyForm {
        /// Unexpected classical key form descriptor supplied.
        actual_form: VerifierKeyFormDescriptor,
    },
    /// Classical dual calldata verifier public key was omitted for `BaseDualSigned`.
    MissingClassicalCalldataPublicKey,
    /// Classical dual calldata verifier public key was supplied for `PqPureMlDsa87`.
    UnexpectedClassicalCalldataPublicKey,
    /// Post-quantum calldata verifier public key did not use `SignatureSchemeId::MlDsa87`.
    NonMlDsa87PqCalldataKey {
        /// Actual non-`ML-DSA-87` signature scheme supplied.
        actual_scheme: SignatureSchemeId,
    },
    /// Classical dual calldata verifier public key did not use a classical signature scheme.
    NonClassicalDualCalldataKey {
        /// Actual non-classical signature scheme supplied.
        actual_scheme: SignatureSchemeId,
    },
    /// Classical dual calldata key reused the post-quantum calldata key's `verifier_key_id`.
    DuplicateDualCalldataKeyId,
    /// `VoucherDeduplicationIdentity::verifier_key_id` disagreed with the PQ signing or verified key record.
    DeduplicationVerifierKeyIdMismatch,
    /// Issued voucher output form asserted `exposes_raw_proof_material == true` in violation of `PC-06`.
    RawProofExposureDisallowed,
    /// Proof-material consumption receipt did not use `SingleUseCommitMode::OutputEmission`.
    InvalidProofMaterialCommitMode {
        /// Actual single-use commit mode observed on the receipt.
        actual_mode: SingleUseCommitMode,
    },
    /// Voucher issuance output carried a non-`Active` signing verifier key record (`PC-07`).
    SigningKeyNotActive {
        /// Non-active verifier key status observed.
        status: VerifierKeyStatus,
    },
    /// Voucher verification output carried a `Revoked` verifier key record (`PC-07`).
    VerifiedKeyRevoked,
    /// Classical dual signing or verified key record was omitted for `BaseDualSigned`.
    MissingDualVerifierKeyRecord,
    /// Classical dual signing or verified key record was supplied for `PqPureMlDsa87`.
    UnexpectedDualVerifierKeyRecord,
    /// Queried key set size exceeded `output_form.max_keys_returned`.
    QueriedKeyCountExceedsFormLimit {
        /// Actual number of returned verifier key records.
        actual_count: usize,
        /// Maximum permitted count declared on `output_form`.
        max_count: usize,
    },
}

/// Internal validation check return alias shared across declaration constructors.
pub(super) type InternalCheckReturn = Result<(), ClaimVerifierDeclarationError>;

/// Persisted fuzz-reduced regression fixture replayed ahead of seeded `proptest` generation (`PC-03`, `PC-04`, `PC-06`, `PC-07`, `XA-11`, `X33`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClaimVerifierDeclarationRegressionCase {
    /// Raw untrusted boundary input bytes replayed across closed admissions and value constructors.
    pub raw_input: Vec<u8>,
}

/// Named `proptest` strategy return alias for [`VerifierKeyRecord`].
#[cfg(any(test, feature = "test-support"))]
pub type VerifierKeyRecordStrategy = BoxedStrategy<VerifierKeyRecord>;

/// Named `proptest` strategy return alias for [`VerifierKeySet`].
#[cfg(any(test, feature = "test-support"))]
pub type VerifierKeySetStrategy = BoxedStrategy<VerifierKeySet>;

/// Named `proptest` strategy return alias for [`VoucherDeduplicationIdentity`].
#[cfg(any(test, feature = "test-support"))]
pub type VoucherDeduplicationIdentityStrategy = BoxedStrategy<VoucherDeduplicationIdentity>;

/// Named `proptest` strategy return alias for [`ClaimVerifierPlanParams`].
#[cfg(any(test, feature = "test-support"))]
pub type ClaimVerifierPlanParamsStrategy = BoxedStrategy<ClaimVerifierPlanParams>;

/// Named `proptest` strategy return alias for [`ClaimVerifierMemberDeclaration`].
#[cfg(any(test, feature = "test-support"))]
pub type ClaimVerifierMemberDeclarationStrategy = BoxedStrategy<ClaimVerifierMemberDeclaration>;

/// Named `proptest` strategy return alias for shrinking malformed boundary inputs.
#[cfg(any(test, feature = "test-support"))]
pub type MalformedDeclarationInputStrategy = BoxedStrategy<Vec<u8>>;
