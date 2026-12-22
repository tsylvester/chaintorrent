//! Execution context, move-only request and verification envelopes, pre-effect recovery errors, and output envelopes for [`super`].

use boundary_wrappers::idempotency_primitives::{ExecutionStageIdempotencyKey, InputFingerprint};
use boundary_wrappers::single_use_wrapper::{SingleUseCommitReceipt, SingleUseWrapper};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, PrincipalId,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, ClaimProofClassIdentifier, ClaimVoucherProduct,
};
use protocol_products::key_commitment::TlsProfileDescriptor;
use protocol_products::merkle_commitment::CtMerkle512Root;

use super::interface::{
    IssuedVoucherOutputForm, QueriedVerifierKeysOutputForm, VerifiedVoucherOutputForm,
    VerifierKeyQueryInputForm, VoucherRequestInputForm, VoucherVerificationInputForm,
};
use super::interface_error::ClaimVerifierDeclarationError;
use super::interface_records::{
    CalldataVerifierPublicKey, ClaimVerifierUpstreamTargetDescriptor, VerifierKeyRecord,
    VerifierKeySet, VoucherDeduplicationIdentity,
};

/// Constructor parameters for [`ClaimVerifierCallContext::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierCallContextConstructorParams {
    /// Narrowed non-`SagaRun` execution stage idempotency key.
    pub idempotency_key: ExecutionStageIdempotencyKey,
    /// Caller-injected deterministic Unix call timestamp in seconds (`>= MIN_UNIX_TIMESTAMP_SECONDS`).
    pub call_timestamp_unix_seconds: u64,
}

/// Two-arm return type for [`ClaimVerifierCallContext::try_new`].
pub type ClaimVerifierCallContextReturn =
    Result<ClaimVerifierCallContext, ClaimVerifierDeclarationError>;

/// Deterministic execution context pairing a narrowed [`ExecutionStageIdempotencyKey`] with caller-injected clock time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClaimVerifierCallContext {
    pub(super) idempotency_key: ExecutionStageIdempotencyKey,
    pub(super) call_timestamp_unix_seconds: u64,
}

/// Move-only constructor parameters for [`ClaimVoucherRequestInput::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ClaimVoucherRequestInputConstructorParams {
    /// Closed bounded voucher-request input form descriptor.
    pub input_form: VoucherRequestInputForm,
    /// Target `CAIP-2` chain identifier matching `input_form.caip2_namespace`.
    pub chain_id: Caip2ChainId,
    /// Registry contract principal matching `input_form.principal_form`.
    pub registry_contract: PrincipalId,
    /// Claimant principal matching `input_form.principal_form` and distinct from `registry_contract`.
    pub claimant_identity: PrincipalId,
    /// Non-zero `64`-byte claimant post-quantum anchor commitment.
    pub claimant_pq_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    /// Validated claimant parameter-set digest boundary product.
    pub claimant_param_set_digest: ParameterSetDigest,
    /// Publisher claim proof class matching `input_form.proof_class`.
    pub proof_class: ClaimProofClassIdentifier,
    /// First-Finder-independent upstream package target descriptor (`PC-04`).
    pub upstream_target: ClaimVerifierUpstreamTargetDescriptor,
    /// `XA-11` `0-RTT`-rejecting TLS 1.3 transport profile matching `input_form.tls_profile_form`.
    pub tls_profile: TlsProfileDescriptor,
    /// Move-only memory-only single-use `VerificationSecret` raw proof material (`PC-06`).
    pub raw_proof_material: SingleUseWrapper,
    /// Secret-safe keyed evidence fingerprint.
    pub evidence_fingerprint: InputFingerprint,
}

/// Move-only pre-effect recovery error preserving the unconsumed [`SingleUseWrapper`] when [`ClaimVoucherRequestInput::try_new`] refuses invalid inputs (`PC-06`).
pub struct ClaimVoucherRequestInputError {
    pub(super) reason: ClaimVerifierDeclarationError,
    pub(super) unconsumed: SingleUseWrapper,
}

/// Two-arm return type for [`ClaimVoucherRequestInput::try_new`].
pub type ClaimVoucherRequestInputReturn =
    Result<ClaimVoucherRequestInput, ClaimVoucherRequestInputError>;

/// Move-only validated voucher-request input envelope enforcing single-use memory-only proof custody (`PC-04`, `PC-06`, `XA-11`).
///
/// # Examples
///
/// ```
/// // Covers: PC-06, XA-11, BRANCH-REQUEST-INPUT-FORM-OR-IDENTITY-REFUSAL, BRANCH-MOVE-ONLY-DEBUG-AND-DISPLAY-FORM-ONLY
/// // Contract: ClaimVoucherRequestInput::try_new refuses zero claimant_pq_commitment, preserves raw_proof_material via into_unconsumed, and emits secret-free Debug/Display output.
/// // Arrange: ClaimVoucherRequestInputConstructorParams with secret marker "PROOF_SECRET_RAW" and all-zero claimant_pq_commitment.
/// // Act: call ClaimVoucherRequestInput::try_new, format Debug and Display on the error, inspect Error::source, and call into_unconsumed.
/// // Assert: error reason is ZeroClaimantPqCommitment, formatted diagnostics omit "PROOF_SECRET_RAW", source is Some, and recovered wrapper keeps its form descriptor.
/// use std::error::Error;
/// use boundary_wrappers::idempotency_primitives::{
///     InputFingerprint, InputFingerprintConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::{
///     KeyedDigest, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use claim_verifier_port::declaration::{
///     ClaimSetEstablishmentPolicy, ClaimVerifierDeclarationError,
///     ClaimVerifierUpstreamTargetConstructorParams, ClaimVerifierUpstreamTargetDescriptor,
///     ClaimVerifierVoucherVersion, ClaimVoucherRequestInput,
///     ClaimVoucherRequestInputConstructorParams, VoucherReplayKeyingPolicy,
///     VoucherRequestInputForm,
/// };
/// use protocol_products::deployment_identity::{
///     BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView,
///     ParameterSetDigest, ParameterSetDigestConstructorParams, ParameterSetDigestFormDescriptor,
///     ParameterSetDigestView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
///     PrincipalIdView,
/// };
/// use protocol_products::intent_and_voucher_forms::{
///     Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, ClaimProofClassIdentifier,
///     ClaimVoucherFormDescriptor,
/// };
/// use protocol_products::key_commitment::{
///     PinnedTlsProfileView, SignatureSchemeId, TlsCipherSuiteIdentifier,
///     TlsKeyExchangeGroupIdentifier, TlsPeerAuthenticationMode, TlsProfileDescriptor,
///     TlsProfileDescriptorConstructorParams, TlsProfileDescriptorFormDescriptor,
///     TlsProfileDescriptorView,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::VerificationSecret {
///     declared_byte_length: 16,
/// };
/// let proof_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let raw_proof = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: proof_form,
///     material: SingleUseMaterial::Secret(SecretWrapper::try_new(
///         SecretWrapperConstructorParams {
///             form_descriptor: secret_form,
///             secret_bytes: b"PROOF_SECRET_RAW".to_vec(),
///         },
///     )?),
/// })?;
/// let tls_profile = TlsProfileDescriptor::try_new(TlsProfileDescriptorConstructorParams {
///     form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///     view: TlsProfileDescriptorView::PinnedMlDsa87Channel(PinnedTlsProfileView {
///         primary_group: TlsKeyExchangeGroupIdentifier::SecP384r1MlKem1024,
///         fallback_floor_group: TlsKeyExchangeGroupIdentifier::X25519MlKem768,
///         cipher_suite: TlsCipherSuiteIdentifier::TlsAes256GcmSha384,
///         peer_authentication_mode: TlsPeerAuthenticationMode::PinnedPureMlDsa87,
///         classical_only_ecdhe_enabled: false,
///         kyber_draft_enabled: false,
///         fips203_ek_validation_required: true,
///         hedged_encapsulation_rng_required: true,
///         zero_rtt_early_data_enabled: false,
///         pinned_peer_scheme: SignatureSchemeId::MlDsa87,
///         pinned_mldsa87_key_commitment: [0x61_u8; BYTES64_IDENTIFIER_BYTES],
///     }),
/// })?;
/// let params = ClaimVoucherRequestInputConstructorParams {
///     input_form: VoucherRequestInputForm {
///         voucher_version: ClaimVerifierVoucherVersion::CtClaimVoucherV1,
///         voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
///         caip2_namespace: Caip2ChainNamespace::Eip155,
///         principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///         proof_class: ClaimProofClassIdentifier::Provenance,
///         tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
///         proof_material_form: proof_form,
///         replay_keying_policy: VoucherReplayKeyingPolicy::ExplicitVoucherNonce,
///         claim_set_policy: ClaimSetEstablishmentPolicy::UpstreamMetadataAtVerification,
///         max_covered_records: 16,
///     },
///     chain_id: Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
///         namespace: Caip2ChainNamespace::Eip155,
///         chain_id: 8_453,
///     })?,
///     registry_contract: PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///             bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
///         }),
///     })?,
///     claimant_identity: PrincipalId::try_new(PrincipalIdConstructorParams {
///         form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///         view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///             bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
///         }),
///     })?,
///     claimant_pq_commitment: [0_u8; BYTES64_IDENTIFIER_BYTES],
///     claimant_param_set_digest: ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
///         form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
///         view: ParameterSetDigestView {
///             bytes: [0x33_u8; BYTES64_IDENTIFIER_BYTES],
///         },
///     })?,
///     proof_class: ClaimProofClassIdentifier::Provenance,
///     upstream_target: ClaimVerifierUpstreamTargetDescriptor::try_new(
///         ClaimVerifierUpstreamTargetConstructorParams {
///             package_identifier: String::from("@chaintorrent/pkg"),
///             version_specifier_digest: [0x44_u8; BYTES64_IDENTIFIER_BYTES],
///             requested_max_covered_records: 8,
///         },
///     )?,
///     tls_profile,
///     raw_proof_material: raw_proof,
///     evidence_fingerprint: InputFingerprint::try_new(InputFingerprintConstructorParams {
///         digest: KeyedDigest {
///             bytes: [0x55_u8; BYTES64_IDENTIFIER_BYTES],
///         },
///     })?,
/// };
///
/// // Act
/// let err = ClaimVoucherRequestInput::try_new(params)
///     .expect_err("all-zero claimant_pq_commitment must be refused");
/// let debug_text = format!("{err:?}");
/// let display_text = format!("{err}");
/// let has_source = err.source().is_some();
/// let reason = err.reason().clone();
/// let recovered = err.into_unconsumed();
///
/// // Assert
/// assert_eq!(reason, ClaimVerifierDeclarationError::ZeroClaimantPqCommitment);
/// assert!(!debug_text.contains("PROOF_SECRET_RAW"));
/// assert!(!display_text.contains("PROOF_SECRET_RAW"));
/// assert!(has_source);
/// assert_eq!(recovered.form_descriptor(), proof_form);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ClaimVoucherRequestInput {
    pub(super) input_form: VoucherRequestInputForm,
    pub(super) chain_id: Caip2ChainId,
    pub(super) registry_contract: PrincipalId,
    pub(super) claimant_identity: PrincipalId,
    pub(super) claimant_pq_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    pub(super) claimant_param_set_digest: ParameterSetDigest,
    pub(super) proof_class: ClaimProofClassIdentifier,
    pub(super) upstream_target: ClaimVerifierUpstreamTargetDescriptor,
    pub(super) tls_profile: TlsProfileDescriptor,
    pub(super) raw_proof_material: SingleUseWrapper,
    pub(super) evidence_fingerprint: InputFingerprint,
}

/// Constructor parameters for [`VerifierKeyQueryInput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierKeyQueryInputConstructorParams {
    /// Closed bounded verifier-key-query input form descriptor.
    pub input_form: VerifierKeyQueryInputForm,
    /// Target `CAIP-2` chain identifier matching `input_form.caip2_namespace`.
    pub chain_id: Caip2ChainId,
    /// Registry contract principal matching `input_form.principal_form`.
    pub registry_contract: PrincipalId,
    /// `XA-11` TLS 1.3 profile matching `input_form.tls_profile_form`.
    pub tls_profile: TlsProfileDescriptor,
    /// Optional non-zero `64`-byte verifier key identifier filter.
    pub filter_verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Two-arm return type for [`VerifierKeyQueryInput::try_new`].
pub type VerifierKeyQueryInputReturn = Result<VerifierKeyQueryInput, ClaimVerifierDeclarationError>;

/// Validated verifier-key registry query input envelope (`PC-07`, `XA-11`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierKeyQueryInput {
    pub(super) input_form: VerifierKeyQueryInputForm,
    pub(super) chain_id: Caip2ChainId,
    pub(super) registry_contract: PrincipalId,
    pub(super) tls_profile: TlsProfileDescriptor,
    pub(super) filter_verifier_key_id: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

/// Move-only constructor parameters for [`ClaimVoucherVerificationInput::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct ClaimVoucherVerificationInputConstructorParams {
    /// Closed bounded voucher-verification input form descriptor.
    pub input_form: VoucherVerificationInputForm,
    /// Move-only single-use `CT-CLAIM-VOUCHER-V1` voucher product to verify.
    pub voucher: ClaimVoucherProduct,
    /// Registered revocable verifier key set queried from chain state (`PC-07`).
    pub registered_keys: VerifierKeySet,
    /// Post-quantum `ML-DSA-87` calldata verifier public key.
    pub pq_calldata_public_key: CalldataVerifierPublicKey,
    /// Classical dual calldata verifier public key (`Some` on `BaseDualSigned`, `None` on `PqPureMlDsa87`).
    pub classical_calldata_public_key: Option<CalldataVerifierPublicKey>,
}

/// Move-only pre-effect recovery error preserving the unconsumed [`ClaimVoucherProduct`] when [`ClaimVoucherVerificationInput::try_new`] refuses invalid inputs.
pub struct ClaimVoucherVerificationInputError {
    pub(super) reason: ClaimVerifierDeclarationError,
    pub(super) unconsumed: Box<ClaimVoucherProduct>,
}

/// Two-arm return type for [`ClaimVoucherVerificationInput::try_new`].
pub type ClaimVoucherVerificationInputReturn =
    Result<ClaimVoucherVerificationInput, ClaimVoucherVerificationInputError>;

/// Move-only validated voucher-verification input envelope (`PC-03`, `PC-07`).
pub struct ClaimVoucherVerificationInput {
    pub(super) input_form: VoucherVerificationInputForm,
    pub(super) voucher: ClaimVoucherProduct,
    pub(super) registered_keys: VerifierKeySet,
    pub(super) pq_calldata_public_key: CalldataVerifierPublicKey,
    pub(super) classical_calldata_public_key: Option<CalldataVerifierPublicKey>,
}

/// Closed move-only payload body partitioning the three cohesive operations behind `IClaimVerifierPort`.
pub enum ClaimVerifierPayloadBody {
    /// Voucher issuance request envelope.
    VoucherRequest(ClaimVoucherRequestInput),
    /// Verifier key registry query envelope.
    KeyQuery(VerifierKeyQueryInput),
    /// Voucher dual/post-quantum verification envelope.
    VoucherVerification(ClaimVoucherVerificationInput),
}

/// Move-only `claim-verifier-port` family call payload pairing [`ClaimVerifierCallContext`] with [`ClaimVerifierPayloadBody`].
pub struct ClaimVerifierPayload {
    /// Deterministic execution context with narrowed idempotency key and caller clock timestamp.
    pub context: ClaimVerifierCallContext,
    /// Move-only operation-specific request body.
    pub body: ClaimVerifierPayloadBody,
}

/// Move-only constructor parameters for [`IssuedClaimVoucherOutput::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct IssuedClaimVoucherOutputConstructorParams {
    /// Closed bounded issued-voucher output form descriptor (`exposes_raw_proof_material == false`).
    pub output_form: IssuedVoucherOutputForm,
    /// Issued move-only single-use `CT-CLAIM-VOUCHER-V1` voucher product.
    pub voucher: ClaimVoucherProduct,
    /// Signature-byte-independent explicit `VoucherNonce` deduplication identity (`X33`).
    pub deduplication_identity: VoucherDeduplicationIdentity,
    /// Narrowed `CT-MERKLE-512-4K-V1` claim-set commitment root.
    pub claim_set_root: CtMerkle512Root,
    /// Count of escrowed records committed under `claim_set_root` (`1..=output_form.max_covered_records`).
    pub covered_record_count: u32,
    /// Active `MlDsa87Primary` signing verifier key record.
    pub signing_pq_key: VerifierKeyRecord,
    /// Active `BaseDualClassical` signing verifier key record (`Some` on `BaseDualSigned`, `None` on `PqPureMlDsa87`).
    pub signing_classical_key: Option<VerifierKeyRecord>,
    /// Secret-free `OutputEmission` consumption receipt proving single-use raw proof material was consumed (`PC-06`).
    pub proof_material_commit_receipt: SingleUseCommitReceipt,
}

/// Move-only pre-effect recovery error preserving the unconsumed [`ClaimVoucherProduct`] when [`IssuedClaimVoucherOutput::try_new`] refuses invalid outputs.
pub struct IssuedClaimVoucherOutputError {
    pub(super) reason: ClaimVerifierDeclarationError,
    pub(super) unconsumed: Box<ClaimVoucherProduct>,
}

/// Two-arm return type for [`IssuedClaimVoucherOutput::try_new`].
pub type IssuedClaimVoucherOutputReturn =
    Result<IssuedClaimVoucherOutput, IssuedClaimVoucherOutputError>;

/// Move-only validated voucher-issuance output carrying zero raw proof material (`PC-03`, `PC-06`, `PC-07`, `X33`).
pub struct IssuedClaimVoucherOutput {
    pub(super) output_form: IssuedVoucherOutputForm,
    pub(super) voucher: ClaimVoucherProduct,
    pub(super) deduplication_identity: VoucherDeduplicationIdentity,
    pub(super) claim_set_root: CtMerkle512Root,
    pub(super) covered_record_count: u32,
    pub(super) signing_pq_key: VerifierKeyRecord,
    pub(super) signing_classical_key: Option<VerifierKeyRecord>,
    pub(super) proof_material_commit_receipt: SingleUseCommitReceipt,
}

/// Constructor parameters for [`VerifierKeyQueryOutput::try_new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierKeyQueryOutputConstructorParams {
    /// Closed bounded queried-keys output form descriptor.
    pub output_form: QueriedVerifierKeysOutputForm,
    /// Validated bounded verifier key set matching `output_form`.
    pub keys: VerifierKeySet,
}

/// Two-arm return type for [`VerifierKeyQueryOutput::try_new`].
pub type VerifierKeyQueryOutputReturn =
    Result<VerifierKeyQueryOutput, ClaimVerifierDeclarationError>;

/// Validated verifier-key registry query output envelope (`PC-07`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifierKeyQueryOutput {
    pub(super) output_form: QueriedVerifierKeysOutputForm,
    pub(super) keys: VerifierKeySet,
}

/// Move-only constructor parameters for [`VerifiedClaimVoucherOutput::try_new`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct VerifiedClaimVoucherOutputConstructorParams {
    /// Closed bounded verified-voucher output form descriptor.
    pub output_form: VerifiedVoucherOutputForm,
    /// Verified successor move-only single-use `CT-CLAIM-VOUCHER-V1` voucher product.
    pub voucher: ClaimVoucherProduct,
    /// Signature-byte-independent explicit `VoucherNonce` deduplication identity (`X33`).
    pub deduplication_identity: VoucherDeduplicationIdentity,
    /// Verified publisher claim proof class.
    pub proof_class: ClaimProofClassIdentifier,
    /// Narrowed `CT-MERKLE-512-4K-V1` claim-set commitment root.
    pub claim_set_root: CtMerkle512Root,
    /// Non-revoked `MlDsa87Primary` verified key record.
    pub verified_pq_key: VerifierKeyRecord,
    /// Non-revoked `BaseDualClassical` verified key record (`Some` on `BaseDualSigned`, `None` on `PqPureMlDsa87`).
    pub verified_classical_key: Option<VerifierKeyRecord>,
}

/// Move-only pre-effect recovery error preserving the unconsumed [`ClaimVoucherProduct`] when [`VerifiedClaimVoucherOutput::try_new`] refuses invalid outputs.
pub struct VerifiedClaimVoucherOutputError {
    pub(super) reason: ClaimVerifierDeclarationError,
    pub(super) unconsumed: Box<ClaimVoucherProduct>,
}

/// Two-arm return type for [`VerifiedClaimVoucherOutput::try_new`].
pub type VerifiedClaimVoucherOutputReturn =
    Result<VerifiedClaimVoucherOutput, VerifiedClaimVoucherOutputError>;

/// Move-only validated voucher-verification output envelope carrying non-revoked verifier key records (`PC-03`, `PC-07`, `X33`).
pub struct VerifiedClaimVoucherOutput {
    pub(super) output_form: VerifiedVoucherOutputForm,
    pub(super) voucher: ClaimVoucherProduct,
    pub(super) deduplication_identity: VoucherDeduplicationIdentity,
    pub(super) proof_class: ClaimProofClassIdentifier,
    pub(super) claim_set_root: CtMerkle512Root,
    pub(super) verified_pq_key: VerifierKeyRecord,
    pub(super) verified_classical_key: Option<VerifierKeyRecord>,
}

/// Closed move-only output body partitioning the three cohesive operations behind `IClaimVerifierPort`.
pub enum ClaimVerifierOutputBody {
    /// Voucher issuance output envelope.
    IssuedVoucher(IssuedClaimVoucherOutput),
    /// Verifier key registry query output envelope.
    QueriedKeys(VerifierKeyQueryOutput),
    /// Voucher verification output envelope.
    VerifiedVoucher(VerifiedClaimVoucherOutput),
}

/// Move-only `claim-verifier-port` family call output wrapping [`ClaimVerifierOutputBody`].
pub struct ClaimVerifierOutput {
    /// Move-only operation-specific output body.
    pub body: ClaimVerifierOutputBody,
}
