//! Public named error-reference aliases, concrete-independent domain, disposition, capability, recovery, refusal-kind, rejection-reason, and single-use-input-kind identifiers, narrowed disposition subsets, single-use input descriptors and carriers, and public re-exports for [`super`].

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyFormDescriptor, PieceGroupKeyFormDescriptor, SingleUseEncapsulatedKeyProduct,
    SingleUsePieceGroupKeyProduct,
};
use protocol_products::credential_forms::{IssuanceSecretFormDescriptor, IssuanceSecretProduct};
use protocol_products::deployment_identity::{DeploymentIdFormDescriptor, SingleUseDeploymentId};
use protocol_products::envelope_and_pop_forms::{WrapCoinsFormDescriptor, WrapCoinsProduct};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, ClaimVoucherProduct, SignedIntentFormDescriptor,
    SignedIntentProduct,
};

pub use super::interface_error::{
    AmbiguousLiveLeaseConflictErrorParams, PostEffectMemberErrorParams, PreEffectMemberErrorParams,
    PreEffectRefusalErrorParams, PublishStageError, PublishStageErrorBuildError,
    PublishStageErrorBuildErrorParts, PublishStageErrorBuildReturn, PublishStageErrorCause,
    PublishStageErrorConstructorParams, PublishStageErrorValidationError,
    PublishStagePreEffectRefusalDetail, PublishStageRefusalDetail,
    PublishStageSettledRefusalDetail, SettledRefusalErrorParams,
};

/// Uniquely owned thread-safe opaque concrete or adapter member error (zero `Arc` or `Rc`).
pub type BoxedMemberError = Box<dyn Error + Send + Sync + 'static>;

/// Borrowed reference to a thread-safe opaque member error.
pub type DynSendSyncErrorRef<'a> = &'a (dyn Error + Send + Sync + 'static);

/// Borrowed reference returned by [`std::error::Error::source`].
pub type DynErrorSourceRef<'a> = &'a (dyn Error + 'static);

/// Closed identifier domain typing unknown-spelling boundary refusals in [`PublishStageErrorValidationError::UnknownIdentifierName`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageErrorDomain {
    /// Domain classifier itself ([`PublishStageErrorDomain`], `"domain"`).
    Domain,
    /// Failure disposition classifier ([`PublishStageDisposition`], `"disposition"`).
    Disposition,
    /// Concrete-independent failed capability classifier ([`PublishStageFailedCapability`], `"failed_capability"`).
    FailedCapability,
    /// Concrete-independent safe recovery action ([`PublishStageRecoveryAction`], `"recovery_action"`).
    RecoveryAction,
    /// Family refusal-detail discriminant ([`PublishStageRefusalDetailKind`], `"refusal_detail_kind"`).
    RefusalDetailKind,
    /// Claim-voucher rejection reason ([`ClaimVoucherRejectionReason`], `"claim_voucher_rejection_reason"`).
    ClaimVoucherRejectionReason,
    /// Key-hierarchy rejection reason ([`KeyHierarchyRejectionReason`], `"key_hierarchy_rejection_reason"`).
    KeyHierarchyRejectionReason,
    /// Content-terms rejection reason ([`ContentTermsRejectionReason`], `"content_terms_rejection_reason"`).
    ContentTermsRejectionReason,
    /// Single-use input kind classifier ([`PublishStageSingleUseInputKind`], `"single_use_input_kind"`).
    SingleUseInputKind,
}

/// Two-arm boundary admission return type for [`PublishStageErrorDomain`].
pub type PublishStageErrorDomainAdmissionReturn =
    Result<PublishStageErrorDomain, PublishStageErrorValidationError>;

/// Closed concrete-independent failure disposition gating move recovery of unconsumed single-use publisher issuance and key inputs (`PC-01`..`PC-03`, `CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, PC-01, PC-02, PC-03, XA-04, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY, BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE
/// // Contract: PublishStageDisposition admits canonical spellings, refuses unknown spellings, permits single-use recovery solely on pre-effect dispositions, and PublishStageRecoveryAction emits secret-free guidance.
/// // Arrange: canonical spelling "pre_effect_failure", unknown spelling "unknown_disposition", SettledPostEffectFailure, and PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite.
/// // Act: admit both spellings via try_from_name, query permits_single_use_recovery, and query guidance_message.
/// // Assert: pre-effect spelling admits PreEffectFailure with permits_single_use_recovery() == true, unknown spelling returns UnknownIdentifierName for Disposition, settled forbids recovery, and guidance is non-empty.
/// use publish_stage_port::error::{
///     PublishStageDisposition, PublishStageErrorDomain, PublishStageErrorValidationError,
///     PublishStageRecoveryAction,
/// };
///
/// // Arrange
/// let valid_spelling = "pre_effect_failure";
/// let invalid_spelling = "unknown_disposition";
///
/// // Act
/// let admitted = PublishStageDisposition::try_from_name(valid_spelling)?;
/// let refused = PublishStageDisposition::try_from_name(invalid_spelling);
/// let pre_effect_permits = admitted.permits_single_use_recovery();
/// let settled_permits =
///     PublishStageDisposition::SettledPostEffectFailure.permits_single_use_recovery();
/// let guidance = PublishStageRecoveryAction::VerifyPublisherDerivationSeedAndSuite.guidance_message();
///
/// // Assert
/// assert_eq!(admitted, PublishStageDisposition::PreEffectFailure);
/// assert_eq!(admitted.name(), "pre_effect_failure");
/// assert_eq!(
///     refused,
///     Err(PublishStageErrorValidationError::UnknownIdentifierName {
///         domain: PublishStageErrorDomain::Disposition,
///         unrecognized_name: String::from("unknown_disposition"),
///     })
/// );
/// assert!(pre_effect_permits);
/// assert!(!settled_permits);
/// assert!(!guidance.is_empty());
/// Ok::<(), PublishStageErrorValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageDisposition {
    /// Payload or service refusal with no irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible publication effect enters in-flight store custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an irreversible publication effect settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an irreversible publication effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`PublishStageDisposition`].
pub type PublishStageDispositionAdmissionReturn =
    Result<PublishStageDisposition, PublishStageErrorValidationError>;

/// Closed concrete-independent publish-stage capability identifier diagnosing which capability failed without naming any concrete or adapter (`XA-04`, `PC-01`..`PC-03`, `CR-05`, `LC-03`, `LI-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageFailedCapability {
    /// Family dispatch and member-selection verification (`"family_dispatch"`).
    FamilyDispatch,
    /// Input or output receipt form validation (`"receipt_validation"`).
    ReceiptValidation,
    /// Explicit publisher authority proof and claim-voucher verification (`"publisher_authority_verification"`).
    PublisherAuthorityVerification,
    /// Option H1 `KMAC256` publisher key-derivation hierarchy or First Finder random key generation (`"publisher_key_derivation"`).
    PublisherKeyDerivation,
    /// Launch-stage `LC-03` `Base` versus `Chain_PQ` catalog policy admission (`"catalog_policy_admission"`).
    CatalogPolicyAdmission,
    /// Mandatory `LI-01` `ContentTermsProduct` binding and obligation verification (`"content_terms_binding"`).
    ContentTermsBinding,
    /// `FF-09` dependency-closure verification and escrow bootstrap (`"escrow_closure_bootstrap"`).
    EscrowClosureBootstrap,
    /// Deployment metadata, Day-1 `pq_key_commitment`, and header sidecar registration (`"metadata_and_sidecar_registration"`).
    MetadataAndSidecarRegistration,
    /// `R10` dynamic pricing update and unbounded discretionary entitlement minting (`"dynamic_pricing_and_minting"`).
    DynamicPricingAndMinting,
    /// Durable idempotency lease, fencing token, and outcome custody (`"idempotency_custody"`).
    IdempotencyCustody,
}

/// Two-arm boundary admission return type for [`PublishStageFailedCapability`].
pub type PublishStageFailedCapabilityAdmissionReturn =
    Result<PublishStageFailedCapability, PublishStageErrorValidationError>;

/// Closed concrete-independent safe recovery action projecting secret-free actionable guidance (`XA-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageRecoveryAction {
    /// Align plan parameters and declarations with admitted compatibility forms, then retry (`"align_plan_declaration_and_retry"`).
    AlignPlanDeclarationAndRetry,
    /// Obtain a valid explicit publisher authority proof for the target asset and retry (`"obtain_valid_publisher_authority_proof"`).
    ObtainValidPublisherAuthorityProof,
    /// Verify the publisher derivation seed, lineage posture, and suite KDF alignment (`"verify_publisher_derivation_seed_and_suite"`).
    VerifyPublisherDerivationSeedAndSuite,
    /// Select an admitted `Base` public or dogfood catalog policy or publish on `Chain_PQ` (`"select_admitted_catalog_policy_or_chain_pq"`).
    SelectAdmittedCatalogPolicyOrChainPq,
    /// Attach a compliant `LI-01` `ContentTermsProduct` matching the catalog tier and retry (`"attach_compliant_content_terms_and_retry"`).
    AttachCompliantContentTermsAndRetry,
    /// Submit the First Finder escrow deployment without publisher rights or maintainer commitments (`"submit_escrow_deployment_without_publisher_rights"`).
    SubmitEscrowDeploymentWithoutPublisherRights,
    /// Provide a fresh valid `CT-CLAIM-VOUCHER-V1` claim voucher with an unspent `voucher_nonce` (`"provide_fresh_claim_voucher_and_nonce"`).
    ProvideFreshClaimVoucherAndNonce,
    /// Register the required Day-1 `bytes64` `pq_key_commitment` on `Base` and retry (`"register_day_one_pq_key_commitment_and_retry"`).
    RegisterDayOnePqKeyCommitmentAndRetry,
    /// Reconcile the in-flight publication lease through `reconcile` before retrying (`"reconcile_in_flight_publication_lease"`).
    ReconcileInFlightPublicationLease,
    /// Inspect concrete member diagnostics and escalate to operations (`"inspect_member_diagnostics_and_escalate"`).
    InspectMemberDiagnosticsAndEscalate,
}

/// Two-arm boundary admission return type for [`PublishStageRecoveryAction`].
pub type PublishStageRecoveryActionAdmissionReturn =
    Result<PublishStageRecoveryAction, PublishStageErrorValidationError>;

/// Closed discriminant classifying every [`PublishStageRefusalDetail`] variant without carrying heap-owned refusal payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageRefusalDetailKind {
    /// Receipt form mismatch on a publish-stage input slot (`"receipt_form_refusal"`).
    ReceiptFormRefusal,
    /// Unselected publish-stage family member identifier (`"unselected_identifier"`).
    UnselectedIdentifier,
    /// Replayed data-only settled-failure observation (`"replayed_failure"`).
    ReplayedFailure,
    /// Conflicting live idempotency lease (`"live_lease_conflict"`).
    LiveLeaseConflict,
    /// Idempotency key reused with mismatched payload fingerprint (`"key_payload_mismatch"`).
    KeyPayloadMismatch,
    /// Single-use output already claimed (`"already_claimed_single_use_output"`).
    AlreadyClaimedSingleUseOutput,
    /// Explicit publisher authority proof rejected (`"publisher_authority_rejected"`).
    PublisherAuthorityRejected,
    /// Required Day-1 `pq_key_commitment` missing (`"missing_day_one_pq_key_commitment"`).
    MissingDayOnePqKeyCommitment,
    /// Deployment metadata registration refused (`"deployment_metadata_registration_refused"`).
    DeploymentMetadataRegistrationRefused,
    /// Publisher rights or priced tier forbidden on First Finder escrow (`"escrow_publisher_rights_forbidden"`).
    EscrowPublisherRightsForbidden,
    /// Maintainer key commitment forbidden on First Finder escrow (`"escrow_maintainer_commitment_forbidden"`).
    EscrowMaintainerCommitmentForbidden,
    /// Upstream source attestation refused (`"upstream_attestation_refused"`).
    UpstreamAttestationRefused,
    /// `CT-CLAIM-VOUCHER-V1` claim voucher rejected (`"claim_voucher_rejected"`).
    ClaimVoucherRejected,
    /// Publisher key-derivation policy refused (`"key_derivation_policy_refused"`).
    KeyDerivationPolicyRefused,
    /// `LC-03` launch-stage catalog policy refused (`"catalog_policy_refused"`).
    CatalogPolicyRefused,
    /// Mandatory `LI-01` content-terms record rejected (`"content_terms_rejected"`).
    ContentTermsRejected,
}

/// Two-arm boundary admission return type for [`PublishStageRefusalDetailKind`].
pub type PublishStageRefusalDetailKindAdmissionReturn =
    Result<PublishStageRefusalDetailKind, PublishStageErrorValidationError>;

/// Closed classification of `PC-03` `CT-CLAIM-VOUCHER-V1` claim-voucher verification refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ClaimVoucherRejectionReason {
    /// Voucher cryptographic signature failed verification (`"invalid_signature"`).
    InvalidSignature,
    /// Explicit `voucher_nonce` was already spent (`"nonce_already_spent"`).
    NonceAlreadySpent,
    /// Voucher is expired or not yet inside its validity window (`"expired_or_not_yet_valid"`).
    ExpiredOrNotYetValid,
    /// Voucher target chain, registry, or claimant binding disagreed (`"binding_target_mismatch"`).
    BindingTargetMismatch,
    /// Claim proof class did not meet required proof strength (`"insufficient_proof_strength"`).
    InsufficientProofStrength,
}

/// Two-arm boundary admission return type for [`ClaimVoucherRejectionReason`].
pub type ClaimVoucherRejectionReasonAdmissionReturn =
    Result<ClaimVoucherRejectionReason, PublishStageErrorValidationError>;

/// Closed classification of `CR-05` Option H1 `KMAC256` publisher hierarchy versus First Finder random key-derivation refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyHierarchyRejectionReason {
    /// Key-derivation lineage conflicted with deployment authority posture (`"lineage_posture_conflict"`).
    LineagePostureConflict,
    /// Explicit-publisher lineage lacked a required publisher derivation seed (`"missing_derivation_seed"`).
    MissingDerivationSeed,
    /// First Finder random lineage unexpectedly carried a publisher derivation seed (`"unexpected_derivation_seed"`).
    UnexpectedDerivationSeed,
    /// Selected KDF suite is disallowed for the active algebraic suite (`"disallowed_kdf_for_suite"`).
    DisallowedKdfForSuite,
    /// Single-use registry-assigned `deployment_id` allocation was not unique (`"non_unique_deployment_allocation"`).
    NonUniqueDeploymentAllocation,
}

/// Two-arm boundary admission return type for [`KeyHierarchyRejectionReason`].
pub type KeyHierarchyRejectionReasonAdmissionReturn =
    Result<KeyHierarchyRejectionReason, PublishStageErrorValidationError>;

/// Closed classification of `LI-01` `ContentTermsProduct` admission refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ContentTermsRejectionReason {
    /// Required `LI-01` content-terms record was absent (`"absent_terms_record"`).
    AbsentTermsRecord,
    /// Content-terms form or policy was incompatible with the catalog pricing tier (`"policy_incompatible_with_tier"`).
    PolicyIncompatibleWithTier,
    /// Project-package content-terms record lacked required entitlement obligation (`"missing_project_entitlement_obligation"`).
    MissingProjectEntitlementObligation,
    /// Project-package content-terms record lacked required per-copy distribution license obligation (`"missing_project_distribution_license_obligation"`).
    MissingProjectDistributionLicenseObligation,
}

/// Two-arm boundary admission return type for [`ContentTermsRejectionReason`].
pub type ContentTermsRejectionReasonAdmissionReturn =
    Result<ContentTermsRejectionReason, PublishStageErrorValidationError>;

/// Closed classifier for every move-only single-use publisher input returned by move on pre-effect refusal (`PC-01`..`PC-03`, `CR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageSingleUseInputKind {
    /// Single-use registry-assigned `deployment_id` allocation (`"deployment_allocation"`).
    DeploymentAllocation,
    /// Single-use credential issuance secret product (`"issuance_secret"`).
    IssuanceSecret,
    /// Single-use encapsulated key product (`"encapsulated_key"`).
    EncapsulatedKey,
    /// Single-use piece-group symmetric key product (`"piece_group_key"`).
    PieceGroupKey,
    /// Single-use envelope wrapping coins product (`"wrap_coins"`).
    WrapCoins,
    /// Single-use signed intent product (`"signed_intent"`).
    SignedIntent,
    /// Single-use `CT-CLAIM-VOUCHER-V1` claim voucher product (`"claim_voucher"`).
    ClaimVoucher,
    /// Raw single-use wrapper carrying publisher derivation or stage material (`"raw_single_use"`).
    RawSingleUse,
}

/// Two-arm boundary admission return type for [`PublishStageSingleUseInputKind`].
pub type PublishStageSingleUseInputKindAdmissionReturn =
    Result<PublishStageSingleUseInputKind, PublishStageErrorValidationError>;

/// Compile-time narrowed disposition subset admitting by-move single-use input recovery (`ValueRefusal` or `PreEffectFailure`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStagePreEffectDisposition {
    /// Payload or service refusal with no irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before an irreversible publication effect enters in-flight store custody (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Compile-time narrowed disposition subset forbidding carried single-use inputs (`SettledPostEffectFailure` or `AmbiguousInFlightFailure`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStagePostEffectDisposition {
    /// Observed failure after an irreversible publication effect settled (`"settled_post_effect_failure"`).
    SettledPostEffect,
    /// Failure while an irreversible publication effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlight,
}

/// Compile-time narrowed disposition subset governing `ReplayedFailure` and `AlreadyClaimedSingleUseOutput` with zero carried single-use inputs (`ValueRefusal` or `SettledPostEffectFailure`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageSettledOrValueDisposition {
    /// Payload or service refusal with no irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Observed failure after an irreversible publication effect settled (`"settled_post_effect_failure"`).
    SettledPostEffect,
}

/// Closed non-secret form descriptor pairing each [`PublishStageSingleUseInput`] variant with its owning product or wrapper form descriptor (`PC-01`..`PC-03`, `CR-05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PublishStageSingleUseInputForm {
    /// Form descriptor for [`SingleUseDeploymentId`].
    DeploymentAllocation(DeploymentIdFormDescriptor),
    /// Form descriptor for [`IssuanceSecretProduct`].
    IssuanceSecret(IssuanceSecretFormDescriptor),
    /// Form descriptor for [`SingleUseEncapsulatedKeyProduct`].
    EncapsulatedKey(EncapsulatedKeyFormDescriptor),
    /// Form descriptor for [`SingleUsePieceGroupKeyProduct`].
    PieceGroupKey(PieceGroupKeyFormDescriptor),
    /// Form descriptor for [`WrapCoinsProduct`].
    WrapCoins(WrapCoinsFormDescriptor),
    /// Form descriptor for [`SignedIntentProduct`].
    SignedIntent(SignedIntentFormDescriptor),
    /// Form descriptor for [`ClaimVoucherProduct`].
    ClaimVoucher(ClaimVoucherFormDescriptor),
    /// Form descriptor for [`SingleUseWrapper`].
    RawSingleUse(SingleUseFormDescriptor),
}

/// Move-only (`!Clone`, `!Copy`, `Send + Sync + 'static`, form-descriptor-only `Debug` and `Display`) carrier for unconsumed single-use publisher issuance and key inputs returned by move on pre-effect refusal (`PC-01`..`PC-03`, `CR-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, PC-01, PC-02, PC-03, BRANCH-SINGLE-USE-INPUT-FORM-PROJECTIONS, BRANCH-SINGLE-USE-INPUT-INSPECT, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: PublishStageSingleUseInput inspects form, kind, and slot role without copying secret bytes and formats secret-free descriptor text.
/// // Arrange: a RawSingleUse carrier wrapping a 32-byte PublisherDerivationSeed SecretWrapper with canary text.
/// // Act: inspect input_form, kind, slot_role, and format Display and Debug.
/// // Assert: form, kind, and slot_role match RawSingleUse / PublisherDerivationSecret, Display begins with "raw_single_use(", and neither Display nor Debug leaks the secret canary.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use publish_stage_port::declaration::PublishStageInputSlotRole;
/// use publish_stage_port::error::{
///     PublishStageSingleUseInput, PublishStageSingleUseInputForm, PublishStageSingleUseInputKind,
/// };
///
/// // Arrange
/// let canary = *b"PUBLISH_SEED_SECRET_CANARY_32B!!";
/// let secret_form = SecretFormDescriptor::PublisherDerivationSeed {
///     declared_byte_length: canary.len(),
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let carrier = PublishStageSingleUseInput::RawSingleUse(
///     SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///         form_descriptor: single_use_form,
///         material: SingleUseMaterial::Secret(
///             SecretWrapper::try_new(SecretWrapperConstructorParams {
///                 form_descriptor: secret_form,
///                 secret_bytes: canary.to_vec(),
///             })
///             .expect("32-byte PublisherDerivationSeed builds valid SecretWrapper"),
///         ),
///     })
///     .expect("aligned SingleUseWrapper constructs cleanly"),
/// );
///
/// // Act
/// let form = carrier.input_form();
/// let kind = carrier.kind();
/// let slot = carrier.slot_role();
/// let display_text = format!("{carrier}");
/// let debug_text = format!("{carrier:?}");
///
/// // Assert
/// assert_eq!(form, PublishStageSingleUseInputForm::RawSingleUse(single_use_form));
/// assert_eq!(kind, PublishStageSingleUseInputKind::RawSingleUse);
/// assert_eq!(slot, PublishStageInputSlotRole::PublisherDerivationSecret);
/// assert!(display_text.starts_with("raw_single_use("));
/// assert!(!display_text.contains("PUBLISH_SEED_SECRET_CANARY"));
/// assert!(!debug_text.contains("PUBLISH_SEED_SECRET_CANARY"));
/// ```
pub enum PublishStageSingleUseInput {
    /// Unconsumed single-use registry-assigned deployment allocation.
    DeploymentAllocation(SingleUseDeploymentId),
    /// Unconsumed single-use credential issuance secret product.
    IssuanceSecret(IssuanceSecretProduct),
    /// Unconsumed single-use encapsulated key product.
    EncapsulatedKey(SingleUseEncapsulatedKeyProduct),
    /// Unconsumed single-use piece-group key product.
    PieceGroupKey(SingleUsePieceGroupKeyProduct),
    /// Unconsumed single-use envelope wrapping coins product.
    WrapCoins(WrapCoinsProduct),
    /// Unconsumed single-use signed intent product.
    SignedIntent(SignedIntentProduct),
    /// Unconsumed single-use `CT-CLAIM-VOUCHER-V1` claim voucher product.
    ClaimVoucher(ClaimVoucherProduct),
    /// Unconsumed raw single-use wrapper.
    RawSingleUse(SingleUseWrapper),
}
