//! Public refusal details, narrowed refusal details, move-only boundary error cause, constructor parameter structs, move-only `PublishStageError`, validation error, and move-preserving build error definitions for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKdfIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::ContentTermsFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimProofClassIdentifier, ClaimVoucherFormDescriptor,
};
use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;

use crate::declaration::{
    CatalogPricingTier, KeyDerivationLineage, PublishStageIdentifier, PublishStageInputSlotRole,
    PublishStageOperationKind,
};

use super::interface::{
    BoxedMemberError, ClaimVoucherRejectionReason, ContentTermsRejectionReason,
    KeyHierarchyRejectionReason, PublishStageDisposition, PublishStageErrorDomain,
    PublishStageFailedCapability, PublishStagePostEffectDisposition,
    PublishStagePreEffectDisposition, PublishStageRecoveryAction, PublishStageRefusalDetailKind,
    PublishStageSettledOrValueDisposition, PublishStageSingleUseInput,
};

/// Closed concrete-independent family-level refusal detail covering standard family refusals and explicit-publisher, escrow, voucher, derivation, catalog-policy, and content-terms protocol refusals (`PC-01`..`PC-03`, `CR-05`, `LC-03`, `LI-01`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishStageRefusalDetail {
    /// Receipt form mismatch on an expected publish-stage input slot.
    ReceiptFormRefusal {
        /// Expected publish-stage input slot whose receipt form failed validation.
        expected_slot: PublishStageInputSlotRole,
    },
    /// Attempted dispatch of an unselected publish-stage member identifier.
    UnselectedIdentifier {
        /// Unselected member identifier that was rejected.
        identifier: PublishStageIdentifier,
    },
    /// Replayed data-only settled-failure observation carrying zero stored errors or error codes.
    ReplayedFailure {
        /// Data-only outside-service settlement observation from [`boundary_wrappers::idempotency_primitives`].
        outcome: ObservedSettlementOutcome,
    },
    /// Conflicting live idempotency lease already held for the requested publication scope.
    LiveLeaseConflict,
    /// Idempotency key reused with a mismatched input fingerprint payload.
    KeyPayloadMismatch,
    /// Single-use output was already claimed by a prior execution.
    AlreadyClaimedSingleUseOutput,
    /// Explicit publisher authority proof was rejected (`PC-01`).
    PublisherAuthorityRejected {
        /// Claim proof class presented when one was supplied, or `None` when absent.
        proof_class: Option<ClaimProofClassIdentifier>,
    },
    /// Required Day-1 `bytes64` `pq_key_commitment` was missing on the target chain namespace (`PC-01`).
    MissingDayOnePqKeyCommitment {
        /// CAIP-2 chain namespace requiring Day-1 `pq_key_commitment`.
        chain_namespace: Caip2ChainNamespace,
    },
    /// Deployment metadata or sidecar registration was refused on an input slot (`PC-01`).
    DeploymentMetadataRegistrationRefused {
        /// Publish-stage input slot whose metadata registration failed.
        slot: PublishStageInputSlotRole,
    },
    /// First Finder escrow deployment attempted forbidden explicit publisher rights or priced tier (`PC-02`).
    EscrowPublisherRightsForbidden {
        /// Operation requested under forbidden escrow publisher rights.
        operation: PublishStageOperationKind,
        /// Catalog pricing tier rejected under First Finder escrow.
        pricing_tier: CatalogPricingTier,
    },
    /// First Finder escrow deployment attempted a forbidden maintainer key commitment (`PC-02`).
    EscrowMaintainerCommitmentForbidden,
    /// Upstream source attestation presence or content was refused (`PC-02`).
    UpstreamAttestationRefused {
        /// Explicit upstream attestation presence state that failed validation.
        presence: UpstreamAttestationPresence,
    },
    /// `PC-03` `CT-CLAIM-VOUCHER-V1` claim voucher verification was rejected.
    ClaimVoucherRejected {
        /// Form descriptor of the rejected claim voucher.
        voucher_form: ClaimVoucherFormDescriptor,
        /// Claim proof class carried by the rejected voucher.
        proof_class: ClaimProofClassIdentifier,
        /// Typed reason why the claim voucher was rejected.
        reason: ClaimVoucherRejectionReason,
    },
    /// `CR-05` publisher key-derivation lineage, seed, KDF suite, or deployment allocation policy was refused.
    KeyDerivationPolicyRefused {
        /// Active key-derivation lineage posture.
        lineage: KeyDerivationLineage,
        /// Selected KDF suite identifier.
        kdf_suite: SuiteKdfIdentifier,
        /// Typed reason why the key-derivation policy refused execution.
        reason: KeyHierarchyRejectionReason,
    },
    /// `LC-03` launch-stage `Base` versus `Chain_PQ` catalog policy refused the requested publication combination.
    CatalogPolicyRefused {
        /// Target CAIP-2 chain namespace.
        chain_namespace: Caip2ChainNamespace,
        /// Requested catalog pricing tier.
        pricing_tier: CatalogPricingTier,
        /// Requested Option C1 plaintext-root disclosure mode.
        disclosure_mode: PlaintextRootDisclosureMode,
        /// Requested compatibility statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Mandatory `LI-01` `ContentTermsProduct` record was absent or incompatible with the catalog tier.
    ContentTermsRejected {
        /// Target catalog pricing tier.
        pricing_tier: CatalogPricingTier,
        /// Presented content-terms form descriptor, or `None` when absent.
        content_terms_form: Option<ContentTermsFormDescriptor>,
        /// Typed reason why the content-terms record was rejected.
        reason: ContentTermsRejectionReason,
    },
}

/// Compile-time narrowed refusal detail enumerating the `14` pre-effect-admitting variants of [`PublishStageRefusalDetail`] for infallible pre-effect construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishStagePreEffectRefusalDetail {
    /// Receipt form mismatch on an expected publish-stage input slot.
    ReceiptFormRefusal {
        /// Expected publish-stage input slot whose receipt form failed validation.
        expected_slot: PublishStageInputSlotRole,
    },
    /// Attempted dispatch of an unselected publish-stage member identifier.
    UnselectedIdentifier {
        /// Unselected member identifier that was rejected.
        identifier: PublishStageIdentifier,
    },
    /// Conflicting live idempotency lease detected before starting an irreversible effect.
    LiveLeaseConflict,
    /// Idempotency key reused with a mismatched input fingerprint payload.
    KeyPayloadMismatch,
    /// Explicit publisher authority proof was rejected (`PC-01`).
    PublisherAuthorityRejected {
        /// Claim proof class presented when one was supplied, or `None` when absent.
        proof_class: Option<ClaimProofClassIdentifier>,
    },
    /// Required Day-1 `bytes64` `pq_key_commitment` was missing on the target chain namespace (`PC-01`).
    MissingDayOnePqKeyCommitment {
        /// CAIP-2 chain namespace requiring Day-1 `pq_key_commitment`.
        chain_namespace: Caip2ChainNamespace,
    },
    /// Deployment metadata or sidecar registration was refused on an input slot (`PC-01`).
    DeploymentMetadataRegistrationRefused {
        /// Publish-stage input slot whose metadata registration failed.
        slot: PublishStageInputSlotRole,
    },
    /// First Finder escrow deployment attempted forbidden explicit publisher rights or priced tier (`PC-02`).
    EscrowPublisherRightsForbidden {
        /// Operation requested under forbidden escrow publisher rights.
        operation: PublishStageOperationKind,
        /// Catalog pricing tier rejected under First Finder escrow.
        pricing_tier: CatalogPricingTier,
    },
    /// First Finder escrow deployment attempted a forbidden maintainer key commitment (`PC-02`).
    EscrowMaintainerCommitmentForbidden,
    /// Upstream source attestation presence or content was refused (`PC-02`).
    UpstreamAttestationRefused {
        /// Explicit upstream attestation presence state that failed validation.
        presence: UpstreamAttestationPresence,
    },
    /// `PC-03` `CT-CLAIM-VOUCHER-V1` claim voucher verification was rejected.
    ClaimVoucherRejected {
        /// Form descriptor of the rejected claim voucher.
        voucher_form: ClaimVoucherFormDescriptor,
        /// Claim proof class carried by the rejected voucher.
        proof_class: ClaimProofClassIdentifier,
        /// Typed reason why the claim voucher was rejected.
        reason: ClaimVoucherRejectionReason,
    },
    /// `CR-05` publisher key-derivation lineage, seed, KDF suite, or deployment allocation policy was refused.
    KeyDerivationPolicyRefused {
        /// Active key-derivation lineage posture.
        lineage: KeyDerivationLineage,
        /// Selected KDF suite identifier.
        kdf_suite: SuiteKdfIdentifier,
        /// Typed reason why the key-derivation policy refused execution.
        reason: KeyHierarchyRejectionReason,
    },
    /// `LC-03` launch-stage `Base` versus `Chain_PQ` catalog policy refused the requested publication combination.
    CatalogPolicyRefused {
        /// Target CAIP-2 chain namespace.
        chain_namespace: Caip2ChainNamespace,
        /// Requested catalog pricing tier.
        pricing_tier: CatalogPricingTier,
        /// Requested Option C1 plaintext-root disclosure mode.
        disclosure_mode: PlaintextRootDisclosureMode,
        /// Requested compatibility statement form descriptor.
        statement_form: CompatibilityStatementFormDescriptor,
    },
    /// Mandatory `LI-01` `ContentTermsProduct` record was absent or incompatible with the catalog tier.
    ContentTermsRejected {
        /// Target catalog pricing tier.
        pricing_tier: CatalogPricingTier,
        /// Presented content-terms form descriptor, or `None` when absent.
        content_terms_form: Option<ContentTermsFormDescriptor>,
        /// Typed reason why the content-terms record was rejected.
        reason: ContentTermsRejectionReason,
    },
}

/// Compile-time narrowed refusal detail enumerating the `2` settled/replay variants of [`PublishStageRefusalDetail`] that never carry single-use inputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishStageSettledRefusalDetail {
    /// Replayed data-only settled-failure observation carrying zero stored errors or error codes.
    ReplayedFailure {
        /// Data-only outside-service settlement observation from [`boundary_wrappers::idempotency_primitives`].
        outcome: ObservedSettlementOutcome,
    },
    /// Single-use output was already claimed by a prior execution.
    AlreadyClaimedSingleUseOutput,
}

/// Closed move-only boundary error cause pairing either a family-level [`PublishStageRefusalDetail`] or a uniquely owned opaque [`BoxedMemberError`].
pub enum PublishStageErrorCause {
    /// Concrete-independent family-level refusal detail.
    Refusal(PublishStageRefusalDetail),
    /// Uniquely owned opaque concrete or adapter member error carried unchanged.
    MemberSource(BoxedMemberError),
}

/// Move-only parameter bundle for infallible [`PublishStageError::from_pre_effect_refusal`].
pub struct PreEffectRefusalErrorParams {
    /// Narrowed pre-effect disposition admitting single-use input recovery.
    pub disposition: PublishStagePreEffectDisposition,
    /// Publish-stage operation kind being executed.
    pub operation: PublishStageOperationKind,
    /// Concrete-independent publish-stage capability that refused execution.
    pub failed_capability: PublishStageFailedCapability,
    /// Concrete-independent safe recovery action.
    pub recovery_action: PublishStageRecoveryAction,
    /// Narrowed pre-effect-admitting family refusal detail.
    pub detail: PublishStagePreEffectRefusalDetail,
    /// Unconsumed move-only single-use publisher inputs preserved in caller encounter order.
    pub unconsumed_single_use_inputs: Vec<PublishStageSingleUseInput>,
}

/// Move-only parameter bundle for infallible [`PublishStageError::from_settled_refusal`].
pub struct SettledRefusalErrorParams {
    /// Narrowed settled-or-value disposition forbidding single-use input carriage.
    pub disposition: PublishStageSettledOrValueDisposition,
    /// Publish-stage operation kind being executed.
    pub operation: PublishStageOperationKind,
    /// Concrete-independent publish-stage capability that surfaced the settled refusal.
    pub failed_capability: PublishStageFailedCapability,
    /// Concrete-independent safe recovery action.
    pub recovery_action: PublishStageRecoveryAction,
    /// Narrowed settled or replay family refusal detail.
    pub detail: PublishStageSettledRefusalDetail,
}

/// Move-only parameter bundle for infallible [`PublishStageError::from_ambiguous_live_lease_conflict`].
pub struct AmbiguousLiveLeaseConflictErrorParams {
    /// Publish-stage operation kind encountering the live lease conflict.
    pub operation: PublishStageOperationKind,
    /// Concrete-independent publish-stage capability encountering the live lease conflict.
    pub failed_capability: PublishStageFailedCapability,
    /// Concrete-independent safe recovery action.
    pub recovery_action: PublishStageRecoveryAction,
}

/// Move-only parameter bundle for infallible [`PublishStageError::from_pre_effect_member_source`].
pub struct PreEffectMemberErrorParams {
    /// Narrowed pre-effect disposition admitting single-use input recovery.
    pub disposition: PublishStagePreEffectDisposition,
    /// Publish-stage operation kind being executed.
    pub operation: PublishStageOperationKind,
    /// Concrete-independent publish-stage capability that failed.
    pub failed_capability: PublishStageFailedCapability,
    /// Concrete-independent safe recovery action.
    pub recovery_action: PublishStageRecoveryAction,
    /// Uniquely owned opaque member error carried unchanged.
    pub source: BoxedMemberError,
    /// Unconsumed move-only single-use publisher inputs preserved in caller encounter order.
    pub unconsumed_single_use_inputs: Vec<PublishStageSingleUseInput>,
}

/// Move-only parameter bundle for infallible [`PublishStageError::from_post_effect_member_source`].
pub struct PostEffectMemberErrorParams {
    /// Narrowed post-effect disposition forbidding single-use input carriage.
    pub disposition: PublishStagePostEffectDisposition,
    /// Publish-stage operation kind being executed.
    pub operation: PublishStageOperationKind,
    /// Concrete-independent publish-stage capability that failed.
    pub failed_capability: PublishStageFailedCapability,
    /// Concrete-independent safe recovery action.
    pub recovery_action: PublishStageRecoveryAction,
    /// Uniquely owned opaque member error carried unchanged.
    pub source: BoxedMemberError,
}

/// Move-only unvalidated boundary parameter bundle for [`PublishStageError::try_new`].
pub struct PublishStageErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: PublishStageDisposition,
    /// Publish-stage operation kind being executed.
    pub operation: PublishStageOperationKind,
    /// Concrete-independent publish-stage capability that failed or refused execution.
    pub failed_capability: PublishStageFailedCapability,
    /// Concrete-independent safe recovery action.
    pub recovery_action: PublishStageRecoveryAction,
    /// Closed family refusal detail or uniquely owned opaque member source.
    pub cause: PublishStageErrorCause,
    /// Unconsumed move-only single-use publisher inputs preserved in caller encounter order.
    pub unconsumed_single_use_inputs: Vec<PublishStageSingleUseInput>,
}

/// Two-arm boundary construction return type for [`PublishStageError::try_new`].
pub type PublishStageErrorBuildReturn = Result<PublishStageError, PublishStageErrorBuildError>;

/// Thread-safe, uniquely owned, move-only family error for `publish-stage-port` carrying concrete-independent disposition, capability, safe recovery guidance, closed refusal or opaque member source, and unconsumed single-use publisher inputs (`PC-01`..`PC-03`, `CR-05`, `LC-03`, `LI-01`, `XA-04`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, LC-03, LI-01, PC-01, PC-02, PC-03, XA-04, BRANCH-NARROWED-DISPOSITION-PROJECTIONS, BRANCH-NARROWED-REFUSAL-DETAIL-PROJECTIONS, BRANCH-ERROR-FROM-PRE-EFFECT-REFUSAL, BRANCH-ERROR-INSPECT-REFUSAL-CAUSE, BRANCH-SINGLE-USE-RECOVERY-NON-EMPTY, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// // Contract: PublishStageError::from_pre_effect_refusal carries a pre-effect LC-03 catalog refusal with unconsumed single-use inputs, renders secret-free diagnostics, and returns the moved input verbatim.
/// // Arrange: a RawSingleUse PublisherDerivationSeed input with canary bytes and a CatalogPolicyRefused pre-effect refusal detail.
/// // Act: construct PublishStageError via from_pre_effect_refusal, format Debug and Display, inspect accessors, and extract inputs by move.
/// // Assert: disposition, refusal detail, count, and forms match, Debug/Display omit secret canary while naming disposition and guidance, and extracted input preserves its form descriptor.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use protocol_products::compatibility_suite::CompatibilityStatementFormDescriptor;
/// use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
/// use protocol_products::merkle_commitment::PlaintextRootDisclosureMode;
/// use publish_stage_port::declaration::{CatalogPricingTier, PublishStageOperationKind};
/// use publish_stage_port::error::{
///     PreEffectRefusalErrorParams, PublishStageDisposition, PublishStageError,
///     PublishStageFailedCapability, PublishStagePreEffectDisposition,
///     PublishStagePreEffectRefusalDetail, PublishStageRecoveryAction, PublishStageRefusalDetail,
///     PublishStageSingleUseInput, PublishStageSingleUseInputForm,
/// };
///
/// // Arrange
/// let canary = *b"PUBLISH_CANARY_SEED_BYTES_32B_!!";
/// let secret_form = SecretFormDescriptor::PublisherDerivationSeed {
///     declared_byte_length: canary.len(),
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let single_use = PublishStageSingleUseInput::RawSingleUse(
///     SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///         form_descriptor: single_use_form,
///         material: SingleUseMaterial::Secret(
///             SecretWrapper::try_new(SecretWrapperConstructorParams {
///                 form_descriptor: secret_form,
///                 secret_bytes: canary.to_vec(),
///             })
///             .expect("valid PublisherDerivationSeed"),
///         ),
///     })
///     .expect("valid SingleUseWrapper"),
/// );
/// let detail = PublishStagePreEffectRefusalDetail::CatalogPolicyRefused {
///     chain_namespace: Caip2ChainNamespace::Eip155,
///     pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
///     disclosure_mode: PlaintextRootDisclosureMode::Keyed,
///     statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
/// };
///
/// // Act
/// let err = PublishStageError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
///     disposition: PublishStagePreEffectDisposition::ValueRefusal,
///     operation: PublishStageOperationKind::PublishDeployment,
///     failed_capability: PublishStageFailedCapability::CatalogPolicyAdmission,
///     recovery_action: PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq,
///     detail,
///     unconsumed_single_use_inputs: vec![single_use],
/// });
/// let display_text = format!("{err}");
/// let debug_text = format!("{err:?}");
/// let expected_detail = PublishStageRefusalDetail::CatalogPolicyRefused {
///     chain_namespace: Caip2ChainNamespace::Eip155,
///     pricing_tier: CatalogPricingTier::ExplicitPricedGeneralCatalog,
///     disclosure_mode: PlaintextRootDisclosureMode::Keyed,
///     statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
/// };
/// let forms = err.unconsumed_single_use_input_forms();
/// let count = err.unconsumed_single_use_input_count();
/// let has_source = err.has_member_source();
/// let disposition = err.disposition();
/// let observed_detail = err.refusal_detail().cloned();
/// let recovered = err.into_unconsumed_single_use_inputs();
///
/// // Assert
/// assert_eq!(disposition, PublishStageDisposition::ValueRefusal);
/// assert_eq!(observed_detail, Some(expected_detail));
/// assert!(!has_source);
/// assert_eq!(count, 1);
/// assert_eq!(forms, vec![PublishStageSingleUseInputForm::RawSingleUse(single_use_form)]);
/// assert!(display_text.contains("value_refusal"));
/// assert!(display_text.contains(
///     PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq.guidance_message()
/// ));
/// assert!(debug_text.contains("value_refusal"));
/// assert!(debug_text.contains(
///     PublishStageRecoveryAction::SelectAdmittedCatalogPolicyOrChainPq.guidance_message()
/// ));
/// assert!(!display_text.contains("PUBLISH_CANARY_SEED_BYTES"));
/// assert!(!debug_text.contains("PUBLISH_CANARY_SEED_BYTES"));
/// assert_eq!(recovered.len(), 1);
/// assert_eq!(
///     recovered[0].input_form(),
///     PublishStageSingleUseInputForm::RawSingleUse(single_use_form)
/// );
/// ```
pub struct PublishStageError {
    pub(super) disposition: PublishStageDisposition,
    pub(super) operation: PublishStageOperationKind,
    pub(super) failed_capability: PublishStageFailedCapability,
    pub(super) recovery_action: PublishStageRecoveryAction,
    pub(super) cause: PublishStageErrorCause,
    pub(super) unconsumed_single_use_inputs: Vec<PublishStageSingleUseInput>,
}

/// Secret-free validation error classifying unrecognized boundary identifier text or illegal [`PublishStageError::try_new`] combinations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublishStageErrorValidationError {
    /// Boundary text did not match any canonical spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain whose spelling admission failed.
        domain: PublishStageErrorDomain,
        /// Unrecognized boundary spelling text.
        unrecognized_name: String,
    },
    /// Supplied disposition is structurally incompatible with `detail_kind`.
    IncompatibleDispositionForRefusalDetail {
        /// Disposition supplied to `PublishStageError::try_new`.
        disposition: PublishStageDisposition,
        /// Refusal detail discriminant rejecting `disposition`.
        detail_kind: PublishStageRefusalDetailKind,
    },
    /// Non-empty single-use inputs were supplied for a disposition or refusal detail that forbids carrying them.
    SingleUseInputsForbiddenForDispositionOrDetail {
        /// Disposition supplied to `PublishStageError::try_new`.
        disposition: PublishStageDisposition,
        /// Refusal detail discriminant when the cause was `Refusal`, or `None` when `MemberSource`.
        detail_kind: Option<PublishStageRefusalDetailKind>,
    },
}

/// Move-only owned parts bundle for [`PublishStageErrorBuildError::from_parts`] and [`PublishStageErrorBuildError::into_parts`].
pub struct PublishStageErrorBuildErrorParts {
    /// Secret-free validation refusal reason.
    pub reason: PublishStageErrorValidationError,
    /// Unconsumed move-only single-use publisher inputs preserved intact on construction refusal.
    pub unconsumed_single_use_inputs: Vec<PublishStageSingleUseInput>,
    /// Returned opaque member source when construction of a member-source error was refused.
    pub returned_source: Option<BoxedMemberError>,
}

/// Move-only construction refusal error returned by [`PublishStageError::try_new`], preserving unconsumed single-use inputs and any opaque member source by move (`CR-05`, `PC-01`..`PC-03`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05, PC-01, PC-02, PC-03, XA-04, BRANCH-ERROR-TRY-NEW-SINGLE-USE-FORBIDDEN, BRANCH-BUILD-ERROR-RECOVERY
/// // Contract: PublishStageError::try_new refuses non-empty single-use inputs on SettledPostEffectFailure and returns the moved inputs intact inside PublishStageErrorBuildError.
/// // Arrange: a SettledPostEffectFailure PublishStageErrorConstructorParams carrying AlreadyClaimedSingleUseOutput and one RawSingleUse wrapper.
/// // Act: invoke PublishStageError::try_new and recover the moved single-use input from PublishStageErrorBuildError.
/// // Assert: construction fails with SingleUseInputsForbiddenForDispositionOrDetail, has_returned_source() is false, and into_unconsumed_single_use_inputs returns the single-use input verbatim.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use publish_stage_port::declaration::PublishStageOperationKind;
/// use publish_stage_port::error::{
///     PublishStageDisposition, PublishStageError, PublishStageErrorCause,
///     PublishStageErrorConstructorParams, PublishStageErrorValidationError,
///     PublishStageFailedCapability, PublishStageRecoveryAction, PublishStageRefusalDetail,
///     PublishStageRefusalDetailKind, PublishStageSingleUseInput, PublishStageSingleUseInputForm,
/// };
///
/// // Arrange
/// let secret_form = SecretFormDescriptor::PublisherDerivationSeed {
///     declared_byte_length: 32,
/// };
/// let single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
/// let single_use = PublishStageSingleUseInput::RawSingleUse(
///     SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///         form_descriptor: single_use_form,
///         material: SingleUseMaterial::Secret(
///             SecretWrapper::try_new(SecretWrapperConstructorParams {
///                 form_descriptor: secret_form,
///                 secret_bytes: vec![0x42_u8; 32],
///             })
///             .expect("valid SecretWrapper"),
///         ),
///     })
///     .expect("valid SingleUseWrapper"),
/// );
///
/// // Act
/// let build_err = PublishStageError::try_new(PublishStageErrorConstructorParams {
///     disposition: PublishStageDisposition::SettledPostEffectFailure,
///     operation: PublishStageOperationKind::PublishDeployment,
///     failed_capability: PublishStageFailedCapability::IdempotencyCustody,
///     recovery_action: PublishStageRecoveryAction::ReconcileInFlightPublicationLease,
///     cause: PublishStageErrorCause::Refusal(PublishStageRefusalDetail::AlreadyClaimedSingleUseOutput),
///     unconsumed_single_use_inputs: vec![single_use],
/// })
/// .expect_err("SettledPostEffectFailure must forbid single-use inputs");
/// let reason = build_err.reason().clone();
/// let has_source = build_err.has_returned_source();
/// let forms = build_err.unconsumed_single_use_input_forms();
/// let recovered = build_err.into_unconsumed_single_use_inputs();
///
/// // Assert
/// assert_eq!(
///     reason,
///     PublishStageErrorValidationError::SingleUseInputsForbiddenForDispositionOrDetail {
///         disposition: PublishStageDisposition::SettledPostEffectFailure,
///         detail_kind: Some(PublishStageRefusalDetailKind::AlreadyClaimedSingleUseOutput),
///     }
/// );
/// assert!(!has_source);
/// assert_eq!(forms, vec![PublishStageSingleUseInputForm::RawSingleUse(single_use_form)]);
/// assert_eq!(recovered.len(), 1);
/// assert_eq!(
///     recovered[0].input_form(),
///     PublishStageSingleUseInputForm::RawSingleUse(single_use_form)
/// );
/// ```
pub struct PublishStageErrorBuildError {
    pub(super) reason: PublishStageErrorValidationError,
    pub(super) unconsumed_single_use_inputs: Vec<PublishStageSingleUseInput>,
    pub(super) returned_source: Option<BoxedMemberError>,
}
