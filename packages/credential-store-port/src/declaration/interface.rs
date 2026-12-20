//! Owned slot identifiers, holder-scope records, slot-form bundles, stage operation plan parameters, and member declaration types for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{PrincipalId, PrincipalIdFormDescriptor};

pub use super::interface_identifiers::{
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclarationError,
    CredentialStoreFinalityMode, CredentialStoreIdentifier, CredentialStoreInnerSelectionPolicy,
    CredentialStoreInputSlot, CredentialStoreOperationKind, CredentialStoreOutputSlot,
    CredentialStorePostEffectRefusalCapability, CredentialStoreSlotRelation,
    MAX_HOLDER_SCOPE_PRINCIPALS, MAX_KEYSTORE_NAMESPACE_LABEL_BYTES, MIN_HOLDER_SCOPE_PRINCIPALS,
    MIN_KEYSTORE_NAMESPACE_LABEL_BYTES, WRAPPING_KEY_256_BYTE_LENGTH, WRAPPING_KEY_512_BYTE_LENGTH,
    WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotLifecycleState,
    WrappingKeyWidthAdmissionReturn, WrappingKeyWidthClass, WrappingKeyWidthProvenance,
};

/// Constructor parameters for [`WrappingKeySlotId::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WrappingKeySlotIdConstructorParams {
    /// Non-zero `64`-byte slot identifier bytes persisted in additive version-headed custody blobs.
    pub bytes: [u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
}

/// Two-arm return type for [`WrappingKeySlotId::try_new`].
pub type WrappingKeySlotIdReturn = Result<WrappingKeySlotId, CredentialStoreDeclarationError>;

/// Validated non-zero `64`-byte holder-scoped wrapping-key slot identifier.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, BRANCH-SLOT-ID-VALID, BRANCH-SLOT-ID-ZERO-REFUSED
/// // Contract: WrappingKeySlotId::try_new admits nonzero 64-byte slot identifiers and rejects all-zero bytes.
/// // Arrange: one nonzero 64-byte array and one all-zero 64-byte array.
/// // Act: construct WrappingKeySlotId via try_new for both arrays.
/// // Assert: nonzero succeeds with matching as_bytes() and all-zero fails with ZeroWrappingKeySlotId.
/// use credential_store_port::declaration::{
///     CredentialStoreDeclarationError, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId,
///     WrappingKeySlotIdConstructorParams,
/// };
///
/// // Arrange
/// let valid_bytes = [0x5A_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH];
/// let zero_bytes = [0_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH];
///
/// // Act
/// let slot = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: valid_bytes,
/// })?;
/// let rejected = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: zero_bytes,
/// });
///
/// // Assert
/// assert_eq!(slot.as_bytes(), &valid_bytes);
/// assert_eq!(rejected, Err(CredentialStoreDeclarationError::ZeroWrappingKeySlotId));
/// Ok::<(), CredentialStoreDeclarationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WrappingKeySlotId {
    pub(super) bytes: [u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
}

/// Constructor parameters for [`DistinctWrappingKeySlotPair::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctWrappingKeySlotPairParams {
    /// Prior active slot (for rotation) or retired slot (for retirement).
    pub origin_slot_id: WrappingKeySlotId,
    /// Target replacement slot (for rotation) or active replacement slot (for retirement).
    pub target_slot_id: WrappingKeySlotId,
}

/// Two-arm return type for [`DistinctWrappingKeySlotPair::try_new`].
pub type DistinctWrappingKeySlotPairReturn =
    Result<DistinctWrappingKeySlotPair, CredentialStoreDeclarationError>;

/// Validated pair of distinct [`WrappingKeySlotId`] values for wrapping-key rotation and retirement transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctWrappingKeySlotPair {
    pub(super) origin_slot_id: WrappingKeySlotId,
    pub(super) target_slot_id: WrappingKeySlotId,
}

/// Constructor parameters for [`CredentialStoreHolderScope::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreHolderScopeConstructorParams {
    /// Non-empty visible-ASCII (`0x21..=0x7E`) keystore namespace prefix (`1..=128` bytes).
    pub keystore_namespace: String,
    /// Non-empty bounded ordered set of authorized holder principals (`1..=64`).
    pub authorized_principals: BTreeSet<PrincipalId>,
}

/// Two-arm return type for [`CredentialStoreHolderScope::try_new`].
pub type CredentialStoreHolderScopeReturn =
    Result<CredentialStoreHolderScope, CredentialStoreDeclarationError>;

/// Least-authority holder scope confining a keystore handle to one visible-ASCII namespace and a bounded principal allowlist.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreHolderScope {
    pub(super) keystore_namespace: String,
    pub(super) authorized_principals: BTreeSet<PrincipalId>,
}

/// Closed input-slot form bundle evaluated at fold admission for a credential-store stage call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreInputSlotForms {
    /// Form descriptor of the `holder_principal` input slot.
    pub holder_principal_form: PrincipalIdFormDescriptor,
    /// Optional single-use wrapping-key input form descriptor (`Some` for `StoreWrappingKey` and `RotateWrappingKey`).
    pub single_use_wrapping_key_form: Option<SingleUseFormDescriptor>,
}

/// Input parameters for [`CredentialStoreOutputSlotForms::from_admitted_stage`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedOutputFormsParams {
    /// Admitted holder-principal input form descriptor propagated into the output receipt.
    pub holder_principal_form: PrincipalIdFormDescriptor,
    /// Admitted credential-store operation kind.
    pub operation_kind: CredentialStoreOperationKind,
    /// Admitted symmetric wrapping-key width class.
    pub wrapping_key_width: WrappingKeyWidthClass,
}

/// Closed output-slot form bundle derived statically from an admitted credential-store stage plan and input forms.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-OUTPUT-FORMS-FROM-LOAD-PLAN-PARAMS
/// // Contract: from_admitted_stage for LoadWrappingKey derives FixedByStagePlanParams provenance, Active slot state, Some(WrappingKey) secret form, and EncryptedMultiUse custody.
/// // Arrange: AdmittedOutputFormsParams for LoadWrappingKey with Bits256 and EvmBytes20 principal form.
/// // Act: compute CredentialStoreOutputSlotForms via from_admitted_stage.
/// // Assert: output forms carry FixedByStagePlanParams, Active state, Bits256 SecretFormDescriptor, and EncryptedMultiUse custody.
/// use boundary_wrappers::idempotency_primitives::OutputSlotCustodyMode;
/// use credential_store_port::declaration::{
///     AdmittedOutputFormsParams, CredentialStoreInputSlot, CredentialStoreOperationKind,
///     CredentialStoreOutputSlotForms, WrappingKeySlotLifecycleState, WrappingKeyWidthClass,
///     WrappingKeyWidthProvenance,
/// };
/// use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
///
/// // Arrange
/// let params = AdmittedOutputFormsParams {
///     holder_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
///     operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
///     wrapping_key_width: WrappingKeyWidthClass::Bits256,
/// };
///
/// // Act
/// let output_forms = CredentialStoreOutputSlotForms::from_admitted_stage(params);
///
/// // Assert
/// assert_eq!(output_forms.holder_principal_inherited_from, CredentialStoreInputSlot::HolderPrincipal);
/// assert_eq!(output_forms.wrapping_key_width_provenance, WrappingKeyWidthProvenance::FixedByStagePlanParams);
/// assert_eq!(output_forms.resulting_slot_state, WrappingKeySlotLifecycleState::Active);
/// assert_eq!(output_forms.loaded_wrapping_key_secret_form, Some(WrappingKeyWidthClass::Bits256.secret_form_descriptor()));
/// assert_eq!(output_forms.outcome_custody_mode, OutputSlotCustodyMode::EncryptedMultiUse);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreOutputSlotForms {
    /// Inherited holder-principal form descriptor carried in the emitted slot receipt.
    pub holder_principal_form: PrincipalIdFormDescriptor,
    /// Input slot from which `holder_principal_form` is inherited (`CredentialStoreInputSlot::HolderPrincipal`).
    pub holder_principal_inherited_from: CredentialStoreInputSlot,
    /// Symmetric wrapping-key width class of the target slot.
    pub wrapping_key_width: WrappingKeyWidthClass,
    /// Static provenance recording whether `wrapping_key_width` comes from the single-use input slot or stage plan parameters.
    pub wrapping_key_width_provenance: WrappingKeyWidthProvenance,
    /// Resulting wrapping-key slot lifecycle state produced by the operation.
    pub resulting_slot_state: WrappingKeySlotLifecycleState,
    /// Secret form descriptor of the loaded wrapping key (`Some` only for `LoadWrappingKey`).
    pub loaded_wrapping_key_secret_form: Option<SecretFormDescriptor>,
    /// Durable idempotency output-slot custody mode for the stage outcome.
    pub outcome_custody_mode: OutputSlotCustodyMode,
}

/// Validated single-slot operation plan arms for [`CredentialStoreOperationPlan::SingleSlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SingleSlotOperationPlan {
    /// Provisional initial storage of a single-use wrapping key into `target_slot_id`.
    StoreWrappingKey {
        /// Destination slot identifier for the provisionally staged wrapping key.
        target_slot_id: WrappingKeySlotId,
        /// Expected symmetric wrapping-key width class.
        expected_width: WrappingKeyWidthClass,
        /// Whether saga finalization and compensation wiring are present in the enclosing plan.
        saga_wiring_present: bool,
    },
    /// Read-only retrieval of an active wrapping key from `target_slot_id`.
    LoadWrappingKey {
        /// Active slot identifier to read.
        target_slot_id: WrappingKeySlotId,
        /// Expected symmetric wrapping-key width class.
        expected_width: WrappingKeyWidthClass,
    },
    /// Idempotent promotion of a provisionally staged wrapping key at `target_slot_id` to active state.
    FinalizeWrappingKey {
        /// Provisional slot identifier to promote.
        target_slot_id: WrappingKeySlotId,
        /// Expected symmetric wrapping-key width class.
        expected_width: WrappingKeyWidthClass,
    },
    /// Idempotent rollback erasure of a provisionally staged wrapping key at `target_slot_id`.
    CompensateWrappingKey {
        /// Provisional slot identifier to erase.
        target_slot_id: WrappingKeySlotId,
        /// Expected symmetric wrapping-key width class.
        expected_width: WrappingKeyWidthClass,
    },
}

/// Validated two-slot transition operation plan arms carrying a [`DistinctWrappingKeySlotPair`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SlotTransitionOperationPlan {
    /// Provisional wrapping-key rotation from `slot_pair.origin_slot_id()` into distinct `slot_pair.target_slot_id()`.
    RotateWrappingKey {
        /// Distinct pair of prior active origin slot and new provisional target slot.
        slot_pair: DistinctWrappingKeySlotPair,
        /// Expected symmetric wrapping-key width class.
        expected_width: WrappingKeyWidthClass,
        /// Whether saga finalization and compensation wiring are present in the enclosing plan.
        saga_wiring_present: bool,
    },
    /// Post-verification retirement of `slot_pair.origin_slot_id()` superseded by distinct `slot_pair.target_slot_id()`.
    RetireWrappingKey {
        /// Distinct pair of retired origin slot and active replacement target slot.
        slot_pair: DistinctWrappingKeySlotPair,
        /// Expected symmetric wrapping-key width class.
        expected_width: WrappingKeyWidthClass,
    },
}

/// Closed validated operation plan partitioning single-slot operations from distinct-pair slot transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreOperationPlan {
    /// Single-slot store, load, finalize, or compensate operation plan.
    SingleSlot(SingleSlotOperationPlan),
    /// Two-slot distinct-pair rotate or retire operation plan.
    SlotTransition(SlotTransitionOperationPlan),
}

/// Unvalidated boundary operation plan union validated by [`CredentialStoreStagePlanParams::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CredentialStoreOperationPlanInput {
    /// Provisional initial storage of a single-use wrapping key.
    StoreWrappingKey {
        /// Destination slot identifier for the provisionally staged wrapping key.
        target_slot_id: WrappingKeySlotId,
        /// Expected symmetric wrapping-key width class.
        expected_width: WrappingKeyWidthClass,
        /// Whether saga finalization and compensation wiring are present in the enclosing plan.
        saga_wiring_present: bool,
    },
    /// Read-only retrieval of an active wrapping key.
    LoadWrappingKey {
        /// Active slot identifier to read.
        target_slot_id: WrappingKeySlotId,
        /// Expected symmetric wrapping-key width class.
        expected_width: WrappingKeyWidthClass,
    },
    /// Provisional wrapping-key rotation whose `prior_active_slot_id` and `target_slot_id` must be distinct.
    RotateWrappingKey {
        /// Prior active slot identifier preserved until replacement verification completes.
        prior_active_slot_id: WrappingKeySlotId,
        /// Distinct destination slot identifier for the provisional replacement wrapping key.
        target_slot_id: WrappingKeySlotId,
        /// Expected symmetric wrapping-key width class.
        expected_width: WrappingKeyWidthClass,
        /// Whether saga finalization and compensation wiring are present in the enclosing plan.
        saga_wiring_present: bool,
    },
    /// Idempotent promotion of a provisionally staged wrapping key.
    FinalizeWrappingKey {
        /// Provisional slot identifier to promote.
        target_slot_id: WrappingKeySlotId,
        /// Expected symmetric wrapping-key width class.
        expected_width: WrappingKeyWidthClass,
    },
    /// Idempotent rollback erasure of a provisionally staged wrapping key.
    CompensateWrappingKey {
        /// Provisional slot identifier to erase.
        target_slot_id: WrappingKeySlotId,
        /// Expected symmetric wrapping-key width class.
        expected_width: WrappingKeyWidthClass,
    },
    /// Post-verification retirement whose `retired_slot_id` and `active_replacement_slot_id` must be distinct.
    RetireWrappingKey {
        /// Superseded slot identifier to retire.
        retired_slot_id: WrappingKeySlotId,
        /// Distinct active replacement slot identifier already verified for decryption.
        active_replacement_slot_id: WrappingKeySlotId,
        /// Expected symmetric wrapping-key width class.
        expected_width: WrappingKeyWidthClass,
    },
}

/// Parameters for infallible [`CredentialStoreStagePlanParams::new_single_slot`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleSlotStagePlanParams {
    /// Authorized holder principal executing the stage.
    pub holder_principal: PrincipalId,
    /// Non-`SagaRun` idempotency execution scope for the stage.
    pub execution_scope: ExecutionIdempotencyScopeKind,
    /// Pre-validated single-slot operation plan.
    pub operation: SingleSlotOperationPlan,
    /// Whether the stage plan explicitly admits crash repetition on non-deduplicating adapters.
    pub admits_crash_repetition: bool,
}

/// Parameters for infallible [`CredentialStoreStagePlanParams::new_slot_transition`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotTransitionStagePlanParams {
    /// Authorized holder principal executing the stage.
    pub holder_principal: PrincipalId,
    /// Non-`SagaRun` idempotency execution scope for the stage.
    pub execution_scope: ExecutionIdempotencyScopeKind,
    /// Pre-validated two-slot transition operation plan carrying a [`DistinctWrappingKeySlotPair`].
    pub operation: SlotTransitionOperationPlan,
    /// Whether the stage plan explicitly admits crash repetition on non-deduplicating adapters.
    pub admits_crash_repetition: bool,
}

/// Constructor parameters for fallible boundary [`CredentialStoreStagePlanParams::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreStagePlanParamsConstructorParams {
    /// Authorized holder principal executing the stage.
    pub holder_principal: PrincipalId,
    /// Non-`SagaRun` idempotency execution scope for the stage.
    pub execution_scope: ExecutionIdempotencyScopeKind,
    /// Unvalidated boundary operation plan union.
    pub operation_input: CredentialStoreOperationPlanInput,
    /// Whether the stage plan explicitly admits crash repetition on non-deduplicating adapters.
    pub admits_crash_repetition: bool,
}

/// Two-arm return type for [`CredentialStoreStagePlanParams::try_new`].
pub type CredentialStoreStagePlanParamsReturn =
    Result<CredentialStoreStagePlanParams, CredentialStoreDeclarationError>;

/// Validated stage operation plan parameters consumed by fold acceptance and runtime family dispatch.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, BRANCH-DISTINCT-SLOT-PAIR-VALID, BRANCH-STAGE-PLAN-TRY-NEW-TRANSITION-VALID
/// // Contract: CredentialStoreStagePlanParams::try_new admits RotateWrappingKey over distinct slot IDs and projects target_slot_id as primary_target_slot_id.
/// // Arrange: distinct prior and target WrappingKeySlotId values inside RotateWrappingKey input params.
/// // Act: construct CredentialStoreStagePlanParams via try_new.
/// // Assert: operation_kind equals RotateWrappingKey, primary_target_slot_id equals target, and saga_wiring_present is true.
/// use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
/// use credential_store_port::declaration::{
///     CredentialStoreOperationKind, CredentialStoreOperationPlanInput,
///     CredentialStoreStagePlanParams, CredentialStoreStagePlanParamsConstructorParams,
///     WRAPPING_KEY_SLOT_ID_BYTE_LENGTH, WrappingKeySlotId, WrappingKeySlotIdConstructorParams,
///     WrappingKeyWidthClass,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x44_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let prior_slot = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x11_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
/// let target_slot = WrappingKeySlotId::try_new(WrappingKeySlotIdConstructorParams {
///     bytes: [0x22_u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH],
/// })?;
///
/// // Act
/// let plan = CredentialStoreStagePlanParams::try_new(
///     CredentialStoreStagePlanParamsConstructorParams {
///         holder_principal: principal,
///         execution_scope: ExecutionIdempotencyScopeKind::StageExecution,
///         operation_input: CredentialStoreOperationPlanInput::RotateWrappingKey {
///             prior_active_slot_id: prior_slot,
///             target_slot_id: target_slot,
///             expected_width: WrappingKeyWidthClass::Bits512,
///             saga_wiring_present: true,
///         },
///         admits_crash_repetition: false,
///     },
/// )?;
///
/// // Assert
/// assert_eq!(plan.operation_kind(), CredentialStoreOperationKind::RotateWrappingKey);
/// assert_eq!(plan.expected_width(), WrappingKeyWidthClass::Bits512);
/// assert_eq!(plan.primary_target_slot_id(), target_slot);
/// assert!(plan.saga_wiring_present());
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreStagePlanParams {
    pub(super) holder_principal: PrincipalId,
    pub(super) execution_scope: ExecutionIdempotencyScopeKind,
    pub(super) operation_plan: CredentialStoreOperationPlan,
    pub(super) admits_crash_repetition: bool,
}

/// Parameters for infallible cohesive adapter construction via [`CredentialStoreDeclaration::new_cohesive_adapter`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CohesiveCredentialStoreDeclarationParams {
    /// Operating-system native keystore member identifier.
    pub identifier: CredentialStoreIdentifier,
    /// Least-authority holder scope confining the adapter handle.
    pub holder_scope: CredentialStoreHolderScope,
    /// Primary symmetric wrapping-key width guaranteed to be present in the declaration.
    pub primary_wrapping_key_width: WrappingKeyWidthClass,
    /// Optional additional accepted symmetric wrapping-key widths.
    pub additional_wrapping_key_widths: BTreeSet<WrappingKeyWidthClass>,
    /// Crash-repetition deduplication policy of the adapter.
    pub crash_repetition_policy: CredentialStoreCrashRepetitionPolicy,
    /// Post-effect refusal capability declared by the adapter.
    pub post_effect_refusal_capability: CredentialStorePostEffectRefusalCapability,
    /// Primary settlement outcome-record version guaranteed to be present in the declaration.
    pub primary_outcome_record_version: SettlementOutcomeRecordVersion,
    /// Optional additional supported settlement outcome-record versions.
    pub additional_outcome_record_versions: BTreeSet<SettlementOutcomeRecordVersion>,
}

/// Constructor parameters for fallible boundary [`CredentialStoreDeclaration::try_new`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreDeclarationConstructorParams {
    /// Operating-system native keystore member identifier.
    pub identifier: CredentialStoreIdentifier,
    /// Least-authority holder scope confining the adapter handle.
    pub holder_scope: CredentialStoreHolderScope,
    /// Non-empty ordered set of accepted symmetric wrapping-key widths.
    pub accepted_wrapping_key_widths: BTreeSet<WrappingKeyWidthClass>,
    /// Non-empty ordered set of supported credential-store operations.
    pub supported_operations: BTreeSet<CredentialStoreOperationKind>,
    /// Non-empty ordered set of required cross-slot relations.
    pub required_slot_relations: BTreeSet<CredentialStoreSlotRelation>,
    /// Closed inner-family selection policy (`ZeroInnerFamilySelections`).
    pub inner_selection_policy: CredentialStoreInnerSelectionPolicy,
    /// Declared irreversible-effect flag checked against `supported_operations`.
    pub performs_irreversible_effect: bool,
    /// Declared finality modes checked against the projection of `supported_operations`.
    pub supported_finality_modes: BTreeSet<CredentialStoreFinalityMode>,
    /// Crash-repetition deduplication policy of the adapter.
    pub crash_repetition_policy: CredentialStoreCrashRepetitionPolicy,
    /// Whether the process-boundary adapter can raise post-admission refusals or failures (must be `true`).
    pub can_raise_post_admission_refusal_or_failure: bool,
    /// Post-effect refusal capability checked against `supported_finality_modes`.
    pub post_effect_refusal_capability: CredentialStorePostEffectRefusalCapability,
    /// Non-empty ordered set of supported settlement outcome-record versions.
    pub supported_outcome_record_versions: BTreeSet<SettlementOutcomeRecordVersion>,
}

/// Two-arm return type for [`CredentialStoreDeclaration::try_new`].
pub type CredentialStoreDeclarationReturn =
    Result<CredentialStoreDeclaration, CredentialStoreDeclarationError>;

/// Validated operating-system keystore adapter member declaration consumed by fold acceptance and plan orchestration.
///
/// # Examples
///
/// ```
/// // Covers: IW-04, CR-07, BRANCH-HOLDER-SCOPE-VALID, BRANCH-DECLARATION-NEW-COHESIVE-ADAPTER
/// // Contract: CredentialStoreDeclaration::new_cohesive_adapter infallibly constructs a cohesive adapter declaration over a validated holder scope.
/// // Arrange: one PrincipalId inside a validated CredentialStoreHolderScope and CohesiveCredentialStoreDeclarationParams for LinuxSecretService.
/// // Act: construct CredentialStoreDeclaration via new_cohesive_adapter.
/// // Assert: declaration carries LinuxSecretService, both 256-bit and 512-bit widths, all six operations, both finality modes, and post-admission refusal capability.
/// use std::collections::BTreeSet;
/// use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
/// use credential_store_port::declaration::{
///     CohesiveCredentialStoreDeclarationParams, CredentialStoreCrashRepetitionPolicy,
///     CredentialStoreDeclaration, CredentialStoreFinalityMode,
///     CredentialStoreHolderScope, CredentialStoreHolderScopeConstructorParams,
///     CredentialStoreIdentifier, CredentialStoreOperationKind,
///     CredentialStorePostEffectRefusalCapability, WrappingKeyWidthClass,
/// };
/// use protocol_products::deployment_identity::{
///     EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
///     PrincipalIdFormDescriptor, PrincipalIdView,
/// };
///
/// // Arrange
/// let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
///     form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
///     view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
///         bytes: [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
///     }),
/// })?;
/// let holder_scope = CredentialStoreHolderScope::try_new(
///     CredentialStoreHolderScopeConstructorParams {
///         keystore_namespace: "chaintorrent.holder.primary".to_owned(),
///         authorized_principals: BTreeSet::from([principal]),
///     },
/// )?;
///
/// // Act
/// let declaration = CredentialStoreDeclaration::new_cohesive_adapter(
///     CohesiveCredentialStoreDeclarationParams {
///         identifier: CredentialStoreIdentifier::LinuxSecretService,
///         holder_scope,
///         primary_wrapping_key_width: WrappingKeyWidthClass::Bits256,
///         additional_wrapping_key_widths: BTreeSet::from([WrappingKeyWidthClass::Bits512]),
///         crash_repetition_policy: CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId,
///         post_effect_refusal_capability:
///             CredentialStorePostEffectRefusalCapability::RefusalPrecedesOrAmbiguatesEffectOnly,
///         primary_outcome_record_version: SettlementOutcomeRecordVersion::V1,
///         additional_outcome_record_versions: BTreeSet::new(),
///     },
/// );
///
/// // Assert
/// assert_eq!(declaration.identifier(), CredentialStoreIdentifier::LinuxSecretService);
/// assert_eq!(declaration.accepted_wrapping_key_widths().len(), 2);
/// assert_eq!(declaration.supported_operations().len(), CredentialStoreOperationKind::ALL.len());
/// assert_eq!(declaration.supported_finality_modes().len(), CredentialStoreFinalityMode::ALL.len());
/// assert!(declaration.performs_irreversible_effect());
/// assert!(declaration.can_raise_post_admission_refusal_or_failure());
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreDeclaration {
    pub(super) identifier: CredentialStoreIdentifier,
    pub(super) holder_scope: CredentialStoreHolderScope,
    pub(super) accepted_wrapping_key_widths: BTreeSet<WrappingKeyWidthClass>,
    pub(super) supported_operations: BTreeSet<CredentialStoreOperationKind>,
    pub(super) required_slot_relations: BTreeSet<CredentialStoreSlotRelation>,
    pub(super) inner_selection_policy: CredentialStoreInnerSelectionPolicy,
    pub(super) performs_irreversible_effect: bool,
    pub(super) supported_finality_modes: BTreeSet<CredentialStoreFinalityMode>,
    pub(super) crash_repetition_policy: CredentialStoreCrashRepetitionPolicy,
    pub(super) can_raise_post_admission_refusal_or_failure: bool,
    pub(super) post_effect_refusal_capability: CredentialStorePostEffectRefusalCapability,
    pub(super) supported_outcome_record_versions: BTreeSet<SettlementOutcomeRecordVersion>,
}
