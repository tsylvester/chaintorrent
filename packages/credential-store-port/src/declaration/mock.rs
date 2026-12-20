//! Reusable `test-support` `*Overrides` structs and `build_*` builders for [`super`] owned types and constructor parameters.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, OutputSlotCustodyMode, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdFormDescriptor, build_principal_id,
};

use super::interface::{
    AdmittedOutputFormsParams, CohesiveCredentialStoreDeclarationParams,
    CredentialStoreCrashRepetitionPolicy, CredentialStoreDeclaration,
    CredentialStoreDeclarationConstructorParams, CredentialStoreFinalityMode,
    CredentialStoreHolderScope, CredentialStoreHolderScopeConstructorParams,
    CredentialStoreIdentifier, CredentialStoreInnerSelectionPolicy, CredentialStoreInputSlot,
    CredentialStoreInputSlotForms, CredentialStoreOperationKind, CredentialStoreOperationPlanInput,
    CredentialStoreOutputSlotForms, CredentialStorePostEffectRefusalCapability,
    CredentialStoreSlotRelation, CredentialStoreStagePlanParams,
    CredentialStoreStagePlanParamsConstructorParams, DistinctWrappingKeySlotPair,
    DistinctWrappingKeySlotPairParams, SingleSlotOperationPlan, SingleSlotStagePlanParams,
    SlotTransitionOperationPlan, SlotTransitionStagePlanParams, WRAPPING_KEY_SLOT_ID_BYTE_LENGTH,
    WrappingKeySlotId, WrappingKeySlotIdConstructorParams, WrappingKeySlotLifecycleState,
    WrappingKeyWidthClass, WrappingKeyWidthProvenance,
};

const DEFAULT_ORIGIN_SLOT_ID_BYTE: u8 = 0x11;
const DEFAULT_TARGET_SLOT_ID_BYTE: u8 = 0x22;
const DEFAULT_KEYSTORE_NAMESPACE: &str = "chaintorrent.credential-store.default";

/// Optional field overrides for [`build_wrapping_key_slot_id_constructor_params`] and [`build_wrapping_key_slot_id`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WrappingKeySlotIdConstructorParamsOverrides {
    /// Optional replacement `64`-byte slot identifier array.
    pub bytes: Option<[u8; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]>,
}

/// Builds valid [`WrappingKeySlotIdConstructorParams`] with non-zero default bytes.
#[must_use]
pub fn build_wrapping_key_slot_id_constructor_params(
    overrides: WrappingKeySlotIdConstructorParamsOverrides,
) -> WrappingKeySlotIdConstructorParams {
    WrappingKeySlotIdConstructorParams {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_ORIGIN_SLOT_ID_BYTE; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
    }
}

/// Builds a validated [`WrappingKeySlotId`] via [`WrappingKeySlotId::try_new`].
#[must_use]
pub fn build_wrapping_key_slot_id(
    overrides: WrappingKeySlotIdConstructorParamsOverrides,
) -> WrappingKeySlotId {
    WrappingKeySlotId::try_new(build_wrapping_key_slot_id_constructor_params(overrides))
        .expect("built WrappingKeySlotIdConstructorParams satisfy WrappingKeySlotId invariants")
}

/// Optional field overrides for [`build_distinct_wrapping_key_slot_pair_params`] and [`build_distinct_wrapping_key_slot_pair`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DistinctWrappingKeySlotPairParamsOverrides {
    /// Optional replacement origin [`WrappingKeySlotId`].
    pub origin_slot_id: Option<WrappingKeySlotId>,
    /// Optional replacement target [`WrappingKeySlotId`].
    pub target_slot_id: Option<WrappingKeySlotId>,
}

/// Builds valid [`DistinctWrappingKeySlotPairParams`] with distinct default origin and target slot identifiers.
#[must_use]
pub fn build_distinct_wrapping_key_slot_pair_params(
    overrides: DistinctWrappingKeySlotPairParamsOverrides,
) -> DistinctWrappingKeySlotPairParams {
    DistinctWrappingKeySlotPairParams {
        origin_slot_id: overrides.origin_slot_id.unwrap_or_else(|| {
            build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
                bytes: Some([DEFAULT_ORIGIN_SLOT_ID_BYTE; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
            })
        }),
        target_slot_id: overrides.target_slot_id.unwrap_or_else(|| {
            build_wrapping_key_slot_id(WrappingKeySlotIdConstructorParamsOverrides {
                bytes: Some([DEFAULT_TARGET_SLOT_ID_BYTE; WRAPPING_KEY_SLOT_ID_BYTE_LENGTH]),
            })
        }),
    }
}

/// Builds a validated [`DistinctWrappingKeySlotPair`] via [`DistinctWrappingKeySlotPair::try_new`].
#[must_use]
pub fn build_distinct_wrapping_key_slot_pair(
    overrides: DistinctWrappingKeySlotPairParamsOverrides,
) -> DistinctWrappingKeySlotPair {
    DistinctWrappingKeySlotPair::try_new(build_distinct_wrapping_key_slot_pair_params(overrides))
        .expect(
            "built DistinctWrappingKeySlotPairParams satisfy DistinctWrappingKeySlotPair invariants",
        )
}

/// Optional field overrides for [`build_credential_store_holder_scope_constructor_params`] and [`build_credential_store_holder_scope`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreHolderScopeConstructorParamsOverrides {
    /// Optional replacement keystore namespace label.
    pub keystore_namespace: Option<String>,
    /// Optional replacement authorized holder principal allowlist.
    pub authorized_principals: Option<BTreeSet<PrincipalId>>,
}

/// Builds valid [`CredentialStoreHolderScopeConstructorParams`].
#[must_use]
pub fn build_credential_store_holder_scope_constructor_params(
    overrides: CredentialStoreHolderScopeConstructorParamsOverrides,
) -> CredentialStoreHolderScopeConstructorParams {
    CredentialStoreHolderScopeConstructorParams {
        keystore_namespace: overrides
            .keystore_namespace
            .unwrap_or_else(|| DEFAULT_KEYSTORE_NAMESPACE.to_owned()),
        authorized_principals: overrides
            .authorized_principals
            .unwrap_or_else(|| BTreeSet::from([build_principal_id(Default::default())])),
    }
}

/// Builds a validated [`CredentialStoreHolderScope`] via [`CredentialStoreHolderScope::try_new`].
#[must_use]
pub fn build_credential_store_holder_scope(
    overrides: CredentialStoreHolderScopeConstructorParamsOverrides,
) -> CredentialStoreHolderScope {
    CredentialStoreHolderScope::try_new(build_credential_store_holder_scope_constructor_params(
        overrides,
    ))
    .expect(
        "built CredentialStoreHolderScopeConstructorParams satisfy CredentialStoreHolderScope invariants",
    )
}

/// Optional field overrides for [`build_credential_store_input_slot_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreInputSlotFormsOverrides {
    /// Optional replacement holder-principal form descriptor.
    pub holder_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement single-use wrapping-key input form descriptor (`Some(None)` clears it).
    pub single_use_wrapping_key_form: Option<Option<SingleUseFormDescriptor>>,
}

/// Builds valid [`CredentialStoreInputSlotForms`].
#[must_use]
pub fn build_credential_store_input_slot_forms(
    overrides: CredentialStoreInputSlotFormsOverrides,
) -> CredentialStoreInputSlotForms {
    CredentialStoreInputSlotForms {
        holder_principal_form: overrides
            .holder_principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        single_use_wrapping_key_form: overrides
            .single_use_wrapping_key_form
            .unwrap_or_else(|| Some(WrappingKeyWidthClass::Bits256.single_use_form_descriptor())),
    }
}

/// Optional field overrides for [`build_admitted_output_forms_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AdmittedOutputFormsParamsOverrides {
    /// Optional replacement holder-principal form descriptor.
    pub holder_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement credential-store operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement wrapping-key width class.
    pub wrapping_key_width: Option<WrappingKeyWidthClass>,
}

/// Builds valid [`AdmittedOutputFormsParams`].
#[must_use]
pub fn build_admitted_output_forms_params(
    overrides: AdmittedOutputFormsParamsOverrides,
) -> AdmittedOutputFormsParams {
    AdmittedOutputFormsParams {
        holder_principal_form: overrides
            .holder_principal_form
            .unwrap_or(PrincipalIdFormDescriptor::EvmBytes20),
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::StoreWrappingKey),
        wrapping_key_width: overrides
            .wrapping_key_width
            .unwrap_or(WrappingKeyWidthClass::Bits256),
    }
}

/// Optional field overrides for [`build_credential_store_output_slot_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreOutputSlotFormsOverrides {
    /// Optional replacement inherited holder-principal form descriptor.
    pub holder_principal_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement input slot recording holder-principal inheritance.
    pub holder_principal_inherited_from: Option<CredentialStoreInputSlot>,
    /// Optional replacement wrapping-key width class.
    pub wrapping_key_width: Option<WrappingKeyWidthClass>,
    /// Optional replacement wrapping-key width provenance.
    pub wrapping_key_width_provenance: Option<WrappingKeyWidthProvenance>,
    /// Optional replacement resulting slot lifecycle state.
    pub resulting_slot_state: Option<WrappingKeySlotLifecycleState>,
    /// Optional replacement loaded wrapping-key secret form descriptor (`Some(None)` clears it).
    pub loaded_wrapping_key_secret_form: Option<Option<SecretFormDescriptor>>,
    /// Optional replacement output-slot custody mode.
    pub outcome_custody_mode: Option<OutputSlotCustodyMode>,
}

/// Builds valid [`CredentialStoreOutputSlotForms`] defaulting from [`CredentialStoreOutputSlotForms::from_admitted_stage`].
#[must_use]
pub fn build_credential_store_output_slot_forms(
    overrides: CredentialStoreOutputSlotFormsOverrides,
) -> CredentialStoreOutputSlotForms {
    let base = CredentialStoreOutputSlotForms::from_admitted_stage(
        build_admitted_output_forms_params(Default::default()),
    );
    CredentialStoreOutputSlotForms {
        holder_principal_form: overrides
            .holder_principal_form
            .unwrap_or(base.holder_principal_form),
        holder_principal_inherited_from: overrides
            .holder_principal_inherited_from
            .unwrap_or(base.holder_principal_inherited_from),
        wrapping_key_width: overrides
            .wrapping_key_width
            .unwrap_or(base.wrapping_key_width),
        wrapping_key_width_provenance: overrides
            .wrapping_key_width_provenance
            .unwrap_or(base.wrapping_key_width_provenance),
        resulting_slot_state: overrides
            .resulting_slot_state
            .unwrap_or(base.resulting_slot_state),
        loaded_wrapping_key_secret_form: overrides
            .loaded_wrapping_key_secret_form
            .unwrap_or(base.loaded_wrapping_key_secret_form),
        outcome_custody_mode: overrides
            .outcome_custody_mode
            .unwrap_or(base.outcome_custody_mode),
    }
}

/// Optional field overrides for [`build_single_slot_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleSlotStagePlanParamsOverrides {
    /// Optional replacement holder principal.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement execution idempotency scope.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement single-slot operation plan.
    pub operation: Option<SingleSlotOperationPlan>,
    /// Optional replacement crash-repetition admission flag.
    pub admits_crash_repetition: Option<bool>,
}

/// Builds valid [`SingleSlotStagePlanParams`].
#[must_use]
pub fn build_single_slot_stage_plan_params(
    overrides: SingleSlotStagePlanParamsOverrides,
) -> SingleSlotStagePlanParams {
    SingleSlotStagePlanParams {
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        operation: overrides.operation.unwrap_or_else(|| {
            SingleSlotOperationPlan::StoreWrappingKey {
                target_slot_id: build_wrapping_key_slot_id(Default::default()),
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            }
        }),
        admits_crash_repetition: overrides.admits_crash_repetition.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_slot_transition_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotTransitionStagePlanParamsOverrides {
    /// Optional replacement holder principal.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement execution idempotency scope.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement slot-transition operation plan.
    pub operation: Option<SlotTransitionOperationPlan>,
    /// Optional replacement crash-repetition admission flag.
    pub admits_crash_repetition: Option<bool>,
}

/// Builds valid [`SlotTransitionStagePlanParams`].
#[must_use]
pub fn build_slot_transition_stage_plan_params(
    overrides: SlotTransitionStagePlanParamsOverrides,
) -> SlotTransitionStagePlanParams {
    SlotTransitionStagePlanParams {
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        operation: overrides.operation.unwrap_or_else(|| {
            SlotTransitionOperationPlan::RotateWrappingKey {
                slot_pair: build_distinct_wrapping_key_slot_pair(Default::default()),
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            }
        }),
        admits_crash_repetition: overrides.admits_crash_repetition.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_credential_store_stage_plan_params_constructor_params`] and [`build_credential_store_stage_plan_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreStagePlanParamsConstructorParamsOverrides {
    /// Optional replacement holder principal.
    pub holder_principal: Option<PrincipalId>,
    /// Optional replacement execution idempotency scope.
    pub execution_scope: Option<ExecutionIdempotencyScopeKind>,
    /// Optional replacement unvalidated boundary operation plan input.
    pub operation_input: Option<CredentialStoreOperationPlanInput>,
    /// Optional replacement crash-repetition admission flag.
    pub admits_crash_repetition: Option<bool>,
}

/// Builds valid [`CredentialStoreStagePlanParamsConstructorParams`].
#[must_use]
pub fn build_credential_store_stage_plan_params_constructor_params(
    overrides: CredentialStoreStagePlanParamsConstructorParamsOverrides,
) -> CredentialStoreStagePlanParamsConstructorParams {
    CredentialStoreStagePlanParamsConstructorParams {
        holder_principal: overrides
            .holder_principal
            .unwrap_or_else(|| build_principal_id(Default::default())),
        execution_scope: overrides
            .execution_scope
            .unwrap_or(ExecutionIdempotencyScopeKind::StageExecution),
        operation_input: overrides.operation_input.unwrap_or_else(|| {
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id: build_wrapping_key_slot_id(Default::default()),
                expected_width: WrappingKeyWidthClass::Bits256,
                saga_wiring_present: true,
            }
        }),
        admits_crash_repetition: overrides.admits_crash_repetition.unwrap_or(false),
    }
}

/// Builds validated [`CredentialStoreStagePlanParams`] via [`CredentialStoreStagePlanParams::try_new`].
#[must_use]
pub fn build_credential_store_stage_plan_params(
    overrides: CredentialStoreStagePlanParamsConstructorParamsOverrides,
) -> CredentialStoreStagePlanParams {
    CredentialStoreStagePlanParams::try_new(
        build_credential_store_stage_plan_params_constructor_params(overrides),
    )
    .expect(
        "built CredentialStoreStagePlanParamsConstructorParams satisfy CredentialStoreStagePlanParams invariants",
    )
}

/// Optional field overrides for [`build_cohesive_credential_store_declaration_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CohesiveCredentialStoreDeclarationParamsOverrides {
    /// Optional replacement keystore adapter member identifier.
    pub identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement holder scope.
    pub holder_scope: Option<CredentialStoreHolderScope>,
    /// Optional replacement primary wrapping-key width class.
    pub primary_wrapping_key_width: Option<WrappingKeyWidthClass>,
    /// Optional replacement additional wrapping-key width classes.
    pub additional_wrapping_key_widths: Option<BTreeSet<WrappingKeyWidthClass>>,
    /// Optional replacement crash-repetition policy.
    pub crash_repetition_policy: Option<CredentialStoreCrashRepetitionPolicy>,
    /// Optional replacement post-effect refusal capability.
    pub post_effect_refusal_capability: Option<CredentialStorePostEffectRefusalCapability>,
    /// Optional replacement primary settlement outcome-record version.
    pub primary_outcome_record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement additional settlement outcome-record versions.
    pub additional_outcome_record_versions: Option<BTreeSet<SettlementOutcomeRecordVersion>>,
}

/// Builds valid [`CohesiveCredentialStoreDeclarationParams`].
#[must_use]
pub fn build_cohesive_credential_store_declaration_params(
    overrides: CohesiveCredentialStoreDeclarationParamsOverrides,
) -> CohesiveCredentialStoreDeclarationParams {
    CohesiveCredentialStoreDeclarationParams {
        identifier: overrides
            .identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        holder_scope: overrides
            .holder_scope
            .unwrap_or_else(|| build_credential_store_holder_scope(Default::default())),
        primary_wrapping_key_width: overrides
            .primary_wrapping_key_width
            .unwrap_or(WrappingKeyWidthClass::Bits256),
        additional_wrapping_key_widths: overrides
            .additional_wrapping_key_widths
            .unwrap_or_else(|| BTreeSet::from([WrappingKeyWidthClass::Bits512])),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId),
        post_effect_refusal_capability: overrides.post_effect_refusal_capability.unwrap_or(
            CredentialStorePostEffectRefusalCapability::RefusalPrecedesOrAmbiguatesEffectOnly,
        ),
        primary_outcome_record_version: overrides
            .primary_outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        additional_outcome_record_versions: overrides
            .additional_outcome_record_versions
            .unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_credential_store_declaration_constructor_params`] and [`build_credential_store_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreDeclarationConstructorParamsOverrides {
    /// Optional replacement keystore adapter member identifier.
    pub identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement holder scope.
    pub holder_scope: Option<CredentialStoreHolderScope>,
    /// Optional replacement accepted wrapping-key widths.
    pub accepted_wrapping_key_widths: Option<BTreeSet<WrappingKeyWidthClass>>,
    /// Optional replacement supported operations.
    pub supported_operations: Option<BTreeSet<CredentialStoreOperationKind>>,
    /// Optional replacement required slot relations.
    pub required_slot_relations: Option<BTreeSet<CredentialStoreSlotRelation>>,
    /// Optional replacement inner-family selection policy.
    pub inner_selection_policy: Option<CredentialStoreInnerSelectionPolicy>,
    /// Optional replacement irreversible-effect flag.
    pub performs_irreversible_effect: Option<bool>,
    /// Optional replacement supported finality modes.
    pub supported_finality_modes: Option<BTreeSet<CredentialStoreFinalityMode>>,
    /// Optional replacement crash-repetition policy.
    pub crash_repetition_policy: Option<CredentialStoreCrashRepetitionPolicy>,
    /// Optional replacement post-admission refusal capability flag.
    pub can_raise_post_admission_refusal_or_failure: Option<bool>,
    /// Optional replacement post-effect refusal capability.
    pub post_effect_refusal_capability: Option<CredentialStorePostEffectRefusalCapability>,
    /// Optional replacement supported settlement outcome-record versions.
    pub supported_outcome_record_versions: Option<BTreeSet<SettlementOutcomeRecordVersion>>,
}

/// Builds valid [`CredentialStoreDeclarationConstructorParams`].
#[must_use]
pub fn build_credential_store_declaration_constructor_params(
    overrides: CredentialStoreDeclarationConstructorParamsOverrides,
) -> CredentialStoreDeclarationConstructorParams {
    CredentialStoreDeclarationConstructorParams {
        identifier: overrides
            .identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        holder_scope: overrides
            .holder_scope
            .unwrap_or_else(|| build_credential_store_holder_scope(Default::default())),
        accepted_wrapping_key_widths: overrides
            .accepted_wrapping_key_widths
            .unwrap_or_else(|| WrappingKeyWidthClass::ALL.into_iter().collect()),
        supported_operations: overrides
            .supported_operations
            .unwrap_or_else(|| CredentialStoreOperationKind::ALL.into_iter().collect()),
        required_slot_relations: overrides
            .required_slot_relations
            .unwrap_or_else(|| CredentialStoreSlotRelation::ALL.into_iter().collect()),
        inner_selection_policy: overrides
            .inner_selection_policy
            .unwrap_or(CredentialStoreInnerSelectionPolicy::ZeroInnerFamilySelections),
        performs_irreversible_effect: overrides.performs_irreversible_effect.unwrap_or(true),
        supported_finality_modes: overrides
            .supported_finality_modes
            .unwrap_or_else(|| CredentialStoreFinalityMode::ALL.into_iter().collect()),
        crash_repetition_policy: overrides
            .crash_repetition_policy
            .unwrap_or(CredentialStoreCrashRepetitionPolicy::DeduplicatedBySlotId),
        can_raise_post_admission_refusal_or_failure: overrides
            .can_raise_post_admission_refusal_or_failure
            .unwrap_or(true),
        post_effect_refusal_capability: overrides.post_effect_refusal_capability.unwrap_or(
            CredentialStorePostEffectRefusalCapability::RefusalPrecedesOrAmbiguatesEffectOnly,
        ),
        supported_outcome_record_versions: overrides
            .supported_outcome_record_versions
            .unwrap_or_else(|| BTreeSet::from([SettlementOutcomeRecordVersion::V1])),
    }
}

/// Builds a validated [`CredentialStoreDeclaration`] via [`CredentialStoreDeclaration::try_new`].
#[must_use]
pub fn build_credential_store_declaration(
    overrides: CredentialStoreDeclarationConstructorParamsOverrides,
) -> CredentialStoreDeclaration {
    CredentialStoreDeclaration::try_new(build_credential_store_declaration_constructor_params(
        overrides,
    ))
    .expect(
        "built CredentialStoreDeclarationConstructorParams satisfy CredentialStoreDeclaration invariants",
    )
}
