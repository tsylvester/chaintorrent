//! Constructors and accessors for [`CredentialStoreStagePlanParams`] and [`CredentialStoreDeclaration`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use protocol_products::deployment_identity::PrincipalId;

use super::interface::{
    CohesiveCredentialStoreDeclarationParams, CredentialStoreCrashRepetitionPolicy,
    CredentialStoreDeclaration, CredentialStoreDeclarationConstructorParams,
    CredentialStoreDeclarationError, CredentialStoreDeclarationReturn, CredentialStoreFinalityMode,
    CredentialStoreHolderScope, CredentialStoreIdentifier, CredentialStoreInnerSelectionPolicy,
    CredentialStoreOperationKind, CredentialStoreOperationPlan, CredentialStoreOperationPlanInput,
    CredentialStorePostEffectRefusalCapability, CredentialStoreSlotRelation,
    CredentialStoreStagePlanParams, CredentialStoreStagePlanParamsConstructorParams,
    CredentialStoreStagePlanParamsReturn, DistinctWrappingKeySlotPair,
    DistinctWrappingKeySlotPairParams, SingleSlotOperationPlan, SingleSlotStagePlanParams,
    SlotTransitionOperationPlan, SlotTransitionStagePlanParams, WrappingKeySlotId,
    WrappingKeyWidthClass,
};

impl CredentialStoreStagePlanParams {
    /// Infallibly wraps a pre-validated [`SingleSlotOperationPlan`] into [`CredentialStoreStagePlanParams`].
    #[must_use]
    pub fn new_single_slot(params: SingleSlotStagePlanParams) -> Self {
        Self {
            holder_principal: params.holder_principal,
            execution_scope: params.execution_scope,
            operation_plan: CredentialStoreOperationPlan::SingleSlot(params.operation),
            admits_crash_repetition: params.admits_crash_repetition,
        }
    }

    /// Infallibly wraps a pre-validated [`SlotTransitionOperationPlan`] over a [`DistinctWrappingKeySlotPair`] into [`CredentialStoreStagePlanParams`].
    #[must_use]
    pub fn new_slot_transition(params: SlotTransitionStagePlanParams) -> Self {
        Self {
            holder_principal: params.holder_principal,
            execution_scope: params.execution_scope,
            operation_plan: CredentialStoreOperationPlan::SlotTransition(params.operation),
            admits_crash_repetition: params.admits_crash_repetition,
        }
    }

    /// Validates a boundary [`CredentialStoreOperationPlanInput`] and constructs [`CredentialStoreStagePlanParams`].
    pub fn try_new(
        params: CredentialStoreStagePlanParamsConstructorParams,
    ) -> CredentialStoreStagePlanParamsReturn {
        match params.operation_input {
            CredentialStoreOperationPlanInput::StoreWrappingKey {
                target_slot_id,
                expected_width,
                saga_wiring_present,
            } => Ok(Self::new_single_slot(SingleSlotStagePlanParams {
                holder_principal: params.holder_principal,
                execution_scope: params.execution_scope,
                operation: SingleSlotOperationPlan::StoreWrappingKey {
                    target_slot_id,
                    expected_width,
                    saga_wiring_present,
                },
                admits_crash_repetition: params.admits_crash_repetition,
            })),
            CredentialStoreOperationPlanInput::LoadWrappingKey {
                target_slot_id,
                expected_width,
            } => Ok(Self::new_single_slot(SingleSlotStagePlanParams {
                holder_principal: params.holder_principal,
                execution_scope: params.execution_scope,
                operation: SingleSlotOperationPlan::LoadWrappingKey {
                    target_slot_id,
                    expected_width,
                },
                admits_crash_repetition: params.admits_crash_repetition,
            })),
            CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                target_slot_id,
                expected_width,
            } => Ok(Self::new_single_slot(SingleSlotStagePlanParams {
                holder_principal: params.holder_principal,
                execution_scope: params.execution_scope,
                operation: SingleSlotOperationPlan::FinalizeWrappingKey {
                    target_slot_id,
                    expected_width,
                },
                admits_crash_repetition: params.admits_crash_repetition,
            })),
            CredentialStoreOperationPlanInput::CompensateWrappingKey {
                target_slot_id,
                expected_width,
            } => Ok(Self::new_single_slot(SingleSlotStagePlanParams {
                holder_principal: params.holder_principal,
                execution_scope: params.execution_scope,
                operation: SingleSlotOperationPlan::CompensateWrappingKey {
                    target_slot_id,
                    expected_width,
                },
                admits_crash_repetition: params.admits_crash_repetition,
            })),
            CredentialStoreOperationPlanInput::RotateWrappingKey {
                prior_active_slot_id,
                target_slot_id,
                expected_width,
                saga_wiring_present,
            } => {
                let slot_pair =
                    DistinctWrappingKeySlotPair::try_new(DistinctWrappingKeySlotPairParams {
                        origin_slot_id: prior_active_slot_id,
                        target_slot_id,
                    })?;
                Ok(Self::new_slot_transition(SlotTransitionStagePlanParams {
                    holder_principal: params.holder_principal,
                    execution_scope: params.execution_scope,
                    operation: SlotTransitionOperationPlan::RotateWrappingKey {
                        slot_pair,
                        expected_width,
                        saga_wiring_present,
                    },
                    admits_crash_repetition: params.admits_crash_repetition,
                }))
            }
            CredentialStoreOperationPlanInput::RetireWrappingKey {
                retired_slot_id,
                active_replacement_slot_id,
                expected_width,
            } => {
                let slot_pair =
                    DistinctWrappingKeySlotPair::try_new(DistinctWrappingKeySlotPairParams {
                        origin_slot_id: retired_slot_id,
                        target_slot_id: active_replacement_slot_id,
                    })?;
                Ok(Self::new_slot_transition(SlotTransitionStagePlanParams {
                    holder_principal: params.holder_principal,
                    execution_scope: params.execution_scope,
                    operation: SlotTransitionOperationPlan::RetireWrappingKey {
                        slot_pair,
                        expected_width,
                    },
                    admits_crash_repetition: params.admits_crash_repetition,
                }))
            }
        }
    }

    /// Borrows the holder principal executing this stage.
    #[must_use]
    pub const fn holder_principal(&self) -> &PrincipalId {
        &self.holder_principal
    }

    /// Returns the non-`SagaRun` idempotency execution scope for this stage.
    #[must_use]
    pub const fn execution_scope(&self) -> ExecutionIdempotencyScopeKind {
        self.execution_scope
    }

    /// Returns the validated [`CredentialStoreOperationPlan`] carried by this stage.
    #[must_use]
    pub const fn operation_plan(&self) -> CredentialStoreOperationPlan {
        self.operation_plan
    }

    /// Projects the [`CredentialStoreOperationKind`] corresponding to the planned operation.
    #[must_use]
    pub const fn operation_kind(&self) -> CredentialStoreOperationKind {
        match self.operation_plan {
            CredentialStoreOperationPlan::SingleSlot(single) => match single {
                SingleSlotOperationPlan::StoreWrappingKey { .. } => {
                    CredentialStoreOperationKind::StoreWrappingKey
                }
                SingleSlotOperationPlan::LoadWrappingKey { .. } => {
                    CredentialStoreOperationKind::LoadWrappingKey
                }
                SingleSlotOperationPlan::FinalizeWrappingKey { .. } => {
                    CredentialStoreOperationKind::FinalizeWrappingKey
                }
                SingleSlotOperationPlan::CompensateWrappingKey { .. } => {
                    CredentialStoreOperationKind::CompensateWrappingKey
                }
            },
            CredentialStoreOperationPlan::SlotTransition(transition) => match transition {
                SlotTransitionOperationPlan::RotateWrappingKey { .. } => {
                    CredentialStoreOperationKind::RotateWrappingKey
                }
                SlotTransitionOperationPlan::RetireWrappingKey { .. } => {
                    CredentialStoreOperationKind::RetireWrappingKey
                }
            },
        }
    }

    /// Projects the expected [`WrappingKeyWidthClass`] carried by the planned operation.
    #[must_use]
    pub const fn expected_width(&self) -> WrappingKeyWidthClass {
        match self.operation_plan {
            CredentialStoreOperationPlan::SingleSlot(single) => match single {
                SingleSlotOperationPlan::StoreWrappingKey { expected_width, .. }
                | SingleSlotOperationPlan::LoadWrappingKey { expected_width, .. }
                | SingleSlotOperationPlan::FinalizeWrappingKey { expected_width, .. }
                | SingleSlotOperationPlan::CompensateWrappingKey { expected_width, .. } => {
                    expected_width
                }
            },
            CredentialStoreOperationPlan::SlotTransition(transition) => match transition {
                SlotTransitionOperationPlan::RotateWrappingKey { expected_width, .. }
                | SlotTransitionOperationPlan::RetireWrappingKey { expected_width, .. } => {
                    expected_width
                }
            },
        }
    }

    /// Projects the primary target [`WrappingKeySlotId`] (`target_slot_id` on single-slot and rotation, `origin_slot_id` on retirement).
    #[must_use]
    pub const fn primary_target_slot_id(&self) -> WrappingKeySlotId {
        match self.operation_plan {
            CredentialStoreOperationPlan::SingleSlot(single) => match single {
                SingleSlotOperationPlan::StoreWrappingKey { target_slot_id, .. }
                | SingleSlotOperationPlan::LoadWrappingKey { target_slot_id, .. }
                | SingleSlotOperationPlan::FinalizeWrappingKey { target_slot_id, .. }
                | SingleSlotOperationPlan::CompensateWrappingKey { target_slot_id, .. } => {
                    target_slot_id
                }
            },
            CredentialStoreOperationPlan::SlotTransition(transition) => match transition {
                SlotTransitionOperationPlan::RotateWrappingKey { slot_pair, .. } => {
                    slot_pair.target_slot_id()
                }
                SlotTransitionOperationPlan::RetireWrappingKey { slot_pair, .. } => {
                    slot_pair.origin_slot_id()
                }
            },
        }
    }

    /// Reports whether saga finalizer and compensation wiring are present on the enclosing plan (`false` on non-compensable operations).
    #[must_use]
    pub const fn saga_wiring_present(&self) -> bool {
        match self.operation_plan {
            CredentialStoreOperationPlan::SingleSlot(single) => match single {
                SingleSlotOperationPlan::StoreWrappingKey {
                    saga_wiring_present,
                    ..
                } => saga_wiring_present,
                SingleSlotOperationPlan::LoadWrappingKey { .. }
                | SingleSlotOperationPlan::FinalizeWrappingKey { .. }
                | SingleSlotOperationPlan::CompensateWrappingKey { .. } => false,
            },
            CredentialStoreOperationPlan::SlotTransition(transition) => match transition {
                SlotTransitionOperationPlan::RotateWrappingKey {
                    saga_wiring_present,
                    ..
                } => saga_wiring_present,
                SlotTransitionOperationPlan::RetireWrappingKey { .. } => false,
            },
        }
    }

    /// Reports whether the stage plan explicitly admits crash repetition on non-deduplicating adapters.
    #[must_use]
    pub const fn admits_crash_repetition(&self) -> bool {
        self.admits_crash_repetition
    }
}

impl CredentialStoreDeclaration {
    /// Infallibly constructs a cohesive full-capability [`CredentialStoreDeclaration`] for a native keystore adapter.
    #[must_use]
    pub fn new_cohesive_adapter(params: CohesiveCredentialStoreDeclarationParams) -> Self {
        let mut accepted_wrapping_key_widths = params.additional_wrapping_key_widths;
        accepted_wrapping_key_widths.insert(params.primary_wrapping_key_width);

        let mut supported_outcome_record_versions = params.additional_outcome_record_versions;
        supported_outcome_record_versions.insert(params.primary_outcome_record_version);

        Self {
            identifier: params.identifier,
            holder_scope: params.holder_scope,
            accepted_wrapping_key_widths,
            supported_operations: CredentialStoreOperationKind::ALL.into_iter().collect(),
            required_slot_relations: CredentialStoreSlotRelation::ALL.into_iter().collect(),
            inner_selection_policy: CredentialStoreInnerSelectionPolicy::ZeroInnerFamilySelections,
            performs_irreversible_effect: true,
            supported_finality_modes: CredentialStoreFinalityMode::ALL.into_iter().collect(),
            crash_repetition_policy: params.crash_repetition_policy,
            can_raise_post_admission_refusal_or_failure: true,
            post_effect_refusal_capability: params.post_effect_refusal_capability,
            supported_outcome_record_versions,
        }
    }

    /// Validates an unvalidated boundary [`CredentialStoreDeclarationConstructorParams`] bundle and constructs [`CredentialStoreDeclaration`].
    pub fn try_new(
        params: CredentialStoreDeclarationConstructorParams,
    ) -> CredentialStoreDeclarationReturn {
        if params.accepted_wrapping_key_widths.is_empty() {
            return Err(CredentialStoreDeclarationError::EmptyAcceptedWrappingKeyWidths);
        }
        if params.supported_operations.is_empty() {
            return Err(CredentialStoreDeclarationError::EmptySupportedOperations);
        }
        let has_finalize = params
            .supported_operations
            .contains(&CredentialStoreOperationKind::FinalizeWrappingKey);
        let has_compensate = params
            .supported_operations
            .contains(&CredentialStoreOperationKind::CompensateWrappingKey);
        if !has_finalize || !has_compensate {
            for &operation in &params.supported_operations {
                match operation.finality_mode() {
                    Some(CredentialStoreFinalityMode::Compensable) => {
                        return Err(
                            CredentialStoreDeclarationError::CompensableOperationMissingSagaCounterparts {
                                operation,
                            },
                        );
                    }
                    Some(CredentialStoreFinalityMode::Resumable) | None => {}
                }
            }
        }
        if params.required_slot_relations.is_empty() {
            return Err(CredentialStoreDeclarationError::EmptyRequiredSlotRelations);
        }
        if params.supported_outcome_record_versions.is_empty() {
            return Err(CredentialStoreDeclarationError::EmptySupportedOutcomeRecordVersions);
        }
        let expected_irreversible = params
            .supported_operations
            .iter()
            .copied()
            .any(CredentialStoreOperationKind::performs_irreversible_effect);
        if params.performs_irreversible_effect != expected_irreversible {
            return Err(
                CredentialStoreDeclarationError::IrreversibleEffectFlagMismatch {
                    declared: params.performs_irreversible_effect,
                    expected: expected_irreversible,
                },
            );
        }
        let expected_finality_modes: BTreeSet<CredentialStoreFinalityMode> = params
            .supported_operations
            .iter()
            .copied()
            .filter_map(CredentialStoreOperationKind::finality_mode)
            .collect();
        if params.supported_finality_modes != expected_finality_modes {
            return Err(CredentialStoreDeclarationError::SupportedFinalityModesMismatch);
        }
        if !params.can_raise_post_admission_refusal_or_failure {
            return Err(CredentialStoreDeclarationError::PostAdmissionRefusalCapabilityRequired);
        }
        match params.post_effect_refusal_capability {
            CredentialStorePostEffectRefusalCapability::RefusalPrecedesOrAmbiguatesEffectOnly => {}
            CredentialStorePostEffectRefusalCapability::RefusalMayFollowProvisionalEffect => {
                if !params
                    .supported_finality_modes
                    .contains(&CredentialStoreFinalityMode::Compensable)
                {
                    return Err(
                        CredentialStoreDeclarationError::PostEffectRefusalRequiresCompensableFinality,
                    );
                }
            }
        }
        Ok(Self {
            identifier: params.identifier,
            holder_scope: params.holder_scope,
            accepted_wrapping_key_widths: params.accepted_wrapping_key_widths,
            supported_operations: params.supported_operations,
            required_slot_relations: params.required_slot_relations,
            inner_selection_policy: params.inner_selection_policy,
            performs_irreversible_effect: params.performs_irreversible_effect,
            supported_finality_modes: params.supported_finality_modes,
            crash_repetition_policy: params.crash_repetition_policy,
            can_raise_post_admission_refusal_or_failure: params
                .can_raise_post_admission_refusal_or_failure,
            post_effect_refusal_capability: params.post_effect_refusal_capability,
            supported_outcome_record_versions: params.supported_outcome_record_versions,
        })
    }

    /// Returns the operating-system native keystore adapter member identifier.
    #[must_use]
    pub const fn identifier(&self) -> CredentialStoreIdentifier {
        self.identifier
    }

    /// Borrows the least-authority holder scope confining this adapter.
    #[must_use]
    pub const fn holder_scope(&self) -> &CredentialStoreHolderScope {
        &self.holder_scope
    }

    /// Borrows the ordered set of accepted symmetric wrapping-key widths.
    #[must_use]
    pub const fn accepted_wrapping_key_widths(&self) -> &BTreeSet<WrappingKeyWidthClass> {
        &self.accepted_wrapping_key_widths
    }

    /// Borrows the ordered set of supported credential-store operations.
    #[must_use]
    pub const fn supported_operations(&self) -> &BTreeSet<CredentialStoreOperationKind> {
        &self.supported_operations
    }

    /// Borrows the ordered set of required cross-slot relations.
    #[must_use]
    pub const fn required_slot_relations(&self) -> &BTreeSet<CredentialStoreSlotRelation> {
        &self.required_slot_relations
    }

    /// Returns the declared inner-family selection policy.
    #[must_use]
    pub const fn inner_selection_policy(&self) -> CredentialStoreInnerSelectionPolicy {
        self.inner_selection_policy
    }

    /// Reports whether any operation supported by this declaration performs an irreversible effect.
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.performs_irreversible_effect
    }

    /// Borrows the ordered set of supported finality modes.
    #[must_use]
    pub const fn supported_finality_modes(&self) -> &BTreeSet<CredentialStoreFinalityMode> {
        &self.supported_finality_modes
    }

    /// Returns the declared crash-repetition policy.
    #[must_use]
    pub const fn crash_repetition_policy(&self) -> CredentialStoreCrashRepetitionPolicy {
        self.crash_repetition_policy
    }

    /// Reports whether this process-boundary adapter can raise post-admission refusals or failures.
    #[must_use]
    pub const fn can_raise_post_admission_refusal_or_failure(&self) -> bool {
        self.can_raise_post_admission_refusal_or_failure
    }

    /// Returns the declared post-effect refusal capability.
    #[must_use]
    pub const fn post_effect_refusal_capability(
        &self,
    ) -> CredentialStorePostEffectRefusalCapability {
        self.post_effect_refusal_capability
    }

    /// Borrows the ordered set of supported settlement outcome-record versions.
    #[must_use]
    pub const fn supported_outcome_record_versions(
        &self,
    ) -> &BTreeSet<SettlementOutcomeRecordVersion> {
        &self.supported_outcome_record_versions
    }
}
