//! Validated constructors, accessors, and query methods for [`DeliveryStageFinalityDeclaration`] and [`DeliveryStageMemberDeclaration`] in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetFormDescriptor, SuiteChainFormsIdentifier,
};

use super::interface::{
    DeliveryStageCrashRepetitionBehavior, DeliveryStageFinalityMode, DeliveryStageIdentifier,
    DeliveryStageInnerFamilyRole, DeliveryStageInputSlot, DeliveryStageOperationKind,
    DeliveryStageOutputInheritance, DeliveryStageOutputSlot, DeliveryStageRefusalCapability,
    DeliveryStageSlotRelation, MAX_DECLARED_DELIVERY_FORMS,
};
use super::interface_error::DeliveryStageDeclarationError;
use super::interface_forms::{
    DeliveryStageFinalityDeclaration, DeliveryStageFinalityDeclarationConstructorParams,
    DeliveryStageFinalityDeclarationTryNewReturn, DeliveryStageFormDescriptor,
    DeliveryStageMemberDeclaration, DeliveryStageMemberDeclarationConstructorParams,
    DeliveryStageMemberDeclarationTryNewReturn,
};
use super::member_validation::{
    DeclaredFormFlags, validate_per_operation_slots, validate_relations_and_roles,
};

impl DeliveryStageFinalityDeclaration {
    /// Validates finality mode, finalizer/compensation hooks, post-effect refusal, crash repetition, and primary execution scope (`LC-05`, `LC-11`).
    pub fn try_new(
        params: DeliveryStageFinalityDeclarationConstructorParams,
    ) -> DeliveryStageFinalityDeclarationTryNewReturn {
        match params.finality_mode {
            DeliveryStageFinalityMode::Compensable => {
                if !params.declares_idempotent_finalizer || !params.declares_idempotent_compensation
                {
                    return Err(
                        DeliveryStageDeclarationError::CompensableFinalityRequiresFinalizerAndCompensation,
                    );
                }
            }
            DeliveryStageFinalityMode::Terminal | DeliveryStageFinalityMode::Resumable => {
                if params.declares_idempotent_finalizer || params.declares_idempotent_compensation {
                    return Err(
                        DeliveryStageDeclarationError::NonCompensableFinalityForbidsCompensationOrFinalizer {
                            finality_mode: params.finality_mode,
                        },
                    );
                }
            }
        }
        if !params.finality_mode.permits_post_effect_refusal()
            && params.refusal_capability.can_follow_own_effect()
        {
            return Err(
                DeliveryStageDeclarationError::PostEffectRefusalRequiresCompensableFinality {
                    finality_mode: params.finality_mode,
                },
            );
        }
        let incompatible_crash = match (params.finality_mode, params.crash_repetition) {
            (
                DeliveryStageFinalityMode::Terminal,
                DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey,
            )
            | (
                DeliveryStageFinalityMode::Compensable | DeliveryStageFinalityMode::Resumable,
                DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement,
            ) => true,
            (
                DeliveryStageFinalityMode::Compensable | DeliveryStageFinalityMode::Resumable,
                DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey
                | DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease,
            )
            | (
                DeliveryStageFinalityMode::Terminal,
                DeliveryStageCrashRepetitionBehavior::ReconcileLapsedLease
                | DeliveryStageCrashRepetitionBehavior::SingleShotAtomicSettlement,
            ) => false,
        };
        if incompatible_crash {
            return Err(
                DeliveryStageDeclarationError::IncompatibleCrashRepetitionForFinality {
                    finality_mode: params.finality_mode,
                    crash_repetition: params.crash_repetition,
                },
            );
        }
        match params.execution_scope_kind {
            ExecutionIdempotencyScopeKind::StageExecution
            | ExecutionIdempotencyScopeKind::InnerFamilyCall => {}
            ExecutionIdempotencyScopeKind::SagaCompensation
            | ExecutionIdempotencyScopeKind::SagaFinalizer => {
                return Err(
                    DeliveryStageDeclarationError::InvalidPrimaryExecutionScope {
                        scope_kind: params.execution_scope_kind,
                    },
                );
            }
        }
        Ok(Self {
            finality_mode: params.finality_mode,
            crash_repetition: params.crash_repetition,
            refusal_capability: params.refusal_capability,
            declares_idempotent_finalizer: params.declares_idempotent_finalizer,
            declares_idempotent_compensation: params.declares_idempotent_compensation,
            execution_scope_kind: params.execution_scope_kind,
            outcome_record_version: params.outcome_record_version,
        })
    }

    /// Returns the static saga finality mode.
    #[must_use]
    pub const fn finality_mode(&self) -> DeliveryStageFinalityMode {
        self.finality_mode
    }

    /// Returns the crash-repetition recovery behavior.
    #[must_use]
    pub const fn crash_repetition(&self) -> DeliveryStageCrashRepetitionBehavior {
        self.crash_repetition
    }

    /// Returns the post-admission refusal capability.
    #[must_use]
    pub const fn refusal_capability(&self) -> DeliveryStageRefusalCapability {
        self.refusal_capability
    }

    /// Returns whether an idempotent finalizer is declared.
    #[must_use]
    pub const fn declares_idempotent_finalizer(&self) -> bool {
        self.declares_idempotent_finalizer
    }

    /// Returns whether an idempotent compensation is declared.
    #[must_use]
    pub const fn declares_idempotent_compensation(&self) -> bool {
        self.declares_idempotent_compensation
    }

    /// Returns the primary execution idempotency scope kind.
    #[must_use]
    pub const fn execution_scope_kind(&self) -> ExecutionIdempotencyScopeKind {
        self.execution_scope_kind
    }

    /// Returns the durable settlement outcome-record schema version.
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }

    /// Returns `true` solely when `finality_mode == DeliveryStageFinalityMode::Compensable`.
    #[must_use]
    pub const fn marks_effect_provisional_until_finalized(&self) -> bool {
        match self.finality_mode {
            DeliveryStageFinalityMode::Compensable => true,
            DeliveryStageFinalityMode::Terminal | DeliveryStageFinalityMode::Resumable => false,
        }
    }
}

impl DeliveryStageMemberDeclaration {
    /// Validates static member declaration bounds, slot maps, relations, inheritances, per-operation finality, inner roles, and release-form coverage.
    pub fn try_new(
        params: DeliveryStageMemberDeclarationConstructorParams,
    ) -> DeliveryStageMemberDeclarationTryNewReturn {
        if params.accepted_forms.is_empty()
            || params.accepted_forms.len() > MAX_DECLARED_DELIVERY_FORMS
        {
            return Err(
                DeliveryStageDeclarationError::AcceptedFormsCountOutOfBounds {
                    actual_count: params.accepted_forms.len(),
                    max_count: MAX_DECLARED_DELIVERY_FORMS,
                },
            );
        }
        let declared_operations: BTreeSet<DeliveryStageOperationKind> = params
            .accepted_forms
            .iter()
            .map(DeliveryStageFormDescriptor::operation_kind)
            .collect();
        for operation_kind in DeliveryStageOperationKind::ALL {
            let expected = declared_operations.contains(&operation_kind);
            if params.accepted_input_slots.contains_key(&operation_kind) != expected
                || params.emitted_output_slots.contains_key(&operation_kind) != expected
                || params.finality_by_operation.contains_key(&operation_kind) != expected
            {
                return Err(DeliveryStageDeclarationError::OperationKindMapMismatch {
                    operation_kind,
                });
            }
        }
        let flags = DeclaredFormFlags::from_forms(&params.accepted_forms);
        validate_per_operation_slots(
            &flags,
            &params.accepted_input_slots,
            &params.emitted_output_slots,
        )?;
        validate_relations_and_roles(&flags, &params.slot_relations, &params.inner_family_roles)?;
        if params.output_inheritances.is_empty() {
            return Err(DeliveryStageDeclarationError::EmptyOutputInheritances);
        }
        for &inheritance in &params.output_inheritances {
            let relation_declared = params.slot_relations.contains(&inheritance.relation);
            let pair_coexists = declared_operations.iter().any(|op| {
                let has_input = params
                    .accepted_input_slots
                    .get(op)
                    .is_some_and(|slots| slots.contains(&inheritance.source_input_slot));
                let has_output = params
                    .emitted_output_slots
                    .get(op)
                    .is_some_and(|slots| slots.contains(&inheritance.output_slot));
                has_input && has_output
            });
            if !relation_declared || !pair_coexists {
                return Err(DeliveryStageDeclarationError::DanglingOutputInheritance {
                    inheritance,
                });
            }
        }
        for (&operation_kind, finality) in &params.finality_by_operation {
            let finality_mode = finality.finality_mode();
            let disallowed = match (operation_kind, finality_mode) {
                (
                    DeliveryStageOperationKind::Mint
                    | DeliveryStageOperationKind::ResaleTransfer
                    | DeliveryStageOperationKind::AssetScopeGrant,
                    DeliveryStageFinalityMode::Resumable,
                )
                | (
                    DeliveryStageOperationKind::ArchiveEnvelopePickup,
                    DeliveryStageFinalityMode::Compensable | DeliveryStageFinalityMode::Terminal,
                ) => true,
                (
                    DeliveryStageOperationKind::Mint
                    | DeliveryStageOperationKind::ResaleTransfer
                    | DeliveryStageOperationKind::AssetScopeGrant,
                    DeliveryStageFinalityMode::Compensable | DeliveryStageFinalityMode::Terminal,
                )
                | (
                    DeliveryStageOperationKind::ArchiveEnvelopePickup,
                    DeliveryStageFinalityMode::Resumable,
                )
                | (
                    DeliveryStageOperationKind::ClaimLineage,
                    DeliveryStageFinalityMode::Compensable
                    | DeliveryStageFinalityMode::Terminal
                    | DeliveryStageFinalityMode::Resumable,
                ) => false,
            };
            if disallowed {
                return Err(
                    DeliveryStageDeclarationError::DisallowedFinalityModeForOperation {
                        operation_kind,
                        finality_mode,
                    },
                );
            }
        }
        if params.admitted_release_forms.is_empty() {
            return Err(DeliveryStageDeclarationError::EmptyAdmittedReleaseForms);
        }
        if !params
            .admitted_release_forms
            .contains(&ReleaseCompatibilitySetFormDescriptor::DualStage)
        {
            for &form in &params.accepted_forms {
                if form.chain_forms() == SuiteChainFormsIdentifier::Evm {
                    return Err(
                        DeliveryStageDeclarationError::ClassicalFormRequiresDualStageRelease {
                            form,
                        },
                    );
                }
            }
        }
        Ok(Self {
            member_id: params.member_id,
            accepted_forms: params.accepted_forms,
            accepted_input_slots: params.accepted_input_slots,
            emitted_output_slots: params.emitted_output_slots,
            slot_relations: params.slot_relations,
            output_inheritances: params.output_inheritances,
            finality_by_operation: params.finality_by_operation,
            inner_family_roles: params.inner_family_roles,
            admitted_release_forms: params.admitted_release_forms,
        })
    }

    /// Returns the closed family member identifier.
    #[must_use]
    pub const fn member_id(&self) -> DeliveryStageIdentifier {
        self.member_id
    }

    /// Borrows the declared accepted operation form set.
    #[must_use]
    pub const fn accepted_forms(&self) -> &BTreeSet<DeliveryStageFormDescriptor> {
        &self.accepted_forms
    }

    /// Borrows the per-operation accepted input-slot map.
    #[must_use]
    pub const fn accepted_input_slots(
        &self,
    ) -> &BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageInputSlot>> {
        &self.accepted_input_slots
    }

    /// Borrows the per-operation emitted output-slot map.
    #[must_use]
    pub const fn emitted_output_slots(
        &self,
    ) -> &BTreeMap<DeliveryStageOperationKind, BTreeSet<DeliveryStageOutputSlot>> {
        &self.emitted_output_slots
    }

    /// Borrows the declared cross-slot relation set.
    #[must_use]
    pub const fn slot_relations(&self) -> &BTreeSet<DeliveryStageSlotRelation> {
        &self.slot_relations
    }

    /// Borrows the declared output-property inheritance set.
    #[must_use]
    pub const fn output_inheritances(&self) -> &BTreeSet<DeliveryStageOutputInheritance> {
        &self.output_inheritances
    }

    /// Borrows the per-operation finality declaration map.
    #[must_use]
    pub const fn finality_by_operation(
        &self,
    ) -> &BTreeMap<DeliveryStageOperationKind, DeliveryStageFinalityDeclaration> {
        &self.finality_by_operation
    }

    /// Borrows the required inner capability-family role set.
    #[must_use]
    pub const fn inner_family_roles(&self) -> &BTreeSet<DeliveryStageInnerFamilyRole> {
        &self.inner_family_roles
    }

    /// Borrows the admitted release compatibility-set form descriptors.
    #[must_use]
    pub const fn admitted_release_forms(&self) -> &BTreeSet<ReleaseCompatibilitySetFormDescriptor> {
        &self.admitted_release_forms
    }

    /// Returns `true` when `form` is contained in `accepted_forms`.
    #[must_use]
    pub fn accepts_form(&self, form: DeliveryStageFormDescriptor) -> bool {
        self.accepted_forms.contains(&form)
    }

    /// Returns the static finality declaration for `operation_kind`, or `None` when undeclared.
    #[must_use]
    pub fn finality_for_operation(
        &self,
        operation_kind: DeliveryStageOperationKind,
    ) -> Option<DeliveryStageFinalityDeclaration> {
        self.finality_by_operation.get(&operation_kind).copied()
    }

    /// Returns the ordered set of single-use input slots declared for `operation_kind`.
    #[must_use]
    pub fn single_use_input_slots_for_operation(
        &self,
        operation_kind: DeliveryStageOperationKind,
    ) -> BTreeSet<DeliveryStageInputSlot> {
        match self.accepted_input_slots.get(&operation_kind) {
            Some(slots) => slots
                .iter()
                .copied()
                .filter(|slot| slot.is_single_use())
                .collect(),
            None => BTreeSet::new(),
        }
    }
}
