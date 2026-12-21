//! Pre-custody payload validation, host-observation inspection and receipt verification, and pre-effect [`RedirectError`] conversion for [`super`].

use boundary_wrappers::idempotency_primitives::ObservedServiceSettlement;
use protocol_products::deployment_identity::PrincipalIdReceiptParams;

use crate::declaration::{
    RedirectBackupSnapshotForm, RedirectDeclarationError, RedirectExecutionPayload,
    RedirectInvocationEnvelope, RedirectOperationKind, RedirectOutput, RedirectOutputSlotForms,
    RedirectOutputSlotFormsParams, RedirectSnapshotLifecycleState, RedirectValidatedOutputView,
};
use crate::error::{
    RedirectError, RedirectLiveRefusalDetail, RedirectPreEffectRefusalDetailParams,
    RedirectReceiptSlot,
};

use super::interface::{
    RedirectObservationReceiptReturn, RedirectSettlementObservation,
    RedirectSettlementObservationKind, RedirectValidatedObservationView,
};
use super::interface_port::{
    RedirectObserveParams, RedirectObservePayload, RedirectObservePayloadCheckReturn,
    RedirectPortParams, RedirectPortPayloadCheckReturn, RedirectPortPreEffectErrorParams,
    RedirectPortValidationError, RedirectValidatedObserveView,
};

impl RedirectPortParams {
    /// Validates `payload`'s execution key scope and reclaimed-lease envelope pairing by shared reference without consuming any [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`].
    pub fn validate_payload(
        &self,
        payload: &RedirectExecutionPayload,
    ) -> RedirectPortPayloadCheckReturn {
        let scope_kind = payload
            .validate_scope_for_operation(self.plan_params.operation)
            .map_err(
                |declaration_error| RedirectPortValidationError::DeclarationReceipt {
                    expected_slot: RedirectReceiptSlot::ExecutionIdempotencyScope,
                    source: Box::new(declaration_error),
                },
            )?;
        match (self.reclaimed_lease_token, &payload.envelope) {
            (Some(fencing_token), RedirectInvocationEnvelope::Fresh(_)) => Err(
                RedirectPortValidationError::ReclaimedLeaseRequiresResumeByKey { fencing_token },
            ),
            (None, RedirectInvocationEnvelope::Fresh(_))
            | (None, RedirectInvocationEnvelope::ResumeByKey)
            | (Some(_), RedirectInvocationEnvelope::ResumeByKey) => Ok(scope_kind),
        }
    }
}

impl RedirectObserveParams {
    /// Validates an observation payload's execution scope, plan/scope-form agreement, principal and binding receipts, and prior-snapshot transition rules, projecting [`RedirectValidatedObserveView`].
    pub fn validate_payload(
        &self,
        payload: &RedirectObservePayload,
    ) -> RedirectObservePayloadCheckReturn {
        let scope_kind = payload.idempotency_key.execution_scope_kind();
        if !self
            .plan_params
            .operation
            .admits_execution_scope(scope_kind)
        {
            return Err(
                RedirectPortValidationError::DisallowedObserveExecutionScope {
                    operation: self.plan_params.operation,
                    scope_kind,
                },
            );
        }
        let form_scope = self.expected_active_scope_form.scoped_binding.scope();
        if form_scope != self.plan_params.scope {
            return Err(RedirectPortValidationError::ScopeDisagreesWithPlan {
                plan_scope: self.plan_params.scope,
                form_scope,
            });
        }
        let form_policy = self.expected_active_scope_form.backup_policy;
        if form_policy != self.plan_params.backup_policy {
            return Err(RedirectPortValidationError::BackupPolicyDisagreesWithPlan {
                plan_policy: self.plan_params.backup_policy,
                form_policy,
            });
        }
        let authorizing_principal = payload
            .authorizing_principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: self.expected_active_scope_form.principal_form,
            })
            .map_err(
                |deployment_error| RedirectPortValidationError::DeclarationReceipt {
                    expected_slot: RedirectReceiptSlot::InputScopeTarget,
                    source: Box::new(RedirectDeclarationError::DeploymentIdentity(
                        deployment_error,
                    )),
                },
            )?;
        let directory_root = payload
            .scoped_binding
            .verify_receipt(self.expected_active_scope_form.scoped_binding)
            .map_err(
                |declaration_error| RedirectPortValidationError::DeclarationReceipt {
                    expected_slot: RedirectReceiptSlot::InputScopeTarget,
                    source: Box::new(declaration_error),
                },
            )?;
        let prior_snapshot = match (
            self.plan_params.operation,
            payload.prior_snapshot.as_deref(),
        ) {
            (RedirectOperationKind::BackupAndApply, None) => None,
            (RedirectOperationKind::BackupAndApply, Some(_)) => {
                return Err(RedirectPortValidationError::UnexpectedPriorSnapshotForApply);
            }
            (
                operation @ (RedirectOperationKind::CompensateRestore
                | RedirectOperationKind::FinalizeRedirect),
                None,
            ) => {
                return Err(
                    RedirectPortValidationError::MissingPriorSnapshotForTransition { operation },
                );
            }
            (
                operation @ (RedirectOperationKind::CompensateRestore
                | RedirectOperationKind::FinalizeRedirect),
                Some(snapshot),
            ) => {
                let lifecycle_state = snapshot.form().lifecycle_state;
                match (operation, lifecycle_state) {
                    (
                        RedirectOperationKind::CompensateRestore,
                        RedirectSnapshotLifecycleState::ProvisionalApplied
                        | RedirectSnapshotLifecycleState::FinalizedActive,
                    )
                    | (
                        RedirectOperationKind::FinalizeRedirect,
                        RedirectSnapshotLifecycleState::ProvisionalApplied,
                    ) => {
                        let expected_prior_form = RedirectBackupSnapshotForm {
                            member: self.expected_active_scope_form.member,
                            scoped_binding: self.expected_active_scope_form.scoped_binding,
                            backup_policy: self.expected_active_scope_form.backup_policy,
                            principal_form: self.expected_active_scope_form.principal_form,
                            config_root_form: self
                                .expected_active_scope_form
                                .applied_config_root_form,
                            lifecycle_state,
                        };
                        let validated_snapshot = snapshot
                            .verify_receipt(expected_prior_form)
                            .map_err(|declaration_error| {
                                RedirectPortValidationError::DeclarationReceipt {
                                    expected_slot: RedirectReceiptSlot::InputPriorSnapshot,
                                    source: Box::new(declaration_error),
                                }
                            })?;
                        Some(Box::new(validated_snapshot))
                    }
                    (
                        RedirectOperationKind::CompensateRestore,
                        RedirectSnapshotLifecycleState::CompensatedRestored,
                    )
                    | (
                        RedirectOperationKind::FinalizeRedirect,
                        RedirectSnapshotLifecycleState::CompensatedRestored
                        | RedirectSnapshotLifecycleState::FinalizedActive,
                    )
                    | (
                        RedirectOperationKind::BackupAndApply,
                        RedirectSnapshotLifecycleState::ProvisionalApplied
                        | RedirectSnapshotLifecycleState::CompensatedRestored
                        | RedirectSnapshotLifecycleState::FinalizedActive,
                    ) => {
                        return Err(RedirectPortValidationError::InvalidPriorSnapshotLifecycle {
                            operation,
                            lifecycle_state,
                        });
                    }
                }
            }
        };
        let expected_output_forms =
            RedirectOutputSlotForms::from_validated_slots(RedirectOutputSlotFormsParams {
                operation: self.plan_params.operation,
                scope_form: self.expected_active_scope_form,
            });
        Ok(RedirectValidatedObserveView {
            authorizing_principal,
            directory_root,
            prior_snapshot,
            expected_output_forms,
        })
    }
}

impl RedirectSettlementObservation {
    /// Classifies `self` into its closed [`RedirectSettlementObservationKind`].
    #[must_use]
    pub const fn kind(&self) -> RedirectSettlementObservationKind {
        match self {
            Self::UnappliedOnHost => RedirectSettlementObservationKind::UnappliedOnHost,
            Self::CommittedOutput(_) => RedirectSettlementObservationKind::CommittedOutput,
            Self::ObservedServiceState(_) => {
                RedirectSettlementObservationKind::ObservedServiceState
            }
        }
    }

    /// Borrows the settled [`RedirectOutput`] when `self` is [`Self::CommittedOutput`].
    #[must_use]
    pub fn committed_output(&self) -> Option<&RedirectOutput> {
        match self {
            Self::CommittedOutput(output) => Some(output.as_ref()),
            Self::UnappliedOnHost | Self::ObservedServiceState(_) => None,
        }
    }

    /// Borrows the non-output [`ObservedServiceSettlement`] when `self` is [`Self::ObservedServiceState`].
    #[must_use]
    pub fn observed_service_state(&self) -> Option<&ObservedServiceSettlement> {
        match self {
            Self::ObservedServiceState(settlement) => Some(settlement.as_ref()),
            Self::UnappliedOnHost | Self::CommittedOutput(_) => None,
        }
    }

    /// Conformance-checks `self` against `expected_forms`, producing [`RedirectValidatedObservationView`].
    pub fn verify_receipt(
        &self,
        expected_forms: &RedirectOutputSlotForms,
    ) -> RedirectObservationReceiptReturn {
        match self {
            Self::UnappliedOnHost => Ok(RedirectValidatedObservationView::UnappliedOnHost),
            Self::ObservedServiceState(settlement) => Ok(
                RedirectValidatedObservationView::ObservedServiceState(settlement.clone()),
            ),
            Self::CommittedOutput(output) => {
                let expected_slot = if output.operation != expected_forms.operation {
                    RedirectReceiptSlot::OutputOperation
                } else if output.active_scope_form != expected_forms.active_scope_form {
                    RedirectReceiptSlot::OutputActiveScope
                } else {
                    RedirectReceiptSlot::OutputBackupSnapshot
                };
                match output.verify_receipt(expected_forms) {
                    Ok(validated_view) => Ok(RedirectValidatedObservationView::CommittedOutput(
                        Box::new(validated_view),
                    )),
                    Err(declaration_error) => {
                        Err(RedirectPortValidationError::DeclarationReceipt {
                            expected_slot,
                            source: Box::new(declaration_error),
                        })
                    }
                }
            }
        }
    }
}

impl RedirectValidatedObservationView {
    /// Classifies `self` into its closed [`RedirectSettlementObservationKind`].
    #[must_use]
    pub const fn kind(&self) -> RedirectSettlementObservationKind {
        match self {
            Self::UnappliedOnHost => RedirectSettlementObservationKind::UnappliedOnHost,
            Self::CommittedOutput(_) => RedirectSettlementObservationKind::CommittedOutput,
            Self::ObservedServiceState(_) => {
                RedirectSettlementObservationKind::ObservedServiceState
            }
        }
    }

    /// Borrows the validated [`RedirectValidatedOutputView`] when `self` is [`Self::CommittedOutput`].
    #[must_use]
    pub fn committed_output(&self) -> Option<&RedirectValidatedOutputView> {
        match self {
            Self::CommittedOutput(view) => Some(view.as_ref()),
            Self::UnappliedOnHost | Self::ObservedServiceState(_) => None,
        }
    }

    /// Borrows the non-output [`ObservedServiceSettlement`] when `self` is [`Self::ObservedServiceState`].
    #[must_use]
    pub fn observed_service_state(&self) -> Option<&ObservedServiceSettlement> {
        match self {
            Self::ObservedServiceState(settlement) => Some(settlement.as_ref()),
            Self::UnappliedOnHost | Self::CommittedOutput(_) => None,
        }
    }
}

impl RedirectPortValidationError {
    /// Totally maps `self` onto its owning [`RedirectReceiptSlot`] from [`crate::error`].
    #[must_use]
    pub const fn receipt_slot(&self) -> RedirectReceiptSlot {
        match self {
            Self::ReclaimedLeaseRequiresResumeByKey { .. }
            | Self::DisallowedObserveExecutionScope { .. } => {
                RedirectReceiptSlot::ExecutionIdempotencyScope
            }
            Self::ScopeDisagreesWithPlan { .. } | Self::BackupPolicyDisagreesWithPlan { .. } => {
                RedirectReceiptSlot::InputScopeTarget
            }
            Self::UnexpectedPriorSnapshotForApply
            | Self::MissingPriorSnapshotForTransition { .. }
            | Self::InvalidPriorSnapshotLifecycle { .. } => RedirectReceiptSlot::InputPriorSnapshot,
            Self::DeclarationReceipt { expected_slot, .. } => *expected_slot,
        }
    }

    /// Borrows the underlying [`RedirectDeclarationError`] when `self` is [`Self::DeclarationReceipt`].
    #[must_use]
    pub fn declaration_error(&self) -> Option<&RedirectDeclarationError> {
        match self {
            Self::DeclarationReceipt { source, .. } => Some(source.as_ref()),
            Self::ReclaimedLeaseRequiresResumeByKey { .. }
            | Self::DisallowedObserveExecutionScope { .. }
            | Self::ScopeDisagreesWithPlan { .. }
            | Self::BackupPolicyDisagreesWithPlan { .. }
            | Self::UnexpectedPriorSnapshotForApply
            | Self::MissingPriorSnapshotForTransition { .. }
            | Self::InvalidPriorSnapshotLifecycle { .. } => None,
        }
    }

    /// Consumes `self` and `params` to build a pre-effect [`RedirectError`] preserving any [`RedirectDeclarationError`] source chain and unconsumed single-use wrapper.
    #[must_use]
    pub fn into_redirect_error(self, params: RedirectPortPreEffectErrorParams) -> RedirectError {
        let expected_slot = self.receipt_slot();
        let declaration_error = match self {
            Self::DeclarationReceipt { source, .. } => Some(*source),
            Self::ReclaimedLeaseRequiresResumeByKey { .. }
            | Self::DisallowedObserveExecutionScope { .. }
            | Self::ScopeDisagreesWithPlan { .. }
            | Self::BackupPolicyDisagreesWithPlan { .. }
            | Self::UnexpectedPriorSnapshotForApply
            | Self::MissingPriorSnapshotForTransition { .. }
            | Self::InvalidPriorSnapshotLifecycle { .. } => None,
        };
        RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: params.disposition,
            detail: RedirectLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot,
                declaration_error,
            },
            unconsumed_single_use: params.unconsumed_single_use,
        })
    }
}
