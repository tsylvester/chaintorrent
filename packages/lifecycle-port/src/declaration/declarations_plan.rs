//! [`LifecycleStagePlanParams`] verified/boundary constructors and deterministic form projections for [`super`].

use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use super::interface::{
    LifecycleFinalityMode, LifecycleHostPlatform, LifecycleLockScope, LifecycleOperationKind,
    LifecycleOperationNarrowing, LifecyclePrivilegeScope, LifecycleSlotRelation,
    LifecycleTargetKind,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationSlotForm,
    LifecycleCommandFormDescriptor, LifecycleInputFormBundle, LifecycleOutcomeFormDescriptor,
    LifecycleStageAuthorizationSpec, LifecycleStageEffectSpec, LifecycleStagePlanBoundaryParams,
    LifecycleStagePlanParams, LifecycleStagePlanParamsTryNewReturn,
    LifecycleStagePlanVerifiedParams,
};

impl LifecycleStagePlanParams {
    /// Constructs validated [`LifecycleStagePlanParams`] infallibly from closed [`LifecycleStageEffectSpec`].
    #[must_use]
    pub const fn new(params: LifecycleStagePlanVerifiedParams) -> Self {
        let (operation, finality_mode, authorization, crash_repetition_admitted) =
            match params.effect_spec {
                LifecycleStageEffectSpec::Inspection { operation } => (
                    operation.into_operation_kind(),
                    None,
                    LifecycleStageAuthorizationSpec::Absent,
                    false,
                ),
                LifecycleStageEffectSpec::CompensableMutation {
                    operation,
                    authorization,
                    crash_repetition_admitted,
                } => (
                    operation.into_operation_kind(),
                    Some(LifecycleFinalityMode::Compensable),
                    authorization,
                    crash_repetition_admitted,
                ),
                LifecycleStageEffectSpec::ResumableMutation {
                    operation,
                    authorization,
                    crash_repetition_admitted,
                } => (
                    operation.into_operation_kind(),
                    Some(LifecycleFinalityMode::Resumable),
                    authorization,
                    crash_repetition_admitted,
                ),
                LifecycleStageEffectSpec::SagaCompletion {
                    operation,
                    authorization,
                    crash_repetition_admitted,
                } => (
                    operation.into_operation_kind(),
                    Some(LifecycleFinalityMode::Resumable),
                    authorization,
                    crash_repetition_admitted,
                ),
            };
        let (authorization_slot, slot_relation) = match authorization {
            LifecycleStageAuthorizationSpec::Absent => {
                (LifecycleAuthorizationSlotForm::Absent, None)
            }
            LifecycleStageAuthorizationSpec::Required {
                authorization_kind,
                slot_relation,
            } => (
                LifecycleAuthorizationSlotForm::Required(LifecycleAuthorizationFormDescriptor {
                    authorization_kind,
                    privilege_scope: params.privilege_scope,
                    lock_scope: params.lock_scope,
                    principal_id_form: params.principal_id_form,
                }),
                slot_relation,
            ),
        };
        Self {
            operation,
            host_platform: params.host_platform,
            privilege_scope: params.privilege_scope,
            lock_scope: params.lock_scope,
            principal_id_form: params.principal_id_form,
            suite_id_form: params.suite_id_form,
            binary_root_codec: params.binary_root_codec,
            authorization_slot,
            slot_relation,
            finality_mode,
            crash_repetition_admitted,
        }
    }

    /// Validates unvalidated boundary stage plan parameters and seals them.
    pub fn try_new(
        params: LifecycleStagePlanBoundaryParams,
    ) -> LifecycleStagePlanParamsTryNewReturn {
        let crash_repetition_admitted = match params.operation.into_narrowing() {
            LifecycleOperationNarrowing::Inspection(_) => {
                if params.finality_mode.is_some() {
                    return Err(
                        LifecycleDeclarationError::InspectionOperationForbidsFinalityMode {
                            operation: params.operation,
                        },
                    );
                }
                if params.authorization_slot != LifecycleAuthorizationSlotForm::Absent {
                    return Err(
                        LifecycleDeclarationError::InspectionOperationForbidsAuthorizationSlot {
                            operation: params.operation,
                        },
                    );
                }
                if params.slot_relation.is_some() {
                    return Err(LifecycleDeclarationError::SlotRelationWithoutAuthorizationSlot);
                }
                false
            }
            LifecycleOperationNarrowing::PrimaryMutation(_) => {
                if params.finality_mode.is_none() {
                    return Err(
                        LifecycleDeclarationError::MutatingOperationRequiresFinalityMode {
                            operation: params.operation,
                        },
                    );
                }
                params.crash_repetition_admitted
            }
            LifecycleOperationNarrowing::SagaCompletion(_) => {
                if params.finality_mode != Some(LifecycleFinalityMode::Resumable) {
                    return Err(
                        LifecycleDeclarationError::SagaCompletionRequiresResumableFinality {
                            operation: params.operation,
                        },
                    );
                }
                params.crash_repetition_admitted
            }
        };

        let binary_root_codec = match params.binary_root_form {
            MerkleRootForm::PlaintextPublic { codec_kind } => codec_kind,
            other @ (MerkleRootForm::PlaintextKeyed { .. }
            | MerkleRootForm::PlaintextAbsent { .. }
            | MerkleRootForm::Ciphertext { .. }
            | MerkleRootForm::Sidecar { .. }
            | MerkleRootForm::ClaimSet { .. }) => {
                return Err(LifecycleDeclarationError::UnsupportedBinaryMerkleRootForm {
                    actual_form: other,
                });
            }
        };

        match params.authorization_slot {
            LifecycleAuthorizationSlotForm::Absent => {
                if params.slot_relation.is_some() {
                    return Err(LifecycleDeclarationError::SlotRelationWithoutAuthorizationSlot);
                }
            }
            LifecycleAuthorizationSlotForm::Required(auth_form) => {
                if auth_form.privilege_scope != params.privilege_scope
                    || auth_form.lock_scope != params.lock_scope
                    || auth_form.principal_id_form != params.principal_id_form
                {
                    return Err(
                        LifecycleDeclarationError::AuthorizationScopeDisagreesWithStagePlan,
                    );
                }
            }
        }

        Ok(Self {
            operation: params.operation,
            host_platform: params.host_platform,
            privilege_scope: params.privilege_scope,
            lock_scope: params.lock_scope,
            principal_id_form: params.principal_id_form,
            suite_id_form: params.suite_id_form,
            binary_root_codec,
            authorization_slot: params.authorization_slot,
            slot_relation: params.slot_relation,
            finality_mode: params.finality_mode,
            crash_repetition_admitted,
        })
    }

    /// Returns the stage's [`LifecycleOperationKind`].
    #[must_use]
    pub const fn operation(&self) -> LifecycleOperationKind {
        self.operation
    }

    /// Returns the target [`LifecycleHostPlatform`].
    #[must_use]
    pub const fn host_platform(&self) -> LifecycleHostPlatform {
        self.host_platform
    }

    /// Returns the target [`LifecyclePrivilegeScope`].
    #[must_use]
    pub const fn privilege_scope(&self) -> LifecyclePrivilegeScope {
        self.privilege_scope
    }

    /// Returns the target [`LifecycleLockScope`].
    #[must_use]
    pub const fn lock_scope(&self) -> LifecycleLockScope {
        self.lock_scope
    }

    /// Returns the principal identifier form descriptor.
    #[must_use]
    pub const fn principal_id_form(&self) -> PrincipalIdFormDescriptor {
        self.principal_id_form
    }

    /// Returns the compatibility suite form descriptor.
    #[must_use]
    pub const fn suite_id_form(&self) -> CompatibilitySuiteIdFormDescriptor {
        self.suite_id_form
    }

    /// Returns the daemon binary Merkle root codec.
    #[must_use]
    pub const fn binary_root_codec(&self) -> MerkleCodecKind {
        self.binary_root_codec
    }

    /// Returns the universal `PlaintextPublic` daemon binary [`MerkleRootForm`].
    #[must_use]
    pub const fn binary_root_form(&self) -> MerkleRootForm {
        MerkleRootForm::PlaintextPublic {
            codec_kind: self.binary_root_codec,
        }
    }

    /// Returns the stage's optional single-use authorization slot descriptor.
    #[must_use]
    pub const fn authorization_slot(&self) -> LifecycleAuthorizationSlotForm {
        self.authorization_slot
    }

    /// Returns the optional cross-slot relation constraining command and authorization inputs.
    #[must_use]
    pub const fn slot_relation(&self) -> Option<LifecycleSlotRelation> {
        self.slot_relation
    }

    /// Returns the optional [`LifecycleFinalityMode`] (`None` for read-only inspection).
    #[must_use]
    pub const fn finality_mode(&self) -> Option<LifecycleFinalityMode> {
        self.finality_mode
    }

    /// Returns whether this stage performs an irreversible OS lifecycle mutation.
    #[must_use]
    pub const fn is_irreversible_effect(&self) -> bool {
        self.operation.is_irreversible_mutation()
    }

    /// Returns whether crash repetition is admitted for this stage.
    #[must_use]
    pub const fn crash_repetition_admitted(&self) -> bool {
        self.crash_repetition_admitted
    }

    /// Computes the exact expected [`LifecycleCommandFormDescriptor`] from plan parameters alone.
    #[must_use]
    pub const fn expected_command_form(&self) -> LifecycleCommandFormDescriptor {
        match self.operation.target_kind() {
            LifecycleTargetKind::SingleInstanceLock => {
                LifecycleCommandFormDescriptor::SingleInstanceLock {
                    host_platform: self.host_platform,
                    privilege_scope: self.privilege_scope,
                    lock_scope: self.lock_scope,
                    principal_id_form: self.principal_id_form,
                }
            }
            LifecycleTargetKind::DaemonService => LifecycleCommandFormDescriptor::DaemonService {
                host_platform: self.host_platform,
                privilege_scope: self.privilege_scope,
                lock_scope: self.lock_scope,
                principal_id_form: self.principal_id_form,
                suite_id_form: self.suite_id_form,
                binary_root_codec: self.binary_root_codec,
            },
        }
    }

    /// Computes the exact per-slot [`LifecycleInputFormBundle`] from plan parameters alone.
    #[must_use]
    pub const fn expected_input_forms(&self) -> LifecycleInputFormBundle {
        LifecycleInputFormBundle {
            command_form: self.expected_command_form(),
            authorization_slot: self.authorization_slot,
        }
    }

    /// Computes the exact emitted [`LifecycleOutcomeFormDescriptor`] from plan parameters alone.
    #[must_use]
    pub const fn computed_outcome_form(&self) -> LifecycleOutcomeFormDescriptor {
        let provisional = matches!(self.finality_mode, Some(LifecycleFinalityMode::Compensable));
        match self.operation.target_kind() {
            LifecycleTargetKind::SingleInstanceLock => {
                LifecycleOutcomeFormDescriptor::LockOutcome {
                    host_platform: self.host_platform,
                    privilege_scope: self.privilege_scope,
                    lock_scope: self.lock_scope,
                    principal_id_form: self.principal_id_form,
                    provisional,
                }
            }
            LifecycleTargetKind::DaemonService => LifecycleOutcomeFormDescriptor::ServiceOutcome {
                host_platform: self.host_platform,
                privilege_scope: self.privilege_scope,
                lock_scope: self.lock_scope,
                principal_id_form: self.principal_id_form,
                suite_id_form: self.suite_id_form,
                binary_root_codec: self.binary_root_codec,
                provisional,
            },
        }
    }
}
