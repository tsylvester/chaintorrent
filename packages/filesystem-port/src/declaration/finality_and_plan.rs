//! Finality declarations, effect posture projections, and cross-slot input bundle validation for [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::merkle_commitment::MerkleRootForm;

use super::interface::{
    AtomicWriteFormDescriptor, CompensableActionKind, CompensableWiringDescriptor,
    CompensableWiringDescriptorParams, CompensableWiringDescriptorReturn,
    FilesystemCrashRepetitionPolicy, FilesystemDeclarationError, FilesystemEffectDeclaration,
    FilesystemFinalityDeclaration, FilesystemFinalityDeclarationParams,
    FilesystemFinalityDeclarationReturn, FilesystemFinalityMode, FilesystemInputSlotForms,
    FilesystemInputSlotFormsParams, FilesystemInputSlotFormsReturn, FilesystemPathFormDescriptor,
    PrincipalPermissionFormDescriptor,
};

impl CompensableWiringDescriptor {
    /// Validates paired `(SagaFinalizer, RetireProvisionalBackup)` and `(SagaCompensation, RestoreSnapshotOrRemoveTarget)` wiring legs.
    pub const fn try_new(
        params: CompensableWiringDescriptorParams,
    ) -> CompensableWiringDescriptorReturn {
        if !matches!(params.finalizer_scope, IdempotencyScopeKind::SagaFinalizer)
            || !matches!(
                params.finalizer_action,
                CompensableActionKind::RetireProvisionalBackup
            )
        {
            return Err(
                FilesystemDeclarationError::InvalidCompensableFinalizerWiring {
                    scope: params.finalizer_scope,
                    action: params.finalizer_action,
                },
            );
        }
        if !matches!(
            params.compensation_scope,
            IdempotencyScopeKind::SagaCompensation
        ) || !matches!(
            params.compensation_action,
            CompensableActionKind::RestoreSnapshotOrRemoveTarget
        ) {
            return Err(
                FilesystemDeclarationError::InvalidCompensableCompensationWiring {
                    scope: params.compensation_scope,
                    action: params.compensation_action,
                },
            );
        }
        Ok(Self {
            finalizer_scope: params.finalizer_scope,
            finalizer_action: params.finalizer_action,
            compensation_scope: params.compensation_scope,
            compensation_action: params.compensation_action,
        })
    }

    /// Returns the execution scope of the finalizer leg (`SagaFinalizer`).
    #[must_use]
    pub const fn finalizer_scope(&self) -> IdempotencyScopeKind {
        self.finalizer_scope
    }

    /// Returns the action kind bound to the finalizer leg (`RetireProvisionalBackup`).
    #[must_use]
    pub const fn finalizer_action(&self) -> CompensableActionKind {
        self.finalizer_action
    }

    /// Returns the execution scope of the compensation leg (`SagaCompensation`).
    #[must_use]
    pub const fn compensation_scope(&self) -> IdempotencyScopeKind {
        self.compensation_scope
    }

    /// Returns the action kind bound to the compensation leg (`RestoreSnapshotOrRemoveTarget`).
    #[must_use]
    pub const fn compensation_action(&self) -> CompensableActionKind {
        self.compensation_action
    }
}

impl FilesystemFinalityDeclaration {
    /// Validates refusal flag consistency, required compensable wiring on `Compensable`, and absence of wiring and post-effect refusals on `Resumable`.
    pub const fn try_new(
        params: FilesystemFinalityDeclarationParams,
    ) -> FilesystemFinalityDeclarationReturn {
        if !params.can_refuse_after_admission && params.refusal_can_follow_effect {
            return Err(FilesystemDeclarationError::RefusalAfterEffectWithoutPostAdmissionRefusal);
        }
        match params.finality_mode {
            FilesystemFinalityMode::Compensable => {
                if params.compensable_wiring.is_none() {
                    return Err(FilesystemDeclarationError::CompensableFinalityMissingWiring);
                }
            }
            FilesystemFinalityMode::Resumable => {
                if params.compensable_wiring.is_some() {
                    return Err(
                        FilesystemDeclarationError::ResumableFinalityCarriesCompensableWiring,
                    );
                }
                if params.refusal_can_follow_effect {
                    return Err(
                        FilesystemDeclarationError::ResumableFinalityCannotRefuseAfterEffect,
                    );
                }
            }
        }
        Ok(Self {
            finality_mode: params.finality_mode,
            compensable_wiring: params.compensable_wiring,
            crash_repetition_policy: params.crash_repetition_policy,
            outcome_record_version: params.outcome_record_version,
            can_refuse_after_admission: params.can_refuse_after_admission,
            refusal_can_follow_effect: params.refusal_can_follow_effect,
        })
    }

    /// Returns the closed [`FilesystemFinalityMode`] (`Compensable` or `Resumable`).
    #[must_use]
    pub const fn finality_mode(&self) -> FilesystemFinalityMode {
        self.finality_mode
    }

    /// Returns the paired [`CompensableWiringDescriptor`] on `Compensable` stages (`None` on `Resumable`).
    #[must_use]
    pub const fn compensable_wiring(&self) -> Option<CompensableWiringDescriptor> {
        self.compensable_wiring
    }

    /// Returns the [`FilesystemCrashRepetitionPolicy`].
    #[must_use]
    pub const fn crash_repetition_policy(&self) -> FilesystemCrashRepetitionPolicy {
        self.crash_repetition_policy
    }

    /// Returns the [`SettlementOutcomeRecordVersion`].
    #[must_use]
    pub const fn outcome_record_version(&self) -> SettlementOutcomeRecordVersion {
        self.outcome_record_version
    }

    /// Returns whether the stage can raise a refusal or failure after plan admission.
    #[must_use]
    pub const fn can_refuse_after_admission(&self) -> bool {
        self.can_refuse_after_admission
    }

    /// Returns whether a post-admission refusal can follow the stage's own durable effect.
    #[must_use]
    pub const fn refusal_can_follow_effect(&self) -> bool {
        self.refusal_can_follow_effect
    }
}

impl FilesystemEffectDeclaration {
    /// Returns `false` on [`Self::ReadOnly`] and `true` on [`Self::Irreversible`].
    #[must_use]
    pub const fn is_irreversible(self) -> bool {
        match self {
            Self::ReadOnly { .. } => false,
            Self::Irreversible(_) => true,
        }
    }

    /// Returns `Some(FilesystemFinalityDeclaration)` on [`Self::Irreversible`] and `None` on [`Self::ReadOnly`].
    #[must_use]
    pub const fn finality(self) -> Option<FilesystemFinalityDeclaration> {
        match self {
            Self::ReadOnly { .. } => None,
            Self::Irreversible(declaration) => Some(declaration),
        }
    }
}

impl FilesystemInputSlotForms {
    /// Validates `target_path_form`, permission posture, `RootDirectory` exclusivity, memory-only single-use exclusion, and cross-slot agreement.
    pub fn try_new(params: FilesystemInputSlotFormsParams) -> FilesystemInputSlotFormsReturn {
        let target_path_form = params.target_path_form.validate()?;
        if !params
            .principal_permission_form
            .is_admitted_for_holder_scope(target_path_form.holder_scope())
        {
            return Err(
                FilesystemDeclarationError::PermissionDisallowedForHolderScope {
                    holder_scope: target_path_form.holder_scope(),
                    permission_form: params.principal_permission_form,
                },
            );
        }
        if matches!(
            target_path_form,
            FilesystemPathFormDescriptor::RootDirectory { .. }
        ) && params.principal_permission_form
            != PrincipalPermissionFormDescriptor::DirectoryExclusive
        {
            return Err(
                FilesystemDeclarationError::RootDirectoryRequiresDirectoryExclusivePermission {
                    actual_permission: params.principal_permission_form,
                },
            );
        }
        match params.atomic_write_form {
            Some(write_form) => {
                if write_form.holder_scope() != target_path_form.holder_scope() {
                    return Err(FilesystemDeclarationError::InputSlotScopeMismatch {
                        path_scope: target_path_form.holder_scope(),
                        write_scope: write_form.holder_scope(),
                    });
                }
                if write_form.target_permission() != params.principal_permission_form {
                    return Err(
                        FilesystemDeclarationError::AtomicWriteSlotPermissionMismatch {
                            slot_permission: params.principal_permission_form,
                            write_permission: write_form.target_permission(),
                        },
                    );
                }
                if write_form.optional_single_use_input() != params.single_use_input_form {
                    return Err(
                        FilesystemDeclarationError::AtomicWriteSlotSingleUseMismatch {
                            slot_single_use: params.single_use_input_form,
                            write_single_use: write_form.optional_single_use_input(),
                        },
                    );
                }
                if write_form.required_merkle_root_form() != params.merkle_root_form {
                    return Err(
                        FilesystemDeclarationError::AtomicWriteSlotMerkleRootMismatch {
                            slot_merkle_root_form: params.merkle_root_form,
                            expected_merkle_root_form: write_form.required_merkle_root_form(),
                        },
                    );
                }
                if let FilesystemPathFormDescriptor::ContentAddressedMerkle {
                    object_role,
                    commitment_scheme,
                    ..
                } = target_path_form
                {
                    let matches_path = write_form.required_merkle_root_form().is_some_and(|form| {
                        form.role() == object_role && form.scheme_id() == Some(commitment_scheme)
                    });
                    if !matches_path {
                        return Err(
                            FilesystemDeclarationError::AtomicWriteSlotMerkleRootMismatch {
                                slot_merkle_root_form: params.merkle_root_form,
                                expected_merkle_root_form: write_form.required_merkle_root_form(),
                            },
                        );
                    }
                }
            }
            None => {
                if let Some(single_use_form) = params.single_use_input_form
                    && let Some(secret_form) = single_use_form.secret_form()
                    && secret_form.custody_class() == SecretCustodyClass::MemoryOnly
                {
                    return Err(
                        FilesystemDeclarationError::MemoryOnlySecretPersistenceRefused {
                            material_kind: secret_form.material_kind(),
                        },
                    );
                }
                if let Some(root_form) = params.merkle_root_form {
                    let anchored = match target_path_form {
                        FilesystemPathFormDescriptor::ContentAddressedMerkle {
                            object_role,
                            commitment_scheme,
                            ..
                        } => {
                            root_form.role() == object_role
                                && root_form.scheme_id() == Some(commitment_scheme)
                        }
                        FilesystemPathFormDescriptor::RootDirectory { .. }
                        | FilesystemPathFormDescriptor::NamedRelativeEntry { .. }
                        | FilesystemPathFormDescriptor::IdentityPartitioned { .. }
                        | FilesystemPathFormDescriptor::SameVolumeStagingTemp { .. } => false,
                    };
                    if !anchored {
                        return Err(
                            FilesystemDeclarationError::AtomicWriteSlotMerkleRootMismatch {
                                slot_merkle_root_form: params.merkle_root_form,
                                expected_merkle_root_form: None,
                            },
                        );
                    }
                }
            }
        }
        Ok(Self {
            target_path_form,
            principal_permission_form: params.principal_permission_form,
            atomic_write_form: params.atomic_write_form,
            single_use_input_form: params.single_use_input_form,
            merkle_root_form: params.merkle_root_form,
        })
    }

    /// Returns the validated [`FilesystemPathFormDescriptor`] for `TargetPath`.
    #[must_use]
    pub const fn target_path_form(&self) -> FilesystemPathFormDescriptor {
        self.target_path_form
    }

    /// Returns the validated [`PrincipalPermissionFormDescriptor`] for `PrincipalPermission`.
    #[must_use]
    pub const fn principal_permission_form(&self) -> PrincipalPermissionFormDescriptor {
        self.principal_permission_form
    }

    /// Returns the optional validated [`AtomicWriteFormDescriptor`] for `AtomicWritePayload`.
    #[must_use]
    pub const fn atomic_write_form(&self) -> Option<AtomicWriteFormDescriptor> {
        self.atomic_write_form
    }

    /// Returns the optional validated [`SingleUseFormDescriptor`] for `SingleUseToken`.
    #[must_use]
    pub const fn single_use_input_form(&self) -> Option<SingleUseFormDescriptor> {
        self.single_use_input_form
    }

    /// Returns the optional validated [`MerkleRootForm`] for `MerkleCommitmentRoot`.
    #[must_use]
    pub const fn merkle_root_form(&self) -> Option<MerkleRootForm> {
        self.merkle_root_form
    }
}
