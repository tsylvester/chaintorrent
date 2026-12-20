//! [`LifecycleMemberDeclaration`] verified/boundary constructors, accessors, and crash-repetition lookup for [`super`].

use std::collections::BTreeSet;

use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::merkle_commitment::MerkleCodecKind;

use super::interface::{
    LifecycleAuthorizationKind, LifecycleCrashRepetitionBehavior, LifecycleFinalityMode,
    LifecycleHostPlatform, LifecycleIdentifier, LifecycleInspectionOperation, LifecycleLockScope,
    LifecycleOperationKind, LifecyclePrimaryMutationOperation, LifecyclePrivilegeScope,
    LifecycleTargetKind,
};
use super::interface_error::LifecycleDeclarationError;
use super::interface_forms::{
    LifecycleAuthorizationFormDescriptor, LifecycleAuthorizationSlotForm,
    LifecycleCommandFormDescriptor, LifecycleFinalityDeclaration, LifecycleFinalityVerifiedParams,
    LifecycleMemberDeclaration, LifecycleMemberDeclarationBoundaryParams,
    LifecycleMemberDeclarationParams, LifecycleMemberDeclarationTryNewReturn,
    LifecycleOutcomeFormDescriptor,
};
use super::interface_specs::{
    LifecycleDeclaredSetField, LifecycleFinalitySpec, LifecycleLockScopeAdmission,
    LifecycleMemberFinalityProfile, LifecyclePrincipalWidthAdmission,
    LifecyclePrivilegeScopeAdmission,
};

impl LifecycleMemberDeclaration {
    /// Constructs a validated [`LifecycleMemberDeclaration`] infallibly from closed non-empty admission subsets.
    #[must_use]
    pub fn new(params: LifecycleMemberDeclarationParams) -> Self {
        let accepted_privilege_scopes = match params.privilege_admission {
            LifecyclePrivilegeScopeAdmission::SystemElevatedOnly => {
                BTreeSet::from([LifecyclePrivilegeScope::SystemElevated])
            }
            LifecyclePrivilegeScopeAdmission::UserPersistentOnly => {
                BTreeSet::from([LifecyclePrivilegeScope::UserPersistent])
            }
            LifecyclePrivilegeScopeAdmission::SystemElevatedAndUserPersistent => {
                BTreeSet::from(LifecyclePrivilegeScope::ALL)
            }
        };
        let accepted_lock_scopes = match params.lock_admission {
            LifecycleLockScopeAdmission::MachineSingleInstanceOnly => {
                BTreeSet::from([LifecycleLockScope::MachineSingleInstance])
            }
            LifecycleLockScopeAdmission::UserPrincipalSingleInstanceOnly => {
                BTreeSet::from([LifecycleLockScope::UserPrincipalSingleInstance])
            }
            LifecycleLockScopeAdmission::MachineAndUserPrincipalSingleInstance => {
                BTreeSet::from(LifecycleLockScope::ALL)
            }
        };
        let accepted_principal_id_forms = match params.principal_admission {
            LifecyclePrincipalWidthAdmission::EvmBytes20Only => {
                BTreeSet::from([PrincipalIdFormDescriptor::EvmBytes20])
            }
            LifecyclePrincipalWidthAdmission::ProtocolBytes64Only => {
                BTreeSet::from([PrincipalIdFormDescriptor::ProtocolBytes64])
            }
            LifecyclePrincipalWidthAdmission::EvmBytes20AndProtocolBytes64 => {
                BTreeSet::from(PrincipalIdFormDescriptor::ALL)
            }
        };
        let accepted_suite_id_forms = BTreeSet::from(CompatibilitySuiteIdFormDescriptor::ALL);
        let accepted_binary_root_codecs = BTreeSet::from(MerkleCodecKind::ALL);

        let (accepted_finality_modes, finality_declaration) = match params.finality_profile {
            LifecycleMemberFinalityProfile::CompensableOnly {
                refusal_spec,
                default_crash_repetition,
            } => (
                BTreeSet::from([LifecycleFinalityMode::Compensable]),
                LifecycleFinalityDeclaration::new(LifecycleFinalityVerifiedParams {
                    spec: LifecycleFinalitySpec::Compensable {
                        refusal_spec,
                        default_crash_repetition,
                    },
                }),
            ),
            LifecycleMemberFinalityProfile::ResumableOnly {
                admits_pre_effect_refusal_after_admission,
                default_crash_repetition,
            } => (
                BTreeSet::from([LifecycleFinalityMode::Resumable]),
                LifecycleFinalityDeclaration::new(LifecycleFinalityVerifiedParams {
                    spec: LifecycleFinalitySpec::Resumable {
                        admits_pre_effect_refusal_after_admission,
                        default_crash_repetition,
                    },
                }),
            ),
            LifecycleMemberFinalityProfile::CompensableAndResumable { primary_finality } => (
                BTreeSet::from(LifecycleFinalityMode::ALL),
                LifecycleFinalityDeclaration::new(LifecycleFinalityVerifiedParams {
                    spec: primary_finality,
                }),
            ),
        };

        let admits_compensable =
            accepted_finality_modes.contains(&LifecycleFinalityMode::Compensable);
        let mut accepted_operations = BTreeSet::new();
        for op in LifecycleInspectionOperation::ALL {
            accepted_operations.insert(op.into_operation_kind());
        }
        for op in LifecyclePrimaryMutationOperation::ALL {
            accepted_operations.insert(op.into_operation_kind());
        }
        if admits_compensable {
            accepted_operations.insert(LifecycleOperationKind::FinalizeService);
            accepted_operations.insert(LifecycleOperationKind::CompensateService);
        }

        let mut accepted_command_forms = BTreeSet::new();
        let mut accepted_authorization_slots =
            BTreeSet::from([LifecycleAuthorizationSlotForm::Absent]);
        let mut emitted_outcome_forms = BTreeSet::new();
        let provisional_flags: &[bool] = if admits_compensable {
            &[false, true]
        } else {
            &[false]
        };

        for &privilege_scope in &accepted_privilege_scopes {
            for &lock_scope in &accepted_lock_scopes {
                for &principal_id_form in &accepted_principal_id_forms {
                    accepted_command_forms.insert(
                        LifecycleCommandFormDescriptor::SingleInstanceLock {
                            host_platform: params.host_platform,
                            privilege_scope,
                            lock_scope,
                            principal_id_form,
                        },
                    );
                    for authorization_kind in LifecycleAuthorizationKind::ALL {
                        accepted_authorization_slots.insert(
                            LifecycleAuthorizationSlotForm::Required(
                                LifecycleAuthorizationFormDescriptor {
                                    authorization_kind,
                                    privilege_scope,
                                    lock_scope,
                                    principal_id_form,
                                },
                            ),
                        );
                    }
                    for &provisional in provisional_flags {
                        emitted_outcome_forms.insert(LifecycleOutcomeFormDescriptor::LockOutcome {
                            host_platform: params.host_platform,
                            privilege_scope,
                            lock_scope,
                            principal_id_form,
                            provisional,
                        });
                    }
                    for &suite_id_form in &accepted_suite_id_forms {
                        for &binary_root_codec in &accepted_binary_root_codecs {
                            accepted_command_forms.insert(
                                LifecycleCommandFormDescriptor::DaemonService {
                                    host_platform: params.host_platform,
                                    privilege_scope,
                                    lock_scope,
                                    principal_id_form,
                                    suite_id_form,
                                    binary_root_codec,
                                },
                            );
                            for &provisional in provisional_flags {
                                emitted_outcome_forms.insert(
                                    LifecycleOutcomeFormDescriptor::ServiceOutcome {
                                        host_platform: params.host_platform,
                                        privilege_scope,
                                        lock_scope,
                                        principal_id_form,
                                        suite_id_form,
                                        binary_root_codec,
                                        provisional,
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        let crash_repeating_operations = params
            .crash_repeating_primary_mutations
            .into_iter()
            .map(LifecyclePrimaryMutationOperation::into_operation_kind)
            .collect();

        Self {
            identifier: params.identifier,
            host_platform: params.host_platform,
            accepted_privilege_scopes,
            accepted_lock_scopes,
            accepted_principal_id_forms,
            accepted_suite_id_forms,
            accepted_binary_root_codecs,
            accepted_operations,
            accepted_command_forms,
            accepted_authorization_slots,
            emitted_outcome_forms,
            accepted_finality_modes,
            finality_declaration,
            crash_repeating_operations,
        }
    }

    /// Validates an unvalidated boundary member declaration and seals its collections.
    pub fn try_new(
        params: LifecycleMemberDeclarationBoundaryParams,
    ) -> LifecycleMemberDeclarationTryNewReturn {
        let required_non_empty = [
            (
                params.accepted_privilege_scopes.is_empty(),
                LifecycleDeclaredSetField::AcceptedPrivilegeScopes,
            ),
            (
                params.accepted_lock_scopes.is_empty(),
                LifecycleDeclaredSetField::AcceptedLockScopes,
            ),
            (
                params.accepted_principal_id_forms.is_empty(),
                LifecycleDeclaredSetField::AcceptedPrincipalIdForms,
            ),
            (
                params.accepted_suite_id_forms.is_empty(),
                LifecycleDeclaredSetField::AcceptedSuiteIdForms,
            ),
            (
                params.accepted_binary_root_codecs.is_empty(),
                LifecycleDeclaredSetField::AcceptedBinaryRootCodecs,
            ),
            (
                params.accepted_operations.is_empty(),
                LifecycleDeclaredSetField::AcceptedOperations,
            ),
            (
                params.accepted_command_forms.is_empty(),
                LifecycleDeclaredSetField::AcceptedCommandForms,
            ),
            (
                params.accepted_authorization_slots.is_empty(),
                LifecycleDeclaredSetField::AcceptedAuthorizationSlots,
            ),
            (
                params.emitted_outcome_forms.is_empty(),
                LifecycleDeclaredSetField::EmittedOutcomeForms,
            ),
            (
                params.accepted_finality_modes.is_empty(),
                LifecycleDeclaredSetField::AcceptedFinalityModes,
            ),
        ];
        for (is_empty, field) in required_non_empty {
            if is_empty {
                return Err(LifecycleDeclarationError::EmptyDeclaredSet { field });
            }
        }

        let admits_compensable = params
            .accepted_finality_modes
            .contains(&LifecycleFinalityMode::Compensable);
        if admits_compensable
            && (!params
                .accepted_operations
                .contains(&LifecycleOperationKind::FinalizeService)
                || !params
                    .accepted_operations
                    .contains(&LifecycleOperationKind::CompensateService))
        {
            return Err(LifecycleDeclarationError::CompensableMemberMissingSagaOperations);
        }

        let primary_mode = params.finality_declaration.finality_mode();
        if !params.accepted_finality_modes.contains(&primary_mode) {
            return Err(LifecycleDeclarationError::PrimaryFinalityNotAdmitted {
                finality_mode: primary_mode,
            });
        }

        for &operation in &params.crash_repeating_operations {
            if !operation.is_irreversible_mutation() {
                return Err(
                    LifecycleDeclarationError::NonMutatingCrashRepetitionOperation { operation },
                );
            }
            if !params.accepted_operations.contains(&operation) {
                return Err(
                    LifecycleDeclarationError::UnadmittedCrashRepetitionOperation { operation },
                );
            }
        }

        validate_member_form_sets(&params, admits_compensable)?;

        Ok(Self {
            identifier: params.identifier,
            host_platform: params.host_platform,
            accepted_privilege_scopes: params.accepted_privilege_scopes,
            accepted_lock_scopes: params.accepted_lock_scopes,
            accepted_principal_id_forms: params.accepted_principal_id_forms,
            accepted_suite_id_forms: params.accepted_suite_id_forms,
            accepted_binary_root_codecs: params.accepted_binary_root_codecs,
            accepted_operations: params.accepted_operations,
            accepted_command_forms: params.accepted_command_forms,
            accepted_authorization_slots: params.accepted_authorization_slots,
            emitted_outcome_forms: params.emitted_outcome_forms,
            accepted_finality_modes: params.accepted_finality_modes,
            finality_declaration: params.finality_declaration,
            crash_repeating_operations: params.crash_repeating_operations,
        })
    }

    /// Returns this member's [`LifecycleIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> LifecycleIdentifier {
        self.identifier
    }

    /// Returns this member's [`LifecycleHostPlatform`].
    #[must_use]
    pub const fn host_platform(&self) -> LifecycleHostPlatform {
        self.host_platform
    }

    /// Borrows this member's accepted privilege scopes.
    #[must_use]
    pub const fn accepted_privilege_scopes(&self) -> &BTreeSet<LifecyclePrivilegeScope> {
        &self.accepted_privilege_scopes
    }

    /// Borrows this member's accepted lock scopes.
    #[must_use]
    pub const fn accepted_lock_scopes(&self) -> &BTreeSet<LifecycleLockScope> {
        &self.accepted_lock_scopes
    }

    /// Borrows this member's accepted principal identifier forms.
    #[must_use]
    pub const fn accepted_principal_id_forms(&self) -> &BTreeSet<PrincipalIdFormDescriptor> {
        &self.accepted_principal_id_forms
    }

    /// Borrows this member's accepted compatibility suite forms.
    #[must_use]
    pub const fn accepted_suite_id_forms(&self) -> &BTreeSet<CompatibilitySuiteIdFormDescriptor> {
        &self.accepted_suite_id_forms
    }

    /// Borrows this member's accepted binary Merkle root codecs.
    #[must_use]
    pub const fn accepted_binary_root_codecs(&self) -> &BTreeSet<MerkleCodecKind> {
        &self.accepted_binary_root_codecs
    }

    /// Borrows this member's accepted lifecycle operations.
    #[must_use]
    pub const fn accepted_operations(&self) -> &BTreeSet<LifecycleOperationKind> {
        &self.accepted_operations
    }

    /// Borrows this member's accepted command form descriptors.
    #[must_use]
    pub const fn accepted_command_forms(&self) -> &BTreeSet<LifecycleCommandFormDescriptor> {
        &self.accepted_command_forms
    }

    /// Borrows this member's accepted authorization slot forms.
    #[must_use]
    pub const fn accepted_authorization_slots(&self) -> &BTreeSet<LifecycleAuthorizationSlotForm> {
        &self.accepted_authorization_slots
    }

    /// Borrows this member's emitted outcome form descriptors.
    #[must_use]
    pub const fn emitted_outcome_forms(&self) -> &BTreeSet<LifecycleOutcomeFormDescriptor> {
        &self.emitted_outcome_forms
    }

    /// Borrows this member's accepted finality modes.
    #[must_use]
    pub const fn accepted_finality_modes(&self) -> &BTreeSet<LifecycleFinalityMode> {
        &self.accepted_finality_modes
    }

    /// Returns this member's primary [`LifecycleFinalityDeclaration`].
    #[must_use]
    pub const fn finality_declaration(&self) -> LifecycleFinalityDeclaration {
        self.finality_declaration
    }

    /// Borrows this member's explicitly crash-repeating mutating operations.
    #[must_use]
    pub const fn crash_repeating_operations(&self) -> &BTreeSet<LifecycleOperationKind> {
        &self.crash_repeating_operations
    }

    /// Resolves the [`LifecycleCrashRepetitionBehavior`] for `operation`.
    #[must_use]
    pub fn crash_repetition_for_operation(
        &self,
        operation: LifecycleOperationKind,
    ) -> LifecycleCrashRepetitionBehavior {
        if !operation.is_irreversible_mutation() {
            return LifecycleCrashRepetitionBehavior::DeduplicatedByServiceState;
        }
        if self.crash_repeating_operations.contains(&operation) {
            return LifecycleCrashRepetitionBehavior::MayRepeatAfterCrash;
        }
        self.finality_declaration.default_crash_repetition()
    }

    /// Returns `false` because OS lifecycle adapters select zero inner stage families.
    #[must_use]
    pub const fn has_inner_family_selections(&self) -> bool {
        false
    }
}

fn validate_member_form_sets(
    params: &LifecycleMemberDeclarationBoundaryParams,
    admits_compensable: bool,
) -> Result<(), LifecycleDeclarationError> {
    let has_lock_ops = params
        .accepted_operations
        .iter()
        .any(|op| op.target_kind() == LifecycleTargetKind::SingleInstanceLock);
    let has_service_ops = params
        .accepted_operations
        .iter()
        .any(|op| op.target_kind() == LifecycleTargetKind::DaemonService);

    let mut has_lock_cmd = false;
    let mut has_service_cmd = false;
    for &form in &params.accepted_command_forms {
        if form.host_platform() != params.host_platform
            || !params
                .accepted_privilege_scopes
                .contains(&form.privilege_scope())
            || !params.accepted_lock_scopes.contains(&form.lock_scope())
            || !params
                .accepted_principal_id_forms
                .contains(&form.principal_id_form())
        {
            return Err(LifecycleDeclarationError::InconsistentDeclaredFormSets);
        }
        match form {
            LifecycleCommandFormDescriptor::SingleInstanceLock { .. } => has_lock_cmd = true,
            LifecycleCommandFormDescriptor::DaemonService {
                suite_id_form,
                binary_root_codec,
                ..
            } => {
                if !params.accepted_suite_id_forms.contains(&suite_id_form)
                    || !params
                        .accepted_binary_root_codecs
                        .contains(&binary_root_codec)
                {
                    return Err(LifecycleDeclarationError::InconsistentDeclaredFormSets);
                }
                has_service_cmd = true;
            }
        }
    }
    if has_lock_cmd != has_lock_ops || has_service_cmd != has_service_ops {
        return Err(LifecycleDeclarationError::InconsistentDeclaredFormSets);
    }

    for &slot in &params.accepted_authorization_slots {
        match slot {
            LifecycleAuthorizationSlotForm::Absent => {}
            LifecycleAuthorizationSlotForm::Required(auth) => {
                if !params
                    .accepted_privilege_scopes
                    .contains(&auth.privilege_scope)
                    || !params.accepted_lock_scopes.contains(&auth.lock_scope)
                    || !params
                        .accepted_principal_id_forms
                        .contains(&auth.principal_id_form)
                {
                    return Err(LifecycleDeclarationError::InconsistentDeclaredFormSets);
                }
            }
        }
    }

    let mut has_lock_out = false;
    let mut has_service_out = false;
    for &form in &params.emitted_outcome_forms {
        if form.host_platform() != params.host_platform
            || !params
                .accepted_privilege_scopes
                .contains(&form.privilege_scope())
            || !params.accepted_lock_scopes.contains(&form.lock_scope())
            || !params
                .accepted_principal_id_forms
                .contains(&form.principal_id_form())
            || (form.is_provisional() && !admits_compensable)
        {
            return Err(LifecycleDeclarationError::InconsistentDeclaredFormSets);
        }
        match form {
            LifecycleOutcomeFormDescriptor::LockOutcome { .. } => has_lock_out = true,
            LifecycleOutcomeFormDescriptor::ServiceOutcome {
                suite_id_form,
                binary_root_codec,
                ..
            } => {
                if !params.accepted_suite_id_forms.contains(&suite_id_form)
                    || !params
                        .accepted_binary_root_codecs
                        .contains(&binary_root_codec)
                {
                    return Err(LifecycleDeclarationError::InconsistentDeclaredFormSets);
                }
                has_service_out = true;
            }
        }
    }
    if has_lock_out != has_lock_ops || has_service_out != has_service_ops {
        return Err(LifecycleDeclarationError::InconsistentDeclaredFormSets);
    }
    Ok(())
}
