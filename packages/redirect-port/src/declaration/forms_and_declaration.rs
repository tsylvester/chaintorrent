//! Bounded value objects, closed form descriptor narrowing/validation, output inheritance, and `RedirectMemberDeclaration` constructors and getters for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleCodecKind, MerkleRootForm};

use super::interface::{
    MAX_PASSTHROUGH_SCOPE_COUNT, MAX_PRESENCE_CONFIRMATION_NONCE_BYTES,
    MIN_PRESENCE_CONFIRMATION_NONCE_BYTES, MIN_REDIRECT_LOOPBACK_PORT, RedirectBackupPolicy,
    RedirectBackupSnapshotForm, RedirectConsentSlotForm, RedirectConsentSlotFormCheckReturn,
    RedirectCrashRepetitionMode, RedirectCrossSlotRelation, RedirectDeclarationDomain,
    RedirectDeclarationError, RedirectFinalityMode, RedirectIdentifier,
    RedirectInnerSelectionPosture, RedirectInputSlot, RedirectLoopbackPort,
    RedirectLoopbackPortConstructorParams, RedirectLoopbackPortReturn, RedirectMemberDeclaration,
    RedirectMemberDeclarationParams, RedirectMemberDeclarationReturn, RedirectOperationKind,
    RedirectOutputSlotForms, RedirectOutputSlotFormsParams, RedirectPassthroughCount,
    RedirectPassthroughCountConstructorParams, RedirectPassthroughCountReturn,
    RedirectPresenceNonceLength, RedirectPresenceNonceLengthParams,
    RedirectPresenceNonceLengthReturn, RedirectPresentRootForm, RedirectPresentRootFormReturn,
    RedirectScope, RedirectScopedBindingForm, RedirectScopedBindingFormParams,
    RedirectScopedBindingFormReturn, RedirectSnapshotInheritedField, RedirectTargetBindingKind,
};

impl RedirectLoopbackPort {
    /// Validates `params.port >= MIN_REDIRECT_LOOPBACK_PORT` (`1_024..=65_535`) and constructs [`RedirectLoopbackPort`].
    pub fn try_new(params: RedirectLoopbackPortConstructorParams) -> RedirectLoopbackPortReturn {
        if params.port < MIN_REDIRECT_LOOPBACK_PORT {
            return Err(RedirectDeclarationError::PrivilegedOrZeroLoopbackPort {
                port: params.port,
            });
        }
        Ok(Self { port: params.port })
    }

    /// Returns the validated unprivileged loopback TCP port (`1_024..=65_535`).
    #[must_use]
    pub const fn get(self) -> u16 {
        self.port
    }
}

impl RedirectPassthroughCount {
    /// Validates `params.count <= MAX_PASSTHROUGH_SCOPE_COUNT` (`0..=256`) and constructs [`RedirectPassthroughCount`].
    pub fn try_new(
        params: RedirectPassthroughCountConstructorParams,
    ) -> RedirectPassthroughCountReturn {
        if params.count > MAX_PASSTHROUGH_SCOPE_COUNT {
            return Err(RedirectDeclarationError::PassthroughCountExceedsMaximum {
                actual_count: params.count,
                max_count: MAX_PASSTHROUGH_SCOPE_COUNT,
            });
        }
        Ok(Self {
            count: params.count,
        })
    }

    /// Returns the validated preserved passthrough rule count (`0..=256`).
    #[must_use]
    pub const fn get(self) -> u16 {
        self.count
    }
}

impl RedirectPresenceNonceLength {
    /// Validates `params.declared_byte_length` lies in `16..=128` and constructs [`RedirectPresenceNonceLength`].
    pub fn try_new(params: RedirectPresenceNonceLengthParams) -> RedirectPresenceNonceLengthReturn {
        if params.declared_byte_length < MIN_PRESENCE_CONFIRMATION_NONCE_BYTES
            || params.declared_byte_length > MAX_PRESENCE_CONFIRMATION_NONCE_BYTES
        {
            return Err(RedirectDeclarationError::PresenceNonceLengthOutOfBounds {
                declared_byte_length: params.declared_byte_length,
                min_bytes: MIN_PRESENCE_CONFIRMATION_NONCE_BYTES,
                max_bytes: MAX_PRESENCE_CONFIRMATION_NONCE_BYTES,
            });
        }
        Ok(Self {
            declared_byte_length: params.declared_byte_length,
        })
    }

    /// Narrows a [`SingleUseFormDescriptor`] to [`RedirectPresenceNonceLength`], refusing secret-backed or non-presence descriptors and delegating bounds to [`Self::try_new`].
    pub fn from_single_use_form(
        form: SingleUseFormDescriptor,
    ) -> RedirectPresenceNonceLengthReturn {
        match form {
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length,
            } => Self::try_new(RedirectPresenceNonceLengthParams {
                declared_byte_length,
            }),
            SingleUseFormDescriptor::Unscoped { .. }
            | SingleUseFormDescriptor::AssetScoped { .. }
            | SingleUseFormDescriptor::EntitlementScoped { .. }
            | SingleUseFormDescriptor::PublicUnscoped {
                material_kind:
                    PublicSingleUseMaterialKind::DeploymentId
                    | PublicSingleUseMaterialKind::PayloadCipherIv
                    | PublicSingleUseMaterialKind::SignedIntent
                    | PublicSingleUseMaterialKind::ClaimVoucher,
                ..
            } => Err(RedirectDeclarationError::InvalidPresenceNonceDescriptor {
                actual_descriptor: form,
            }),
        }
    }

    /// Returns the validated presence-confirmation nonce byte width (`16..=128`).
    #[must_use]
    pub const fn get(self) -> usize {
        self.declared_byte_length
    }

    /// Projects this bounded nonce width onto [`SingleUseFormDescriptor::PublicUnscoped`] for `PresenceConfirmationNonce`.
    #[must_use]
    pub const fn into_single_use_form_descriptor(self) -> SingleUseFormDescriptor {
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: self.declared_byte_length,
        }
    }
}

impl RedirectPresentRootForm {
    /// Narrows [`MerkleRootForm`] to a present plaintext host-configuration form, refusing `PlaintextAbsent`, `Ciphertext`, `Sidecar`, and `ClaimSet`.
    pub fn try_from_merkle_root_form(root_form: MerkleRootForm) -> RedirectPresentRootFormReturn {
        match root_form {
            MerkleRootForm::PlaintextPublic { codec_kind } => {
                Ok(Self::PlaintextPublicCtMerkle512 { codec_kind })
            }
            MerkleRootForm::PlaintextKeyed {
                scheme_id,
                codec_kind,
            } => Ok(Self::PlaintextKeyed {
                scheme_id,
                codec_kind,
            }),
            MerkleRootForm::PlaintextAbsent { .. }
            | MerkleRootForm::Ciphertext { .. }
            | MerkleRootForm::Sidecar { .. }
            | MerkleRootForm::ClaimSet { .. } => {
                Err(RedirectDeclarationError::InvalidPresentMerkleRootForm {
                    actual_form: root_form,
                })
            }
        }
    }

    /// Widens this present plaintext root form back to its owning [`MerkleRootForm`].
    #[must_use]
    pub const fn into_merkle_root_form(self) -> MerkleRootForm {
        match self {
            Self::PlaintextPublicCtMerkle512 { codec_kind } => {
                MerkleRootForm::PlaintextPublic { codec_kind }
            }
            Self::PlaintextKeyed {
                scheme_id,
                codec_kind,
            } => MerkleRootForm::PlaintextKeyed {
                scheme_id,
                codec_kind,
            },
        }
    }

    /// Projects the paired [`MerkleRootForm::PlaintextAbsent`] carrying this form's [`MerkleCodecKind`].
    #[must_use]
    pub const fn absent_merkle_root_form(self) -> MerkleRootForm {
        MerkleRootForm::PlaintextAbsent {
            codec_kind: self.codec_kind(),
        }
    }

    /// Returns the active [`CommitmentSchemeId`] governed by this present root form.
    #[must_use]
    pub const fn scheme_id(self) -> CommitmentSchemeId {
        match self {
            Self::PlaintextPublicCtMerkle512 { .. } => CommitmentSchemeId::CtMerkle512_4kV1,
            Self::PlaintextKeyed { scheme_id, .. } => scheme_id,
        }
    }

    /// Returns the canonical [`MerkleCodecKind`] governed by this present root form.
    #[must_use]
    pub const fn codec_kind(self) -> MerkleCodecKind {
        match self {
            Self::PlaintextPublicCtMerkle512 { codec_kind }
            | Self::PlaintextKeyed { codec_kind, .. } => codec_kind,
        }
    }
}

impl RedirectScopedBindingForm {
    /// Admits a `(scope, directory_root_form)` pair at a boundary, refusing `User` with a directory root or `Project`/`Workspace` without one.
    pub fn try_new(params: RedirectScopedBindingFormParams) -> RedirectScopedBindingFormReturn {
        match (params.scope, params.directory_root_form) {
            (RedirectScope::User, None) => Ok(Self::User),
            (RedirectScope::User, Some(_)) => {
                Err(RedirectDeclarationError::ScopeDisallowsDirectoryRoot {
                    scope: RedirectScope::User,
                })
            }
            (RedirectScope::Project, Some(directory_root_form)) => Ok(Self::Project {
                directory_root_form,
            }),
            (RedirectScope::Project, None) => {
                Err(RedirectDeclarationError::ScopeRequiresDirectoryRoot {
                    scope: RedirectScope::Project,
                })
            }
            (RedirectScope::Workspace, Some(directory_root_form)) => Ok(Self::Workspace {
                directory_root_form,
            }),
            (RedirectScope::Workspace, None) => {
                Err(RedirectDeclarationError::ScopeRequiresDirectoryRoot {
                    scope: RedirectScope::Workspace,
                })
            }
            (RedirectScope::Proxy, None) => Ok(Self::ProxyUser),
            (RedirectScope::Proxy, Some(directory_root_form)) => Ok(Self::ProxyDirectory {
                directory_root_form,
            }),
            (RedirectScope::CustomRegistry, None) => Ok(Self::CustomRegistryUser),
            (RedirectScope::CustomRegistry, Some(directory_root_form)) => {
                Ok(Self::CustomRegistryDirectory {
                    directory_root_form,
                })
            }
        }
    }

    /// Projects the [`RedirectScope`] carried by this scoped-binding form.
    #[must_use]
    pub const fn scope(self) -> RedirectScope {
        match self {
            Self::User => RedirectScope::User,
            Self::Project { .. } => RedirectScope::Project,
            Self::Workspace { .. } => RedirectScope::Workspace,
            Self::ProxyUser | Self::ProxyDirectory { .. } => RedirectScope::Proxy,
            Self::CustomRegistryUser | Self::CustomRegistryDirectory { .. } => {
                RedirectScope::CustomRegistry
            }
        }
    }

    /// Projects the [`RedirectTargetBindingKind`] implied by this scoped-binding form.
    #[must_use]
    pub const fn target_binding_kind(self) -> RedirectTargetBindingKind {
        match self {
            Self::User | Self::ProxyUser | Self::CustomRegistryUser => {
                RedirectTargetBindingKind::UserConfig
            }
            Self::Project { .. }
            | Self::Workspace { .. }
            | Self::ProxyDirectory { .. }
            | Self::CustomRegistryDirectory { .. } => {
                RedirectTargetBindingKind::DirectoryRootCommitted
            }
        }
    }

    /// Returns the optional directory-root [`RedirectPresentRootForm`] required by this scoped-binding form.
    #[must_use]
    pub const fn directory_root_form(self) -> Option<RedirectPresentRootForm> {
        match self {
            Self::User | Self::ProxyUser | Self::CustomRegistryUser => None,
            Self::Project {
                directory_root_form,
            }
            | Self::Workspace {
                directory_root_form,
            }
            | Self::ProxyDirectory {
                directory_root_form,
            }
            | Self::CustomRegistryDirectory {
                directory_root_form,
            } => Some(directory_root_form),
        }
    }
}

impl RedirectConsentSlotForm {
    /// Validates that `self` is admitted for `operation` (`PresenceConfirmed` on apply, either on restore, `SagaGoverned` on finalize).
    pub fn validate_for_operation(
        self,
        operation: RedirectOperationKind,
    ) -> RedirectConsentSlotFormCheckReturn {
        match (self, operation) {
            (
                Self::PresenceConfirmed { .. },
                RedirectOperationKind::BackupAndApply | RedirectOperationKind::CompensateRestore,
            )
            | (
                Self::SagaGoverned,
                RedirectOperationKind::CompensateRestore | RedirectOperationKind::FinalizeRedirect,
            ) => Ok(self),
            (Self::SagaGoverned, RedirectOperationKind::BackupAndApply)
            | (Self::PresenceConfirmed { .. }, RedirectOperationKind::FinalizeRedirect) => Err(
                RedirectDeclarationError::ConsentFormDisallowedForOperation {
                    operation,
                    consent_form: self,
                },
            ),
        }
    }
}

impl RedirectOutputSlotForms {
    /// Derives the complete [`RedirectOutputSlotForms`] and input-slot inheritance table infallibly from validated operation and scope form.
    #[must_use]
    pub fn from_validated_slots(params: RedirectOutputSlotFormsParams) -> Self {
        let backup_snapshot_form = RedirectBackupSnapshotForm {
            member: params.scope_form.member,
            scoped_binding: params.scope_form.scoped_binding,
            backup_policy: params.scope_form.backup_policy,
            principal_form: params.scope_form.principal_form,
            config_root_form: params.scope_form.applied_config_root_form,
            lifecycle_state: params.operation.emitted_lifecycle_state(),
        };
        let source_slot = match params.operation {
            RedirectOperationKind::BackupAndApply => RedirectInputSlot::ScopeTarget,
            RedirectOperationKind::CompensateRestore | RedirectOperationKind::FinalizeRedirect => {
                RedirectInputSlot::PriorSnapshot
            }
        };
        let mut snapshot_inheritance = BTreeMap::new();
        for field in RedirectSnapshotInheritedField::ALL {
            snapshot_inheritance.insert(field, source_slot);
        }
        Self {
            operation: params.operation,
            active_scope_form: params.scope_form,
            backup_snapshot_form,
            snapshot_inheritance,
        }
    }
}

impl RedirectMemberDeclaration {
    /// Validates all `compensable`, cohesive-operation, cross-slot, scope-binding, nonce-bound, and refusal invariants and constructs [`RedirectMemberDeclaration`].
    pub fn try_new(params: RedirectMemberDeclarationParams) -> RedirectMemberDeclarationReturn {
        if !params.performs_irreversible_effect {
            return Err(RedirectDeclarationError::NonIrreversibleDeclaration);
        }
        if params.finality_mode != RedirectFinalityMode::Compensable {
            return Err(RedirectDeclarationError::UnsupportedFinalityMode {
                finality_mode: params.finality_mode,
            });
        }
        if params.accepted_scopes.is_empty() {
            return Err(RedirectDeclarationError::EmptyAcceptedSet {
                domain: RedirectDeclarationDomain::RedirectScope,
            });
        }
        if params.accepted_target_bindings.is_empty() {
            return Err(RedirectDeclarationError::EmptyAcceptedSet {
                domain: RedirectDeclarationDomain::TargetBindingKind,
            });
        }
        if params.accepted_backup_policies.is_empty() {
            return Err(RedirectDeclarationError::EmptyAcceptedSet {
                domain: RedirectDeclarationDomain::BackupPolicy,
            });
        }
        if params.accepted_principal_forms.is_empty() {
            return Err(RedirectDeclarationError::EmptyAcceptedSet {
                domain: RedirectDeclarationDomain::PrincipalForm,
            });
        }
        if params.accepted_commitment_schemes.is_empty() {
            return Err(RedirectDeclarationError::EmptyAcceptedSet {
                domain: RedirectDeclarationDomain::CommitmentScheme,
            });
        }
        if params.accepted_merkle_codecs.is_empty() {
            return Err(RedirectDeclarationError::EmptyAcceptedSet {
                domain: RedirectDeclarationDomain::MerkleCodec,
            });
        }
        for operation in RedirectOperationKind::ALL {
            if !params.accepted_operations.contains(&operation) {
                return Err(RedirectDeclarationError::IncompleteCohesiveOperationSet {
                    missing_operation: operation,
                });
            }
        }
        for relation in RedirectCrossSlotRelation::ALL {
            if !params.required_relations.contains(&relation) {
                return Err(RedirectDeclarationError::IncompleteRequiredRelationSet {
                    missing_relation: relation,
                });
            }
        }
        for &scope in &params.accepted_scopes {
            if !params
                .accepted_target_bindings
                .iter()
                .any(|&kind| scope.admits_target_binding_kind(kind))
            {
                return Err(RedirectDeclarationError::IncompatibleAcceptedTargetBindings { scope });
            }
        }
        if params.min_presence_nonce_bytes.get() > params.max_presence_nonce_bytes.get() {
            return Err(RedirectDeclarationError::InvertedPresenceNonceBounds {
                min_bytes: params.min_presence_nonce_bytes.get(),
                max_bytes: params.max_presence_nonce_bytes.get(),
            });
        }
        if !params.can_raise_post_admission_refusal {
            return Err(RedirectDeclarationError::PostAdmissionRefusalRequired);
        }
        Ok(Self {
            identifier: params.identifier,
            accepted_scopes: params.accepted_scopes,
            accepted_target_bindings: params.accepted_target_bindings,
            accepted_backup_policies: params.accepted_backup_policies,
            accepted_principal_forms: params.accepted_principal_forms,
            accepted_commitment_schemes: params.accepted_commitment_schemes,
            accepted_merkle_codecs: params.accepted_merkle_codecs,
            accepted_operations: params.accepted_operations,
            required_relations: params.required_relations,
            min_presence_nonce_bytes: params.min_presence_nonce_bytes,
            max_presence_nonce_bytes: params.max_presence_nonce_bytes,
            inner_selection_posture: params.inner_selection_posture,
            performs_irreversible_effect: params.performs_irreversible_effect,
            finality_mode: params.finality_mode,
            crash_repetition_mode: params.crash_repetition_mode,
            can_raise_post_admission_refusal: params.can_raise_post_admission_refusal,
            post_effect_refusal_possible: params.post_effect_refusal_possible,
        })
    }

    /// Returns this member's closed [`RedirectIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> RedirectIdentifier {
        self.identifier
    }

    /// Borrows this member's non-empty admitted [`RedirectScope`] set.
    #[must_use]
    pub const fn accepted_scopes(&self) -> &BTreeSet<RedirectScope> {
        &self.accepted_scopes
    }

    /// Borrows this member's non-empty admitted [`RedirectTargetBindingKind`] set.
    #[must_use]
    pub const fn accepted_target_bindings(&self) -> &BTreeSet<RedirectTargetBindingKind> {
        &self.accepted_target_bindings
    }

    /// Borrows this member's non-empty admitted [`RedirectBackupPolicy`] set.
    #[must_use]
    pub const fn accepted_backup_policies(&self) -> &BTreeSet<RedirectBackupPolicy> {
        &self.accepted_backup_policies
    }

    /// Borrows this member's non-empty admitted [`PrincipalIdFormDescriptor`] set.
    #[must_use]
    pub const fn accepted_principal_forms(&self) -> &BTreeSet<PrincipalIdFormDescriptor> {
        &self.accepted_principal_forms
    }

    /// Borrows this member's non-empty admitted [`CommitmentSchemeId`] set.
    #[must_use]
    pub const fn accepted_commitment_schemes(&self) -> &BTreeSet<CommitmentSchemeId> {
        &self.accepted_commitment_schemes
    }

    /// Borrows this member's non-empty admitted [`MerkleCodecKind`] set.
    #[must_use]
    pub const fn accepted_merkle_codecs(&self) -> &BTreeSet<MerkleCodecKind> {
        &self.accepted_merkle_codecs
    }

    /// Borrows this member's complete cohesive [`RedirectOperationKind`] set.
    #[must_use]
    pub const fn accepted_operations(&self) -> &BTreeSet<RedirectOperationKind> {
        &self.accepted_operations
    }

    /// Borrows this member's complete [`RedirectCrossSlotRelation`] set.
    #[must_use]
    pub const fn required_relations(&self) -> &BTreeSet<RedirectCrossSlotRelation> {
        &self.required_relations
    }

    /// Returns the inclusive minimum presence-confirmation nonce width accepted by this member.
    #[must_use]
    pub const fn min_presence_nonce_bytes(&self) -> RedirectPresenceNonceLength {
        self.min_presence_nonce_bytes
    }

    /// Returns the inclusive maximum presence-confirmation nonce width accepted by this member.
    #[must_use]
    pub const fn max_presence_nonce_bytes(&self) -> RedirectPresenceNonceLength {
        self.max_presence_nonce_bytes
    }

    /// Returns this member's [`RedirectInnerSelectionPosture`].
    #[must_use]
    pub const fn inner_selection_posture(&self) -> RedirectInnerSelectionPosture {
        self.inner_selection_posture
    }

    /// Returns whether this member performs an irreversible host side effect (`true`).
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        self.performs_irreversible_effect
    }

    /// Returns this member's declared [`RedirectFinalityMode`] (`Compensable`).
    #[must_use]
    pub const fn finality_mode(&self) -> RedirectFinalityMode {
        self.finality_mode
    }

    /// Returns this member's declared [`RedirectCrashRepetitionMode`].
    #[must_use]
    pub const fn crash_repetition_mode(&self) -> RedirectCrashRepetitionMode {
        self.crash_repetition_mode
    }

    /// Returns whether this member can raise post-admission refusals (`true`).
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        self.can_raise_post_admission_refusal
    }

    /// Returns whether a post-effect refusal can follow an applied host mutation.
    #[must_use]
    pub const fn post_effect_refusal_possible(&self) -> bool {
        self.post_effect_refusal_possible
    }
}
