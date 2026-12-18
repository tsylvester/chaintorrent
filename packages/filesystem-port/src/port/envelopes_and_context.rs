//! Constructors, slot-form projections, execution-context validation, and pre-custody single-use recovery for directives, [`super::FilesystemFreshInput`], [`super::FilesystemResumeInput`], [`super::FilesystemInvocationEnvelope`], and [`super::FilesystemPortCallPayload`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::merkle_commitment::MerkleRootProduct;

use crate::declaration::{
    FilesystemHolderScope, FilesystemInputSlotForms, FilesystemInputSlotFormsParams,
    FilesystemOperationKind, MAX_ATOMIC_WRITE_PAYLOAD_BYTES, PrincipalPermissionFormDescriptor,
    StagingTempKeyDescriptor, StagingTempKeyParams,
};
use crate::error::{
    FilesystemNonEmptyStageRecovery, FilesystemRecoveredInputs,
    FilesystemStageRecoveredInputsParams,
};

use super::interface::{
    FilesystemExecutionContextReturn, FilesystemFreshInput, FilesystemFreshInputError,
    FilesystemFreshInputParams, FilesystemFreshInputParts, FilesystemFreshInputReturn,
    FilesystemFreshOperationDirective, FilesystemInvocationEnvelope, FilesystemPortCallPayload,
    FilesystemPortError, FilesystemReceivedSlotDescriptors, FilesystemReceivedSlotFormsReturn,
    FilesystemResumeInput, FilesystemResumeInputParams, FilesystemResumeInputReturn,
    FilesystemResumeOperationDirective, FilesystemSingleUseToken, FilesystemTargetPath,
    FilesystemWritePayload,
};

fn package_recovered_inputs(
    optional_single_use_token: Option<FilesystemSingleUseToken>,
    optional_write_payload: Option<FilesystemWritePayload>,
) -> Option<FilesystemRecoveredInputs> {
    let optional_custody_secret_payload =
        optional_write_payload.and_then(FilesystemWritePayload::into_optional_secret_wrapper);
    match (optional_single_use_token, optional_custody_secret_payload) {
        (
            Some(FilesystemSingleUseToken::Wrapper(single_use_wrapper)),
            optional_custody_secret_payload,
        ) => Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::SingleUseWrapper {
                    single_use_wrapper,
                    optional_custody_secret_payload,
                },
            },
        )),
        (
            Some(FilesystemSingleUseToken::DeploymentAllocation(single_use_deployment_id)),
            optional_custody_secret_payload,
        ) => Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::DeploymentId {
                    single_use_deployment_id,
                    optional_custody_secret_payload,
                },
            },
        )),
        (None, Some(custody_secret_payload)) => Some(FilesystemRecoveredInputs::from_stage_inputs(
            FilesystemStageRecoveredInputsParams {
                recovery: FilesystemNonEmptyStageRecovery::CustodySecret {
                    custody_secret_payload,
                },
            },
        )),
        (None, None) => None,
    }
}

impl FilesystemFreshOperationDirective {
    /// Projects this fresh operation directive onto its closed [`FilesystemOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> FilesystemOperationKind {
        match self {
            Self::EnsureDirectory => FilesystemOperationKind::EnsureScopedDirectory,
            Self::ReadEntry { .. } => FilesystemOperationKind::ReadCommittedEntry,
            Self::AtomicWrite => FilesystemOperationKind::AtomicTempThenRenameWrite,
            Self::FinalizeProvisional { .. } => FilesystemOperationKind::FinalizeProvisionalWrite,
            Self::CompensateProvisional { .. } => {
                FilesystemOperationKind::CompensateProvisionalWrite
            }
            Self::RemoveEntry => FilesystemOperationKind::RemoveScopedEntry,
        }
    }
}

impl FilesystemFreshInput {
    /// Validates non-`MemoryOnly` read secret forms while retaining unconsumed single-use and secret wrappers inside [`FilesystemFreshInputError`] on refusal.
    pub fn try_new(params: FilesystemFreshInputParams) -> FilesystemFreshInputReturn {
        if let FilesystemFreshOperationDirective::ReadEntry {
            optional_expected_secret_form: Some(secret_form),
            ..
        } = params.directive
            && secret_form.custody_class() == SecretCustodyClass::MemoryOnly
        {
            return Err(FilesystemFreshInputError {
                reason: FilesystemPortError::MemoryOnlyReadSecretFormRefused {
                    material_kind: secret_form.material_kind(),
                },
                optional_recovered_inputs: package_recovered_inputs(
                    params.optional_single_use_token,
                    params.optional_write_payload,
                )
                .map(Box::new),
            });
        }
        Ok(Self {
            directive: params.directive,
            target_path: params.target_path,
            principal_permission: params.principal_permission,
            optional_write_payload: params.optional_write_payload,
            optional_single_use_token: params.optional_single_use_token,
            optional_merkle_root: params.optional_merkle_root,
        })
    }

    /// Borrows the [`FilesystemFreshOperationDirective`].
    #[must_use]
    pub const fn directive(&self) -> &FilesystemFreshOperationDirective {
        &self.directive
    }

    /// Returns the projected [`FilesystemOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> FilesystemOperationKind {
        self.directive.operation_kind()
    }

    /// Borrows the validated [`FilesystemTargetPath`].
    #[must_use]
    pub const fn target_path(&self) -> &FilesystemTargetPath {
        &self.target_path
    }

    /// Returns the intended-principal [`PrincipalPermissionFormDescriptor`].
    #[must_use]
    pub const fn principal_permission(&self) -> PrincipalPermissionFormDescriptor {
        self.principal_permission
    }

    /// Borrows the optional [`FilesystemWritePayload`].
    #[must_use]
    pub const fn optional_write_payload(&self) -> Option<&FilesystemWritePayload> {
        self.optional_write_payload.as_ref()
    }

    /// Borrows the optional move-only [`FilesystemSingleUseToken`] without consuming `self`.
    #[must_use]
    pub const fn optional_single_use_token(&self) -> Option<&FilesystemSingleUseToken> {
        self.optional_single_use_token.as_ref()
    }

    /// Borrows the optional [`MerkleRootProduct`].
    #[must_use]
    pub const fn optional_merkle_root(&self) -> Option<&MerkleRootProduct> {
        self.optional_merkle_root.as_ref()
    }

    /// Projects payload-independent [`FilesystemReceivedSlotDescriptors`] without reading payload bytes.
    #[must_use]
    pub fn received_slot_descriptors(&self) -> FilesystemReceivedSlotDescriptors {
        FilesystemReceivedSlotDescriptors {
            target_path_form: self.target_path.path_form_descriptor(),
            principal_permission_form: self.principal_permission,
            atomic_write_form: self
                .optional_write_payload
                .as_ref()
                .map(FilesystemWritePayload::write_form),
            single_use_input_form: self
                .optional_single_use_token
                .as_ref()
                .map(FilesystemSingleUseToken::single_use_form_descriptor),
            merkle_root_form: self
                .optional_merkle_root
                .as_ref()
                .map(MerkleRootProduct::form),
        }
    }

    /// Validates write-payload persistence-class agreement and cross-slot [`FilesystemInputSlotForms`] invariants without consuming `self`.
    pub fn validate_received_slot_forms(&self) -> FilesystemReceivedSlotFormsReturn {
        if let Some(ref write_payload) = self.optional_write_payload
            && !write_payload.matches_persistence_form()
        {
            return Err(FilesystemPortError::WritePayloadPersistenceFormMismatch {
                write_form: write_payload.write_form(),
            });
        }
        let slots = self.received_slot_descriptors();
        FilesystemInputSlotForms::try_new(FilesystemInputSlotFormsParams {
            target_path_form: slots.target_path_form,
            principal_permission_form: slots.principal_permission_form,
            atomic_write_form: slots.atomic_write_form,
            single_use_input_form: slots.single_use_input_form,
            merkle_root_form: slots.merkle_root_form,
        })
        .map_err(FilesystemPortError::Declaration)
    }

    /// Decomposes `self` by move into [`FilesystemFreshInputParts`].
    #[must_use]
    pub fn into_parts(self) -> FilesystemFreshInputParts {
        FilesystemFreshInputParts {
            directive: self.directive,
            target_path: self.target_path,
            principal_permission: self.principal_permission,
            optional_write_payload: self.optional_write_payload,
            optional_single_use_token: self.optional_single_use_token,
            optional_merkle_root: self.optional_merkle_root,
        }
    }

    /// Extracts any unconsumed single-use and secret wrappers into `Option<FilesystemRecoveredInputs>` by move.
    #[must_use]
    pub fn into_recovered_inputs(self) -> Option<FilesystemRecoveredInputs> {
        package_recovered_inputs(self.optional_single_use_token, self.optional_write_payload)
    }
}

impl FilesystemResumeOperationDirective {
    /// Projects this key-resume operation directive onto its closed [`FilesystemOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> FilesystemOperationKind {
        match self {
            Self::EnsureDirectory => FilesystemOperationKind::EnsureScopedDirectory,
            Self::AtomicWrite { .. } => FilesystemOperationKind::AtomicTempThenRenameWrite,
            Self::FinalizeProvisional { .. } => FilesystemOperationKind::FinalizeProvisionalWrite,
            Self::CompensateProvisional { .. } => {
                FilesystemOperationKind::CompensateProvisionalWrite
            }
            Self::RemoveEntry => FilesystemOperationKind::RemoveScopedEntry,
        }
    }
}

impl FilesystemResumeInput {
    /// Validates `optional_expected_byte_length <= MAX_ATOMIC_WRITE_PAYLOAD_BYTES` and mandatory `MerkleRootProduct` presence on content-addressed `AtomicWrite` resumptions (`PR-04`).
    pub fn try_new(params: FilesystemResumeInputParams) -> FilesystemResumeInputReturn {
        if let FilesystemResumeOperationDirective::AtomicWrite {
            optional_expected_byte_length: Some(expected_bytes),
            ..
        } = params.directive
            && expected_bytes > MAX_ATOMIC_WRITE_PAYLOAD_BYTES
        {
            return Err(FilesystemPortError::ResumeExpectedBytesExceedMaximum {
                actual_bytes: expected_bytes,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            });
        }
        if matches!(
            params.directive,
            FilesystemResumeOperationDirective::AtomicWrite { .. }
        ) && matches!(
            params.target_path.holder_scope(),
            FilesystemHolderScope::PlaintextCasStore | FilesystemHolderScope::CiphertextStore
        ) && params.optional_merkle_root.is_none()
        {
            return Err(
                FilesystemPortError::ContentAddressedResumeRequiresMerkleRoot {
                    holder_scope: params.target_path.holder_scope(),
                },
            );
        }

        Ok(Self {
            directive: params.directive,
            target_path: params.target_path,
            principal_permission: params.principal_permission,
            optional_merkle_root: params.optional_merkle_root,
        })
    }

    /// Borrows the [`FilesystemResumeOperationDirective`].
    #[must_use]
    pub const fn directive(&self) -> &FilesystemResumeOperationDirective {
        &self.directive
    }

    /// Returns the projected [`FilesystemOperationKind`].
    #[must_use]
    pub const fn operation_kind(&self) -> FilesystemOperationKind {
        self.directive.operation_kind()
    }

    /// Borrows the validated [`FilesystemTargetPath`].
    #[must_use]
    pub const fn target_path(&self) -> &FilesystemTargetPath {
        &self.target_path
    }

    /// Returns the intended-principal [`PrincipalPermissionFormDescriptor`].
    #[must_use]
    pub const fn principal_permission(&self) -> PrincipalPermissionFormDescriptor {
        self.principal_permission
    }

    /// Borrows the optional [`MerkleRootProduct`].
    #[must_use]
    pub const fn optional_merkle_root(&self) -> Option<&MerkleRootProduct> {
        self.optional_merkle_root.as_ref()
    }
}

impl FilesystemInvocationEnvelope {
    /// Returns the [`FilesystemOperationKind`] of the carried `Fresh` or `ResumeByKey` input.
    #[must_use]
    pub const fn operation_kind(&self) -> FilesystemOperationKind {
        match self {
            Self::Fresh(fresh) => fresh.operation_kind(),
            Self::ResumeByKey(resume) => resume.operation_kind(),
        }
    }

    /// Borrows the [`FilesystemTargetPath`] of the carried `Fresh` or `ResumeByKey` input.
    #[must_use]
    pub const fn target_path(&self) -> &FilesystemTargetPath {
        match self {
            Self::Fresh(fresh) => fresh.target_path(),
            Self::ResumeByKey(resume) => resume.target_path(),
        }
    }

    /// Returns `false` on [`Self::Fresh`] and `true` on [`Self::ResumeByKey`].
    #[must_use]
    pub const fn is_resume_by_key(&self) -> bool {
        match self {
            Self::Fresh(_) => false,
            Self::ResumeByKey(_) => true,
        }
    }

    /// Consumes `self` and returns unconsumed pre-custody wrappers on `Fresh` (`None` on `ResumeByKey`).
    #[must_use]
    pub fn into_recovered_inputs(self) -> Option<FilesystemRecoveredInputs> {
        match self {
            Self::Fresh(fresh) => fresh.into_recovered_inputs(),
            Self::ResumeByKey(_) => None,
        }
    }
}

impl FilesystemPortCallPayload {
    /// Validates non-`SagaRun` key scope, envelope operation agreement, and lease fencing-token presence/absence, deriving `Some(StagingTempKeyDescriptor)` on mutating operations and `None` on `ReadCommittedEntry`.
    pub fn validate_execution_context(
        &self,
        operation_kind: FilesystemOperationKind,
    ) -> FilesystemExecutionContextReturn {
        if self.idempotency_key.scope_kind() == IdempotencyScopeKind::SagaRun {
            return Err(FilesystemPortError::SagaRunScopeDisallowed);
        }
        let actual_operation = self.envelope.operation_kind();
        if actual_operation != operation_kind {
            return Err(FilesystemPortError::EnvelopeOperationMismatch {
                expected_operation: operation_kind,
                actual_operation,
            });
        }
        if !operation_kind.is_irreversible_mutation() {
            if self.optional_fencing_token.is_some() {
                return Err(FilesystemPortError::ReadOnlyOperationCarriesFencingToken);
            }
            return Ok(None);
        }
        let Some(fencing_token) = self.optional_fencing_token else {
            return Err(FilesystemPortError::MutatingOperationRequiresFencingToken {
                operation_kind,
            });
        };
        let staging_key = StagingTempKeyDescriptor::from_lease_grant(StagingTempKeyParams {
            idempotency_key: &self.idempotency_key,
            fencing_token,
        })
        .map_err(FilesystemPortError::Declaration)?;
        Ok(Some(staging_key))
    }

    /// Consumes `self` and delegates pre-custody wrapper extraction to `self.envelope.into_recovered_inputs()`.
    #[must_use]
    pub fn into_recovered_inputs(self) -> Option<FilesystemRecoveredInputs> {
        self.envelope.into_recovered_inputs()
    }
}
