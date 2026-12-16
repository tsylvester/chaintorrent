//! Reusable `test-support` builders (`*Overrides` and `build_*`) for [`super`] fresh-input, fresh-input-error, resume-input, and port-call types.

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    FencingToken, InputFingerprint, OutputSlotCustodyMode, StageIdempotencyKey,
    build_fencing_token, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
};

use crate::declaration::{
    AtomicTargetReplacementPolicy, FilesystemHolderScope, FilesystemStagePlanParams,
    PrincipalPermissionFormDescriptor, build_filesystem_stage_plan_params,
    build_staging_temp_key_descriptor,
};
use crate::error::{FilesystemRecoveredInputs, build_filesystem_recovered_inputs};

use super::interface::{
    FilesystemFreshInput, FilesystemFreshInputError, FilesystemFreshInputParams,
    FilesystemFreshInputParts, FilesystemFreshOperationDirective, FilesystemInvocationEnvelope,
    FilesystemPortCallParams, FilesystemPortCallPayload, FilesystemPortError,
    FilesystemResumeInput, FilesystemResumeInputParams, FilesystemResumeOperationDirective,
    FilesystemSingleUseToken, FilesystemTargetPath, FilesystemWritePayload,
};
use super::mock::{
    DEFAULT_WRITE_BYTES, build_filesystem_target_path, build_filesystem_write_payload,
    build_merkle_root_product_for_form,
};

fn default_merkle_product_for_scope(scope: FilesystemHolderScope) -> Option<MerkleRootProduct> {
    match scope {
        FilesystemHolderScope::PlaintextCasStore => Some(build_merkle_root_product_for_form(
            MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            0x71_u8,
        )),
        FilesystemHolderScope::CiphertextStore => Some(build_merkle_root_product_for_form(
            MerkleRootForm::Ciphertext {
                scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            0x72_u8,
        )),
        FilesystemHolderScope::ConfigurationStore
        | FilesystemHolderScope::JobAndIdempotencyStore
        | FilesystemHolderScope::IpcEndpointDirectory
        | FilesystemHolderScope::LogsAndMetricsStore
        | FilesystemHolderScope::TemporaryDirectory
        | FilesystemHolderScope::CustodyKeyringStore
        | FilesystemHolderScope::ServiceLifecycleStore
        | FilesystemHolderScope::PackageManagerConfigScope => None,
    }
}

/// Optional field overrides for [`build_filesystem_fresh_input_params`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemFreshInputParamsOverrides {
    /// Optional replacement [`FilesystemFreshOperationDirective`].
    pub directive: Option<FilesystemFreshOperationDirective>,
    /// Optional replacement [`FilesystemTargetPath`].
    pub target_path: Option<FilesystemTargetPath>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub principal_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement `optional_write_payload`.
    pub optional_write_payload: Option<Option<FilesystemWritePayload>>,
    /// Optional replacement `optional_single_use_token`.
    pub optional_single_use_token: Option<Option<FilesystemSingleUseToken>>,
    /// Optional replacement `optional_merkle_root`.
    pub optional_merkle_root: Option<Option<MerkleRootProduct>>,
}

/// Builds a valid [`FilesystemFreshInputParams`] defaulting to a `ConfigurationStore` `AtomicWrite`.
#[must_use]
pub fn build_filesystem_fresh_input_params(
    overrides: FilesystemFreshInputParamsOverrides,
) -> FilesystemFreshInputParams {
    let directive = overrides
        .directive
        .unwrap_or(FilesystemFreshOperationDirective::AtomicWrite);
    let target_path = overrides
        .target_path
        .unwrap_or_else(|| build_filesystem_target_path(Default::default()));
    let principal_permission = overrides
        .principal_permission
        .unwrap_or(PrincipalPermissionFormDescriptor::FileReadWrite);
    let optional_write_payload = overrides.optional_write_payload.unwrap_or_else(|| {
        if matches!(directive, FilesystemFreshOperationDirective::AtomicWrite) {
            Some(build_filesystem_write_payload(Default::default()))
        } else {
            None
        }
    });
    let optional_single_use_token = overrides.optional_single_use_token.unwrap_or(None);
    let optional_merkle_root = overrides
        .optional_merkle_root
        .unwrap_or_else(|| default_merkle_product_for_scope(target_path.holder_scope()));
    FilesystemFreshInputParams {
        directive,
        target_path,
        principal_permission,
        optional_write_payload,
        optional_single_use_token,
        optional_merkle_root,
    }
}

/// Optional field overrides for [`build_filesystem_fresh_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemFreshInputOverrides {
    /// Optional replacement [`FilesystemFreshOperationDirective`].
    pub directive: Option<FilesystemFreshOperationDirective>,
    /// Optional replacement [`FilesystemTargetPath`].
    pub target_path: Option<FilesystemTargetPath>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub principal_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement `optional_write_payload`.
    pub optional_write_payload: Option<Option<FilesystemWritePayload>>,
    /// Optional replacement `optional_single_use_token`.
    pub optional_single_use_token: Option<Option<FilesystemSingleUseToken>>,
    /// Optional replacement `optional_merkle_root`.
    pub optional_merkle_root: Option<Option<MerkleRootProduct>>,
}

/// Builds a valid [`FilesystemFreshInput`] via [`FilesystemFreshInput::try_new`].
#[must_use]
pub fn build_filesystem_fresh_input(
    overrides: FilesystemFreshInputOverrides,
) -> FilesystemFreshInput {
    FilesystemFreshInput::try_new(build_filesystem_fresh_input_params(
        FilesystemFreshInputParamsOverrides {
            directive: overrides.directive,
            target_path: overrides.target_path,
            principal_permission: overrides.principal_permission,
            optional_write_payload: overrides.optional_write_payload,
            optional_single_use_token: overrides.optional_single_use_token,
            optional_merkle_root: overrides.optional_merkle_root,
        },
    ))
    .expect("built FilesystemFreshInputParams satisfy fresh-input invariants")
}

/// Optional field overrides for [`build_filesystem_fresh_input_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemFreshInputPartsOverrides {
    /// Optional replacement [`FilesystemFreshOperationDirective`].
    pub directive: Option<FilesystemFreshOperationDirective>,
    /// Optional replacement [`FilesystemTargetPath`].
    pub target_path: Option<FilesystemTargetPath>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub principal_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement `optional_write_payload`.
    pub optional_write_payload: Option<Option<FilesystemWritePayload>>,
    /// Optional replacement `optional_single_use_token`.
    pub optional_single_use_token: Option<Option<FilesystemSingleUseToken>>,
    /// Optional replacement `optional_merkle_root`.
    pub optional_merkle_root: Option<Option<MerkleRootProduct>>,
}

/// Builds a valid [`FilesystemFreshInputParts`] via [`FilesystemFreshInput::into_parts`].
#[must_use]
pub fn build_filesystem_fresh_input_parts(
    overrides: FilesystemFreshInputPartsOverrides,
) -> FilesystemFreshInputParts {
    build_filesystem_fresh_input(FilesystemFreshInputOverrides {
        directive: overrides.directive,
        target_path: overrides.target_path,
        principal_permission: overrides.principal_permission,
        optional_write_payload: overrides.optional_write_payload,
        optional_single_use_token: overrides.optional_single_use_token,
        optional_merkle_root: overrides.optional_merkle_root,
    })
    .into_parts()
}

/// Optional field overrides for [`build_filesystem_fresh_input_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemFreshInputErrorOverrides {
    /// Optional replacement [`FilesystemPortError`] reason.
    pub reason: Option<FilesystemPortError>,
    /// Optional replacement `optional_recovered_inputs`.
    pub optional_recovered_inputs: Option<Option<FilesystemRecoveredInputs>>,
}

/// Builds a valid [`FilesystemFreshInputError`] preserving unconsumed wrappers by move.
#[must_use]
pub fn build_filesystem_fresh_input_error(
    overrides: FilesystemFreshInputErrorOverrides,
) -> FilesystemFreshInputError {
    FilesystemFreshInputError {
        reason: overrides
            .reason
            .unwrap_or(FilesystemPortError::MemoryOnlyReadSecretFormRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            }),
        optional_recovered_inputs: overrides
            .optional_recovered_inputs
            .unwrap_or_else(|| Some(build_filesystem_recovered_inputs(Default::default())))
            .map(Box::new),
    }
}

/// Optional field overrides for [`build_filesystem_resume_input_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemResumeInputParamsOverrides {
    /// Optional replacement [`FilesystemResumeOperationDirective`].
    pub directive: Option<FilesystemResumeOperationDirective>,
    /// Optional replacement [`FilesystemTargetPath`].
    pub target_path: Option<FilesystemTargetPath>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub principal_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement `optional_merkle_root`.
    pub optional_merkle_root: Option<Option<MerkleRootProduct>>,
}

/// Builds a valid [`FilesystemResumeInputParams`] with scope-aligned `MerkleRootProduct` defaults.
#[must_use]
pub fn build_filesystem_resume_input_params(
    overrides: FilesystemResumeInputParamsOverrides,
) -> FilesystemResumeInputParams {
    let target_path = overrides
        .target_path
        .unwrap_or_else(|| build_filesystem_target_path(Default::default()));
    let default_bytes = u64::try_from(DEFAULT_WRITE_BYTES.len()).unwrap_or(35_u64);
    let directive =
        overrides
            .directive
            .unwrap_or_else(|| FilesystemResumeOperationDirective::AtomicWrite {
                prior_staging_key: build_staging_temp_key_descriptor(Default::default()),
                replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
                settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                optional_expected_byte_length: Some(default_bytes),
            });
    let principal_permission = overrides
        .principal_permission
        .unwrap_or(PrincipalPermissionFormDescriptor::FileReadWrite);
    let optional_merkle_root = overrides
        .optional_merkle_root
        .unwrap_or_else(|| default_merkle_product_for_scope(target_path.holder_scope()));
    FilesystemResumeInputParams {
        directive,
        target_path,
        principal_permission,
        optional_merkle_root,
    }
}

/// Optional field overrides for [`build_filesystem_resume_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemResumeInputOverrides {
    /// Optional replacement [`FilesystemResumeOperationDirective`].
    pub directive: Option<FilesystemResumeOperationDirective>,
    /// Optional replacement [`FilesystemTargetPath`].
    pub target_path: Option<FilesystemTargetPath>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub principal_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement `optional_merkle_root`.
    pub optional_merkle_root: Option<Option<MerkleRootProduct>>,
}

/// Builds a valid [`FilesystemResumeInput`] via [`FilesystemResumeInput::try_new`].
#[must_use]
pub fn build_filesystem_resume_input(
    overrides: FilesystemResumeInputOverrides,
) -> FilesystemResumeInput {
    FilesystemResumeInput::try_new(build_filesystem_resume_input_params(
        FilesystemResumeInputParamsOverrides {
            directive: overrides.directive,
            target_path: overrides.target_path,
            principal_permission: overrides.principal_permission,
            optional_merkle_root: overrides.optional_merkle_root,
        },
    ))
    .expect("built FilesystemResumeInputParams satisfy resume-input invariants")
}

/// Optional field overrides for [`build_filesystem_port_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FilesystemPortCallParamsOverrides {
    /// Optional replacement [`FilesystemStagePlanParams`].
    pub plan_params: Option<FilesystemStagePlanParams>,
}

/// Builds a valid [`FilesystemPortCallParams`].
#[must_use]
pub fn build_filesystem_port_call_params(
    overrides: FilesystemPortCallParamsOverrides,
) -> FilesystemPortCallParams {
    FilesystemPortCallParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_filesystem_stage_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_filesystem_port_call_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemPortCallPayloadOverrides {
    /// Optional replacement non-`SagaRun` [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `optional_fencing_token`.
    pub optional_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement `optional_input_fingerprint`.
    pub optional_input_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement [`FilesystemInvocationEnvelope`].
    pub envelope: Option<FilesystemInvocationEnvelope>,
}

/// Builds a valid [`FilesystemPortCallPayload`] aligning `optional_fencing_token` with `envelope.operation_kind()`.
#[must_use]
pub fn build_filesystem_port_call_payload(
    overrides: FilesystemPortCallPayloadOverrides,
) -> FilesystemPortCallPayload {
    let envelope = overrides.envelope.unwrap_or_else(|| {
        FilesystemInvocationEnvelope::Fresh(build_filesystem_fresh_input(Default::default()))
    });
    let optional_fencing_token = overrides.optional_fencing_token.unwrap_or_else(|| {
        if envelope.operation_kind().is_irreversible_mutation() {
            Some(build_fencing_token(Default::default()))
        } else {
            None
        }
    });
    FilesystemPortCallPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_stage_idempotency_key(Default::default())),
        optional_fencing_token,
        optional_input_fingerprint: overrides.optional_input_fingerprint.unwrap_or(None),
        envelope,
    }
}
