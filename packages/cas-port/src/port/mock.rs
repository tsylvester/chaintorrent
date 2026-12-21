//! Reusable `test-support` builders for [`super`] boundary input, parameter, invocation-envelope, and execution-payload structs, plus re-exported output builders.

use boundary_wrappers::idempotency_primitives::{
    FencingToken, StageIdempotencyKey, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::merkle_commitment::{
    MerkleOutboardProduct, MerkleOutboardProductConstructorParamsOverrides,
    MerkleOutboardViewOverrides, MerkleRootProduct, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    build_merkle_outboard_product, build_merkle_outboard_view, build_merkle_root_product,
    build_merkle_verified_slice_product, build_merkle_verified_slice_view,
};

use crate::declaration::{
    CasOperationDeclaration, CasOperationKind, CasPinFormDescriptor, CasProjectPinId,
    CasStagePlanParams, build_cas_project_pin_id, build_cas_stage_plan_params,
};

use super::interface::{
    CasCallPayload, CasCommitArtifactInput, CasCommitProvenanceInput, CasCompensateCommitInput,
    CasEnforceQuotaEvictionInput, CasFinalizeCommitInput, CasInput, CasInputFingerprintParams,
    CasInspectCachePolicyInput, CasInvocationEnvelope, CasOperationInput, CasPinProjectInput,
    CasPortParams, CasProjectPinSlot, CasServeHitInput, CasUnpinProjectInput,
    CasValidateExecutionContextParams, CasVerifyPreDecodeReceiptParams,
};

pub use super::mock_outputs::{
    CasCachePolicyReportOverrides, CasCommitArtifactOutputOverrides, CasCommittedArtifactOverrides,
    CasCompensateCommitOutputOverrides, CasEnforceQuotaEvictionOutputOverrides,
    CasEvictionWarningRecordOverrides, CasFinalizeCommitOutputOverrides,
    CasInspectCachePolicyOutputOverrides, CasPinProjectOutputOverrides, CasServeHitOutputOverrides,
    CasServedTarballOverrides, CasUnpinProjectOutputOverrides, build_cas_cache_policy_report,
    build_cas_commit_artifact_output, build_cas_committed_artifact,
    build_cas_compensate_commit_output, build_cas_enforce_quota_eviction_output,
    build_cas_eviction_warning_record, build_cas_finalize_commit_output,
    build_cas_inspect_cache_policy_output, build_cas_pin_project_output,
    build_cas_serve_hit_output, build_cas_served_tarball, build_cas_unpin_project_output,
};

pub(super) const DEFAULT_TARBALL_BYTES: u64 = 4_096;
const DEFAULT_HEADROOM_BYTES: u64 = 4_096;
const DEFAULT_FINGERPRINT_DIGEST_KEY: &[u8] = b"chaintorrent-cas-port-test-digest-key-01";
const DEFAULT_FINGERPRINT_CALLER_CONTEXT: &[u8] = b"default-cas-port-payload-context";

pub(super) fn default_aligned_outboard_product() -> MerkleOutboardProduct {
    build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
        form: None,
        view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
            total_byte_length: Some(DEFAULT_TARBALL_BYTES),
            ..Default::default()
        })),
    })
}

pub(super) fn default_aligned_slice_product() -> MerkleVerifiedSliceProduct {
    build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
        form: None,
        view: Some(build_merkle_verified_slice_view(
            MerkleVerifiedSliceViewOverrides {
                total_byte_length: Some(DEFAULT_TARBALL_BYTES),
                slice_start: Some(0),
                ..Default::default()
            },
        )),
    })
}

/// Optional field overrides for [`build_cas_project_pin_slot`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasProjectPinSlotOverrides {
    /// Optional replacement [`CasPinFormDescriptor`].
    pub pin_form: Option<CasPinFormDescriptor>,
    /// Optional replacement `Option<CasProjectPinId>`.
    pub project_pin_id: Option<Option<CasProjectPinId>>,
}

/// Builds a valid [`CasProjectPinSlot`] defaulting to `Unpinned` with `None`.
#[must_use]
pub fn build_cas_project_pin_slot(overrides: CasProjectPinSlotOverrides) -> CasProjectPinSlot {
    let pin_form = overrides.pin_form.unwrap_or(CasPinFormDescriptor::Unpinned);
    let project_pin_id = overrides.project_pin_id.unwrap_or_else(|| match pin_form {
        CasPinFormDescriptor::Unpinned => None,
        CasPinFormDescriptor::LiveProjectPinned | CasPinFormDescriptor::LiveProjectUnpin => {
            Some(build_cas_project_pin_id(Default::default()))
        }
    });
    CasProjectPinSlot {
        pin_form,
        project_pin_id,
    }
}

/// Optional field overrides for [`build_cas_commit_artifact_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasCommitArtifactInputOverrides {
    /// Optional replacement target [`MerkleRootProduct`].
    pub target_root: Option<MerkleRootProduct>,
    /// Optional replacement [`MerkleOutboardProduct`].
    pub tarball_outboard: Option<MerkleOutboardProduct>,
    /// Optional replacement verified slice vector.
    pub tarball_slices: Option<Vec<MerkleVerifiedSliceProduct>>,
    /// Optional replacement [`CasCommitProvenanceInput`].
    pub commit_provenance: Option<CasCommitProvenanceInput>,
    /// Optional replacement [`CasProjectPinSlot`].
    pub pin_slot: Option<CasProjectPinSlot>,
}

/// Builds a valid aligned `PlaintextPublic` `FieldFrame` [`CasCommitArtifactInput`].
#[must_use]
pub fn build_cas_commit_artifact_input(
    overrides: CasCommitArtifactInputOverrides,
) -> CasCommitArtifactInput {
    CasCommitArtifactInput {
        target_root: overrides
            .target_root
            .unwrap_or_else(|| build_merkle_root_product(Default::default())),
        tarball_outboard: overrides
            .tarball_outboard
            .unwrap_or_else(default_aligned_outboard_product),
        tarball_slices: overrides
            .tarball_slices
            .unwrap_or_else(|| vec![default_aligned_slice_product()]),
        commit_provenance: overrides
            .commit_provenance
            .unwrap_or(CasCommitProvenanceInput::PublicUpstreamIngest),
        pin_slot: overrides
            .pin_slot
            .unwrap_or_else(|| build_cas_project_pin_slot(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_finalize_commit_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasFinalizeCommitInputOverrides {
    /// Optional replacement target [`MerkleRootProduct`].
    pub target_root: Option<MerkleRootProduct>,
}

/// Builds a valid [`CasFinalizeCommitInput`].
#[must_use]
pub fn build_cas_finalize_commit_input(
    overrides: CasFinalizeCommitInputOverrides,
) -> CasFinalizeCommitInput {
    CasFinalizeCommitInput {
        target_root: overrides
            .target_root
            .unwrap_or_else(|| build_merkle_root_product(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_compensate_commit_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasCompensateCommitInputOverrides {
    /// Optional replacement target [`MerkleRootProduct`].
    pub target_root: Option<MerkleRootProduct>,
}

/// Builds a valid [`CasCompensateCommitInput`].
#[must_use]
pub fn build_cas_compensate_commit_input(
    overrides: CasCompensateCommitInputOverrides,
) -> CasCompensateCommitInput {
    CasCompensateCommitInput {
        target_root: overrides
            .target_root
            .unwrap_or_else(|| build_merkle_root_product(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_serve_hit_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasServeHitInputOverrides {
    /// Optional replacement target [`MerkleRootProduct`].
    pub target_root: Option<MerkleRootProduct>,
}

/// Builds a valid [`CasServeHitInput`].
#[must_use]
pub fn build_cas_serve_hit_input(overrides: CasServeHitInputOverrides) -> CasServeHitInput {
    CasServeHitInput {
        target_root: overrides
            .target_root
            .unwrap_or_else(|| build_merkle_root_product(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_pin_project_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasPinProjectInputOverrides {
    /// Optional replacement target [`MerkleRootProduct`].
    pub target_root: Option<MerkleRootProduct>,
    /// Optional replacement [`CasProjectPinSlot`].
    pub pin_slot: Option<CasProjectPinSlot>,
}

/// Builds a valid [`CasPinProjectInput`] carrying `LiveProjectPinned` and a non-zero pin id.
#[must_use]
pub fn build_cas_pin_project_input(overrides: CasPinProjectInputOverrides) -> CasPinProjectInput {
    CasPinProjectInput {
        target_root: overrides
            .target_root
            .unwrap_or_else(|| build_merkle_root_product(Default::default())),
        pin_slot: overrides.pin_slot.unwrap_or_else(|| {
            build_cas_project_pin_slot(CasProjectPinSlotOverrides {
                pin_form: Some(CasPinFormDescriptor::LiveProjectPinned),
                project_pin_id: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_cas_unpin_project_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CasUnpinProjectInputOverrides {
    /// Optional replacement target [`MerkleRootProduct`].
    pub target_root: Option<MerkleRootProduct>,
    /// Optional replacement [`CasProjectPinSlot`].
    pub pin_slot: Option<CasProjectPinSlot>,
}

/// Builds a valid [`CasUnpinProjectInput`] carrying `LiveProjectUnpin` and a non-zero pin id.
#[must_use]
pub fn build_cas_unpin_project_input(
    overrides: CasUnpinProjectInputOverrides,
) -> CasUnpinProjectInput {
    CasUnpinProjectInput {
        target_root: overrides
            .target_root
            .unwrap_or_else(|| build_merkle_root_product(Default::default())),
        pin_slot: overrides.pin_slot.unwrap_or_else(|| {
            build_cas_project_pin_slot(CasProjectPinSlotOverrides {
                pin_form: Some(CasPinFormDescriptor::LiveProjectUnpin),
                project_pin_id: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_cas_enforce_quota_eviction_input`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasEnforceQuotaEvictionInputOverrides {
    /// Optional replacement headroom request in bytes.
    pub required_headroom_bytes: Option<u64>,
}

/// Builds a valid [`CasEnforceQuotaEvictionInput`].
#[must_use]
pub fn build_cas_enforce_quota_eviction_input(
    overrides: CasEnforceQuotaEvictionInputOverrides,
) -> CasEnforceQuotaEvictionInput {
    CasEnforceQuotaEvictionInput {
        required_headroom_bytes: overrides
            .required_headroom_bytes
            .unwrap_or(DEFAULT_HEADROOM_BYTES),
    }
}

/// Optional field overrides for [`build_cas_inspect_cache_policy_input`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasInspectCachePolicyInputOverrides {}

/// Builds a valid [`CasInspectCachePolicyInput`].
#[must_use]
pub fn build_cas_inspect_cache_policy_input(
    _overrides: CasInspectCachePolicyInputOverrides,
) -> CasInspectCachePolicyInput {
    CasInspectCachePolicyInput {}
}

/// Optional field overrides for [`build_cas_input`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CasInputOverrides {
    /// Optional replacement [`CasOperationInput`].
    pub operation_input: Option<CasOperationInput>,
    /// Optional replacement `Option<SingleUseWrapper>`.
    pub single_use_ticket: Option<Option<SingleUseWrapper>>,
}

/// Builds a valid move-only [`CasInput`] defaulting to `CommitArtifact` with `None` ticket.
#[must_use]
pub fn build_cas_input(overrides: CasInputOverrides) -> CasInput {
    CasInput {
        operation_input: overrides.operation_input.unwrap_or_else(|| {
            CasOperationInput::CommitArtifact(build_cas_commit_artifact_input(Default::default()))
        }),
        single_use_ticket: overrides.single_use_ticket.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_cas_verify_pre_decode_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasVerifyPreDecodeReceiptParamsOverrides {
    /// Optional replacement expected [`CasOperationKind`].
    pub expected_operation: Option<CasOperationKind>,
}

/// Builds a valid [`CasVerifyPreDecodeReceiptParams`] defaulting to `CommitArtifact`.
#[must_use]
pub fn build_cas_verify_pre_decode_receipt_params(
    overrides: CasVerifyPreDecodeReceiptParamsOverrides,
) -> CasVerifyPreDecodeReceiptParams {
    CasVerifyPreDecodeReceiptParams {
        expected_operation: overrides
            .expected_operation
            .unwrap_or(CasOperationKind::CommitArtifact),
    }
}

/// Optional field overrides for [`build_cas_input_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasInputFingerprintParamsOverrides<'a> {
    /// Optional replacement `KMAC256` digest key slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement public caller context slice.
    pub caller_context: Option<&'a [u8]>,
}

/// Builds a valid [`CasInputFingerprintParams`] taking handed `plan_params` and `secret_key` ahead of overrides.
#[must_use]
pub fn build_cas_input_fingerprint_params<'a>(
    plan_params: &'a CasStagePlanParams,
    secret_key: &'a SecretWrapper,
    overrides: CasInputFingerprintParamsOverrides<'a>,
) -> CasInputFingerprintParams<'a> {
    CasInputFingerprintParams {
        plan_params,
        secret_key,
        digest_key: overrides
            .digest_key
            .unwrap_or(DEFAULT_FINGERPRINT_DIGEST_KEY),
        caller_context: overrides
            .caller_context
            .unwrap_or(DEFAULT_FINGERPRINT_CALLER_CONTEXT),
    }
}

/// Optional field overrides for [`build_cas_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasPortParamsOverrides {
    /// Optional replacement [`CasStagePlanParams`].
    pub plan_params: Option<CasStagePlanParams>,
}

/// Builds a valid [`CasPortParams`].
#[must_use]
pub fn build_cas_port_params(overrides: CasPortParamsOverrides) -> CasPortParams {
    CasPortParams {
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_cas_stage_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_cas_call_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CasCallPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement `Option<FencingToken>`.
    pub recovery_fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement [`CasInvocationEnvelope`].
    pub envelope: Option<CasInvocationEnvelope>,
}

/// Builds a valid move-only [`CasCallPayload`] defaulting to `Fresh(CommitArtifact)` at `StageExecution` with `None` fencing token.
#[must_use]
pub fn build_cas_call_payload(overrides: CasCallPayloadOverrides) -> CasCallPayload {
    CasCallPayload {
        idempotency_key: overrides
            .idempotency_key
            .unwrap_or_else(|| build_stage_idempotency_key(Default::default())),
        recovery_fencing_token: overrides.recovery_fencing_token.unwrap_or(None),
        envelope: overrides.envelope.unwrap_or_else(|| {
            CasInvocationEnvelope::Fresh(Box::new(build_cas_input(Default::default())))
        }),
    }
}

/// Optional field overrides for [`build_cas_validate_execution_context_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CasValidateExecutionContextParamsOverrides {}

/// Builds a valid [`CasValidateExecutionContextParams`] taking handed `operation_declaration` ahead of overrides.
#[must_use]
pub fn build_cas_validate_execution_context_params<'a>(
    operation_declaration: &'a CasOperationDeclaration,
    _overrides: CasValidateExecutionContextParamsOverrides,
) -> CasValidateExecutionContextParams<'a> {
    CasValidateExecutionContextParams {
        operation_declaration,
    }
}
