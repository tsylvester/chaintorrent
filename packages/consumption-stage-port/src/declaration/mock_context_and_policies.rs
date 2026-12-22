//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for settlement references, attempt contexts, quorum/backoff/zeroization policies, execution contexts, and `Absent`-mode plaintext slices in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    InputFingerprint, InputFingerprintConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdFormDescriptor, EntitlementId, EntitlementIdConstructorParamsOverrides,
    EntitlementIdFormDescriptor, EntitlementIdView, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestFormDescriptor, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64EntitlementViewOverrides, ProtocolBytes64PrincipalViewOverrides,
    SettlementTierIdentifier, build_deployment_id, build_entitlement_id, build_interval_index,
    build_parameter_set_digest, build_principal_id, build_protocol_bytes64_entitlement_view,
    build_protocol_bytes64_principal_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, build_handshake_key_commitment,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParamsOverrides, build_merkle_root,
};
use protocol_products::piece_geometry::{
    GroupIndex, GroupIndexConstructorParamsOverrides, build_group_index,
};

use super::interface::{
    AttemptContext, AttemptContextConstructorParams, AttemptContextFormSummary,
    ConsumptionStageExecutionContext, ConsumptionStageExecutionContextParams,
    DeviceAuthorizationStatus, HardZeroizationPolicy, HardZeroizationPolicyConstructorParams,
    IntervalTransitionParams, MIN_QUORUM_CONFIGURED_NODES, MIN_QUORUM_REQUIRED_AGREEMENTS,
    MIN_SETTLEMENT_REFERENCE_ORDINAL, PendingSettlementBackoffBounds,
    PendingSettlementBackoffParams, QuorumNodeTallyParams, QuorumViewPolicy,
    QuorumViewPolicyConstructorParams, SETTLEMENT_REFERENCE_DIGEST_BYTES, SettlementReference,
    SettlementReferenceConstructorParams, UnverifiedAbsentPlaintextSlice,
    UnverifiedAbsentPlaintextSliceConstructorParams,
};

const DEFAULT_SETTLEMENT_DIGEST_BYTE: u8 = 0x3A_u8;
const DEFAULT_CONTRACT_PRINCIPAL_BYTE: u8 = 0x11_u8;
const DEFAULT_HOLDER_PRINCIPAL_BYTE: u8 = 0x22_u8;
const DEFAULT_ENTITLEMENT_ID_BYTE: u8 = 0x33_u8;
const DEFAULT_TAU_SOFT_SECONDS: u32 = 120_u32;
const DEFAULT_TAU_WALLET_SECONDS: u32 = 300_u32;
const DEFAULT_BACKOFF_MAX_ATTEMPTS: u16 = 8_u16;
const DEFAULT_BACKOFF_INITIAL_DELAY_MILLIS: u64 = 250_u64;
const DEFAULT_BACKOFF_MAX_DELAY_MILLIS: u64 = 16_000_u64;
const DEFAULT_BACKOFF_DEADLINE_MILLIS: u64 = 120_000_u64;
const DEFAULT_BACKOFF_JITTER_BPS: u16 = 2_000_u16;

/// Optional field overrides for [`build_settlement_reference_constructor_params`] and [`build_settlement_reference`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SettlementReferenceConstructorParamsOverrides {
    /// Optional replacement settlement reference ordinal.
    pub ordinal: Option<u64>,
    /// Optional replacement opaque `64`-byte settlement reference digest.
    pub opaque_digest: Option<[u8; SETTLEMENT_REFERENCE_DIGEST_BYTES]>,
}

/// Builds valid [`SettlementReferenceConstructorParams`].
#[must_use]
pub fn build_settlement_reference_constructor_params(
    overrides: SettlementReferenceConstructorParamsOverrides,
) -> SettlementReferenceConstructorParams {
    SettlementReferenceConstructorParams {
        ordinal: overrides
            .ordinal
            .unwrap_or(MIN_SETTLEMENT_REFERENCE_ORDINAL),
        opaque_digest: overrides
            .opaque_digest
            .unwrap_or([DEFAULT_SETTLEMENT_DIGEST_BYTE; SETTLEMENT_REFERENCE_DIGEST_BYTES]),
    }
}

/// Builds a real validated [`SettlementReference`] via [`SettlementReference::try_new`].
#[must_use]
pub fn build_settlement_reference(
    overrides: SettlementReferenceConstructorParamsOverrides,
) -> SettlementReference {
    SettlementReference::try_new(build_settlement_reference_constructor_params(overrides))
        .expect("built SettlementReferenceConstructorParams satisfy non-zero invariants")
}

/// Optional field overrides for [`build_attempt_context_constructor_params`] and [`build_attempt_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AttemptContextConstructorParamsOverrides {
    /// Optional replacement asset root.
    pub asset_root: Option<MerkleRoot>,
    /// Optional replacement deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement parameter-set digest.
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement group index.
    pub group_index: Option<GroupIndex>,
    /// Optional replacement entitlement contract principal.
    pub entitlement_contract: Option<PrincipalId>,
    /// Optional replacement entitlement identifier.
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement holder identity principal.
    pub holder_identity: Option<PrincipalId>,
    /// Optional replacement bound handshake-key commitment.
    pub bound_handshake_key: Option<HandshakeKeyCommitment>,
    /// Optional replacement device-key commitment.
    pub device_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement interval index.
    pub interval_index: Option<IntervalIndex>,
    /// Optional replacement declared settlement tier.
    pub declared_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement settlement reference.
    pub settlement_reference: Option<SettlementReference>,
}

/// Builds valid [`AttemptContextConstructorParams`].
#[must_use]
pub fn build_attempt_context_constructor_params(
    overrides: AttemptContextConstructorParamsOverrides,
) -> AttemptContextConstructorParams {
    let entitlement_contract = overrides.entitlement_contract.unwrap_or_else(|| {
        build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            view: Some(PrincipalIdView::ProtocolBytes64(
                build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                    bytes: Some([DEFAULT_CONTRACT_PRINCIPAL_BYTE; BYTES64_IDENTIFIER_BYTES]),
                }),
            )),
        })
    });
    let holder_identity = overrides.holder_identity.unwrap_or_else(|| {
        build_principal_id(PrincipalIdConstructorParamsOverrides {
            form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            view: Some(PrincipalIdView::ProtocolBytes64(
                build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides {
                    bytes: Some([DEFAULT_HOLDER_PRINCIPAL_BYTE; BYTES64_IDENTIFIER_BYTES]),
                }),
            )),
        })
    });
    let entitlement_id = overrides.entitlement_id.unwrap_or_else(|| {
        build_entitlement_id(EntitlementIdConstructorParamsOverrides {
            form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
            view: Some(EntitlementIdView::ProtocolBytes64(
                build_protocol_bytes64_entitlement_view(ProtocolBytes64EntitlementViewOverrides {
                    bytes: Some([DEFAULT_ENTITLEMENT_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
                }),
            )),
        })
    });
    AttemptContextConstructorParams {
        asset_root: overrides
            .asset_root
            .unwrap_or_else(|| build_merkle_root(MerkleRootConstructorParamsOverrides::default())),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        group_index: overrides
            .group_index
            .unwrap_or_else(|| build_group_index(GroupIndexConstructorParamsOverrides::default())),
        entitlement_contract,
        entitlement_id,
        holder_identity,
        bound_handshake_key: overrides.bound_handshake_key.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        device_key_commitment: overrides.device_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        interval_index: overrides.interval_index.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides::default())
        }),
        declared_tier: overrides
            .declared_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        settlement_reference: overrides.settlement_reference.unwrap_or_else(|| {
            build_settlement_reference(SettlementReferenceConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a real validated [`AttemptContext`] via [`AttemptContext::try_new`].
#[must_use]
pub fn build_attempt_context(
    overrides: AttemptContextConstructorParamsOverrides,
) -> AttemptContext {
    AttemptContext::try_new(build_attempt_context_constructor_params(overrides))
        .expect("built AttemptContextConstructorParams satisfy principal and entitlement alignment")
}

/// Optional field overrides for [`build_attempt_context_form_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct AttemptContextFormSummaryOverrides {
    /// Optional replacement asset-root commitment scheme.
    pub asset_root_scheme: Option<CommitmentSchemeId>,
    /// Optional replacement deployment-id form descriptor.
    pub deployment_id_form: Option<DeploymentIdFormDescriptor>,
    /// Optional replacement parameter-set-digest form descriptor.
    pub parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    /// Optional replacement entitlement-contract principal form descriptor.
    pub entitlement_contract_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement entitlement-id form descriptor.
    pub entitlement_id_form: Option<EntitlementIdFormDescriptor>,
    /// Optional replacement holder-identity principal form descriptor.
    pub holder_identity_form: Option<PrincipalIdFormDescriptor>,
    /// Optional replacement bound handshake-key form descriptor.
    pub bound_handshake_key_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement device-key form descriptor.
    pub device_key_commitment_form: Option<HandshakeKeyCommitmentFormDescriptor>,
    /// Optional replacement interval-index form descriptor.
    pub interval_index_form: Option<IntervalIndexFormDescriptor>,
    /// Optional replacement declared settlement tier.
    pub declared_tier: Option<SettlementTierIdentifier>,
}

/// Builds valid [`AttemptContextFormSummary`].
#[must_use]
pub fn build_attempt_context_form_summary(
    overrides: AttemptContextFormSummaryOverrides,
) -> AttemptContextFormSummary {
    AttemptContextFormSummary {
        asset_root_scheme: overrides
            .asset_root_scheme
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        deployment_id_form: overrides
            .deployment_id_form
            .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64),
        parameter_set_digest_form: overrides
            .parameter_set_digest_form
            .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64),
        entitlement_contract_form: overrides
            .entitlement_contract_form
            .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64),
        entitlement_id_form: overrides
            .entitlement_id_form
            .unwrap_or(EntitlementIdFormDescriptor::ProtocolBytes64),
        holder_identity_form: overrides
            .holder_identity_form
            .unwrap_or(PrincipalIdFormDescriptor::ProtocolBytes64),
        bound_handshake_key_form: overrides
            .bound_handshake_key_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        device_key_commitment_form: overrides
            .device_key_commitment_form
            .unwrap_or(HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake),
        interval_index_form: overrides
            .interval_index_form
            .unwrap_or(IntervalIndexFormDescriptor::GenesisZero),
        declared_tier: overrides
            .declared_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
    }
}

/// Optional field overrides for [`build_quorum_view_policy_constructor_params`] and [`build_quorum_view_policy`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct QuorumViewPolicyConstructorParamsOverrides {
    /// Optional replacement configured node count.
    pub configured_node_count: Option<u8>,
    /// Optional replacement required agreement count.
    pub required_agreement_count: Option<u8>,
    /// Optional replacement `τ_soft` freshness window in seconds.
    pub tau_soft_seconds: Option<u32>,
    /// Optional replacement `τ_wallet` freshness window in seconds.
    pub tau_wallet_seconds: Option<u32>,
    /// Optional replacement `Chain_PQ` proof verification requirement flag.
    pub require_chain_pq_proofs: Option<bool>,
}

/// Builds valid [`QuorumViewPolicyConstructorParams`].
#[must_use]
pub fn build_quorum_view_policy_constructor_params(
    overrides: QuorumViewPolicyConstructorParamsOverrides,
) -> QuorumViewPolicyConstructorParams {
    QuorumViewPolicyConstructorParams {
        configured_node_count: overrides
            .configured_node_count
            .unwrap_or(MIN_QUORUM_CONFIGURED_NODES),
        required_agreement_count: overrides
            .required_agreement_count
            .unwrap_or(MIN_QUORUM_REQUIRED_AGREEMENTS),
        tau_soft_seconds: overrides
            .tau_soft_seconds
            .unwrap_or(DEFAULT_TAU_SOFT_SECONDS),
        tau_wallet_seconds: overrides
            .tau_wallet_seconds
            .unwrap_or(DEFAULT_TAU_WALLET_SECONDS),
        require_chain_pq_proofs: overrides.require_chain_pq_proofs.unwrap_or(true),
    }
}

/// Builds a real validated [`QuorumViewPolicy`] via [`QuorumViewPolicy::try_new`].
#[must_use]
pub fn build_quorum_view_policy(
    overrides: QuorumViewPolicyConstructorParamsOverrides,
) -> QuorumViewPolicy {
    QuorumViewPolicy::try_new(build_quorum_view_policy_constructor_params(overrides))
        .expect("built QuorumViewPolicyConstructorParams satisfy 2-of-3 quorum policy bounds")
}

/// Optional field overrides for [`build_quorum_node_tally_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct QuorumNodeTallyParamsOverrides {
    /// Optional replacement agreeing node count.
    pub agreeing_nodes: Option<u8>,
    /// Optional replacement divergent node count.
    pub divergent_nodes: Option<u8>,
    /// Optional replacement stale or unreachable node count.
    pub stale_or_unreachable_nodes: Option<u8>,
    /// Optional replacement view age in seconds.
    pub view_age_seconds: Option<u32>,
    /// Optional replacement `Chain_PQ` proof validity flag.
    pub chain_pq_proofs_valid: Option<bool>,
}

/// Builds valid [`QuorumNodeTallyParams`].
#[must_use]
pub fn build_quorum_node_tally_params(
    overrides: QuorumNodeTallyParamsOverrides,
) -> QuorumNodeTallyParams {
    QuorumNodeTallyParams {
        agreeing_nodes: overrides
            .agreeing_nodes
            .unwrap_or(MIN_QUORUM_REQUIRED_AGREEMENTS),
        divergent_nodes: overrides.divergent_nodes.unwrap_or(0_u8),
        stale_or_unreachable_nodes: overrides.stale_or_unreachable_nodes.unwrap_or(1_u8),
        view_age_seconds: overrides.view_age_seconds.unwrap_or(10_u32),
        chain_pq_proofs_valid: overrides.chain_pq_proofs_valid.unwrap_or(true),
    }
}

/// Optional field overrides for [`build_pending_settlement_backoff_params`] and [`build_pending_settlement_backoff_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PendingSettlementBackoffParamsOverrides {
    /// Optional replacement maximum retry attempts.
    pub max_attempts: Option<u16>,
    /// Optional replacement initial retry delay in milliseconds.
    pub initial_delay_millis: Option<u64>,
    /// Optional replacement maximum per-retry delay in milliseconds.
    pub max_delay_millis: Option<u64>,
    /// Optional replacement total deadline in milliseconds.
    pub total_deadline_millis: Option<u64>,
    /// Optional replacement jitter in basis points.
    pub jitter_basis_points: Option<u16>,
}

/// Builds valid [`PendingSettlementBackoffParams`].
#[must_use]
pub fn build_pending_settlement_backoff_params(
    overrides: PendingSettlementBackoffParamsOverrides,
) -> PendingSettlementBackoffParams {
    PendingSettlementBackoffParams {
        max_attempts: overrides
            .max_attempts
            .unwrap_or(DEFAULT_BACKOFF_MAX_ATTEMPTS),
        initial_delay_millis: overrides
            .initial_delay_millis
            .unwrap_or(DEFAULT_BACKOFF_INITIAL_DELAY_MILLIS),
        max_delay_millis: overrides
            .max_delay_millis
            .unwrap_or(DEFAULT_BACKOFF_MAX_DELAY_MILLIS),
        total_deadline_millis: overrides
            .total_deadline_millis
            .unwrap_or(DEFAULT_BACKOFF_DEADLINE_MILLIS),
        jitter_basis_points: overrides
            .jitter_basis_points
            .unwrap_or(DEFAULT_BACKOFF_JITTER_BPS),
    }
}

/// Builds a real validated [`PendingSettlementBackoffBounds`] via [`PendingSettlementBackoffBounds::try_new`].
#[must_use]
pub fn build_pending_settlement_backoff_bounds(
    overrides: PendingSettlementBackoffParamsOverrides,
) -> PendingSettlementBackoffBounds {
    PendingSettlementBackoffBounds::try_new(build_pending_settlement_backoff_params(overrides))
        .expect("built PendingSettlementBackoffParams satisfy bounded backoff invariants")
}

/// Optional field overrides for [`build_hard_zeroization_policy_constructor_params`] and [`build_hard_zeroization_policy`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct HardZeroizationPolicyConstructorParamsOverrides {
    /// Optional replacement attempt-stop settlement tier.
    pub stop_attempts_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement decrypt-material destruction tier.
    pub destroy_decrypt_material_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement persistent-custody retention flag.
    pub retain_persistent_custody_on_interval_end: Option<bool>,
    /// Optional replacement revoked-device envelope-purge flag.
    pub purge_envelopes_on_device_revocation: Option<bool>,
    /// Optional replacement set of strictly `MemoryOnly` secret material kinds.
    pub memory_only_material_kinds: Option<BTreeSet<SecretMaterialKind>>,
}

/// Builds valid [`HardZeroizationPolicyConstructorParams`].
#[must_use]
pub fn build_hard_zeroization_policy_constructor_params(
    overrides: HardZeroizationPolicyConstructorParamsOverrides,
) -> HardZeroizationPolicyConstructorParams {
    HardZeroizationPolicyConstructorParams {
        stop_attempts_tier: overrides
            .stop_attempts_tier
            .unwrap_or(SettlementTierIdentifier::Soft),
        destroy_decrypt_material_tier: overrides
            .destroy_decrypt_material_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        retain_persistent_custody_on_interval_end: overrides
            .retain_persistent_custody_on_interval_end
            .unwrap_or(true),
        purge_envelopes_on_device_revocation: overrides
            .purge_envelopes_on_device_revocation
            .unwrap_or(true),
        memory_only_material_kinds: overrides.memory_only_material_kinds.unwrap_or_else(|| {
            BTreeSet::from([
                SecretMaterialKind::DecryptedCredential,
                SecretMaterialKind::PieceGroupKey,
                SecretMaterialKind::CipherState,
                SecretMaterialKind::DerivedKeyMaterial,
            ])
        }),
    }
}

/// Builds a real validated [`HardZeroizationPolicy`] via [`HardZeroizationPolicy::try_new`].
#[must_use]
pub fn build_hard_zeroization_policy(
    overrides: HardZeroizationPolicyConstructorParamsOverrides,
) -> HardZeroizationPolicy {
    HardZeroizationPolicy::try_new(build_hard_zeroization_policy_constructor_params(overrides))
        .expect("built HardZeroizationPolicyConstructorParams satisfy HARD-tier zeroization rules")
}

/// Optional field overrides for [`build_interval_transition_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IntervalTransitionParamsOverrides {
    /// Optional replacement `Option<SettlementTierIdentifier>`.
    pub observed_transfer_out_tier: Option<Option<SettlementTierIdentifier>>,
    /// Optional replacement [`DeviceAuthorizationStatus`].
    pub device_status: Option<DeviceAuthorizationStatus>,
}

/// Builds valid [`IntervalTransitionParams`].
#[must_use]
pub fn build_interval_transition_params(
    overrides: IntervalTransitionParamsOverrides,
) -> IntervalTransitionParams {
    IntervalTransitionParams {
        observed_transfer_out_tier: overrides.observed_transfer_out_tier.unwrap_or(None),
        device_status: overrides
            .device_status
            .unwrap_or(DeviceAuthorizationStatus::AdmittedWithinFreshnessWindow),
    }
}

/// Optional field overrides for [`build_consumption_stage_execution_context_params`] and [`build_consumption_stage_execution_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConsumptionStageExecutionContextParamsOverrides {
    /// Optional replacement execution-stage idempotency key.
    pub run_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement secret-safe input fingerprint.
    pub input_fingerprint: Option<InputFingerprint>,
}

/// Builds valid [`ConsumptionStageExecutionContextParams`].
#[must_use]
pub fn build_consumption_stage_execution_context_params(
    overrides: ConsumptionStageExecutionContextParamsOverrides,
) -> ConsumptionStageExecutionContextParams {
    ConsumptionStageExecutionContextParams {
        run_key: overrides.run_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        input_fingerprint: overrides.input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a [`ConsumptionStageExecutionContext`] via [`ConsumptionStageExecutionContext::new`].
#[must_use]
pub fn build_consumption_stage_execution_context(
    overrides: ConsumptionStageExecutionContextParamsOverrides,
) -> ConsumptionStageExecutionContext {
    ConsumptionStageExecutionContext::new(build_consumption_stage_execution_context_params(
        overrides,
    ))
}

/// Optional field overrides for [`build_unverified_absent_plaintext_slice_constructor_params`] and [`build_unverified_absent_plaintext_slice`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnverifiedAbsentPlaintextSliceConstructorParamsOverrides {
    /// Optional replacement total object byte length.
    pub total_byte_length: Option<u64>,
    /// Optional replacement zero-based slice start byte offset.
    pub slice_start: Option<u64>,
    /// Optional replacement decrypted plaintext bytes.
    pub plaintext_bytes: Option<Vec<u8>>,
}

/// Builds valid [`UnverifiedAbsentPlaintextSliceConstructorParams`].
#[must_use]
pub fn build_unverified_absent_plaintext_slice_constructor_params(
    overrides: UnverifiedAbsentPlaintextSliceConstructorParamsOverrides,
) -> UnverifiedAbsentPlaintextSliceConstructorParams {
    UnverifiedAbsentPlaintextSliceConstructorParams {
        total_byte_length: overrides.total_byte_length.unwrap_or(64_u64),
        slice_start: overrides.slice_start.unwrap_or(0_u64),
        plaintext_bytes: overrides
            .plaintext_bytes
            .unwrap_or_else(|| vec![0x61_u8; 64]),
    }
}

/// Builds a real validated [`UnverifiedAbsentPlaintextSlice`] via [`UnverifiedAbsentPlaintextSlice::try_new`].
#[must_use]
pub fn build_unverified_absent_plaintext_slice(
    overrides: UnverifiedAbsentPlaintextSliceConstructorParamsOverrides,
) -> UnverifiedAbsentPlaintextSlice {
    UnverifiedAbsentPlaintextSlice::try_new(
        build_unverified_absent_plaintext_slice_constructor_params(overrides),
    )
    .expect("built UnverifiedAbsentPlaintextSliceConstructorParams satisfy range invariants")
}
