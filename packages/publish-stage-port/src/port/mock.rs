//! Reusable `test-support` `<Type>Overrides` and `build_<type>` owned-object builders for [`super`] (zero closed-enum builders, zero `port_substitute`, zero concrete or adapter fixture types).

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    FencingToken, FencingTokenConstructorParamsOverrides, InputFingerprint,
    InputFingerprintConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_fencing_token, build_input_fingerprint,
};
use protocol_products::deployment_identity::{
    DeploymentId, DeploymentIdConstructorParamsOverrides, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};

use crate::declaration::{
    PublishStagePlanParams, PublishStagePlanParamsOverrides, build_publish_stage_plan_params,
};

use super::interface::{
    DependencyClosureEntry, DependencyClosurePublicationSummary, PublishStagePortParams,
    PublishStageSettlementQueryPayload,
};
use super::interface_inputs::{
    PresentDependencyTarget, PublishInvocationEnvelope, PublishStageInput, PublishStagePayload,
};

pub use super::mock_closure_and_mint::{
    AbsentEscrowDependencyTargetOverrides, BootstrapDependencyClosureInputOverrides,
    SetDynamicPricingAndMintInputOverrides, build_absent_escrow_dependency_target,
    build_bootstrap_dependency_closure_input, build_set_dynamic_pricing_and_mint_input,
};
pub use super::mock_inputs::{
    DerivePublisherKeysInputOverrides, PublishDeploymentInputOverrides,
    build_derive_publisher_keys_input, build_publish_deployment_input,
};
pub use super::mock_outputs::{
    BootstrapDependencyClosureOutputOverrides, DerivePublisherKeysOutputOverrides,
    DerivedPieceGroupKeyMaterialOverrides, PublishDeploymentOutputOverrides,
    SetDynamicPricingAndMintOutputOverrides, build_bootstrap_dependency_closure_output,
    build_derive_publisher_keys_output, build_derived_piece_group_key_material,
    build_publish_deployment_output, build_set_dynamic_pricing_and_mint_output,
};

pub(super) fn default_plaintext_root_product() -> MerkleRootProduct {
    build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        view: None,
    })
}

/// Optional field overrides for [`build_publish_stage_port_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PublishStagePortParamsOverrides {
    /// Optional replacement fold-admitted [`PublishStagePlanParams`].
    pub plan_params: Option<PublishStagePlanParams>,
}

/// Builds a valid [`PublishStagePortParams`] defaulting to `build_publish_stage_plan_params(Default::default())`.
#[must_use]
pub fn build_publish_stage_port_params(
    overrides: PublishStagePortParamsOverrides,
) -> PublishStagePortParams {
    PublishStagePortParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_publish_stage_plan_params(PublishStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_publish_stage_settlement_query_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PublishStageSettlementQueryPayloadOverrides {
    /// Optional replacement narrowed execution-stage idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement monotonic reclaimed lease fencing token.
    pub fencing_token: Option<FencingToken>,
    /// Optional replacement keyed input fingerprint.
    pub recorded_input_fingerprint: Option<InputFingerprint>,
    /// Optional replacement optional allocated deployment identifier.
    pub target_deployment_id: Option<Option<DeploymentId>>,
}

/// Builds a valid [`PublishStageSettlementQueryPayload`] with an allocated target deployment identifier.
#[must_use]
pub fn build_publish_stage_settlement_query_payload(
    overrides: PublishStageSettlementQueryPayloadOverrides,
) -> PublishStageSettlementQueryPayload {
    PublishStageSettlementQueryPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            build_fencing_token(FencingTokenConstructorParamsOverrides::default())
        }),
        recorded_input_fingerprint: overrides.recorded_input_fingerprint.unwrap_or_else(|| {
            build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default())
        }),
        target_deployment_id: overrides.target_deployment_id.unwrap_or_else(|| {
            Some(build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_dependency_closure_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DependencyClosureEntryOverrides {
    /// Optional replacement dependency plaintext root product.
    pub dependency_plaintext_root: Option<MerkleRootProduct>,
    /// Optional replacement optional known deployment identifier.
    pub known_deployment_id: Option<Option<DeploymentId>>,
    /// Optional replacement escrow-bootstrap requirement flag.
    pub requires_escrow_bootstrap: Option<bool>,
}

/// Builds a valid [`DependencyClosureEntry`] representing an already swarm-native dependency.
#[must_use]
pub fn build_dependency_closure_entry(
    overrides: DependencyClosureEntryOverrides,
) -> DependencyClosureEntry {
    DependencyClosureEntry {
        dependency_plaintext_root: overrides
            .dependency_plaintext_root
            .unwrap_or_else(default_plaintext_root_product),
        known_deployment_id: overrides.known_deployment_id.unwrap_or_else(|| {
            Some(build_deployment_id(
                DeploymentIdConstructorParamsOverrides::default(),
            ))
        }),
        requires_escrow_bootstrap: overrides.requires_escrow_bootstrap.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_dependency_closure_publication_summary`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DependencyClosurePublicationSummaryOverrides {
    /// Optional replacement verified-present dependency count.
    pub verified_present_count: Option<u16>,
    /// Optional replacement bootstrapped escrow deployment identifier list.
    pub bootstrapped_escrow_deployment_ids: Option<Vec<DeploymentId>>,
}

/// Builds a valid [`DependencyClosurePublicationSummary`] with zero bootstrapped escrow deployments.
#[must_use]
pub fn build_dependency_closure_publication_summary(
    overrides: DependencyClosurePublicationSummaryOverrides,
) -> DependencyClosurePublicationSummary {
    DependencyClosurePublicationSummary {
        verified_present_count: overrides.verified_present_count.unwrap_or(0_u16),
        bootstrapped_escrow_deployment_ids: overrides
            .bootstrapped_escrow_deployment_ids
            .unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_present_dependency_target`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PresentDependencyTargetOverrides {
    /// Optional replacement dependency plaintext root product.
    pub dependency_plaintext_root: Option<MerkleRootProduct>,
    /// Optional replacement existing swarm-native deployment identifier.
    pub existing_deployment_id: Option<DeploymentId>,
}

/// Builds a valid [`PresentDependencyTarget`].
#[must_use]
pub fn build_present_dependency_target(
    overrides: PresentDependencyTargetOverrides,
) -> PresentDependencyTarget {
    PresentDependencyTarget {
        dependency_plaintext_root: overrides
            .dependency_plaintext_root
            .unwrap_or_else(default_plaintext_root_product),
        existing_deployment_id: overrides.existing_deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_publish_stage_payload`].
#[derive(Default)]
pub struct PublishStagePayloadOverrides {
    /// Optional replacement narrowed execution-stage idempotency key.
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement optional active/reclaimed lease fencing token.
    pub fencing_token: Option<Option<FencingToken>>,
    /// Optional replacement invocation envelope (`Fresh` or `ResumeByKey`).
    pub envelope: Option<PublishInvocationEnvelope>,
}

/// Builds a valid move-only [`PublishStagePayload`] defaulting to a `Fresh(PublishDeployment)` envelope with an active [`FencingToken`].
#[must_use]
pub fn build_publish_stage_payload(overrides: PublishStagePayloadOverrides) -> PublishStagePayload {
    PublishStagePayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        fencing_token: overrides.fencing_token.unwrap_or_else(|| {
            Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides::default(),
            ))
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            PublishInvocationEnvelope::Fresh(PublishStageInput::PublishDeployment(Box::new(
                build_publish_deployment_input(PublishDeploymentInputOverrides::default()),
            )))
        }),
    }
}
