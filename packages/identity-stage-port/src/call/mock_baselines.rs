//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for consumer-contract baselines in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    CompatibilityStatementProduct, build_compatibility_statement_product,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, CompatibilitySuiteIdConstructorParamsOverrides, DeploymentId,
    DeploymentIdConstructorParamsOverrides, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalViewOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, PrincipalId,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_compatibility_suite_id, build_deployment_id, build_evm_bytes20_principal_view,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, EnvelopeSecretKeyFormDescriptor,
    EnvelopeSecretKeyProduct, EnvelopeSecretKeyProductConstructorParamsOverrides,
    PopStatementFormDescriptor, PopStatementProduct, PopStatementProductConstructorParamsOverrides,
    build_envelope_public_key_product, build_envelope_secret_key_product,
    build_pop_statement_product,
};
use protocol_products::key_commitment::{
    DidDocumentAnchor, DidDocumentAnchorConstructorParamsOverrides, HandshakeKeyCommitment,
    HandshakeKeyCommitmentConstructorParamsOverrides, PqKeyCommitment,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    build_did_document_anchor, build_handshake_key_commitment, build_pq_key_commitment,
};

use crate::declaration::{
    CoordinateQ17gPairingPlanParamsOverrides, IdentityCustodyCapability,
    IdentityStageOperationPlanParams, IdentityStagePlanParameters,
    IdentityStagePlanParametersConstructorParamsOverrides, RegisterEnvelopeKeysPlanParamsOverrides,
    RotateAuthorityPlanParamsOverrides, build_coordinate_q17g_pairing_plan_params,
    build_identity_stage_plan_parameters, build_register_envelope_keys_plan_params,
    build_rotate_authority_plan_params,
};

use super::interface_contract::{
    IdentityStageBindBaseline, IdentityStageConsumerBaselines, IdentityStagePairingBaseline,
    IdentityStageRegisterEnvelopeBaseline, IdentityStageRotateAuthorityBaseline,
};

const DEFAULT_SUCCESSOR_AUTHORITY_BYTE: u8 = 0x77;

/// Optional field overrides for [`build_identity_stage_bind_baseline`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStageBindBaselineOverrides {
    /// Optional replacement `BindIdentity` [`IdentityStagePlanParameters`].
    pub plan_params: Option<IdentityStagePlanParameters>,
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement [`HandshakeKeyCommitment`].
    pub handshake_key_commitment: Option<HandshakeKeyCommitment>,
    /// Optional replacement [`PqKeyCommitment`].
    pub pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement [`DidDocumentAnchor`].
    pub did_document_anchor: Option<DidDocumentAnchor>,
}

/// Builds a valid [`IdentityStageBindBaseline`] aligned with default `Evm` member declarations.
#[must_use]
pub fn build_identity_stage_bind_baseline(
    overrides: IdentityStageBindBaselineOverrides,
) -> IdentityStageBindBaseline {
    IdentityStageBindBaseline {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides::default(),
            )
        }),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        handshake_key_commitment: overrides.handshake_key_commitment.unwrap_or_else(|| {
            build_handshake_key_commitment(
                HandshakeKeyCommitmentConstructorParamsOverrides::default(),
            )
        }),
        pq_key_commitment: overrides.pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides::default())
        }),
        did_document_anchor: overrides.did_document_anchor.unwrap_or_else(|| {
            build_did_document_anchor(DidDocumentAnchorConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_identity_stage_register_envelope_baseline`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStageRegisterEnvelopeBaselineOverrides {
    /// Optional replacement `RegisterEnvelopeKeys` [`IdentityStagePlanParameters`].
    pub plan_params: Option<IdentityStagePlanParameters>,
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement recipient [`EnvelopePublicKeyProduct`].
    pub envelope_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement registration [`PopStatementProduct`].
    pub pop_statement: Option<PopStatementProduct>,
    /// Optional replacement [`CompatibilityStatementProduct`].
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
}

/// Builds a valid [`IdentityStageRegisterEnvelopeBaseline`] aligned with `ModuleLweCat5` and `C12MpCat5Asset`.
#[must_use]
pub fn build_identity_stage_register_envelope_baseline(
    overrides: IdentityStageRegisterEnvelopeBaselineOverrides,
) -> IdentityStageRegisterEnvelopeBaseline {
    IdentityStageRegisterEnvelopeBaseline {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::Signing,
                        IdentityCustodyCapability::EnvelopeKey,
                    ])),
                    operation_params: Some(IdentityStageOperationPlanParams::RegisterEnvelopeKeys(
                        build_register_envelope_keys_plan_params(
                            RegisterEnvelopeKeysPlanParamsOverrides::default(),
                        ),
                    )),
                    ..IdentityStagePlanParametersConstructorParamsOverrides::default()
                },
            )
        }),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        envelope_public_key: overrides.envelope_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        pop_statement: overrides.pop_statement.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(PopStatementFormDescriptor::MlweCat5T1ShortKeyPop),
                view: None,
            })
        }),
        compatibility_statement: overrides.compatibility_statement.unwrap_or_else(|| {
            build_compatibility_statement_product(
                CompatibilityStatementConstructorParamsOverrides {
                    form_descriptor: Some(
                        CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
                    ),
                    view: None,
                },
            )
        }),
    }
}

/// Optional field overrides for [`build_identity_stage_pairing_baseline`].
#[derive(Clone, Default)]
pub struct IdentityStagePairingBaselineOverrides {
    /// Optional replacement `CoordinateQ17gPairing` [`IdentityStagePlanParameters`].
    pub plan_params: Option<IdentityStagePlanParameters>,
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement account [`PrincipalId`].
    pub principal: Option<PrincipalId>,
    /// Optional replacement pairwise [`EnvelopePublicKeyProduct`].
    pub pairwise_public_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement pairwise [`PopStatementProduct`].
    pub pairwise_pop: Option<PopStatementProduct>,
    /// Optional replacement recipient [`EnvelopeSecretKeyProduct`].
    pub recipient_envelope_secret: Option<EnvelopeSecretKeyProduct>,
}

/// Builds a valid [`IdentityStagePairingBaseline`] aligned with `MlKem1024Pairwise` and `ModuleLweCat5Recipient`.
#[must_use]
pub fn build_identity_stage_pairing_baseline(
    overrides: IdentityStagePairingBaselineOverrides,
) -> IdentityStagePairingBaseline {
    IdentityStagePairingBaseline {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::EnvelopeKey,
                        IdentityCustodyCapability::MultiDevice,
                        IdentityCustodyCapability::DeviceRole,
                        IdentityCustodyCapability::UserPresence,
                    ])),
                    operation_params: Some(
                        IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                            build_coordinate_q17g_pairing_plan_params(
                                CoordinateQ17gPairingPlanParamsOverrides::default(),
                            ),
                        ),
                    ),
                    ..IdentityStagePlanParametersConstructorParamsOverrides::default()
                },
            )
        }),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        principal: overrides.principal.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        pairwise_public_key: overrides.pairwise_public_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral),
                view: None,
            })
        }),
        pairwise_pop: overrides.pairwise_pop.unwrap_or_else(|| {
            build_pop_statement_product(PopStatementProductConstructorParamsOverrides {
                form_descriptor: Some(PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding),
                view: None,
            })
        }),
        recipient_envelope_secret: overrides.recipient_envelope_secret.unwrap_or_else(|| {
            build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_identity_stage_rotate_authority_baseline`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IdentityStageRotateAuthorityBaselineOverrides {
    /// Optional replacement `RotateAuthority` [`IdentityStagePlanParameters`].
    pub plan_params: Option<IdentityStagePlanParameters>,
    /// Optional replacement [`ExecutionStageIdempotencyKey`].
    pub idempotency_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement current authority [`PrincipalId`].
    pub current_authority: Option<PrincipalId>,
    /// Optional replacement distinct successor authority [`PrincipalId`].
    pub successor_authority: Option<PrincipalId>,
    /// Optional replacement successor [`PqKeyCommitment`].
    pub successor_pq_key_commitment: Option<PqKeyCommitment>,
    /// Optional replacement preserved [`ParameterSetDigest`].
    pub preserved_parameter_set: Option<ParameterSetDigest>,
    /// Optional replacement preserved [`CompatibilitySuiteId`].
    pub preserved_suite: Option<CompatibilitySuiteId>,
    /// Optional replacement preserved [`DeploymentId`].
    pub preserved_deployment: Option<DeploymentId>,
}

/// Builds a valid [`IdentityStageRotateAuthorityBaseline`] with distinct current and successor authorities.
#[must_use]
pub fn build_identity_stage_rotate_authority_baseline(
    overrides: IdentityStageRotateAuthorityBaselineOverrides,
) -> IdentityStageRotateAuthorityBaseline {
    IdentityStageRotateAuthorityBaseline {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_identity_stage_plan_parameters(
                IdentityStagePlanParametersConstructorParamsOverrides {
                    required_custody_capabilities: Some(BTreeSet::from([
                        IdentityCustodyCapability::Signing,
                    ])),
                    operation_params: Some(IdentityStageOperationPlanParams::RotateAuthority(
                        build_rotate_authority_plan_params(
                            RotateAuthorityPlanParamsOverrides::default(),
                        ),
                    )),
                    ..IdentityStagePlanParametersConstructorParamsOverrides::default()
                },
            )
        }),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        current_authority: overrides.current_authority.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides::default())
        }),
        successor_authority: overrides.successor_authority.unwrap_or_else(|| {
            build_principal_id(PrincipalIdConstructorParamsOverrides {
                form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
                view: Some(PrincipalIdView::EvmBytes20(
                    build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                        bytes: Some([DEFAULT_SUCCESSOR_AUTHORITY_BYTE; EVM_PRINCIPAL_ID_BYTES]),
                    }),
                )),
            })
        }),
        successor_pq_key_commitment: overrides.successor_pq_key_commitment.unwrap_or_else(|| {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                view: None,
            })
        }),
        preserved_parameter_set: overrides.preserved_parameter_set.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        preserved_suite: overrides.preserved_suite.unwrap_or_else(|| {
            build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides::default())
        }),
        preserved_deployment: overrides.preserved_deployment.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_identity_stage_consumer_baselines`].
#[derive(Clone, Default)]
pub struct IdentityStageConsumerBaselinesOverrides {
    /// Optional replacement `Option<IdentityStageBindBaseline>`.
    pub bind_identity: Option<Option<IdentityStageBindBaseline>>,
    /// Optional replacement `Option<IdentityStageRegisterEnvelopeBaseline>`.
    pub register_envelope_keys: Option<Option<IdentityStageRegisterEnvelopeBaseline>>,
    /// Optional replacement `Option<IdentityStagePairingBaseline>`.
    pub coordinate_q17g_pairing: Option<Option<IdentityStagePairingBaseline>>,
    /// Optional replacement `Option<IdentityStageRotateAuthorityBaseline>`.
    pub rotate_authority: Option<Option<IdentityStageRotateAuthorityBaseline>>,
}

/// Builds a valid [`IdentityStageConsumerBaselines`] populating all four baseline slots by default.
#[must_use]
pub fn build_identity_stage_consumer_baselines(
    overrides: IdentityStageConsumerBaselinesOverrides,
) -> IdentityStageConsumerBaselines {
    IdentityStageConsumerBaselines {
        bind_identity: overrides.bind_identity.unwrap_or_else(|| {
            Some(build_identity_stage_bind_baseline(
                IdentityStageBindBaselineOverrides::default(),
            ))
        }),
        register_envelope_keys: overrides.register_envelope_keys.unwrap_or_else(|| {
            Some(build_identity_stage_register_envelope_baseline(
                IdentityStageRegisterEnvelopeBaselineOverrides::default(),
            ))
        }),
        coordinate_q17g_pairing: overrides.coordinate_q17g_pairing.unwrap_or_else(|| {
            Some(build_identity_stage_pairing_baseline(
                IdentityStagePairingBaselineOverrides::default(),
            ))
        }),
        rotate_authority: overrides.rotate_authority.unwrap_or_else(|| {
            Some(build_identity_stage_rotate_authority_baseline(
                IdentityStageRotateAuthorityBaselineOverrides::default(),
            ))
        }),
    }
}
