//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for producer-contract and consumer-contract structs in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::{
    SidecarEntryFormDescriptor, SidecarEntryProduct, SidecarEntryProductConstructorParamsOverrides,
    build_sidecar_entry_product,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementConstructorParamsOverrides, CompatibilityStatementFormDescriptor,
    CompatibilityStatementProduct, DeploymentHashCardConstructorParamsOverrides,
    DeploymentHashCardFormDescriptor, DeploymentHashCardProduct,
    ReleaseCompatibilitySetConstructorParamsOverrides, ReleaseCompatibilitySetFormDescriptor,
    ReleaseCompatibilitySetProduct, build_compatibility_statement_product,
    build_deployment_hash_card_product, build_release_compatibility_set_product,
};
use protocol_products::credential_forms::{
    ParameterSetFormDescriptor, ParameterSetProduct, ParameterSetProductConstructorParamsOverrides,
    build_parameter_set_product,
};
use protocol_products::deployment_identity::{
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor, IntervalIndexView,
    build_interval_index,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, EnvelopeSecretKeyProduct,
    EnvelopeSecretKeyProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_secret_key_product,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParamsOverrides, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, MerkleVerificationSecretProduct,
    MerkleVerifiedSliceForm, MerkleVerifiedSliceProduct,
    MerkleVerifiedSliceProductConstructorParamsOverrides, build_merkle_outboard_product,
    build_merkle_root_product, build_merkle_verified_slice_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, GroupIndexForm, GroupIndexProduct, GroupIndexProductOverrides,
    PieceGeometryForm, PieceGeometryProduct, PieceGeometryProductOverrides,
    build_group_index_product, build_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use crate::declaration::{
    AttemptContext, AttemptContextConstructorParamsOverrides, AuthorizeAttemptInputOverrides,
    ConsumptionOperationKind, ConsumptionStageExecutionContext,
    ConsumptionStageExecutionContextParamsOverrides, ConsumptionStageIdentifier,
    ConsumptionStageInput, ConsumptionStagePayload, ConsumptionStagePayloadOverrides,
    ConsumptionStagePlanParams, ConsumptionStagePlanParamsConstructorParamsOverrides,
    EvaluateIntervalZeroizationInputOverrides, MIN_DECRYPT_PIECE_RANGE_COUNT,
    UnwrapAndDecryptGroupInputOverrides, build_attempt_context, build_authorize_attempt_input,
    build_consumption_stage_execution_context, build_consumption_stage_payload,
    build_consumption_stage_plan_params, build_evaluate_interval_zeroization_input,
    build_unwrap_and_decrypt_group_input,
};

use super::interface_contract::{
    ConsumptionStageConsumerBaselineUnwrap, ConsumptionStageConsumerContractParams,
    ConsumptionStageConsumerContractPayload, ConsumptionStageConsumerContractSuccessReturn,
    ConsumptionStageProducerCase, ConsumptionStageProducerContractParams,
    ConsumptionStageProducerContractPayload, ConsumptionStageProducerContractSuccessReturn,
    MIN_CONTRACT_SAMPLES_PER_SLOT,
};

const DEFAULT_CONTRACT_SEED: u64 = 0x5EED_C0DE_2026_0414_u64;

fn default_plan_aligned_attempt_context() -> AttemptContext {
    build_attempt_context(AttemptContextConstructorParamsOverrides {
        interval_index: Some(build_interval_index(
            IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::UnconstrainedU64),
                view: Some(IntervalIndexView { interval: 0_u64 }),
            },
        )),
        ..Default::default()
    })
}

fn default_plan_aligned_hash_card() -> DeploymentHashCardProduct {
    build_deployment_hash_card_product(DeploymentHashCardConstructorParamsOverrides {
        form_descriptor: Some(
            DeploymentHashCardFormDescriptor::ExplicitPublisherPublicRightsHolder,
        ),
        view: None,
    })
}

fn default_plan_aligned_compatibility_statement() -> CompatibilityStatementProduct {
    build_compatibility_statement_product(CompatibilityStatementConstructorParamsOverrides {
        form_descriptor: Some(CompatibilityStatementFormDescriptor::PurePostQuantumLattice),
        view: None,
    })
}

fn default_plan_aligned_release_set() -> ReleaseCompatibilitySetProduct {
    build_release_compatibility_set_product(ReleaseCompatibilitySetConstructorParamsOverrides {
        form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
        view: None,
    })
}

fn default_plan_aligned_piece_geometry() -> PieceGeometryProduct {
    build_piece_geometry_product(PieceGeometryProductOverrides {
        form: Some(PieceGeometryForm::EvmAbi {
            counter_layout: CounterLayout::SixtyFourIvSixtyFour,
            extent_width: ExtentWireWidth::SixtyFour,
        }),
        ..Default::default()
    })
}

fn default_plan_aligned_group_index() -> GroupIndexProduct {
    build_group_index_product(GroupIndexProductOverrides {
        form: Some(GroupIndexForm::EvmAbi),
        ..Default::default()
    })
}

fn default_plan_aligned_parameter_set() -> ParameterSetProduct {
    build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
        form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
        view: None,
    })
}

fn default_plan_aligned_envelope() -> EnvelopeProduct {
    build_envelope_product(EnvelopeProductConstructorParamsOverrides {
        form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
        view: None,
    })
}

fn default_plan_aligned_envelope_secret_key() -> EnvelopeSecretKeyProduct {
    build_envelope_secret_key_product(EnvelopeSecretKeyProductConstructorParamsOverrides {
        form_descriptor: Some(EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient),
        view: None,
    })
}

fn default_plan_aligned_sidecar_entry() -> SidecarEntryProduct {
    build_sidecar_entry_product(SidecarEntryProductConstructorParamsOverrides {
        form_descriptor: Some(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
        view: None,
    })
}

fn default_full_operation_producer_cases() -> Vec<ConsumptionStageProducerCase> {
    let attempt_context = default_plan_aligned_attempt_context();
    let authorize_case = ConsumptionStageProducerCase {
        plan_params: build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                ..Default::default()
            },
        ),
        payload: build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
            input: Some(ConsumptionStageInput::AuthorizeAttempt(
                build_authorize_attempt_input(AuthorizeAttemptInputOverrides {
                    attempt_contexts: Some(vec![attempt_context.clone()]),
                    ..Default::default()
                }),
            )),
            ..Default::default()
        }),
    };
    let unwrap_case = ConsumptionStageProducerCase {
        plan_params: build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
                ..Default::default()
            },
        ),
        payload: build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
            input: Some(ConsumptionStageInput::UnwrapCredentialAndDecryptGroup(
                Box::new(build_unwrap_and_decrypt_group_input(
                    UnwrapAndDecryptGroupInputOverrides {
                        attempt_context: Some(attempt_context.clone()),
                        hash_card: Some(default_plan_aligned_hash_card()),
                        compatibility_statement: Some(
                            default_plan_aligned_compatibility_statement(),
                        ),
                        release_compatibility_set: Some(default_plan_aligned_release_set()),
                        piece_geometry: Some(default_plan_aligned_piece_geometry()),
                        group_index: Some(default_plan_aligned_group_index()),
                        parameter_set: Some(default_plan_aligned_parameter_set()),
                        envelope: Some(default_plan_aligned_envelope()),
                        envelope_secret_key: Some(default_plan_aligned_envelope_secret_key()),
                        sidecar_entry: Some(default_plan_aligned_sidecar_entry()),
                        ..Default::default()
                    },
                )),
            )),
            ..Default::default()
        }),
    };
    let zeroize_case = ConsumptionStageProducerCase {
        plan_params: build_consumption_stage_plan_params(
            ConsumptionStagePlanParamsConstructorParamsOverrides {
                operation: Some(ConsumptionOperationKind::EvaluateIntervalZeroization),
                ..Default::default()
            },
        ),
        payload: build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
            input: Some(ConsumptionStageInput::EvaluateIntervalZeroization(
                Box::new(build_evaluate_interval_zeroization_input(
                    EvaluateIntervalZeroizationInputOverrides {
                        attempt_context: Some(attempt_context),
                        ..Default::default()
                    },
                )),
            )),
            ..Default::default()
        }),
    };
    vec![authorize_case, unwrap_case, zeroize_case]
}

/// Optional field overrides for [`build_consumption_stage_producer_case`].
#[derive(Default)]
pub struct ConsumptionStageProducerCaseOverrides {
    /// Optional replacement fold-admitted [`ConsumptionStagePlanParams`].
    pub plan_params: Option<ConsumptionStagePlanParams>,
    /// Optional replacement move-only [`ConsumptionStagePayload`].
    pub payload: Option<ConsumptionStagePayload>,
}

/// Builds a valid move-only [`ConsumptionStageProducerCase`] aligned with default `AuthorizeAttempt` plan parameters.
#[must_use]
pub fn build_consumption_stage_producer_case(
    overrides: ConsumptionStageProducerCaseOverrides,
) -> ConsumptionStageProducerCase {
    let attempt_context = default_plan_aligned_attempt_context();
    ConsumptionStageProducerCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    operation: Some(ConsumptionOperationKind::AuthorizeAttempt),
                    ..Default::default()
                },
            )
        }),
        payload: overrides.payload.unwrap_or_else(|| {
            build_consumption_stage_payload(ConsumptionStagePayloadOverrides {
                input: Some(ConsumptionStageInput::AuthorizeAttempt(
                    build_authorize_attempt_input(AuthorizeAttemptInputOverrides {
                        attempt_contexts: Some(vec![attempt_context]),
                        ..Default::default()
                    }),
                )),
                ..Default::default()
            })
        }),
    }
}

/// Optional field overrides for [`build_consumption_stage_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConsumptionStageProducerContractParamsOverrides {
    /// Optional replacement member identifier under test.
    pub identifier: Option<ConsumptionStageIdentifier>,
}

/// Builds valid [`ConsumptionStageProducerContractParams`].
#[must_use]
pub fn build_consumption_stage_producer_contract_params(
    overrides: ConsumptionStageProducerContractParamsOverrides,
) -> ConsumptionStageProducerContractParams {
    ConsumptionStageProducerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(ConsumptionStageIdentifier::ReadPath),
    }
}

/// Optional field overrides for [`build_consumption_stage_producer_contract_payload`].
#[derive(Default)]
pub struct ConsumptionStageProducerContractPayloadOverrides {
    /// Optional replacement producer case vector.
    pub cases: Option<Vec<ConsumptionStageProducerCase>>,
}

/// Builds a valid move-only [`ConsumptionStageProducerContractPayload`] covering all three `ConsumptionOperationKind` operations.
#[must_use]
pub fn build_consumption_stage_producer_contract_payload(
    overrides: ConsumptionStageProducerContractPayloadOverrides,
) -> ConsumptionStageProducerContractPayload {
    ConsumptionStageProducerContractPayload {
        cases: overrides
            .cases
            .unwrap_or_else(default_full_operation_producer_cases),
    }
}

/// Optional field overrides for [`build_consumption_stage_producer_contract_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsumptionStageProducerContractSuccessReturnOverrides {
    /// Optional replacement count of verified producer cases.
    pub cases_verified: Option<usize>,
    /// Optional replacement set of verified operations.
    pub verified_operations: Option<BTreeSet<ConsumptionOperationKind>>,
}

/// Builds a valid [`ConsumptionStageProducerContractSuccessReturn`].
#[must_use]
pub fn build_consumption_stage_producer_contract_success_return(
    overrides: ConsumptionStageProducerContractSuccessReturnOverrides,
) -> ConsumptionStageProducerContractSuccessReturn {
    ConsumptionStageProducerContractSuccessReturn {
        cases_verified: overrides
            .cases_verified
            .unwrap_or(ConsumptionOperationKind::ALL.len()),
        verified_operations: overrides
            .verified_operations
            .unwrap_or_else(|| ConsumptionOperationKind::ALL.into_iter().collect()),
    }
}

/// Optional field overrides for [`build_consumption_stage_consumer_baseline_unwrap`].
#[derive(Clone, Default)]
pub struct ConsumptionStageConsumerBaselineUnwrapOverrides {
    /// Optional replacement `UnwrapCredentialAndDecryptGroup` plan parameters.
    pub plan_params: Option<ConsumptionStagePlanParams>,
    /// Optional replacement execution context.
    pub execution_context: Option<ConsumptionStageExecutionContext>,
    /// Optional replacement attempt context.
    pub attempt_context: Option<AttemptContext>,
    /// Optional replacement deployment hash-card product.
    pub hash_card: Option<DeploymentHashCardProduct>,
    /// Optional replacement compatibility-statement product.
    pub compatibility_statement: Option<CompatibilityStatementProduct>,
    /// Optional replacement release compatibility-set product.
    pub release_compatibility_set: Option<ReleaseCompatibilitySetProduct>,
    /// Optional replacement piece-geometry product.
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement group-index product.
    pub group_index: Option<GroupIndexProduct>,
    /// Optional replacement ciphertext Merkle verified-slice product.
    pub ciphertext_slice: Option<MerkleVerifiedSliceProduct>,
    /// Optional replacement sidecar Merkle verified-slice product.
    pub sidecar_slice: Option<MerkleVerifiedSliceProduct>,
    /// Optional replacement plaintext Merkle root product.
    pub plaintext_root: Option<MerkleRootProduct>,
    /// Optional replacement `Option<MerkleOutboardProduct>`.
    pub plaintext_outboard: Option<Option<MerkleOutboardProduct>>,
    /// Optional replacement `Option<MerkleVerificationSecretProduct>`.
    pub verification_secret: Option<Option<MerkleVerificationSecretProduct>>,
    /// Optional replacement ciphertext swarm-locator product.
    pub ciphertext_locator: Option<SwarmLocatorProduct>,
    /// Optional replacement sidecar swarm-locator product.
    pub sidecar_locator: Option<SwarmLocatorProduct>,
    /// Optional replacement credential-KEM parameter-set product.
    pub parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement recipient credential-envelope product.
    pub envelope: Option<EnvelopeProduct>,
    /// Optional replacement recipient envelope secret-key product.
    pub envelope_secret_key: Option<EnvelopeSecretKeyProduct>,
    /// Optional replacement header-sidecar entry product.
    pub sidecar_entry: Option<SidecarEntryProduct>,
    /// Optional replacement seekable piece-range count.
    pub piece_range_count: Option<u32>,
}

/// Builds a valid [`ConsumptionStageConsumerBaselineUnwrap`] aligned with default `C12MpCat5Asset` `ChainPq` `Public` plan parameters.
#[must_use]
pub fn build_consumption_stage_consumer_baseline_unwrap(
    overrides: ConsumptionStageConsumerBaselineUnwrapOverrides,
) -> ConsumptionStageConsumerBaselineUnwrap {
    ConsumptionStageConsumerBaselineUnwrap {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_consumption_stage_plan_params(
                ConsumptionStagePlanParamsConstructorParamsOverrides {
                    operation: Some(ConsumptionOperationKind::UnwrapCredentialAndDecryptGroup),
                    ..Default::default()
                },
            )
        }),
        execution_context: overrides.execution_context.unwrap_or_else(|| {
            build_consumption_stage_execution_context(
                ConsumptionStageExecutionContextParamsOverrides::default(),
            )
        }),
        attempt_context: overrides
            .attempt_context
            .unwrap_or_else(default_plan_aligned_attempt_context),
        hash_card: overrides
            .hash_card
            .unwrap_or_else(default_plan_aligned_hash_card),
        compatibility_statement: overrides
            .compatibility_statement
            .unwrap_or_else(default_plan_aligned_compatibility_statement),
        release_compatibility_set: overrides
            .release_compatibility_set
            .unwrap_or_else(default_plan_aligned_release_set),
        piece_geometry: overrides
            .piece_geometry
            .unwrap_or_else(default_plan_aligned_piece_geometry),
        group_index: overrides
            .group_index
            .unwrap_or_else(default_plan_aligned_group_index),
        ciphertext_slice: overrides.ciphertext_slice.unwrap_or_else(|| {
            build_merkle_verified_slice_product(
                MerkleVerifiedSliceProductConstructorParamsOverrides {
                    form: Some(MerkleVerifiedSliceForm::Ciphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )
        }),
        sidecar_slice: overrides.sidecar_slice.unwrap_or_else(|| {
            build_merkle_verified_slice_product(
                MerkleVerifiedSliceProductConstructorParamsOverrides {
                    form: Some(MerkleVerifiedSliceForm::Sidecar {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )
        }),
        plaintext_root: overrides.plaintext_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        plaintext_outboard: overrides.plaintext_outboard.unwrap_or_else(|| {
            Some(build_merkle_outboard_product(
                MerkleOutboardProductConstructorParamsOverrides {
                    form: Some(MerkleOutboardForm::PlaintextPublic {
                        codec_kind: MerkleCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            ))
        }),
        verification_secret: overrides.verification_secret.unwrap_or(None),
        ciphertext_locator: overrides.ciphertext_locator.unwrap_or_else(|| {
            build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
                form: Some(SwarmLocatorForm::MerkleStreamDeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        sidecar_locator: overrides.sidecar_locator.unwrap_or_else(|| {
            build_swarm_locator_product(SwarmLocatorProductConstructorParamsOverrides {
                form: Some(SwarmLocatorForm::MerkleStreamDeploymentSidecar {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: SwarmCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        parameter_set: overrides
            .parameter_set
            .unwrap_or_else(default_plan_aligned_parameter_set),
        envelope: overrides
            .envelope
            .unwrap_or_else(default_plan_aligned_envelope),
        envelope_secret_key: overrides
            .envelope_secret_key
            .unwrap_or_else(default_plan_aligned_envelope_secret_key),
        sidecar_entry: overrides
            .sidecar_entry
            .unwrap_or_else(default_plan_aligned_sidecar_entry),
        piece_range_count: overrides
            .piece_range_count
            .unwrap_or(MIN_DECRYPT_PIECE_RANGE_COUNT),
    }
}

/// Optional field overrides for [`build_consumption_stage_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ConsumptionStageConsumerContractParamsOverrides {
    /// Optional replacement member identifier under test.
    pub identifier: Option<ConsumptionStageIdentifier>,
    /// Optional replacement deterministic PRNG seed.
    pub seed: Option<u64>,
    /// Optional replacement malformed-encoding sample count per slot.
    pub malformed_samples_per_slot: Option<u16>,
}

/// Builds valid [`ConsumptionStageConsumerContractParams`].
#[must_use]
pub fn build_consumption_stage_consumer_contract_params(
    overrides: ConsumptionStageConsumerContractParamsOverrides,
) -> ConsumptionStageConsumerContractParams {
    ConsumptionStageConsumerContractParams {
        identifier: overrides
            .identifier
            .unwrap_or(ConsumptionStageIdentifier::ReadPath),
        seed: overrides.seed.unwrap_or(DEFAULT_CONTRACT_SEED),
        malformed_samples_per_slot: overrides
            .malformed_samples_per_slot
            .unwrap_or(MIN_CONTRACT_SAMPLES_PER_SLOT),
    }
}

/// Optional field overrides for [`build_consumption_stage_consumer_contract_payload`].
#[derive(Default)]
pub struct ConsumptionStageConsumerContractPayloadOverrides {
    /// Optional replacement accepted cases vector.
    pub accepted_cases: Option<Vec<ConsumptionStageProducerCase>>,
    /// Optional replacement `Option<ConsumptionStageConsumerBaselineUnwrap>`.
    pub baseline_unwrap: Option<Option<ConsumptionStageConsumerBaselineUnwrap>>,
}

/// Builds a valid move-only [`ConsumptionStageConsumerContractPayload`] covering all three operations plus a baseline unwrap template.
#[must_use]
pub fn build_consumption_stage_consumer_contract_payload(
    overrides: ConsumptionStageConsumerContractPayloadOverrides,
) -> ConsumptionStageConsumerContractPayload {
    ConsumptionStageConsumerContractPayload {
        accepted_cases: overrides
            .accepted_cases
            .unwrap_or_else(default_full_operation_producer_cases),
        baseline_unwrap: overrides.baseline_unwrap.unwrap_or_else(|| {
            Some(build_consumption_stage_consumer_baseline_unwrap(
                ConsumptionStageConsumerBaselineUnwrapOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_consumption_stage_consumer_contract_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConsumptionStageConsumerContractSuccessReturnOverrides {
    /// Optional replacement verified accepted case count.
    pub accepted_cases_verified: Option<usize>,
    /// Optional replacement refused unaccepted variant count.
    pub unaccepted_variants_refused: Option<usize>,
    /// Optional replacement verified bound check count.
    pub bound_checks_verified: Option<usize>,
    /// Optional replacement refused malformed sample count.
    pub malformed_samples_refused: Option<usize>,
    /// Optional replacement verified single-use move recovery count.
    pub single_use_recoveries_verified: Option<usize>,
}

/// Builds a valid [`ConsumptionStageConsumerContractSuccessReturn`].
#[must_use]
pub fn build_consumption_stage_consumer_contract_success_return(
    overrides: ConsumptionStageConsumerContractSuccessReturnOverrides,
) -> ConsumptionStageConsumerContractSuccessReturn {
    ConsumptionStageConsumerContractSuccessReturn {
        accepted_cases_verified: overrides
            .accepted_cases_verified
            .unwrap_or(ConsumptionOperationKind::ALL.len()),
        unaccepted_variants_refused: overrides.unaccepted_variants_refused.unwrap_or(1_usize),
        bound_checks_verified: overrides.bound_checks_verified.unwrap_or(1_usize),
        malformed_samples_refused: overrides.malformed_samples_refused.unwrap_or(1_usize),
        single_use_recoveries_verified: overrides.single_use_recoveries_verified.unwrap_or(1_usize),
    }
}
