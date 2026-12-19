//! Reusable `test-support` `*Overrides` builders, function mocks, structural Merkle fixture helper, and producer/consumer contract runners for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::{
    CUSTODY_CHALLENGE_NONCE_BYTES, CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleCustodyChallengeForm, MerkleCustodyChallengeProduct,
    MerkleCustodyChallengeProductConstructorParamsOverrides, MerkleCustodyChallengeRequestView,
    MerkleCustodyChallengeView, MerkleOutboardForm, MerkleOutboardProduct,
    MerkleOutboardProductConstructorParamsOverrides, MerkleOutboardViewOverrides, MerkleRoot,
    MerkleRootConstructorParamsOverrides, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, MerkleRootView, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProduct, MerkleVerifiedSliceProductConstructorParamsOverrides,
    MerkleVerifiedSliceViewOverrides, build_merkle_custody_challenge_product,
    build_merkle_outboard_product, build_merkle_outboard_view, build_merkle_root,
    build_merkle_root_product, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view,
};
use protocol_products::swarm_locators::{SwarmCodecKind, SwarmLocatorKind};

use crate::declaration::{
    SeedHostDeclaration, SeedHostDeclarationOverrides, SeedHostFinalityMode, SeedHostHoldingKind,
    SeedHostIdentifier, SeedHostInputSlot, SeedHostInvocationEnvelope,
    SeedHostInvocationEnvelopeOverrides, SeedHostObjectRole, SeedHostOperationKind,
    SeedHostOutputOverrides, SeedHostPlanParams, SeedHostPlanParamsOverrides,
    build_seed_host_declaration, build_seed_host_invocation_envelope, build_seed_host_output,
    build_seed_host_plan_params,
};

use super::interface::{
    MaterializeMerkleFixtureParams, MaterializeMerkleFixturePayload, ReadHarnessDeclarationParams,
    ReadHarnessDeclarationPayload, SeedHostCallDeps, SeedHostCallFuture, SeedHostCallParams,
    SeedHostCallPayload, SeedHostConsumerContractFuture, SeedHostConsumerContractPayload,
    SeedHostConsumerContractSuccessReturn, SeedHostContractCheckKind, SeedHostContractEntryMode,
    SeedHostContractHarnessHandle, SeedHostContractRegressionCase, SeedHostContractRunnerDeps,
    SeedHostContractRunnerParams, SeedHostMemberMap, SeedHostMerkleObjectFixture,
    SeedHostProducerContractFuture, SeedHostProducerContractPayload,
    SeedHostProducerContractSuccessReturn, SpawnHarnessMemberParams, SpawnHarnessMemberPayload,
};

const DEFAULT_FIXTURE_ROOT_FILL: u8 = 0x5A;
const DEFAULT_FIXTURE_NONCE_FILL: u8 = 0x9E;
const DEFAULT_RUNNER_SEED: [u8; 32] = [0x4C_u8; 32];
const DEFAULT_FIXTURE_OBJECT_BYTES: usize = 4_096;

/// Fieldless overrides bundle for [`build_seed_host_call_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostCallDepsOverrides;

/// Builds valid [`SeedHostCallDeps`] taking the handed [`SeedHostMemberMap`] ahead of `overrides`.
#[must_use]
pub fn build_seed_host_call_deps(
    members: SeedHostMemberMap,
    overrides: SeedHostCallDepsOverrides,
) -> SeedHostCallDeps {
    let _ = overrides;
    SeedHostCallDeps { members }
}

/// Optional field overrides for [`build_seed_host_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostCallParamsOverrides {
    /// Optional replacement [`SeedHostIdentifier`].
    pub identifier: Option<SeedHostIdentifier>,
    /// Optional replacement [`SeedHostPlanParams`].
    pub plan_params: Option<SeedHostPlanParams>,
}

/// Builds valid [`SeedHostCallParams`] defaulting `identifier` to [`SeedHostIdentifier::Owned`] and `plan_params` via [`build_seed_host_plan_params`].
#[must_use]
pub fn build_seed_host_call_params(overrides: SeedHostCallParamsOverrides) -> SeedHostCallParams {
    SeedHostCallParams {
        identifier: overrides.identifier.unwrap_or(SeedHostIdentifier::Owned),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_seed_host_plan_params(SeedHostPlanParamsOverrides::default())),
    }
}

/// Optional field overrides for [`build_seed_host_call_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SeedHostCallPayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement move-only [`SeedHostInvocationEnvelope`].
    pub envelope: Option<SeedHostInvocationEnvelope>,
}

/// Builds a valid move-only [`SeedHostCallPayload`] defaulting `idempotency_key` via [`build_stage_idempotency_key`] and `envelope` via [`build_seed_host_invocation_envelope`].
#[must_use]
pub fn build_seed_host_call_payload(
    overrides: SeedHostCallPayloadOverrides,
) -> SeedHostCallPayload {
    SeedHostCallPayload {
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            build_seed_host_invocation_envelope(SeedHostInvocationEnvelopeOverrides::default())
        }),
    }
}

/// Production-typed function mock conforming to [`super::CallSeedHostFn`].
pub fn mock_call_seed_host<'a>(
    _deps: &'a SeedHostCallDeps,
    _params: SeedHostCallParams,
    _payload: SeedHostCallPayload,
) -> SeedHostCallFuture<'a> {
    let output = build_seed_host_output(SeedHostOutputOverrides::default());
    Box::pin(async move { Ok(output) })
}

/// Fieldless overrides bundle for [`build_read_harness_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadHarnessDeclarationParamsOverrides;

/// Builds a valid [`ReadHarnessDeclarationParams`].
#[must_use]
pub const fn build_read_harness_declaration_params(
    overrides: ReadHarnessDeclarationParamsOverrides,
) -> ReadHarnessDeclarationParams {
    let _ = overrides;
    ReadHarnessDeclarationParams
}

/// Fieldless overrides bundle for [`build_read_harness_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadHarnessDeclarationPayloadOverrides;

/// Builds a valid [`ReadHarnessDeclarationPayload`].
#[must_use]
pub const fn build_read_harness_declaration_payload(
    overrides: ReadHarnessDeclarationPayloadOverrides,
) -> ReadHarnessDeclarationPayload {
    let _ = overrides;
    ReadHarnessDeclarationPayload
}

/// Optional field overrides for [`build_spawn_harness_member_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpawnHarnessMemberParamsOverrides {
    /// Optional replacement [`SeedHostDeclaration`].
    pub declaration: Option<SeedHostDeclaration>,
}

/// Builds valid [`SpawnHarnessMemberParams`] defaulting `declaration` via [`build_seed_host_declaration`].
#[must_use]
pub fn build_spawn_harness_member_params(
    overrides: SpawnHarnessMemberParamsOverrides,
) -> SpawnHarnessMemberParams {
    SpawnHarnessMemberParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_seed_host_declaration(SeedHostDeclarationOverrides::default())
        }),
    }
}

/// Fieldless overrides bundle for [`build_spawn_harness_member_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpawnHarnessMemberPayloadOverrides;

/// Builds a valid [`SpawnHarnessMemberPayload`].
#[must_use]
pub const fn build_spawn_harness_member_payload(
    overrides: SpawnHarnessMemberPayloadOverrides,
) -> SpawnHarnessMemberPayload {
    let _ = overrides;
    SpawnHarnessMemberPayload
}

/// Optional field overrides for [`build_materialize_merkle_fixture_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MaterializeMerkleFixtureParamsOverrides {
    /// Optional replacement [`SeedHostObjectRole`].
    pub object_role: Option<SeedHostObjectRole>,
    /// Optional replacement [`CommitmentSchemeId`].
    pub scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement [`MerkleCodecKind`].
    pub merkle_codec_kind: Option<MerkleCodecKind>,
    /// Optional replacement `challenged_leaf_index`.
    pub challenged_leaf_index: Option<u64>,
}

/// Builds valid [`MaterializeMerkleFixtureParams`] defaulting to `Ciphertext`, `CtMerkle512_4kV1`, `FieldFrame`, and leaf `0`.
#[must_use]
pub fn build_materialize_merkle_fixture_params(
    overrides: MaterializeMerkleFixtureParamsOverrides,
) -> MaterializeMerkleFixtureParams {
    MaterializeMerkleFixtureParams {
        object_role: overrides
            .object_role
            .unwrap_or(SeedHostObjectRole::Ciphertext),
        scheme_id: overrides
            .scheme_id
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        merkle_codec_kind: overrides
            .merkle_codec_kind
            .unwrap_or(MerkleCodecKind::FieldFrame),
        challenged_leaf_index: overrides.challenged_leaf_index.unwrap_or(0_u64),
    }
}

/// Optional field overrides for [`build_materialize_merkle_fixture_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MaterializeMerkleFixturePayloadOverrides {
    /// Optional replacement `object_bytes`.
    pub object_bytes: Option<Vec<u8>>,
    /// Optional replacement `32`-byte `challenge_nonce`.
    pub challenge_nonce: Option<[u8; CUSTODY_CHALLENGE_NONCE_BYTES]>,
}

/// Builds a valid [`MaterializeMerkleFixturePayload`] defaulting to `4_096` bytes and a non-zero `32`-byte nonce.
#[must_use]
pub fn build_materialize_merkle_fixture_payload(
    overrides: MaterializeMerkleFixturePayloadOverrides,
) -> MaterializeMerkleFixturePayload {
    MaterializeMerkleFixturePayload {
        object_bytes: overrides
            .object_bytes
            .unwrap_or_else(|| vec![0x42_u8; DEFAULT_FIXTURE_OBJECT_BYTES]),
        challenge_nonce: overrides
            .challenge_nonce
            .unwrap_or([DEFAULT_FIXTURE_NONCE_FILL; CUSTODY_CHALLENGE_NONCE_BYTES]),
    }
}

/// Optional field overrides for [`build_seed_host_merkle_object_fixture`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostMerkleObjectFixtureOverrides {
    /// Optional replacement [`MerkleRoot`].
    pub root: Option<MerkleRoot>,
    /// Optional replacement [`MerkleRootProduct`].
    pub target_root: Option<MerkleRootProduct>,
    /// Optional replacement [`MerkleOutboardProduct`].
    pub outboard: Option<MerkleOutboardProduct>,
    /// Optional replacement [`MerkleVerifiedSliceProduct`] list.
    pub verified_slices: Option<Vec<MerkleVerifiedSliceProduct>>,
    /// Optional replacement `Request`-phase [`MerkleCustodyChallengeProduct`].
    pub challenge_request: Option<MerkleCustodyChallengeProduct>,
}

/// Builds a valid [`SeedHostMerkleObjectFixture`] with aligned `Ciphertext` `CtMerkle512_4kV1` `FieldFrame` products.
#[must_use]
pub fn build_seed_host_merkle_object_fixture(
    overrides: SeedHostMerkleObjectFixtureOverrides,
) -> SeedHostMerkleObjectFixture {
    let scheme_id = CommitmentSchemeId::CtMerkle512_4kV1;
    let codec_kind = MerkleCodecKind::FieldFrame;
    let total_byte_length = 4_096_u64;
    let root = overrides.root.unwrap_or_else(|| {
        build_merkle_root(MerkleRootConstructorParamsOverrides {
            scheme_id: Some(scheme_id),
            bytes: Some([DEFAULT_FIXTURE_ROOT_FILL; MERKLE_ROOT_BYTE_LENGTH]),
        })
    });
    let target_root = overrides.target_root.unwrap_or_else(|| {
        build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
            form: Some(MerkleRootForm::Ciphertext {
                scheme_id,
                codec_kind,
            }),
            view: Some(MerkleRootView::Ciphertext { scheme_id, root }),
        })
    });
    let outboard = overrides.outboard.unwrap_or_else(|| {
        let outboard_form = MerkleOutboardForm::Ciphertext {
            scheme_id,
            codec_kind,
        };
        let outboard_view = build_merkle_outboard_view(MerkleOutboardViewOverrides {
            scheme_id: Some(scheme_id),
            disclosure_mode: Some(None),
            root: Some(root),
            total_byte_length: Some(total_byte_length),
            outboard_bytes: None,
        });
        build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
            form: Some(outboard_form),
            view: Some(outboard_view),
        })
    });
    let verified_slices = overrides.verified_slices.unwrap_or_else(|| {
        let slice_form = MerkleVerifiedSliceForm::Ciphertext {
            scheme_id,
            codec_kind,
        };
        let slice_view = build_merkle_verified_slice_view(MerkleVerifiedSliceViewOverrides {
            scheme_id: Some(scheme_id),
            disclosure_mode: Some(None),
            root: Some(root),
            total_byte_length: Some(total_byte_length),
            slice_start: Some(0_u64),
            first_leaf_index: Some(0_u64),
            spanned_leaf_count: Some(1_u32),
            final_leaf_byte_length: Some(4_096_u32),
            proof_bytes: None,
            slice_bytes: Some(vec![0x42_u8; DEFAULT_FIXTURE_OBJECT_BYTES]),
            ..Default::default()
        });
        vec![build_merkle_verified_slice_product(
            MerkleVerifiedSliceProductConstructorParamsOverrides {
                form: Some(slice_form),
                view: Some(slice_view),
            },
        )]
    });
    let challenge_request = overrides.challenge_request.unwrap_or_else(|| {
        build_merkle_custody_challenge_product(
            MerkleCustodyChallengeProductConstructorParamsOverrides {
                form: Some(MerkleCustodyChallengeForm::Request {
                    scheme_id,
                    codec_kind,
                }),
                view: Some(MerkleCustodyChallengeView::Request(
                    MerkleCustodyChallengeRequestView {
                        scheme_id,
                        challenge_nonce: [DEFAULT_FIXTURE_NONCE_FILL;
                            CUSTODY_CHALLENGE_NONCE_BYTES],
                        target_root: root,
                        total_byte_length,
                        challenged_leaf_index: 0_u64,
                        expected_leaf_byte_length: 4_096_u32,
                    },
                )),
            },
        )
    });
    SeedHostMerkleObjectFixture {
        root,
        target_root,
        outboard,
        verified_slices,
        challenge_request,
    }
}

/// Optional field overrides for [`build_seed_host_contract_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostContractRegressionCaseOverrides {
    /// Optional replacement [`SeedHostContractCheckKind`].
    pub check_kind: Option<SeedHostContractCheckKind>,
    /// Optional replacement [`SeedHostOperationKind`].
    pub operation: Option<SeedHostOperationKind>,
    /// Optional replacement `Option<SeedHostObjectRole>`.
    pub object_role: Option<Option<SeedHostObjectRole>>,
    /// Optional replacement [`CommitmentSchemeId`].
    pub commitment_scheme_id: Option<CommitmentSchemeId>,
    /// Optional replacement [`MerkleCodecKind`].
    pub merkle_codec_kind: Option<MerkleCodecKind>,
    /// Optional replacement [`SwarmCodecKind`].
    pub swarm_codec_kind: Option<SwarmCodecKind>,
    /// Optional replacement [`SwarmLocatorKind`].
    pub emitted_locator_kind: Option<SwarmLocatorKind>,
    /// Optional replacement `Option<SeedHostHoldingKind>`.
    pub holding_kind: Option<Option<SeedHostHoldingKind>>,
    /// Optional replacement `Option<SeedHostFinalityMode>`.
    pub requested_finality: Option<Option<SeedHostFinalityMode>>,
    /// Optional replacement `object_bytes`.
    pub object_bytes: Option<Vec<u8>>,
    /// Optional replacement `Option<[u8; 32]>` ticket seed.
    pub single_use_ticket_seed: Option<Option<[u8; 32]>>,
    /// Optional replacement `Option<SeedHostInputSlot>` malformed slot.
    pub malformed_slot: Option<Option<SeedHostInputSlot>>,
    /// Optional replacement `32`-byte `case_seed`.
    pub case_seed: Option<[u8; 32]>,
}

/// Builds a valid [`SeedHostContractRegressionCase`] defaulting to an accepted `Ciphertext` `PinCustody` recipe.
#[must_use]
pub fn build_seed_host_contract_regression_case(
    overrides: SeedHostContractRegressionCaseOverrides,
) -> SeedHostContractRegressionCase {
    SeedHostContractRegressionCase {
        check_kind: overrides
            .check_kind
            .unwrap_or(SeedHostContractCheckKind::AcceptedFreshOutputConformance),
        operation: overrides
            .operation
            .unwrap_or(SeedHostOperationKind::PinCustody),
        object_role: overrides
            .object_role
            .unwrap_or(Some(SeedHostObjectRole::Ciphertext)),
        commitment_scheme_id: overrides
            .commitment_scheme_id
            .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1),
        merkle_codec_kind: overrides
            .merkle_codec_kind
            .unwrap_or(MerkleCodecKind::FieldFrame),
        swarm_codec_kind: overrides
            .swarm_codec_kind
            .unwrap_or(SwarmCodecKind::FieldFrame),
        emitted_locator_kind: overrides
            .emitted_locator_kind
            .unwrap_or(SwarmLocatorKind::BitTorrentV1),
        holding_kind: overrides
            .holding_kind
            .unwrap_or(Some(SeedHostHoldingKind::Obligated)),
        requested_finality: overrides
            .requested_finality
            .unwrap_or(Some(SeedHostFinalityMode::Compensable)),
        object_bytes: overrides
            .object_bytes
            .unwrap_or_else(|| vec![0x42_u8; DEFAULT_FIXTURE_OBJECT_BYTES]),
        single_use_ticket_seed: overrides.single_use_ticket_seed.unwrap_or(None),
        malformed_slot: overrides.malformed_slot.unwrap_or(None),
        case_seed: overrides.case_seed.unwrap_or(DEFAULT_RUNNER_SEED),
    }
}

/// Fieldless overrides bundle for [`build_seed_host_contract_runner_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostContractRunnerDepsOverrides;

/// Builds valid [`SeedHostContractRunnerDeps`] taking the handed [`SeedHostContractHarnessHandle`] ahead of `overrides`.
#[must_use]
pub fn build_seed_host_contract_runner_deps(
    harness: SeedHostContractHarnessHandle,
    overrides: SeedHostContractRunnerDepsOverrides,
) -> SeedHostContractRunnerDeps {
    let _ = overrides;
    SeedHostContractRunnerDeps { harness }
}

/// Optional field overrides for [`build_seed_host_contract_runner_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostContractRunnerParamsOverrides {
    /// Optional replacement non-empty ordered [`SeedHostContractEntryMode`] set.
    pub entry_modes: Option<BTreeSet<SeedHostContractEntryMode>>,
    /// Optional replacement `proptest_cases` count.
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte `deterministic_seed`.
    pub deterministic_seed: Option<[u8; 32]>,
}

/// Builds valid [`SeedHostContractRunnerParams`] defaulting to both `FamilyCall` and `DirectPort` and `4` seeded cases.
#[must_use]
pub fn build_seed_host_contract_runner_params(
    overrides: SeedHostContractRunnerParamsOverrides,
) -> SeedHostContractRunnerParams {
    SeedHostContractRunnerParams {
        entry_modes: overrides
            .entry_modes
            .unwrap_or_else(|| BTreeSet::from(SeedHostContractEntryMode::ALL)),
        proptest_cases: overrides.proptest_cases.unwrap_or(4_u32),
        deterministic_seed: overrides.deterministic_seed.unwrap_or(DEFAULT_RUNNER_SEED),
    }
}

/// Optional field overrides for [`build_seed_host_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostProducerContractPayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<SeedHostContractRegressionCase>>,
}

/// Builds valid [`SeedHostProducerContractPayload`] defaulting to empty `regression_cases`.
#[must_use]
pub fn build_seed_host_producer_contract_payload(
    overrides: SeedHostProducerContractPayloadOverrides,
) -> SeedHostProducerContractPayload {
    SeedHostProducerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_seed_host_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedHostConsumerContractPayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<SeedHostContractRegressionCase>>,
}

/// Builds valid [`SeedHostConsumerContractPayload`] defaulting to empty `regression_cases`.
#[must_use]
pub fn build_seed_host_consumer_contract_payload(
    overrides: SeedHostConsumerContractPayloadOverrides,
) -> SeedHostConsumerContractPayload {
    SeedHostConsumerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_seed_host_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostProducerContractSuccessReturnOverrides {
    /// Optional replacement [`SeedHostIdentifier`].
    pub member_id: Option<SeedHostIdentifier>,
    /// Optional replacement `cases_verified` count.
    pub cases_verified: Option<u64>,
}

/// Builds valid [`SeedHostProducerContractSuccessReturn`] defaulting to `Owned` and `1` verified case.
#[must_use]
pub fn build_seed_host_producer_contract_success_return(
    overrides: SeedHostProducerContractSuccessReturnOverrides,
) -> SeedHostProducerContractSuccessReturn {
    SeedHostProducerContractSuccessReturn {
        member_id: overrides.member_id.unwrap_or(SeedHostIdentifier::Owned),
        cases_verified: overrides.cases_verified.unwrap_or(1_u64),
    }
}

/// Optional field overrides for [`build_seed_host_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SeedHostConsumerContractSuccessReturnOverrides {
    /// Optional replacement [`SeedHostIdentifier`].
    pub member_id: Option<SeedHostIdentifier>,
    /// Optional replacement `cases_verified` count.
    pub cases_verified: Option<u64>,
}

/// Builds valid [`SeedHostConsumerContractSuccessReturn`] defaulting to `Owned` and `1` verified case.
#[must_use]
pub fn build_seed_host_consumer_contract_success_return(
    overrides: SeedHostConsumerContractSuccessReturnOverrides,
) -> SeedHostConsumerContractSuccessReturn {
    SeedHostConsumerContractSuccessReturn {
        member_id: overrides.member_id.unwrap_or(SeedHostIdentifier::Owned),
        cases_verified: overrides.cases_verified.unwrap_or(1_u64),
    }
}

/// Production-typed function mock conforming to [`super::RunSeedHostProducerContractFn`].
pub fn mock_run_seed_host_producer_contract<'a>(
    _deps: &'a SeedHostContractRunnerDeps,
    _params: SeedHostContractRunnerParams,
    _payload: SeedHostProducerContractPayload,
) -> SeedHostProducerContractFuture<'a> {
    let summary = build_seed_host_producer_contract_success_return(
        SeedHostProducerContractSuccessReturnOverrides::default(),
    );
    Box::pin(async move { Ok(summary) })
}

/// Production-typed function mock conforming to [`super::RunSeedHostConsumerContractFn`].
pub fn mock_run_seed_host_consumer_contract<'a>(
    _deps: &'a SeedHostContractRunnerDeps,
    _params: SeedHostContractRunnerParams,
    _payload: SeedHostConsumerContractPayload,
) -> SeedHostConsumerContractFuture<'a> {
    let summary = build_seed_host_consumer_contract_success_return(
        SeedHostConsumerContractSuccessReturnOverrides::default(),
    );
    Box::pin(async move { Ok(summary) })
}
