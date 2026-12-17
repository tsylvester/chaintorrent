//! Reusable `test-support` owned-object `*Overrides`, `build_*` builders, and standalone function mocks for [`super`] (`CR-01`).

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::idempotency_primitives::{
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, PayloadCipherIv, PayloadCipherIvOverrides,
    build_payload_cipher_iv,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdFormDescriptor, DeploymentIdViewOverrides, build_deployment_id,
    build_deployment_id_view,
};
use protocol_products::piece_geometry::{
    AddressableExtentConstructorParamsOverrides, CounterLayout, ExtentWireWidth, GroupIndex,
    GroupIndexConstructorParamsOverrides, PieceGeometry, PieceGeometryConstructorParamsOverrides,
    PieceGeometryForm, build_addressable_extent, build_group_index, build_piece_geometry,
};

use crate::declaration::{
    CIPHER_BLOCK_BYTES, CipherCounterWindow, CipherIdentifier, CipherInputSlot, CipherPlanParams,
    CipherPlanParamsOverrides, ResolveCipherCounterWindowParams, build_cipher_plan_params,
};
use crate::port::{CipherOutputOverrides, build_cipher_output};

use super::interface::{
    CipherCallDeps, CipherCallParams, CipherCallPayload, CipherCallReturn,
    CipherConsumerContractDeps, CipherConsumerContractParams, CipherConsumerContractPayload,
    CipherConsumerContractReturn, CipherConsumerContractSuccessReturn,
    CipherContractRegressionCase, CipherMemberMap, CipherPortHandle, CipherProducerContractDeps,
    CipherProducerContractParams, CipherProducerContractPayload, CipherProducerContractReturn,
    CipherProducerContractSuccessReturn, RelatedCipherCallSample, RelatedCipherCallSampleSpec,
};
use super::mock_proptest::materialize_related_cipher_call_sample;

const DEFAULT_CALL_DEPLOYMENT_ID_BYTE: u8 = 0x11;
const DEFAULT_CALL_IV_BYTE: u8 = 0x5C;
const DEFAULT_CALL_SLICE_BYTES: u32 = CIPHER_BLOCK_BYTES * 2;
const DEFAULT_CALL_SAMPLE_SEED: u64 = 0xC1F4_E201_6464_0001;
const DEFAULT_CONTRACT_PROPTEST_CASES: u32 = 16;

/// Optional field overrides for [`build_cipher_call_deps`].
#[derive(Clone, Default)]
pub struct CipherCallDepsOverrides {
    /// Optional replacement [`CipherMemberMap`].
    pub members: Option<CipherMemberMap>,
}

impl std::fmt::Debug for CipherCallDepsOverrides {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let member_names = self.members.as_ref().map(|members| {
            members
                .keys()
                .copied()
                .map(CipherIdentifier::name)
                .collect::<Vec<_>>()
        });
        f.debug_struct("CipherCallDepsOverrides")
            .field("members", &member_names)
            .finish()
    }
}

/// Builds valid [`CipherCallDeps`], defaulting `members` to an empty [`CipherMemberMap`].
#[must_use]
pub fn build_cipher_call_deps(overrides: CipherCallDepsOverrides) -> CipherCallDeps {
    CipherCallDeps {
        members: overrides.members.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_cipher_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherCallParamsOverrides {
    /// Optional replacement [`CipherIdentifier`].
    pub identifier: Option<CipherIdentifier>,
    /// Optional replacement [`CipherPlanParams`].
    pub plan_params: Option<CipherPlanParams>,
}

/// Builds valid [`CipherCallParams`], defaulting to [`CipherIdentifier::Aes256Ctr`] and [`build_cipher_plan_params`].
#[must_use]
pub fn build_cipher_call_params(overrides: CipherCallParamsOverrides) -> CipherCallParams {
    CipherCallParams {
        identifier: overrides.identifier.unwrap_or(CipherIdentifier::Aes256Ctr),
        plan_params: overrides
            .plan_params
            .unwrap_or_else(|| build_cipher_plan_params(CipherPlanParamsOverrides::default())),
    }
}

/// Reusable function mock implementing [`super::CipherCallFn`] by returning a built default [`crate::port::CipherOutput`].
pub fn mock_call_cipher(
    _deps: &CipherCallDeps,
    _params: CipherCallParams,
    _payload: CipherCallPayload,
) -> CipherCallReturn {
    Ok(build_cipher_output(CipherOutputOverrides::default()))
}

/// Optional field overrides for [`build_related_cipher_call_sample_spec`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct RelatedCipherCallSampleSpecOverrides {
    /// Optional replacement [`CipherIdentifier`].
    pub identifier: Option<CipherIdentifier>,
    /// Optional replacement [`CipherPlanParams`].
    pub plan_params: Option<CipherPlanParams>,
    /// Optional replacement [`PieceGeometryForm`].
    pub piece_geometry_form: Option<PieceGeometryForm>,
    /// Optional replacement [`PieceGeometry`].
    pub piece_geometry: Option<PieceGeometry>,
    /// Optional replacement [`DeploymentId`].
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement [`PayloadCipherIv`].
    pub initialization_vector: Option<PayloadCipherIv>,
    /// Optional replacement [`GroupIndex`].
    pub group_index: Option<GroupIndex>,
    /// Optional replacement `group_byte_offset`.
    pub group_byte_offset: Option<u32>,
    /// Optional replacement `starting_block_index`.
    pub starting_block_index: Option<u64>,
    /// Optional replacement `is_final_deployment_slice`.
    pub is_final_deployment_slice: Option<bool>,
    /// Optional replacement `slice_byte_length`.
    pub slice_byte_length: Option<u32>,
    /// Optional replacement `sample_seed`.
    pub sample_seed: Option<u64>,
    /// Optional replacement [`StageIdempotencyKey`].
    pub idempotency_key: Option<StageIdempotencyKey>,
}

/// Builds a cross-slot consistent [`RelatedCipherCallSampleSpec`] defaulting to `Aes256Ctr`, `Encrypt`, `SixtyFourIvSixtyFour`, `MultiUseDeployment`, `MultiUseInMemory`, and a `32`-byte aligned slice at group `0` offset `0`.
#[must_use]
pub fn build_related_cipher_call_sample_spec(
    overrides: RelatedCipherCallSampleSpecOverrides,
) -> RelatedCipherCallSampleSpec {
    let identifier = overrides.identifier.unwrap_or(CipherIdentifier::Aes256Ctr);
    let plan_params = overrides
        .plan_params
        .unwrap_or_else(|| build_cipher_plan_params(CipherPlanParamsOverrides::default()));
    let counter_layout = plan_params.counter_layout;
    let piece_geometry_form =
        overrides
            .piece_geometry_form
            .unwrap_or(PieceGeometryForm::FieldFrame {
                counter_layout,
                extent_width: ExtentWireWidth::SixtyFour,
            });
    let piece_geometry = overrides.piece_geometry.unwrap_or_else(|| {
        build_piece_geometry(PieceGeometryConstructorParamsOverrides {
            piece_size: None,
            piece_group_size: None,
            addressable_extent: Some(build_addressable_extent(
                AddressableExtentConstructorParamsOverrides {
                    counter_layout: Some(counter_layout),
                    total_bytes: None,
                },
            )),
        })
    });
    let deployment_id = overrides.deployment_id.unwrap_or_else(|| {
        build_deployment_id(DeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([DEFAULT_CALL_DEPLOYMENT_ID_BYTE; BYTES64_IDENTIFIER_BYTES]),
            })),
        })
    });
    let iv_len = match counter_layout {
        CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_IV_BYTES,
        CounterLayout::NinetySixIvThirtyTwo => AES_CTR_96_IV_BYTES,
    };
    let initialization_vector = overrides.initialization_vector.unwrap_or_else(|| {
        build_payload_cipher_iv(PayloadCipherIvOverrides {
            counter_layout: Some(counter_layout),
            bytes: Some(vec![DEFAULT_CALL_IV_BYTE; iv_len]),
        })
    });
    let group_index = overrides.group_index.unwrap_or_else(|| {
        build_group_index(GroupIndexConstructorParamsOverrides { index: Some(0) })
    });
    let group_byte_offset = overrides.group_byte_offset.unwrap_or(0);
    let slice_byte_length = overrides
        .slice_byte_length
        .unwrap_or(DEFAULT_CALL_SLICE_BYTES);
    let resolved_window = CipherCounterWindow::resolve(ResolveCipherCounterWindowParams {
        geometry: &piece_geometry,
        initialization_vector,
        group_index,
        group_byte_offset,
        slice_byte_length,
    })
    .expect("built RelatedCipherCallSampleSpec geometry and slice bounds resolve cleanly");

    RelatedCipherCallSampleSpec {
        identifier,
        plan_params,
        piece_geometry_form,
        piece_geometry,
        deployment_id,
        initialization_vector,
        group_index,
        group_byte_offset,
        starting_block_index: overrides
            .starting_block_index
            .unwrap_or_else(|| resolved_window.starting_block_index()),
        is_final_deployment_slice: overrides
            .is_final_deployment_slice
            .unwrap_or_else(|| resolved_window.is_final_deployment_slice()),
        slice_byte_length,
        sample_seed: overrides.sample_seed.unwrap_or(DEFAULT_CALL_SAMPLE_SEED),
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_related_cipher_call_sample`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct RelatedCipherCallSampleOverrides {
    /// Optional replacement [`RelatedCipherCallSampleSpec`].
    pub spec: Option<RelatedCipherCallSampleSpec>,
    /// Optional replacement [`CipherCallParams`].
    pub params: Option<CipherCallParams>,
    /// Optional replacement [`CipherCallPayload`].
    pub payload: Option<CipherCallPayload>,
    /// Optional replacement [`CipherCounterWindow`].
    pub counter_window: Option<CipherCounterWindow>,
}

/// Builds a move-only [`RelatedCipherCallSample`] materialized from `overrides.spec` (or [`build_related_cipher_call_sample_spec`]).
#[must_use]
pub fn build_related_cipher_call_sample(
    overrides: RelatedCipherCallSampleOverrides,
) -> RelatedCipherCallSample {
    let spec = overrides.spec.unwrap_or_else(|| {
        build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides::default())
    });
    let base = materialize_related_cipher_call_sample(&spec);
    RelatedCipherCallSample {
        spec: base.spec,
        params: overrides.params.unwrap_or(base.params),
        payload: overrides.payload.unwrap_or(base.payload),
        counter_window: overrides.counter_window.unwrap_or(base.counter_window),
    }
}

/// Optional field overrides for [`build_cipher_contract_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherContractRegressionCaseOverrides {
    /// Optional replacement [`RelatedCipherCallSampleSpec`].
    pub spec: Option<RelatedCipherCallSampleSpec>,
    /// Optional replacement `corrupted_slot` (`Some(Some(slot))` targets a corrupted slot; `None` defaults to `None`).
    pub corrupted_slot: Option<Option<CipherInputSlot>>,
    /// Optional replacement `corruption_seed`.
    pub corruption_seed: Option<u64>,
}

/// Builds a valid [`CipherContractRegressionCase`] defaulting to an uncorrupted [`build_related_cipher_call_sample_spec`].
#[must_use]
pub fn build_cipher_contract_regression_case(
    overrides: CipherContractRegressionCaseOverrides,
) -> CipherContractRegressionCase {
    CipherContractRegressionCase {
        spec: overrides.spec.unwrap_or_else(|| {
            build_related_cipher_call_sample_spec(RelatedCipherCallSampleSpecOverrides::default())
        }),
        corrupted_slot: overrides.corrupted_slot.unwrap_or(None),
        corruption_seed: overrides.corruption_seed.unwrap_or(0),
    }
}

/// Optional field overrides for [`build_cipher_producer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherProducerContractDepsOverrides {}

/// Builds valid [`CipherProducerContractDeps`] taking handed `member` ahead of `overrides`.
#[must_use]
pub fn build_cipher_producer_contract_deps(
    member: CipherPortHandle,
    _overrides: CipherProducerContractDepsOverrides,
) -> CipherProducerContractDeps {
    CipherProducerContractDeps { member }
}

/// Optional field overrides for [`build_cipher_producer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherProducerContractParamsOverrides {
    /// Optional replacement [`CipherIdentifier`].
    pub identifier: Option<CipherIdentifier>,
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
}

/// Builds valid [`CipherProducerContractParams`], defaulting to [`CipherIdentifier::Aes256Ctr`] and `16` `proptest` cases.
#[must_use]
pub fn build_cipher_producer_contract_params(
    overrides: CipherProducerContractParamsOverrides,
) -> CipherProducerContractParams {
    CipherProducerContractParams {
        identifier: overrides.identifier.unwrap_or(CipherIdentifier::Aes256Ctr),
        proptest_cases: overrides
            .proptest_cases
            .unwrap_or(DEFAULT_CONTRACT_PROPTEST_CASES),
    }
}

/// Optional field overrides for [`build_cipher_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherProducerContractPayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<CipherContractRegressionCase>>,
}

/// Builds a valid [`CipherProducerContractPayload`] defaulting `regression_cases` to an empty `Vec`.
#[must_use]
pub fn build_cipher_producer_contract_payload(
    overrides: CipherProducerContractPayloadOverrides,
) -> CipherProducerContractPayload {
    CipherProducerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_cipher_producer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherProducerContractSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<u64>,
}

/// Builds a valid [`CipherProducerContractSuccessReturn`] (`cases_verified = 1` by default).
#[must_use]
pub fn build_cipher_producer_contract_success_return(
    overrides: CipherProducerContractSuccessReturnOverrides,
) -> CipherProducerContractSuccessReturn {
    CipherProducerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Reusable function mock implementing [`super::CipherProducerContractFn`].
pub fn mock_run_cipher_producer_contract(
    _deps: &CipherProducerContractDeps,
    _params: CipherProducerContractParams,
    _payload: CipherProducerContractPayload,
) -> CipherProducerContractReturn {
    Ok(build_cipher_producer_contract_success_return(
        CipherProducerContractSuccessReturnOverrides::default(),
    ))
}

/// Optional field overrides for [`build_cipher_consumer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherConsumerContractDepsOverrides {}

/// Builds valid [`CipherConsumerContractDeps`] taking handed `member` ahead of `overrides`.
#[must_use]
pub fn build_cipher_consumer_contract_deps(
    member: CipherPortHandle,
    _overrides: CipherConsumerContractDepsOverrides,
) -> CipherConsumerContractDeps {
    CipherConsumerContractDeps { member }
}

/// Optional field overrides for [`build_cipher_consumer_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherConsumerContractParamsOverrides {
    /// Optional replacement [`CipherIdentifier`].
    pub identifier: Option<CipherIdentifier>,
    /// Optional replacement `proptest_cases`.
    pub proptest_cases: Option<u32>,
}

/// Builds valid [`CipherConsumerContractParams`], defaulting to [`CipherIdentifier::Aes256Ctr`] and `16` `proptest` cases.
#[must_use]
pub fn build_cipher_consumer_contract_params(
    overrides: CipherConsumerContractParamsOverrides,
) -> CipherConsumerContractParams {
    CipherConsumerContractParams {
        identifier: overrides.identifier.unwrap_or(CipherIdentifier::Aes256Ctr),
        proptest_cases: overrides
            .proptest_cases
            .unwrap_or(DEFAULT_CONTRACT_PROPTEST_CASES),
    }
}

/// Optional field overrides for [`build_cipher_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CipherConsumerContractPayloadOverrides {
    /// Optional replacement `regression_cases`.
    pub regression_cases: Option<Vec<CipherContractRegressionCase>>,
}

/// Builds a valid [`CipherConsumerContractPayload`] defaulting `regression_cases` to an empty `Vec`.
#[must_use]
pub fn build_cipher_consumer_contract_payload(
    overrides: CipherConsumerContractPayloadOverrides,
) -> CipherConsumerContractPayload {
    CipherConsumerContractPayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_cipher_consumer_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherConsumerContractSuccessReturnOverrides {
    /// Optional replacement `cases_verified`.
    pub cases_verified: Option<u64>,
}

/// Builds a valid [`CipherConsumerContractSuccessReturn`] (`cases_verified = 1` by default).
#[must_use]
pub fn build_cipher_consumer_contract_success_return(
    overrides: CipherConsumerContractSuccessReturnOverrides,
) -> CipherConsumerContractSuccessReturn {
    CipherConsumerContractSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Reusable function mock implementing [`super::CipherConsumerContractFn`].
pub fn mock_run_cipher_consumer_contract(
    _deps: &CipherConsumerContractDeps,
    _params: CipherConsumerContractParams,
    _payload: CipherConsumerContractPayload,
) -> CipherConsumerContractReturn {
    Ok(build_cipher_consumer_contract_success_return(
        CipherConsumerContractSuccessReturnOverrides::default(),
    ))
}

pub use super::mock_consumer_contract::run_cipher_consumer_contract;
pub use super::mock_producer_contract::run_cipher_producer_contract;
pub use super::mock_proptest::{
    arb_related_cipher_call_sample, arb_related_cipher_call_sample_for_plan,
    arb_related_cipher_call_sample_spec, arb_related_cipher_call_sample_spec_for_plan,
};
