//! Reusable `test-support` `<Type>Overrides`, `build_*` builders, and exact-signature function mock for [`super::run_claim_verifier_port_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Formatter};
use std::future::ready;
use std::sync::Arc;

use protocol_products::key_commitment::SignatureSchemeId;

use crate::call::{
    ClaimVerifierCallDeps, ClaimVerifierCallDepsOverrides, ClaimVerifierConsumerContractPayload,
    ClaimVerifierConsumerContractPayloadOverrides, ClaimVerifierConsumerContractSuccessReturn,
    ClaimVerifierConsumerContractSuccessReturnOverrides, build_claim_verifier_call_deps,
    build_claim_verifier_consumer_contract_payload,
    build_claim_verifier_consumer_contract_success_return,
};
use crate::declaration::{
    CalldataVerifierPublicKey, CalldataVerifierPublicKeyConstructorParamsOverrides,
    ClaimVerifierCallContext, ClaimVerifierCallContextConstructorParamsOverrides,
    ClaimVerifierIdentifier, ClaimVerifierMemberDeclaration,
    ClaimVerifierMemberDeclarationConstructorParamsOverrides, ClaimVerifierOperationKind,
    ClaimVerifierPayload, ClaimVerifierPayloadOverrides, ClaimVerifierPlanParams,
    ClaimVerifierPlanParamsConstructorParamsOverrides, VerifierKeyQueryInput,
    VerifierKeyQueryInputConstructorParamsOverrides, VerifierKeySet,
    VerifierKeySetConstructorParamsOverrides, VerifierKeyStatus,
    build_calldata_verifier_public_key, build_claim_verifier_call_context,
    build_claim_verifier_member_declaration, build_claim_verifier_payload,
    build_claim_verifier_plan_params, build_verifier_key_query_input, build_verifier_key_record,
    build_verifier_key_set,
};
use crate::port::IClaimVerifierPort;

use super::interface::{ClaimVerifierOuterEdgeRefusalKind, ClaimVerifierSubstituteServiceMode};
use super::interface_contract::{
    ClaimVerifierPortContractDeps, ClaimVerifierPortContractFn, ClaimVerifierPortContractFuture,
    ClaimVerifierPortContractParams, ClaimVerifierPortContractPayload,
    ClaimVerifierPortContractSuccessReturn, ClaimVerifierPortKeyLifecycleCase,
    ClaimVerifierPortKeyQueryCase, ClaimVerifierPortLifecycleOutcome,
    ClaimVerifierPortOuterEdgeRefusalCase, ClaimVerifierPortRoundTripCase,
};
use super::mock::{
    ClaimVerifierPortSubstituteConstructorParamsOverrides, ClaimVerifierPortSubstituteOverrides,
    build_claim_verifier_port_substitute, build_claim_verifier_port_substitute_constructor_params,
    build_default_classical_registered_key,
};

/// Optional field overrides for [`build_claim_verifier_port_contract_deps`].
#[derive(Clone, Default)]
pub struct ClaimVerifierPortContractDepsOverrides {
    /// Optional replacement healthy [`ClaimVerifierCallDeps`].
    pub call_deps: Option<ClaimVerifierCallDeps>,
    /// Optional replacement map of outer-edge refusal collaborators keyed by [`ClaimVerifierOuterEdgeRefusalKind`].
    pub outer_edge_refusal_deps:
        Option<BTreeMap<ClaimVerifierOuterEdgeRefusalKind, ClaimVerifierCallDeps>>,
}

impl Debug for ClaimVerifierPortContractDepsOverrides {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let refusal_keys: Option<Vec<ClaimVerifierOuterEdgeRefusalKind>> = self
            .outer_edge_refusal_deps
            .as_ref()
            .map(|map| map.keys().copied().collect());
        f.debug_struct("ClaimVerifierPortContractDepsOverrides")
            .field("call_deps", &self.call_deps)
            .field("outer_edge_refusal_deps", &refusal_keys)
            .finish()
    }
}

/// Builds valid [`ClaimVerifierPortContractDeps`] wired to a default `Healthy` [`super::ClaimVerifierPortSubstitute`] and one substitute per [`ClaimVerifierOuterEdgeRefusalKind`].
#[must_use]
pub fn build_claim_verifier_port_contract_deps(
    overrides: ClaimVerifierPortContractDepsOverrides,
) -> ClaimVerifierPortContractDeps {
    let call_deps = overrides.call_deps.unwrap_or_else(|| {
        let sub =
            build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides::default());
        let port: Arc<dyn IClaimVerifierPort> = Arc::new(sub);
        build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
            members: Some(BTreeMap::from([(ClaimVerifierIdentifier::Attestor, port)])),
        })
    });
    let outer_edge_refusal_deps = overrides.outer_edge_refusal_deps.unwrap_or_else(|| {
        ClaimVerifierOuterEdgeRefusalKind::ALL
            .into_iter()
            .map(|refusal_kind| {
                let refusal_sub =
                    build_claim_verifier_port_substitute(ClaimVerifierPortSubstituteOverrides {
                        constructor_params: Some(
                            build_claim_verifier_port_substitute_constructor_params(
                                ClaimVerifierPortSubstituteConstructorParamsOverrides {
                                    service_mode: Some(
                                        ClaimVerifierSubstituteServiceMode::from_outer_edge_refusal(
                                            refusal_kind,
                                        ),
                                    ),
                                    ..Default::default()
                                },
                            ),
                        ),
                    });
                let refusal_port: Arc<dyn IClaimVerifierPort> = Arc::new(refusal_sub);
                let deps = build_claim_verifier_call_deps(ClaimVerifierCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        ClaimVerifierIdentifier::Attestor,
                        refusal_port,
                    )])),
                });
                (refusal_kind, deps)
            })
            .collect()
    });
    ClaimVerifierPortContractDeps {
        call_deps,
        outer_edge_refusal_deps,
    }
}

/// Optional field overrides for [`build_claim_verifier_port_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierPortContractParamsOverrides {
    /// Optional replacement [`ClaimVerifierMemberDeclaration`].
    pub declaration: Option<ClaimVerifierMemberDeclaration>,
    /// Optional replacement bound signature schemes (`None` defaults to `declaration.required_signature_schemes().clone()`).
    pub bound_signature_schemes: Option<BTreeSet<SignatureSchemeId>>,
}

/// Builds valid [`ClaimVerifierPortContractParams`], defaulting omitted `bound_signature_schemes` to `declaration.required_signature_schemes().clone()`.
#[must_use]
pub fn build_claim_verifier_port_contract_params(
    overrides: ClaimVerifierPortContractParamsOverrides,
) -> ClaimVerifierPortContractParams {
    let declaration = overrides.declaration.unwrap_or_else(|| {
        build_claim_verifier_member_declaration(
            ClaimVerifierMemberDeclarationConstructorParamsOverrides::default(),
        )
    });
    let bound_signature_schemes = overrides
        .bound_signature_schemes
        .unwrap_or_else(|| declaration.required_signature_schemes().clone());
    ClaimVerifierPortContractParams {
        declaration,
        bound_signature_schemes,
    }
}

/// Optional field overrides for [`build_claim_verifier_port_key_query_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierPortKeyQueryCaseOverrides {
    /// Optional replacement `QueryKeys` [`ClaimVerifierPlanParams`].
    pub plan_params: Option<ClaimVerifierPlanParams>,
    /// Optional replacement [`ClaimVerifierCallContext`].
    pub call_context: Option<ClaimVerifierCallContext>,
    /// Optional replacement [`VerifierKeyQueryInput`].
    pub query_input: Option<VerifierKeyQueryInput>,
    /// Optional replacement expected [`VerifierKeyStatus`] set.
    pub expected_statuses: Option<BTreeSet<VerifierKeyStatus>>,
    /// Optional replacement expected [`SignatureSchemeId`] set.
    pub expected_schemes: Option<BTreeSet<SignatureSchemeId>>,
}

/// Builds a valid [`ClaimVerifierPortKeyQueryCase`] expecting the default active `MlDsa87` key.
#[must_use]
pub fn build_claim_verifier_port_key_query_case(
    overrides: ClaimVerifierPortKeyQueryCaseOverrides,
) -> ClaimVerifierPortKeyQueryCase {
    ClaimVerifierPortKeyQueryCase {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
                operation_kind: Some(ClaimVerifierOperationKind::QueryKeys),
                ..Default::default()
            })
        }),
        call_context: overrides.call_context.unwrap_or_else(|| {
            build_claim_verifier_call_context(
                ClaimVerifierCallContextConstructorParamsOverrides::default(),
            )
        }),
        query_input: overrides.query_input.unwrap_or_else(|| {
            build_verifier_key_query_input(
                VerifierKeyQueryInputConstructorParamsOverrides::default(),
            )
        }),
        expected_statuses: overrides
            .expected_statuses
            .unwrap_or_else(|| BTreeSet::from([VerifierKeyStatus::Active])),
        expected_schemes: overrides
            .expected_schemes
            .unwrap_or_else(|| BTreeSet::from([SignatureSchemeId::MlDsa87])),
    }
}

/// Optional field overrides for [`build_claim_verifier_port_round_trip_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierPortRoundTripCaseOverrides {
    /// Optional replacement `RequestVoucher` [`ClaimVerifierPlanParams`].
    pub request_plan_params: Option<ClaimVerifierPlanParams>,
    /// Optional replacement move-only `VoucherRequest` [`ClaimVerifierPayload`].
    pub request_payload: Option<ClaimVerifierPayload>,
    /// Optional replacement `VerifyVoucher` [`ClaimVerifierPlanParams`].
    pub verify_plan_params: Option<ClaimVerifierPlanParams>,
    /// Optional replacement verification [`ClaimVerifierCallContext`].
    pub verify_call_context: Option<ClaimVerifierCallContext>,
    /// Optional replacement [`VerifierKeySet`].
    pub registered_keys: Option<VerifierKeySet>,
    /// Optional replacement PQ [`CalldataVerifierPublicKey`].
    pub pq_calldata_public_key: Option<CalldataVerifierPublicKey>,
    /// Optional replacement `Option<CalldataVerifierPublicKey>` for classical dual verification.
    pub classical_calldata_public_key: Option<Option<CalldataVerifierPublicKey>>,
}

/// Builds a valid move-only [`ClaimVerifierPortRoundTripCase`] aligned with the default `Healthy` substitute.
#[must_use]
pub fn build_claim_verifier_port_round_trip_case(
    overrides: ClaimVerifierPortRoundTripCaseOverrides,
) -> ClaimVerifierPortRoundTripCase {
    let classical_reg = build_default_classical_registered_key();
    ClaimVerifierPortRoundTripCase {
        request_plan_params: overrides.request_plan_params.unwrap_or_else(|| {
            build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
                operation_kind: Some(ClaimVerifierOperationKind::RequestVoucher),
                ..Default::default()
            })
        }),
        request_payload: overrides.request_payload.unwrap_or_else(|| {
            build_claim_verifier_payload(ClaimVerifierPayloadOverrides::default())
        }),
        verify_plan_params: overrides.verify_plan_params.unwrap_or_else(|| {
            build_claim_verifier_plan_params(ClaimVerifierPlanParamsConstructorParamsOverrides {
                operation_kind: Some(ClaimVerifierOperationKind::VerifyVoucher),
                ..Default::default()
            })
        }),
        verify_call_context: overrides.verify_call_context.unwrap_or_else(|| {
            build_claim_verifier_call_context(
                ClaimVerifierCallContextConstructorParamsOverrides::default(),
            )
        }),
        registered_keys: overrides.registered_keys.unwrap_or_else(|| {
            build_verifier_key_set(VerifierKeySetConstructorParamsOverrides {
                records: Some(vec![
                    build_verifier_key_record(Default::default()),
                    classical_reg.record,
                ]),
            })
        }),
        pq_calldata_public_key: overrides.pq_calldata_public_key.unwrap_or_else(|| {
            build_calldata_verifier_public_key(
                CalldataVerifierPublicKeyConstructorParamsOverrides::default(),
            )
        }),
        classical_calldata_public_key: overrides
            .classical_calldata_public_key
            .unwrap_or(Some(classical_reg.calldata_public_key)),
    }
}

/// Optional field overrides for [`build_claim_verifier_port_key_lifecycle_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierPortKeyLifecycleCaseOverrides {
    /// Optional replacement expected [`ClaimVerifierPortLifecycleOutcome`].
    pub expected_outcome: Option<ClaimVerifierPortLifecycleOutcome>,
    /// Optional replacement [`ClaimVerifierPlanParams`].
    pub plan_params: Option<ClaimVerifierPlanParams>,
    /// Optional replacement move-only [`ClaimVerifierPayload`].
    pub payload: Option<ClaimVerifierPayload>,
}

/// Builds a valid move-only [`ClaimVerifierPortKeyLifecycleCase`].
#[must_use]
pub fn build_claim_verifier_port_key_lifecycle_case(
    overrides: ClaimVerifierPortKeyLifecycleCaseOverrides,
) -> ClaimVerifierPortKeyLifecycleCase {
    ClaimVerifierPortKeyLifecycleCase {
        expected_outcome: overrides
            .expected_outcome
            .unwrap_or(ClaimVerifierPortLifecycleOutcome::Admitted),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_claim_verifier_plan_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides::default(),
            )
        }),
        payload: overrides.payload.unwrap_or_else(|| {
            build_claim_verifier_payload(ClaimVerifierPayloadOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_claim_verifier_port_outer_edge_refusal_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierPortOuterEdgeRefusalCaseOverrides {
    /// Optional replacement [`ClaimVerifierOuterEdgeRefusalKind`].
    pub refusal_kind: Option<ClaimVerifierOuterEdgeRefusalKind>,
    /// Optional replacement [`ClaimVerifierPlanParams`].
    pub plan_params: Option<ClaimVerifierPlanParams>,
    /// Optional replacement move-only [`ClaimVerifierPayload`].
    pub payload: Option<ClaimVerifierPayload>,
}

/// Builds a valid move-only [`ClaimVerifierPortOuterEdgeRefusalCase`].
#[must_use]
pub fn build_claim_verifier_port_outer_edge_refusal_case(
    overrides: ClaimVerifierPortOuterEdgeRefusalCaseOverrides,
) -> ClaimVerifierPortOuterEdgeRefusalCase {
    ClaimVerifierPortOuterEdgeRefusalCase {
        refusal_kind: overrides
            .refusal_kind
            .unwrap_or(ClaimVerifierOuterEdgeRefusalKind::TransportTimeout),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_claim_verifier_plan_params(
                ClaimVerifierPlanParamsConstructorParamsOverrides::default(),
            )
        }),
        payload: overrides.payload.unwrap_or_else(|| {
            build_claim_verifier_payload(ClaimVerifierPayloadOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_claim_verifier_port_contract_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClaimVerifierPortContractPayloadOverrides {
    /// Optional replacement three-section [`ClaimVerifierConsumerContractPayload`].
    pub consumer_contract_payload: Option<ClaimVerifierConsumerContractPayload>,
    /// Optional replacement key-query case list.
    pub key_query_cases: Option<Vec<ClaimVerifierPortKeyQueryCase>>,
    /// Optional replacement round-trip case list.
    pub round_trip_cases: Option<Vec<ClaimVerifierPortRoundTripCase>>,
    /// Optional replacement key-lifecycle case list.
    pub key_lifecycle_cases: Option<Vec<ClaimVerifierPortKeyLifecycleCase>>,
    /// Optional replacement outer-edge refusal case list covering all four [`ClaimVerifierOuterEdgeRefusalKind`] variants.
    pub outer_edge_refusal_cases: Option<Vec<ClaimVerifierPortOuterEdgeRefusalCase>>,
}

/// Builds a valid move-only [`ClaimVerifierPortContractPayload`] with non-empty defaults across all five sections and complete outer-edge refusal coverage.
#[must_use]
pub fn build_claim_verifier_port_contract_payload(
    overrides: ClaimVerifierPortContractPayloadOverrides,
) -> ClaimVerifierPortContractPayload {
    ClaimVerifierPortContractPayload {
        consumer_contract_payload: overrides.consumer_contract_payload.unwrap_or_else(|| {
            build_claim_verifier_consumer_contract_payload(
                ClaimVerifierConsumerContractPayloadOverrides::default(),
            )
        }),
        key_query_cases: overrides.key_query_cases.unwrap_or_else(|| {
            vec![build_claim_verifier_port_key_query_case(
                ClaimVerifierPortKeyQueryCaseOverrides::default(),
            )]
        }),
        round_trip_cases: overrides.round_trip_cases.unwrap_or_else(|| {
            vec![build_claim_verifier_port_round_trip_case(
                ClaimVerifierPortRoundTripCaseOverrides::default(),
            )]
        }),
        key_lifecycle_cases: overrides.key_lifecycle_cases.unwrap_or_else(|| {
            vec![build_claim_verifier_port_key_lifecycle_case(
                ClaimVerifierPortKeyLifecycleCaseOverrides::default(),
            )]
        }),
        outer_edge_refusal_cases: overrides.outer_edge_refusal_cases.unwrap_or_else(|| {
            ClaimVerifierOuterEdgeRefusalKind::ALL
                .into_iter()
                .map(|refusal_kind| {
                    build_claim_verifier_port_outer_edge_refusal_case(
                        ClaimVerifierPortOuterEdgeRefusalCaseOverrides {
                            refusal_kind: Some(refusal_kind),
                            ..Default::default()
                        },
                    )
                })
                .collect()
        }),
    }
}

/// Optional field overrides for [`build_claim_verifier_port_contract_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ClaimVerifierPortContractSuccessReturnOverrides {
    /// Optional replacement consumer-contract verified count summary.
    pub consumer_contract: Option<ClaimVerifierConsumerContractSuccessReturn>,
    /// Optional replacement verified key-query case count.
    pub key_query_cases_verified: Option<usize>,
    /// Optional replacement verified round-trip case count.
    pub round_trip_cases_verified: Option<usize>,
    /// Optional replacement verified key-lifecycle case count.
    pub key_lifecycle_cases_verified: Option<usize>,
    /// Optional replacement verified outer-edge refusal case count.
    pub outer_edge_refusal_cases_verified: Option<usize>,
}

/// Builds a valid [`ClaimVerifierPortContractSuccessReturn`].
#[must_use]
pub fn build_claim_verifier_port_contract_success_return(
    overrides: ClaimVerifierPortContractSuccessReturnOverrides,
) -> ClaimVerifierPortContractSuccessReturn {
    ClaimVerifierPortContractSuccessReturn {
        consumer_contract: overrides.consumer_contract.unwrap_or_else(|| {
            build_claim_verifier_consumer_contract_success_return(
                ClaimVerifierConsumerContractSuccessReturnOverrides::default(),
            )
        }),
        key_query_cases_verified: overrides.key_query_cases_verified.unwrap_or(1),
        round_trip_cases_verified: overrides.round_trip_cases_verified.unwrap_or(1),
        key_lifecycle_cases_verified: overrides.key_lifecycle_cases_verified.unwrap_or(1),
        outer_edge_refusal_cases_verified: overrides
            .outer_edge_refusal_cases_verified
            .unwrap_or(ClaimVerifierOuterEdgeRefusalKind::ALL.len()),
    }
}

/// Standalone function mock matching [`ClaimVerifierPortContractFn`] with identical signature, identical return type, and zero extra parameters.
pub fn mock_run_claim_verifier_port_contract<'a>(
    _deps: &'a ClaimVerifierPortContractDeps,
    _params: ClaimVerifierPortContractParams,
    _payload: ClaimVerifierPortContractPayload,
) -> ClaimVerifierPortContractFuture<'a> {
    Box::pin(ready(Ok(
        build_claim_verifier_port_contract_success_return(
            ClaimVerifierPortContractSuccessReturnOverrides::default(),
        ),
    )))
}

const _: ClaimVerifierPortContractFn = mock_run_claim_verifier_port_contract;
