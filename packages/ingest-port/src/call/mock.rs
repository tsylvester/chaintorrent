//! Reusable `test-support` builders (`*Overrides` and `build_*`) and standalone function mocks implementing the family call and contract-runner `Fn` aliases for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, StageIdempotencyKey,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AttestationVerificationQueryView, AttestationVerificationQueryViewOverrides,
    EscrowProvenanceInputView, EscrowProvenanceInputViewOverrides,
    EscrowProvenanceProductConstructorParamsOverrides, IngestAttestationSchemePolicy,
    IngestFormConformanceCheck, IngestFormProductSample, IngestIdentifier, IngestMemberDeclaration,
    IngestMemberDeclarationConstructorParamsOverrides, IngestOperationKind, IngestStagePlanParams,
    IngestStagePlanParamsOverrides, ReleaseAttestationFormDescriptor,
    ReleaseAttestationProductConstructorParamsOverrides, TarballFetchRequestView,
    TarballFetchRequestViewOverrides, UpstreamTarballProductConstructorParamsOverrides,
    build_attestation_verification_query_view, build_escrow_provenance_input_view,
    build_escrow_provenance_product, build_ingest_member_declaration,
    build_ingest_stage_plan_params, build_release_attestation_product,
    build_tarball_fetch_request_view, build_upstream_tarball_product,
    persisted_ingest_form_regression_cases,
};
use crate::error::{IngestError, RecoverableRefusalIngestErrorParams};
use crate::port::{
    IIngestPort, IngestCallFuture, IngestInput, IngestInvocationEnvelope, IngestOutput,
    IngestOutputFormDescriptor, IngestPortParams,
};

use super::interface::{
    IngestCallDeps, IngestCallParams, IngestCallPayload, IngestConsumerContractCheck,
    IngestConsumerContractDeps, IngestConsumerContractFuture, IngestConsumerContractParams,
    IngestConsumerContractPayload, IngestConsumerContractSuccess, IngestConsumerRegressionCase,
    IngestContractSeedCorpus, IngestProducerContractCheck, IngestProducerContractDeps,
    IngestProducerContractFuture, IngestProducerContractParams, IngestProducerContractPayload,
    IngestProducerContractSuccess, IngestRegisteredMember,
};

const DEFAULT_INNER_CORRELATION_FILL_BYTE: u8 = 0x33;
const DEFAULT_PRODUCER_PROPTEST_SEED: [u8; 32] = [0xA5_u8; 32];
const DEFAULT_CONSUMER_PROPTEST_SEED: [u8; 32] = [0x5A_u8; 32];
const DEFAULT_CASES_PER_FORM: u32 = 2;

/// Optional field overrides for [`build_ingest_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestRegisteredMemberOverrides {
    /// Optional replacement validated [`IngestMemberDeclaration`].
    pub declaration: Option<IngestMemberDeclaration>,
}

/// Builds a valid [`IngestRegisteredMember`] taking the handed `port` collaborator ahead of `overrides`.
#[must_use]
pub fn build_ingest_registered_member(
    port: Arc<dyn IIngestPort>,
    overrides: IngestRegisteredMemberOverrides,
) -> IngestRegisteredMember {
    IngestRegisteredMember {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_ingest_member_declaration(
                IngestMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        port,
    }
}

/// Fieldless overrides struct for [`build_ingest_call_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IngestCallDepsOverrides {}

/// Builds [`IngestCallDeps`] taking the handed `members` map ahead of `overrides`.
#[must_use]
pub fn build_ingest_call_deps(
    members: BTreeMap<IngestIdentifier, IngestRegisteredMember>,
    overrides: IngestCallDepsOverrides,
) -> IngestCallDeps {
    let IngestCallDepsOverrides {} = overrides;
    IngestCallDeps { members }
}

/// Fieldless overrides struct for [`build_ingest_producer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IngestProducerContractDepsOverrides {}

/// Builds [`IngestProducerContractDeps`] taking the handed `member` port ahead of `overrides`.
#[must_use]
pub fn build_ingest_producer_contract_deps(
    member: Arc<dyn IIngestPort>,
    overrides: IngestProducerContractDepsOverrides,
) -> IngestProducerContractDeps {
    let IngestProducerContractDepsOverrides {} = overrides;
    IngestProducerContractDeps { member }
}

/// Fieldless overrides struct for [`build_ingest_consumer_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IngestConsumerContractDepsOverrides {}

/// Builds [`IngestConsumerContractDeps`] taking the handed `member` port ahead of `overrides`.
#[must_use]
pub fn build_ingest_consumer_contract_deps(
    member: Arc<dyn IIngestPort>,
    overrides: IngestConsumerContractDepsOverrides,
) -> IngestConsumerContractDeps {
    let IngestConsumerContractDepsOverrides {} = overrides;
    IngestConsumerContractDeps { member }
}

/// Optional field overrides for [`build_ingest_call_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IngestCallParamsOverrides {
    /// Optional replacement upstream ingest member identifier.
    pub identifier: Option<IngestIdentifier>,
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<IngestStagePlanParams>,
}

/// Builds valid [`IngestCallParams`] targeting [`IngestIdentifier::Npm`] and default fetch plan parameters.
#[must_use]
pub fn build_ingest_call_params(overrides: IngestCallParamsOverrides) -> IngestCallParams {
    IngestCallParams {
        identifier: overrides.identifier.unwrap_or(IngestIdentifier::Npm),
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_ingest_stage_plan_params(IngestStagePlanParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_ingest_call_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestCallPayloadOverrides {
    /// Optional replacement run- and stage-scoped idempotency key.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement read-only invocation envelope.
    pub envelope: Option<IngestInvocationEnvelope>,
}

/// Builds a valid [`IngestCallPayload`] carrying a `StageExecution` key and a fresh tarball fetch request.
#[must_use]
pub fn build_ingest_call_payload(overrides: IngestCallPayloadOverrides) -> IngestCallPayload {
    IngestCallPayload {
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        envelope: overrides.envelope.unwrap_or_else(|| {
            IngestInvocationEnvelope::Fresh(IngestInput::TarballFetchRequest(
                build_upstream_tarball_product(
                    UpstreamTarballProductConstructorParamsOverrides::default(),
                ),
            ))
        }),
    }
}

/// Optional field overrides for [`build_ingest_contract_seed_corpus`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestContractSeedCorpusOverrides {
    /// Optional replacement tarball fetch request views.
    pub tarball_requests: Option<Vec<TarballFetchRequestView>>,
    /// Optional replacement release-attestation query views keyed by scheme policy.
    pub attestation_queries:
        Option<BTreeMap<IngestAttestationSchemePolicy, Vec<AttestationVerificationQueryView>>>,
    /// Optional replacement escrow provenance input views keyed by scheme policy.
    pub escrow_inputs:
        Option<BTreeMap<IngestAttestationSchemePolicy, Vec<EscrowProvenanceInputView>>>,
    /// Optional replacement `StageExecution`-scoped idempotency key.
    pub stage_execution_key: Option<StageIdempotencyKey>,
    /// Optional replacement `InnerFamilyCall`-scoped idempotency key.
    pub inner_call_key: Option<StageIdempotencyKey>,
}

/// Builds a complete [`IngestContractSeedCorpus`] covering all operations and both admitted attestation scheme policies.
#[must_use]
pub fn build_ingest_contract_seed_corpus(
    overrides: IngestContractSeedCorpusOverrides,
) -> IngestContractSeedCorpus {
    let tarball_requests = overrides.tarball_requests.unwrap_or_else(|| {
        vec![build_tarball_fetch_request_view(
            TarballFetchRequestViewOverrides::default(),
        )]
    });
    let attestation_queries = overrides.attestation_queries.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        for policy in IngestAttestationSchemePolicy::ALL {
            map.insert(
                policy,
                vec![build_attestation_verification_query_view(
                    AttestationVerificationQueryViewOverrides::default(),
                )],
            );
        }
        map
    });
    let escrow_inputs = overrides.escrow_inputs.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        for policy in IngestAttestationSchemePolicy::ALL {
            let validated_attestation = build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides {
                    form_descriptor: Some(ReleaseAttestationFormDescriptor::ValidatedAttestation {
                        source_id: IngestIdentifier::Npm,
                        namespace: IngestIdentifier::Npm.namespace(),
                        scheme_policy: policy,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    }),
                    view: None,
                },
            );
            map.insert(
                policy,
                vec![build_escrow_provenance_input_view(
                    EscrowProvenanceInputViewOverrides {
                        validated_attestation: Some(validated_attestation),
                        ..EscrowProvenanceInputViewOverrides::default()
                    },
                )],
            );
        }
        map
    });
    let stage_execution_key = overrides.stage_execution_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        })
    });
    let inner_call_key = overrides.inner_call_key.unwrap_or_else(|| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
            correlation_id: Some([DEFAULT_INNER_CORRELATION_FILL_BYTE; CORRELATION_ID_BYTE_LENGTH]),
            ..StageIdempotencyKeyConstructorParamsOverrides::default()
        })
    });
    IngestContractSeedCorpus {
        tarball_requests,
        attestation_queries,
        escrow_inputs,
        stage_execution_key,
        inner_call_key,
    }
}

/// Optional field overrides for [`build_ingest_consumer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestConsumerRegressionCaseOverrides {
    /// Optional replacement ingest operation kind.
    pub operation_kind: Option<IngestOperationKind>,
    /// Optional replacement attestation signature-scheme policy.
    pub scheme_policy: Option<IngestAttestationSchemePolicy>,
    /// Optional replacement malformed boundary input.
    pub malformed_input: Option<IngestInput>,
    /// Optional replacement execution-scoped idempotency key.
    pub stage_idempotency_key: Option<StageIdempotencyKey>,
}

fn default_malformed_tarball_input() -> IngestInput {
    for case in persisted_ingest_form_regression_cases() {
        if case.check == IngestFormConformanceCheck::MalformedEncodingRefusal
            && let IngestFormProductSample::UpstreamTarball(product) = case.sample
        {
            return IngestInput::TarballFetchRequest(product);
        }
    }
    IngestInput::TarballFetchRequest(build_upstream_tarball_product(
        UpstreamTarballProductConstructorParamsOverrides::default(),
    ))
}

/// Builds a deterministic [`IngestConsumerRegressionCase`] wrapping a persisted malformed tarball request under an accepted form descriptor.
#[must_use]
pub fn build_ingest_consumer_regression_case(
    overrides: IngestConsumerRegressionCaseOverrides,
) -> IngestConsumerRegressionCase {
    IngestConsumerRegressionCase {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(IngestOperationKind::FetchUpstreamTarball),
        scheme_policy: overrides
            .scheme_policy
            .unwrap_or(IngestAttestationSchemePolicy::EcdsaP256Only),
        malformed_input: overrides
            .malformed_input
            .unwrap_or_else(default_malformed_tarball_input),
        stage_idempotency_key: overrides.stage_idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_ingest_producer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestProducerContractParamsOverrides {
    /// Optional replacement validated member declaration.
    pub declaration: Option<IngestMemberDeclaration>,
    /// Optional replacement interior cases per form count.
    pub cases_per_form: Option<u32>,
    /// Optional replacement deterministic `32`-byte `proptest` seed.
    pub proptest_seed: Option<[u8; 32]>,
}

/// Builds valid [`IngestProducerContractParams`].
#[must_use]
pub fn build_ingest_producer_contract_params(
    overrides: IngestProducerContractParamsOverrides,
) -> IngestProducerContractParams {
    IngestProducerContractParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_ingest_member_declaration(
                IngestMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        cases_per_form: overrides.cases_per_form.unwrap_or(DEFAULT_CASES_PER_FORM),
        proptest_seed: overrides
            .proptest_seed
            .unwrap_or(DEFAULT_PRODUCER_PROPTEST_SEED),
    }
}

/// Optional field overrides for [`build_ingest_producer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestProducerContractPayloadOverrides {
    /// Optional replacement seed corpus.
    pub corpus: Option<IngestContractSeedCorpus>,
}

/// Builds valid [`IngestProducerContractPayload`].
#[must_use]
pub fn build_ingest_producer_contract_payload(
    overrides: IngestProducerContractPayloadOverrides,
) -> IngestProducerContractPayload {
    IngestProducerContractPayload {
        corpus: overrides.corpus.unwrap_or_else(|| {
            build_ingest_contract_seed_corpus(IngestContractSeedCorpusOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_ingest_producer_contract_success`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestProducerContractSuccessOverrides {
    /// Optional replacement verified producer case count.
    pub cases_verified: Option<usize>,
    /// Optional replacement set of verified producer contract checks.
    pub verified_checks: Option<BTreeSet<IngestProducerContractCheck>>,
}

/// Builds a valid [`IngestProducerContractSuccess`] recording all producer checks verified.
#[must_use]
pub fn build_ingest_producer_contract_success(
    overrides: IngestProducerContractSuccessOverrides,
) -> IngestProducerContractSuccess {
    IngestProducerContractSuccess {
        cases_verified: overrides.cases_verified.unwrap_or(1),
        verified_checks: overrides.verified_checks.unwrap_or_else(|| {
            BTreeSet::from([
                IngestProducerContractCheck::PreRunCompositionAdmission,
                IngestProducerContractCheck::MemberInvocationSuccess,
                IngestProducerContractCheck::EmittedFormAlignment,
                IngestProducerContractCheck::OutputReceiptConformance,
            ])
        }),
    }
}

/// Optional field overrides for [`build_ingest_consumer_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestConsumerContractParamsOverrides {
    /// Optional replacement validated member declaration.
    pub declaration: Option<IngestMemberDeclaration>,
    /// Optional replacement malformed cases per form count.
    pub malformed_cases_per_form: Option<u32>,
    /// Optional replacement deterministic `32`-byte `proptest` seed.
    pub proptest_seed: Option<[u8; 32]>,
}

/// Builds valid [`IngestConsumerContractParams`].
#[must_use]
pub fn build_ingest_consumer_contract_params(
    overrides: IngestConsumerContractParamsOverrides,
) -> IngestConsumerContractParams {
    IngestConsumerContractParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_ingest_member_declaration(
                IngestMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        malformed_cases_per_form: overrides
            .malformed_cases_per_form
            .unwrap_or(DEFAULT_CASES_PER_FORM),
        proptest_seed: overrides
            .proptest_seed
            .unwrap_or(DEFAULT_CONSUMER_PROPTEST_SEED),
    }
}

/// Optional field overrides for [`build_ingest_consumer_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestConsumerContractPayloadOverrides {
    /// Optional replacement seed corpus.
    pub corpus: Option<IngestContractSeedCorpus>,
    /// Optional replacement persisted consumer regression cases.
    pub persisted_regressions: Option<Vec<IngestConsumerRegressionCase>>,
}

/// Builds valid [`IngestConsumerContractPayload`] with a complete seed corpus and one persisted malformed tarball regression case.
#[must_use]
pub fn build_ingest_consumer_contract_payload(
    overrides: IngestConsumerContractPayloadOverrides,
) -> IngestConsumerContractPayload {
    IngestConsumerContractPayload {
        corpus: overrides.corpus.unwrap_or_else(|| {
            build_ingest_contract_seed_corpus(IngestContractSeedCorpusOverrides::default())
        }),
        persisted_regressions: overrides.persisted_regressions.unwrap_or_else(|| {
            vec![build_ingest_consumer_regression_case(
                IngestConsumerRegressionCaseOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_ingest_consumer_contract_success`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestConsumerContractSuccessOverrides {
    /// Optional replacement accepted case count.
    pub accepted_cases_verified: Option<usize>,
    /// Optional replacement refusal case count.
    pub refusal_cases_verified: Option<usize>,
    /// Optional replacement set of verified consumer contract checks.
    pub verified_checks: Option<BTreeSet<IngestConsumerContractCheck>>,
}

/// Builds a valid [`IngestConsumerContractSuccess`] recording all consumer checks verified.
#[must_use]
pub fn build_ingest_consumer_contract_success(
    overrides: IngestConsumerContractSuccessOverrides,
) -> IngestConsumerContractSuccess {
    IngestConsumerContractSuccess {
        accepted_cases_verified: overrides.accepted_cases_verified.unwrap_or(1),
        refusal_cases_verified: overrides.refusal_cases_verified.unwrap_or(1),
        verified_checks: overrides.verified_checks.unwrap_or_else(|| {
            BTreeSet::from([
                IngestConsumerContractCheck::RegressionFixtureReplay,
                IngestConsumerContractCheck::AcceptedFormsAndDeclaredBounds,
                IngestConsumerContractCheck::UnacceptedDescriptorVariant,
                IngestConsumerContractCheck::OutsideDeclaredBound,
                IngestConsumerContractCheck::MalformedEncodingValueDisposition,
            ])
        }),
    }
}

/// Standalone function mock implementing [`super::CallIngestFn`] with zero extra parameters, returning `Ok(IngestOutput)` aligned with `params.plan_params`.
pub fn mock_call_ingest<'a>(
    _deps: &'a IngestCallDeps,
    params: IngestCallParams,
    payload: IngestCallPayload,
) -> IngestCallFuture<'a> {
    Box::pin(async move {
        let port_params = IngestPortParams {
            plan_params: params.plan_params,
        };
        if let Err(err) = port_params.validate_protocol_forms() {
            return Err(IngestError::from_recoverable_refusal(
                RecoverableRefusalIngestErrorParams {
                    source_id: params.identifier,
                    operation_kind: params.plan_params.operation_kind,
                    stage_idempotency_key: Some(payload.stage_idempotency_key),
                    detail: err.into_recoverable_refusal_detail(),
                    unconsumed_single_use_inputs: BTreeMap::new(),
                },
            ));
        }
        let output = match port_params.expected_output_form() {
            IngestOutputFormDescriptor::VerifiedTarball(form_descriptor) => {
                IngestOutput::VerifiedUpstreamTarball(build_upstream_tarball_product(
                    UpstreamTarballProductConstructorParamsOverrides {
                        form_descriptor: Some(form_descriptor),
                        view: None,
                    },
                ))
            }
            IngestOutputFormDescriptor::ValidatedAttestation(form_descriptor) => {
                IngestOutput::ValidatedReleaseAttestation(build_release_attestation_product(
                    ReleaseAttestationProductConstructorParamsOverrides {
                        form_descriptor: Some(form_descriptor),
                        view: None,
                    },
                ))
            }
            IngestOutputFormDescriptor::EscrowRecord(form_descriptor) => {
                IngestOutput::EscrowProvenanceRecord(build_escrow_provenance_product(
                    EscrowProvenanceProductConstructorParamsOverrides {
                        form_descriptor: Some(form_descriptor),
                        view: None,
                    },
                ))
            }
        };
        Ok(output)
    })
}

/// Standalone function mock implementing [`super::RunIngestProducerContractFn`] with zero extra parameters.
pub fn mock_run_ingest_producer_contract<'a>(
    _deps: &'a IngestProducerContractDeps,
    _params: IngestProducerContractParams,
    _payload: IngestProducerContractPayload,
) -> IngestProducerContractFuture<'a> {
    Box::pin(async move {
        Ok(build_ingest_producer_contract_success(
            IngestProducerContractSuccessOverrides::default(),
        ))
    })
}

/// Standalone function mock implementing [`super::RunIngestConsumerContractFn`] with zero extra parameters.
pub fn mock_run_ingest_consumer_contract<'a>(
    _deps: &'a IngestConsumerContractDeps,
    _params: IngestConsumerContractParams,
    _payload: IngestConsumerContractPayload,
) -> IngestConsumerContractFuture<'a> {
    Box::pin(async move {
        Ok(build_ingest_consumer_contract_success(
            IngestConsumerContractSuccessOverrides::default(),
        ))
    })
}
