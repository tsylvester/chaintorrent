//! Reusable four-slot producer-contract runner [`run_package_host_producer_contract`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use crate::declaration::{
    LoopbackRegistryProduct, LoopbackRegistryProductConstructorParams, LoopbackRegistryView,
    PackageHostOperationKind, UpstreamRegistryAvailability,
};
use crate::port::PackageHostInput;

use super::contract_producer_checks::{
    check_fingerprints, verify_alias_case, verify_loopback_semantics, verify_packument_case,
    verify_pre_run_admission, verify_producer_corpus_coverage,
};
use super::contract_types::{
    derived_seed, execution_keys_for_run, plan_params_for, select_seeded_indices,
    validate_runner_and_member,
};
use super::dispatch::call_package_host;
use super::interface::{
    PackageHostCallParams, PackageHostCallPayload, PackageHostContractRunnerDeps,
    PackageHostContractRunnerParams, PackageHostContractViolation,
    PackageHostProducerContractCheck, PackageHostProducerContractFuture,
    PackageHostProducerContractPayload, PackageHostProducerContractReport,
};

/// Reusable four-slot producer-contract runner verifying pre-run admission, accepted call dispatch across bounds and execution scopes, output receipt conformance, fingerprinting, `PR-02` order-independence, and `PR-09` canonical portability (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
pub fn run_package_host_producer_contract<'a>(
    deps: &'a PackageHostContractRunnerDeps,
    params: PackageHostContractRunnerParams,
    payload: PackageHostProducerContractPayload,
) -> PackageHostProducerContractFuture<'a> {
    Box::pin(async move {
        let corpus = payload.corpus;
        let registered = validate_runner_and_member(deps, params, &corpus)?;
        let declaration = registered.declaration().clone();
        verify_producer_corpus_coverage(&declaration, &corpus)?;
        verify_pre_run_admission(&declaration, &corpus)?;

        let mut verified_checks =
            BTreeSet::from([PackageHostProducerContractCheck::PreRunCompositionAdmission]);
        let mut cases_verified = 0_usize;
        let keys = execution_keys_for_run(&corpus.base_execution_key);
        let Some(&default_policy) = declaration.admitted_evidence_policies().iter().next() else {
            return Err(PackageHostContractViolation::EmptyCorpusCoverage {
                operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
            });
        };

        let lb_indices = select_seeded_indices(
            corpus.loopback_requests.len(),
            params.cases_per_form,
            derived_seed(params.proptest_seed, 1),
        );
        let ceilings = [
            declaration.min_pre_parse_ceiling(),
            declaration.max_pre_parse_ceiling(),
        ];
        for (ceiling_idx, ceiling) in ceilings.into_iter().enumerate() {
            let stage_key = if (ceiling_idx & 1) == 0 {
                keys[0]
            } else {
                keys[1]
            };
            let plan_params = plan_params_for(
                &declaration,
                PackageHostOperationKind::ServeLoopbackRequest,
                ceiling,
                default_policy,
                UpstreamRegistryAvailability::Available,
            );
            let call_params = PackageHostCallParams {
                identifier: params.identifier,
                plan_params,
            };
            let port_params = call_params.port_params();
            for &idx in &lb_indices {
                let view = &corpus.loopback_requests[idx];
                let product =
                    LoopbackRegistryProduct::try_new(LoopbackRegistryProductConstructorParams {
                        form_descriptor: port_params.expected_input_forms().loopback_request,
                        view: LoopbackRegistryView::InboundRequest(view.clone()),
                    })
                    .map_err(|source| {
                        PackageHostContractViolation::SampleEncoding {
                            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
                            source,
                        }
                    })?;
                let input = PackageHostInput::ServeLoopbackRequest {
                    loopback_request: product,
                };
                let output = call_package_host(
                    &deps.call_deps,
                    call_params,
                    PackageHostCallPayload {
                        idempotency_key: stage_key,
                        observed_at_unix_millis: corpus.observed_at_unix_millis,
                        input: input.clone(),
                        single_use_inputs: BTreeMap::new(),
                    },
                )
                .await
                .map_err(|source| {
                    PackageHostContractViolation::AcceptedCaseRefused {
                        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
                        source,
                    }
                })?;
                if output.output_slot() != port_params.expected_output_slot() {
                    return Err(PackageHostContractViolation::OutputFormMismatch {
                        expected_slot: port_params.expected_output_slot(),
                        actual_slot: output.output_slot(),
                    });
                }
                let verified = output
                    .decode_verified_output(port_params)
                    .map_err(|source| PackageHostContractViolation::OutputConformance {
                        operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
                        source,
                    })?;
                check_fingerprints(
                    PackageHostOperationKind::ServeLoopbackRequest,
                    &input,
                    &output,
                    &corpus,
                )?;
                verify_loopback_semantics(port_params, &view.route, &verified)?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        let mut salt = 10_u8;
        for &policy in declaration.admitted_evidence_policies() {
            let Some(queries) = corpus.alias_queries.get(&policy) else {
                return Err(PackageHostContractViolation::EmptyCorpusCoverage {
                    operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
                });
            };
            let indices = select_seeded_indices(
                queries.len(),
                params.cases_per_form,
                derived_seed(params.proptest_seed, salt),
            );
            salt = salt.wrapping_add(1);
            let call_params = PackageHostCallParams {
                identifier: params.identifier,
                plan_params: plan_params_for(
                    &declaration,
                    PackageHostOperationKind::ResolveClientEvidenceAlias,
                    declaration.min_pre_parse_ceiling(),
                    policy,
                    UpstreamRegistryAvailability::Available,
                ),
            };
            for (step, &idx) in indices.iter().enumerate() {
                let stage_key = if (step & 1) == 0 { keys[0] } else { keys[1] };
                verify_alias_case(deps, &corpus, call_params, stage_key, &queries[idx]).await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        for availability in UpstreamRegistryAvailability::ALL {
            let Some(inputs) = corpus.packument_inputs.get(&availability) else {
                return Err(PackageHostContractViolation::EmptyCorpusCoverage {
                    operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
                });
            };
            let indices = select_seeded_indices(
                inputs.len(),
                params.cases_per_form,
                derived_seed(params.proptest_seed, salt),
            );
            salt = salt.wrapping_add(1);
            let call_params = PackageHostCallParams {
                identifier: params.identifier,
                plan_params: plan_params_for(
                    &declaration,
                    PackageHostOperationKind::SynthesizePortablePackument,
                    declaration.max_pre_parse_ceiling(),
                    default_policy,
                    availability,
                ),
            };
            for (step, &idx) in indices.iter().enumerate() {
                let stage_key = if (step & 1) == 0 { keys[0] } else { keys[1] };
                verify_packument_case(deps, &corpus, call_params, stage_key, &inputs[idx]).await?;
                cases_verified = cases_verified.saturating_add(1);
            }
        }

        verified_checks.insert(PackageHostProducerContractCheck::AcceptedCallDispatch);
        verified_checks.insert(PackageHostProducerContractCheck::OutputReceiptConformance);
        verified_checks
            .insert(PackageHostProducerContractCheck::FingerprintAndPortabilitySemantics);

        Ok(PackageHostProducerContractReport {
            identifier: params.identifier,
            cases_verified,
            verified_checks,
        })
    })
}
