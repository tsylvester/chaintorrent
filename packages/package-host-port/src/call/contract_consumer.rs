//! Reusable four-slot consumer-contract runner [`run_package_host_consumer_contract`] for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use crate::declaration::{
    ClientEvidenceAliasProduct, ClientEvidenceAliasProductConstructorParams,
    ClientEvidenceAliasView, PackageHostMemberDeclaration, PackageHostOperationKind,
    PortablePackumentProduct, PortablePackumentProductConstructorParams, PortablePackumentView,
    UpstreamRegistryAvailability, arb_malformed_client_evidence_alias_product,
    arb_malformed_loopback_registry_product, arb_malformed_portable_packument_product,
};
use crate::port::PackageHostInput;

use super::contract_consumer_bounds::{run_outside_bound_checks, run_single_use_recovery_checks};
use super::contract_consumer_checks::{
    assert_value_refusal, run_accepted_forms_check, run_unaccepted_descriptor_and_scope_checks,
};
use super::contract_types::{
    derived_seed, execution_keys_for_run, materialize_proptest_samples, plan_params_for,
    validate_runner_and_member,
};
use super::interface::{
    PackageHostCallParams, PackageHostCallPayload, PackageHostConsumerContractCheck,
    PackageHostConsumerContractFuture, PackageHostConsumerContractPayload,
    PackageHostConsumerContractReport, PackageHostContractRunnerDeps,
    PackageHostContractRunnerParams, PackageHostContractSeedCorpus, PackageHostContractViolation,
};

fn verify_consumer_corpus_coverage(
    declaration: &PackageHostMemberDeclaration,
    corpus: &PackageHostContractSeedCorpus,
) -> Result<(), PackageHostContractViolation> {
    if corpus.loopback_requests.is_empty() {
        return Err(PackageHostContractViolation::EmptyCorpusCoverage {
            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
        });
    }
    for &policy in declaration.admitted_evidence_policies() {
        if corpus.alias_queries.get(&policy).is_none_or(Vec::is_empty)
            || corpus
                .competing_alias_queries
                .get(&policy)
                .is_none_or(Vec::is_empty)
        {
            return Err(PackageHostContractViolation::EmptyCorpusCoverage {
                operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
            });
        }
    }
    for availability in UpstreamRegistryAvailability::ALL {
        if corpus
            .packument_inputs
            .get(&availability)
            .is_none_or(Vec::is_empty)
        {
            return Err(PackageHostContractViolation::EmptyCorpusCoverage {
                operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
            });
        }
    }
    if corpus.dangling_online_packument_inputs.is_empty() {
        return Err(PackageHostContractViolation::EmptyCorpusCoverage {
            operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
        });
    }
    Ok(())
}

/// Reusable four-slot consumer-contract runner replaying persisted regressions ahead of seeded `proptest` malformed samples, verifying accepted forms, unaccepted descriptor/scope refusals, outside-bound refusals, competing `PR-02` roots, dangling online `PR-09` packuments, and single-use pre-effect move recovery (`XA-01`, `PR-01`, `PR-02`, `PR-09`).
pub fn run_package_host_consumer_contract<'a>(
    deps: &'a PackageHostContractRunnerDeps,
    params: PackageHostContractRunnerParams,
    payload: PackageHostConsumerContractPayload,
) -> PackageHostConsumerContractFuture<'a> {
    Box::pin(async move {
        let corpus = payload.corpus;
        let registered = validate_runner_and_member(deps, params, &corpus)?;
        let declaration = registered.declaration().clone();
        verify_consumer_corpus_coverage(&declaration, &corpus)?;

        let mut verified_checks = BTreeSet::new();
        let mut refusal_cases_verified = 0_usize;
        let keys = execution_keys_for_run(&corpus.base_execution_key);
        let stage_key = keys[0];
        let Some(&default_policy) = declaration.admitted_evidence_policies().iter().next() else {
            return Err(PackageHostContractViolation::EmptyCorpusCoverage {
                operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
            });
        };

        // 1. Replay persisted regression cases ahead of new seeded proptest samples
        for regression in payload.persisted_regressions {
            let call_params = PackageHostCallParams {
                identifier: params.identifier,
                plan_params: regression.plan_params,
            };
            let _ = assert_value_refusal(
                deps,
                PackageHostConsumerContractCheck::PersistedRegressionReplay,
                call_params,
                PackageHostCallPayload {
                    idempotency_key: regression.idempotency_key,
                    observed_at_unix_millis: regression.observed_at_unix_millis,
                    input: regression.malformed_input,
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await?;
            refusal_cases_verified = refusal_cases_verified.saturating_add(1);
        }
        verified_checks.insert(PackageHostConsumerContractCheck::PersistedRegressionReplay);

        // 2. Accepted forms and declared bounds
        let accepted_cases_verified = run_accepted_forms_check(
            deps,
            params,
            &declaration,
            &corpus,
            default_policy,
            stage_key,
        )
        .await?;
        verified_checks.insert(PackageHostConsumerContractCheck::AcceptedFormsAndBounds);

        // 3. Unaccepted closed descriptor variants & disallowed idempotency scopes
        refusal_cases_verified = refusal_cases_verified.saturating_add(
            run_unaccepted_descriptor_and_scope_checks(
                deps,
                params,
                &declaration,
                &corpus,
                default_policy,
                stage_key,
            )
            .await?,
        );
        verified_checks.insert(PackageHostConsumerContractCheck::UnacceptedDescriptorRefusal);

        // 4. Outside declared pre-parse ceiling bounds & mismatched inbound descriptor ceiling
        refusal_cases_verified = refusal_cases_verified.saturating_add(
            run_outside_bound_checks(
                deps,
                params,
                &declaration,
                &corpus,
                default_policy,
                stage_key,
            )
            .await?,
        );
        verified_checks.insert(PackageHostConsumerContractCheck::OutsideDeclaredBound);

        // 5. Shrinking malformed proptest samples (materialized synchronously ahead of .await), competing PR-02 alias queries, and dangling online PR-09 packuments
        let mal_check = PackageHostConsumerContractCheck::MalformedOrCompetingValueDisposition;
        let lb_plan = plan_params_for(
            &declaration,
            PackageHostOperationKind::ServeLoopbackRequest,
            declaration.min_pre_parse_ceiling(),
            default_policy,
            UpstreamRegistryAvailability::Available,
        );
        let lb_call = PackageHostCallParams {
            identifier: params.identifier,
            plan_params: lb_plan,
        };
        let mal_loopbacks = materialize_proptest_samples(
            arb_malformed_loopback_registry_product(
                lb_call
                    .port_params()
                    .expected_input_forms()
                    .loopback_request,
            ),
            params.cases_per_form,
            derived_seed(params.proptest_seed, 41),
        );
        for bad_lb in mal_loopbacks {
            let _ = assert_value_refusal(
                deps,
                mal_check,
                lb_call,
                PackageHostCallPayload {
                    idempotency_key: stage_key,
                    observed_at_unix_millis: corpus.observed_at_unix_millis,
                    input: PackageHostInput::ServeLoopbackRequest {
                        loopback_request: bad_lb,
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await?;
            refusal_cases_verified = refusal_cases_verified.saturating_add(1);
        }

        let alias_plan = plan_params_for(
            &declaration,
            PackageHostOperationKind::ResolveClientEvidenceAlias,
            declaration.min_pre_parse_ceiling(),
            default_policy,
            UpstreamRegistryAvailability::Available,
        );
        let alias_call = PackageHostCallParams {
            identifier: params.identifier,
            plan_params: alias_plan,
        };
        let mal_aliases = materialize_proptest_samples(
            arb_malformed_client_evidence_alias_product(
                alias_call.port_params().expected_input_forms().alias_lookup,
            ),
            params.cases_per_form,
            derived_seed(params.proptest_seed, 42),
        );
        for bad_alias in mal_aliases {
            let _ = assert_value_refusal(
                deps,
                mal_check,
                alias_call,
                PackageHostCallPayload {
                    idempotency_key: stage_key,
                    observed_at_unix_millis: corpus.observed_at_unix_millis,
                    input: PackageHostInput::ResolveClientEvidenceAlias {
                        alias_lookup: bad_alias,
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await?;
            refusal_cases_verified = refusal_cases_verified.saturating_add(1);
        }

        let pack_plan = plan_params_for(
            &declaration,
            PackageHostOperationKind::SynthesizePortablePackument,
            declaration.min_pre_parse_ceiling(),
            default_policy,
            UpstreamRegistryAvailability::Available,
        );
        let pack_call = PackageHostCallParams {
            identifier: params.identifier,
            plan_params: pack_plan,
        };
        let mal_packs = materialize_proptest_samples(
            arb_malformed_portable_packument_product(
                pack_call
                    .port_params()
                    .expected_input_forms()
                    .packument_input,
            ),
            params.cases_per_form,
            derived_seed(params.proptest_seed, 43),
        );
        for bad_pack in mal_packs {
            let _ = assert_value_refusal(
                deps,
                mal_check,
                pack_call,
                PackageHostCallPayload {
                    idempotency_key: stage_key,
                    observed_at_unix_millis: corpus.observed_at_unix_millis,
                    input: PackageHostInput::SynthesizePortablePackument {
                        packument_input: bad_pack,
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await?;
            refusal_cases_verified = refusal_cases_verified.saturating_add(1);
        }

        for &policy in declaration.admitted_evidence_policies() {
            let Some(competing_queries) = corpus.competing_alias_queries.get(&policy) else {
                return Err(PackageHostContractViolation::EmptyCorpusCoverage {
                    operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
                });
            };
            let comp_call = PackageHostCallParams {
                identifier: params.identifier,
                plan_params: plan_params_for(
                    &declaration,
                    PackageHostOperationKind::ResolveClientEvidenceAlias,
                    declaration.min_pre_parse_ceiling(),
                    policy,
                    UpstreamRegistryAvailability::Available,
                ),
            };
            for query in competing_queries {
                let product = ClientEvidenceAliasProduct::try_new(
                    ClientEvidenceAliasProductConstructorParams {
                        form_descriptor: comp_call
                            .port_params()
                            .expected_input_forms()
                            .alias_lookup,
                        view: ClientEvidenceAliasView::LookupQuery(query.clone()),
                    },
                )
                .map_err(|source| {
                    PackageHostContractViolation::SampleEncoding {
                        operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
                        source,
                    }
                })?;
                let err = assert_value_refusal(
                    deps,
                    mal_check,
                    comp_call,
                    PackageHostCallPayload {
                        idempotency_key: stage_key,
                        observed_at_unix_millis: corpus.observed_at_unix_millis,
                        input: PackageHostInput::ResolveClientEvidenceAlias {
                            alias_lookup: product,
                        },
                        single_use_inputs: BTreeMap::new(),
                    },
                )
                .await?;
                if err.competing_roots().is_none() {
                    return Err(PackageHostContractViolation::MissingCompetingRootsDetail {
                        alias_key: query.alias_key.clone(),
                        source: err,
                    });
                }
                refusal_cases_verified = refusal_cases_verified.saturating_add(1);
            }
        }

        for dangling in &corpus.dangling_online_packument_inputs {
            let product =
                PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
                    form_descriptor: pack_call
                        .port_params()
                        .expected_input_forms()
                        .packument_input,
                    view: PortablePackumentView::SynthesisInput(dangling.clone()),
                })
                .map_err(|source| {
                    PackageHostContractViolation::SampleEncoding {
                        operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
                        source,
                    }
                })?;
            let _ = assert_value_refusal(
                deps,
                mal_check,
                pack_call,
                PackageHostCallPayload {
                    idempotency_key: stage_key,
                    observed_at_unix_millis: corpus.observed_at_unix_millis,
                    input: PackageHostInput::SynthesizePortablePackument {
                        packument_input: product,
                    },
                    single_use_inputs: BTreeMap::new(),
                },
            )
            .await?;
            refusal_cases_verified = refusal_cases_verified.saturating_add(1);
        }
        verified_checks
            .insert(PackageHostConsumerContractCheck::MalformedOrCompetingValueDisposition);

        // 6. Secret-backed and public SingleUseWrapper pre-effect move recovery
        let single_use_counts = run_single_use_recovery_checks(
            deps,
            params,
            &declaration,
            &corpus,
            default_policy,
            stage_key,
        )
        .await?;
        refusal_cases_verified = refusal_cases_verified.saturating_add(single_use_counts.refusals);
        let recovered_single_use_cases = single_use_counts.recovered_cases;
        verified_checks.insert(PackageHostConsumerContractCheck::SingleUsePreEffectRecovery);

        Ok(PackageHostConsumerContractReport {
            identifier: params.identifier,
            accepted_cases_verified,
            refusal_cases_verified,
            recovered_single_use_cases,
            verified_checks,
        })
    })
}
