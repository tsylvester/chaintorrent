//! Client-evidence alias registration-order independence and competing-roots verification helper for [`super::contract_runner::run_package_host_port_contract`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;

use crate::call::PackageHostCallParams;
use crate::declaration::{
    AliasEvidenceKind, AliasEvidencePolicy, AliasLookupQueryView, AliasResolutionRecordView,
    ClientEvidenceAliasProduct, ClientEvidenceAliasProductConstructorParams,
    ClientEvidenceAliasView, ClientHeldAliasEvidence, PackageHostIdentifier,
    PackageHostMemberDeclaration, PackageHostOperationKind, UpstreamRegistryAvailability,
};
use crate::port::{PackageHostInput, VerifiedPackageHostOutputView};

use super::contract_checks::{
    build_plan_params, invoke_expected_value_refusal, invoke_verified_call,
};
use super::interface::{
    PackageHostPortContractCheck, PackageHostPortContractDeps, PackageHostPortContractPayload,
    PackageHostPortContractViolation,
};

fn encode_alias_lookup(
    check: PackageHostPortContractCheck,
    call_params: PackageHostCallParams,
    query: AliasLookupQueryView,
) -> Result<PackageHostInput, PackageHostPortContractViolation> {
    let alias_lookup =
        ClientEvidenceAliasProduct::try_new(ClientEvidenceAliasProductConstructorParams {
            form_descriptor: call_params
                .port_params()
                .expected_input_forms()
                .alias_lookup,
            view: ClientEvidenceAliasView::LookupQuery(query),
        })
        .map_err(|source| PackageHostPortContractViolation::SampleEncoding { check, source })?;
    Ok(PackageHostInput::ResolveClientEvidenceAlias { alias_lookup })
}

pub(super) async fn verify_alias_order_and_competing_roots(
    deps: &PackageHostPortContractDeps,
    identifier: PackageHostIdentifier,
    declaration: &PackageHostMemberDeclaration,
    default_policy: AliasEvidencePolicy,
    stage_key: StageIdempotencyKey,
    payload: &PackageHostPortContractPayload,
) -> Result<usize, PackageHostPortContractViolation> {
    let check = PackageHostPortContractCheck::AliasOrderIndependenceAndCompetingRoots;
    let mut verified_cases = 0_usize;

    let absent_call = PackageHostCallParams {
        identifier,
        plan_params: build_plan_params(
            declaration,
            PackageHostOperationKind::ResolveClientEvidenceAlias,
            default_policy,
            UpstreamRegistryAvailability::Available,
        ),
    };
    let absent_input = encode_alias_lookup(
        check,
        absent_call,
        AliasLookupQueryView {
            alias_key: payload.absent_alias_key.clone(),
            ledger_candidates: Vec::new(),
            client_evidence: ClientHeldAliasEvidence {
                lockfile_integrity: None,
                verified_source_key_ids: BTreeSet::new(),
                decrypted_root_integrities: BTreeMap::new(),
            },
        },
    )?;
    let absent_view = invoke_verified_call(
        deps,
        check,
        absent_call,
        stage_key,
        payload.corpus.observed_at_unix_millis,
        absent_input,
    )
    .await?;
    let VerifiedPackageHostOutputView::AliasResolution(
        AliasResolutionRecordView::AbsentFromLedger { alias_key },
    ) = absent_view
    else {
        return Err(PackageHostPortContractViolation::UnexpectedOutputView {
            check,
            operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
        });
    };
    if alias_key != payload.absent_alias_key {
        return Err(PackageHostPortContractViolation::UnexpectedOutputView {
            check,
            operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
        });
    }
    verified_cases = verified_cases.saturating_add(1);

    let mut saw_evidenced = false;
    for &policy in declaration.admitted_evidence_policies() {
        let call_params = PackageHostCallParams {
            identifier,
            plan_params: build_plan_params(
                declaration,
                PackageHostOperationKind::ResolveClientEvidenceAlias,
                policy,
                UpstreamRegistryAvailability::Available,
            ),
        };
        if let Some(queries) = payload.corpus.alias_queries.get(&policy) {
            for query in queries {
                if query.ledger_candidates.is_empty() {
                    continue;
                }
                saw_evidenced = true;
                let fwd_input = encode_alias_lookup(check, call_params, query.clone())?;
                let mut rev_query = query.clone();
                rev_query.ledger_candidates.reverse();
                let rev_input = encode_alias_lookup(check, call_params, rev_query)?;
                let fwd_out = invoke_verified_call(
                    deps,
                    check,
                    call_params,
                    stage_key,
                    payload.corpus.observed_at_unix_millis,
                    fwd_input,
                )
                .await?;
                let rev_out = invoke_verified_call(
                    deps,
                    check,
                    call_params,
                    stage_key,
                    payload.corpus.observed_at_unix_millis,
                    rev_input,
                )
                .await?;
                let VerifiedPackageHostOutputView::AliasResolution(
                    AliasResolutionRecordView::SelectedByClientEvidence {
                        asset_root: r1,
                        deployment_id: d1,
                        evidence_kind: e1,
                        ..
                    },
                ) = fwd_out
                else {
                    return Err(PackageHostPortContractViolation::UnexpectedOutputView {
                        check,
                        operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
                    });
                };
                let VerifiedPackageHostOutputView::AliasResolution(
                    AliasResolutionRecordView::SelectedByClientEvidence {
                        asset_root: r2,
                        deployment_id: d2,
                        evidence_kind: e2,
                        ..
                    },
                ) = rev_out
                else {
                    return Err(PackageHostPortContractViolation::UnexpectedOutputView {
                        check,
                        operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
                    });
                };
                if r1 != r2 || d1 != d2 || e1 != e2 {
                    return Err(
                        PackageHostPortContractViolation::AliasOrderDependenceDetected {
                            alias_key: query.alias_key.clone(),
                        },
                    );
                }
                verified_cases = verified_cases.saturating_add(1);
            }
        }
    }
    if !saw_evidenced {
        return Err(PackageHostPortContractViolation::EmptyFixtureCoverage { check });
    }

    if declaration
        .admitted_evidence_policies()
        .contains(&AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity)
    {
        let call_params = PackageHostCallParams {
            identifier,
            plan_params: build_plan_params(
                declaration,
                PackageHostOperationKind::ResolveClientEvidenceAlias,
                AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
                UpstreamRegistryAvailability::Available,
            ),
        };
        let input = encode_alias_lookup(
            check,
            call_params,
            payload.unsigned_decrypted_alias_query.clone(),
        )?;
        let view = invoke_verified_call(
            deps,
            check,
            call_params,
            stage_key,
            payload.corpus.observed_at_unix_millis,
            input,
        )
        .await?;
        let VerifiedPackageHostOutputView::AliasResolution(
            AliasResolutionRecordView::SelectedByClientEvidence {
                evidence_kind: AliasEvidenceKind::VerifiedDecryptedIntegrity,
                ..
            },
        ) = view
        else {
            return Err(PackageHostPortContractViolation::UnexpectedOutputView {
                check,
                operation_kind: PackageHostOperationKind::ResolveClientEvidenceAlias,
            });
        };
        verified_cases = verified_cases.saturating_add(1);
    }

    if declaration
        .admitted_evidence_policies()
        .contains(&AliasEvidencePolicy::SignedStatementOnly)
    {
        let call_params = PackageHostCallParams {
            identifier,
            plan_params: build_plan_params(
                declaration,
                PackageHostOperationKind::ResolveClientEvidenceAlias,
                AliasEvidencePolicy::SignedStatementOnly,
                UpstreamRegistryAvailability::Available,
            ),
        };
        let input = encode_alias_lookup(
            check,
            call_params,
            payload.unsigned_decrypted_alias_query.clone(),
        )?;
        let err = invoke_expected_value_refusal(
            deps,
            check,
            call_params,
            stage_key,
            payload.corpus.observed_at_unix_millis,
            input,
        )
        .await?;
        if err.competing_roots().is_none() {
            return Err(
                PackageHostPortContractViolation::MissingCompetingRootsRefusal {
                    alias_key: payload.unsigned_decrypted_alias_query.alias_key.clone(),
                    source: err,
                },
            );
        }
        verified_cases = verified_cases.saturating_add(1);
    }

    let mut saw_competing = false;
    for &policy in declaration.admitted_evidence_policies() {
        let call_params = PackageHostCallParams {
            identifier,
            plan_params: build_plan_params(
                declaration,
                PackageHostOperationKind::ResolveClientEvidenceAlias,
                policy,
                UpstreamRegistryAvailability::Available,
            ),
        };
        if let Some(competing) = payload.corpus.competing_alias_queries.get(&policy) {
            for query in competing {
                saw_competing = true;
                let fwd_input = encode_alias_lookup(check, call_params, query.clone())?;
                let mut rev_query = query.clone();
                rev_query.ledger_candidates.reverse();
                let rev_input = encode_alias_lookup(check, call_params, rev_query)?;
                let fwd_err = invoke_expected_value_refusal(
                    deps,
                    check,
                    call_params,
                    stage_key,
                    payload.corpus.observed_at_unix_millis,
                    fwd_input,
                )
                .await?;
                let Some(fwd_roots) = fwd_err.competing_roots().cloned() else {
                    return Err(
                        PackageHostPortContractViolation::MissingCompetingRootsRefusal {
                            alias_key: query.alias_key.clone(),
                            source: fwd_err,
                        },
                    );
                };
                let rev_err = invoke_expected_value_refusal(
                    deps,
                    check,
                    call_params,
                    stage_key,
                    payload.corpus.observed_at_unix_millis,
                    rev_input,
                )
                .await?;
                let Some(rev_roots) = rev_err.competing_roots().cloned() else {
                    return Err(
                        PackageHostPortContractViolation::MissingCompetingRootsRefusal {
                            alias_key: query.alias_key.clone(),
                            source: rev_err,
                        },
                    );
                };
                if fwd_roots != rev_roots {
                    return Err(
                        PackageHostPortContractViolation::AliasOrderDependenceDetected {
                            alias_key: query.alias_key.clone(),
                        },
                    );
                }
                verified_cases = verified_cases.saturating_add(1);
            }
        }
    }
    if !saw_competing {
        return Err(PackageHostPortContractViolation::EmptyFixtureCoverage { check });
    }
    Ok(verified_cases)
}
