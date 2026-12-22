//! Unit tests for the reusable four-slot port-contract runner [`super::run_package_host_port_contract`] and standalone function mock [`super::mock_run_package_host_port_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;

use crate::call::{
    EmptyPackageHostCallDepsParams, MAX_CONTRACT_CASES_PER_FORM, MIN_CONTRACT_CASES_PER_FORM,
    PackageHostCallDeps, PackageHostContractViolation,
};
use crate::declaration::{
    ClientEvidenceAliasView, CompetingAssetRoots, CompetingAssetRootsConstructorParams,
    DecodeClientEvidenceAliasParams, DecodeLoopbackRegistryParams, DecodePortablePackumentParams,
    DistTagNameConstructorParamsOverrides, LoopbackHttpMethod, LoopbackOutboundResponseView,
    LoopbackRegistryProduct, LoopbackRegistryProductConstructorParams, LoopbackRegistryRoute,
    LoopbackRegistryView, PackageHostIdentifier, PackageHostInputSlot,
    PackageHostMemberDeclarationConstructorParamsOverrides, PackageHostOperationKind,
    PackageVersionConstructorParamsOverrides, PortablePackumentProduct,
    PortablePackumentProductConstructorParams, PortablePackumentView,
    SynthesizePortablePackumentParams, UpstreamRegistryAvailability, build_dist_tag_name,
    build_package_host_member_declaration, build_package_version,
};
use crate::error::{
    PackageHostError, PreEffectPackageHostRefusalDetail, PreEffectRefusalErrorParams,
};
use crate::port::{
    IPackageHostPort, PackageHostCallFuture, PackageHostInput, PackageHostOutput,
    PackageHostPortParams, PackageHostPortPayload,
};

use super::test_harness::{capture_telemetry, poll_ready};
use super::{
    InMemoryPackageHostPortSubstitute, InMemoryPackageHostPortSubstituteOverrides,
    PackageHostPortContractCheck, PackageHostPortContractDeps,
    PackageHostPortContractDepsOverrides, PackageHostPortContractParamsOverrides,
    PackageHostPortContractPayloadOverrides, PackageHostPortContractViolation,
    RunPackageHostPortContractFn, build_in_memory_package_host_port_substitute,
    build_package_host_port_contract_deps, build_package_host_port_contract_params,
    build_package_host_port_contract_payload, mock_run_package_host_port_contract,
    run_package_host_port_contract,
};

const PORT_ONLY_DANGLING_TAG: &str = "port-only-dangling";

enum FaultMode {
    FailHeadPing,
    AdmitUnregisteredTarball,
    OrderDependentAlias,
    StripCompetingRootsOnUnsigned,
    AdmitDanglingOnlinePackument,
    DropDirectSingleUseInputs,
}

struct FaultyPortWrapper {
    inner: InMemoryPackageHostPortSubstitute,
    mode: FaultMode,
}

impl IPackageHostPort for FaultyPortWrapper {
    fn invoke<'a>(
        &'a self,
        params: PackageHostPortParams,
        mut payload: PackageHostPortPayload,
    ) -> PackageHostCallFuture<'a> {
        match self.mode {
            FaultMode::FailHeadPing => {
                if let PackageHostInput::ServeLoopbackRequest { loopback_request } = &payload.input
                    && let Ok(LoopbackRegistryView::InboundRequest(req)) = loopback_request
                        .decode_receipt(DecodeLoopbackRegistryParams {
                            accepted_form: loopback_request.form_descriptor(),
                        })
                    && req.method == LoopbackHttpMethod::Head
                    && req.route == LoopbackRegistryRoute::ReadinessPing
                {
                    let err =
                        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                            detail: PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
                            unconsumed_single_use_inputs: BTreeMap::new(),
                        });
                    return Box::pin(async move { Err(err) });
                }
            }
            FaultMode::AdmitUnregisteredTarball => {
                if let PackageHostInput::ServeLoopbackRequest { loopback_request } = &payload.input
                    && let Ok(LoopbackRegistryView::InboundRequest(req)) = loopback_request
                        .decode_receipt(DecodeLoopbackRegistryParams {
                            accepted_form: loopback_request.form_descriptor(),
                        })
                    && let LoopbackRegistryRoute::Tarball { alias_key } = req.route
                    && alias_key.package_name().as_str() == "@chaintorrent/unregistered-pkg"
                {
                    let resp = LoopbackRegistryProduct::try_new(
                        LoopbackRegistryProductConstructorParams {
                            form_descriptor: params.expected_output_forms().loopback_response,
                            view: LoopbackRegistryView::OutboundResponse(
                                LoopbackOutboundResponseView::ReadinessAck {
                                    namespace: params.plan_params.namespace,
                                    authority_scope: params.plan_params.authority_scope,
                                },
                            ),
                        },
                    )
                    .expect("ack encodes");
                    return Box::pin(async move {
                        Ok(PackageHostOutput::LoopbackRequestServed {
                            loopback_response: resp,
                        })
                    });
                }
            }
            FaultMode::OrderDependentAlias => {
                if let PackageHostInput::ResolveClientEvidenceAlias { alias_lookup } =
                    &payload.input
                    && let Ok(ClientEvidenceAliasView::LookupQuery(query)) = alias_lookup
                        .decode_receipt(DecodeClientEvidenceAliasParams {
                            accepted_form: alias_lookup.form_descriptor(),
                        })
                    && query.ledger_candidates.len() >= 2
                    && query.ledger_candidates[0].asset_root
                        != query.ledger_candidates[1].asset_root
                    && query.client_evidence.verified_source_key_ids.len() == 1
                    && !query.client_evidence.decrypted_root_integrities.is_empty()
                {
                    let first_root_only =
                        CompetingAssetRoots::try_new(CompetingAssetRootsConstructorParams {
                            roots: BTreeSet::from([query.ledger_candidates[0].asset_root]),
                        })
                        .expect("single-root competing set valid");
                    let err =
                        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                            detail: PreEffectPackageHostRefusalDetail::CompetingAliasRoots {
                                alias_key: query.alias_key,
                                evidence_policy: params.plan_params.evidence_policy,
                                competing_roots: first_root_only,
                            },
                            unconsumed_single_use_inputs: BTreeMap::new(),
                        });
                    return Box::pin(async move { Err(err) });
                }
            }
            FaultMode::StripCompetingRootsOnUnsigned => {
                if let PackageHostInput::ResolveClientEvidenceAlias { alias_lookup } =
                    &payload.input
                    && let Ok(ClientEvidenceAliasView::LookupQuery(query)) = alias_lookup
                        .decode_receipt(DecodeClientEvidenceAliasParams {
                            accepted_form: alias_lookup.form_descriptor(),
                        })
                    && query.client_evidence.verified_source_key_ids.is_empty()
                    && !query.ledger_candidates.is_empty()
                    && params.plan_params.evidence_policy
                        == crate::declaration::AliasEvidencePolicy::SignedStatementOnly
                {
                    let err =
                        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                            detail: PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
                            unconsumed_single_use_inputs: BTreeMap::new(),
                        });
                    return Box::pin(async move { Err(err) });
                }
            }
            FaultMode::AdmitDanglingOnlinePackument => {
                if params.plan_params.upstream_availability
                    == UpstreamRegistryAvailability::Available
                    && let PackageHostInput::SynthesizePortablePackument { packument_input } =
                        &payload.input
                {
                    let decoded = packument_input.decode_receipt(DecodePortablePackumentParams {
                        accepted_form: packument_input.form_descriptor(),
                    });
                    if let Ok(PortablePackumentView::SynthesisInput(view)) = decoded
                        && view
                            .source_dist_tags
                            .keys()
                            .any(|tag| tag.as_str() == PORT_ONLY_DANGLING_TAG)
                    {
                        let assembled = view
                            .synthesize_portable_packument(SynthesizePortablePackumentParams {
                                namespace: params.plan_params.namespace,
                                upstream_availability: UpstreamRegistryAvailability::Outage,
                            })
                            .expect("outage synthesis succeeds");
                        let rewrapped = PortablePackumentProduct::try_new(
                            PortablePackumentProductConstructorParams {
                                form_descriptor: params.expected_output_forms().assembled_packument,
                                view: assembled
                                    .decode_receipt(DecodePortablePackumentParams {
                                        accepted_form: assembled.form_descriptor(),
                                    })
                                    .expect("assembled decodes"),
                            },
                        )
                        .expect("rewrap succeeds");
                        return Box::pin(async move {
                            Ok(PackageHostOutput::PortablePackumentSynthesized {
                                assembled_packument: rewrapped,
                            })
                        });
                    }
                }
            }
            FaultMode::DropDirectSingleUseInputs => {
                if !payload.single_use_inputs.is_empty() {
                    payload.single_use_inputs.clear();
                    let err =
                        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                            detail: PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
                            unconsumed_single_use_inputs: BTreeMap::new(),
                        });
                    return Box::pin(async move { Err(err) });
                }
            }
        }
        self.inner.invoke(params, payload)
    }
}

fn deps_for_fault(mode: FaultMode) -> PackageHostPortContractDeps {
    let port = Arc::new(FaultyPortWrapper {
        inner: build_in_memory_package_host_port_substitute(
            InMemoryPackageHostPortSubstituteOverrides::default(),
        ),
        mode,
    });
    build_package_host_port_contract_deps(port, PackageHostPortContractDepsOverrides::default())
}

/// Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED
/// Contract: run_package_host_port_contract verifies all six PackageHostPortContractCheck categories on InMemoryPackageHostPortSubstitute, emits structured tracing span and completion event, and matches RunPackageHostPortContractFn alongside mock_run_package_host_port_contract.
/// Arrange: InMemoryPackageHostPortSubstitute wired via into_call_deps, params with cases_per_form = 2, and default PackageHostPortContractPayload.
/// Act: execute run_package_host_port_contract under capture_telemetry and invoke mock_run_package_host_port_contract through RunPackageHostPortContractFn.
/// Assert: report contains all six verified checks, positive port_cases_verified, tracing span carries member = "npm", and mock_run_package_host_port_contract returns Ok.
#[test]
fn port_contract_passes_all_checks_on_in_memory_substitute() {
    // Arrange
    let substitute = build_in_memory_package_host_port_substitute(
        InMemoryPackageHostPortSubstituteOverrides::default(),
    );
    let declaration = build_package_host_member_declaration(
        PackageHostMemberDeclarationConstructorParamsOverrides::default(),
    );
    let deps = PackageHostPortContractDeps {
        call_deps: substitute.into_call_deps(declaration),
    };
    let params = build_package_host_port_contract_params(PackageHostPortContractParamsOverrides {
        cases_per_form: Some(2),
        ..PackageHostPortContractParamsOverrides::default()
    });
    let payload = build_package_host_port_contract_payload(
        PackageHostPortContractPayloadOverrides::default(),
    );
    let real_fn: RunPackageHostPortContractFn = run_package_host_port_contract;
    let mock_fn: RunPackageHostPortContractFn = mock_run_package_host_port_contract;

    // Act
    let capture = capture_telemetry(|| poll_ready(real_fn(&deps, params, payload.clone())));
    let report = capture
        .value
        .expect("future ready")
        .expect("port contract passes on InMemoryPackageHostPortSubstitute");
    let mock_report = poll_ready(mock_fn(&deps, params, payload))
        .expect("mock future ready")
        .expect("mock port contract succeeds");

    // Assert
    assert_eq!(report.identifier, PackageHostIdentifier::Npm);
    assert!(report.port_cases_verified > 0);
    let expected_checks: BTreeSet<PackageHostPortContractCheck> =
        PackageHostPortContractCheck::ALL.into_iter().collect();
    assert_eq!(report.verified_checks, expected_checks);
    assert_eq!(mock_report.verified_checks, expected_checks);
    assert!(
        capture
            .telemetry
            .spans
            .iter()
            .any(|s| s.fields.get("member").map(String::as_str) == Some("npm"))
    );
} // port_contract_passes_all_checks_on_in_memory_substitute

/// Covers: XA-01, PR-01, PR-02, PR-09, BRANCH-PORT-CONTRACT-UNREGISTERED-OR-CALL-CONTRACT-VIOLATION
/// Contract: run_package_host_port_contract returns UnregisteredTargetMember on an empty call_deps table and wraps producer/consumer runner failures in CallContract.
/// Arrange: empty PackageHostPortContractDeps and a valid substitute paired with out-of-bounds cases_per_form = 0.
/// Act: invoke run_package_host_port_contract on both setups.
/// Assert: empty deps returns UnregisteredTargetMember { identifier: Npm } and cases_per_form = 0 returns CallContract(CasesPerFormOutOfBounds).
#[test]
fn port_contract_reports_unregistered_member_and_call_contract_violations() {
    // Arrange
    let empty_deps = PackageHostPortContractDeps {
        call_deps: PackageHostCallDeps::from_empty(EmptyPackageHostCallDepsParams {}),
    };
    let substitute = build_in_memory_package_host_port_substitute(
        InMemoryPackageHostPortSubstituteOverrides::default(),
    );
    let valid_deps = build_package_host_port_contract_deps(
        substitute.into_shared_port(),
        PackageHostPortContractDepsOverrides::default(),
    );
    let params = build_package_host_port_contract_params(PackageHostPortContractParamsOverrides {
        cases_per_form: Some(1),
        ..PackageHostPortContractParamsOverrides::default()
    });
    let zero_params =
        build_package_host_port_contract_params(PackageHostPortContractParamsOverrides {
            cases_per_form: Some(0),
            ..PackageHostPortContractParamsOverrides::default()
        });
    let payload = build_package_host_port_contract_payload(
        PackageHostPortContractPayloadOverrides::default(),
    );

    // Act
    let unreg = poll_ready(run_package_host_port_contract(
        &empty_deps,
        params,
        payload.clone(),
    ))
    .expect("ready")
    .expect_err("unregistered member must fail");
    let bad_cases = poll_ready(run_package_host_port_contract(
        &valid_deps,
        zero_params,
        payload,
    ))
    .expect("ready")
    .expect_err("cases_per_form == 0 must fail");

    // Assert
    assert_eq!(
        unreg,
        PackageHostPortContractViolation::UnregisteredTargetMember {
            identifier: PackageHostIdentifier::Npm,
        }
    );
    assert_eq!(
        bad_cases,
        PackageHostPortContractViolation::CallContract(
            PackageHostContractViolation::CasesPerFormOutOfBounds {
                cases_per_form: 0,
                min_allowed: MIN_CONTRACT_CASES_PER_FORM,
                max_allowed: MAX_CONTRACT_CASES_PER_FORM,
            }
        )
    );
} // port_contract_reports_unregistered_member_and_call_contract_violations

/// Covers: XA-01, PR-01, BRANCH-PORT-CONTRACT-LOOPBACK-OR-UNREGISTERED-VIOLATION
/// Contract: run_package_host_port_contract fails closed when HEAD /-/ping refuses, when corpus omits loopback packument/tarball routes, or when unregistered_tarball_alias is admitted.
/// Arrange: faulty wrappers for FailHeadPing and AdmitUnregisteredTarball, plus a payload lacking tarball loopback coverage.
/// Act: invoke run_package_host_port_contract against each faulty setup.
/// Assert: each returns the exact expected LoopbackReadinessAndServing or UnregisteredAliasAndBoundaryRefusal violation variant.
#[test]
fn port_contract_detects_loopback_and_unregistered_violations() {
    // Arrange
    let params = build_package_host_port_contract_params(PackageHostPortContractParamsOverrides {
        cases_per_form: Some(1),
        ..PackageHostPortContractParamsOverrides::default()
    });
    let payload = build_package_host_port_contract_payload(
        PackageHostPortContractPayloadOverrides::default(),
    );
    let head_deps = deps_for_fault(FaultMode::FailHeadPing);
    let admit_deps = deps_for_fault(FaultMode::AdmitUnregisteredTarball);
    let mut no_tarball_payload = payload.clone();
    no_tarball_payload
        .corpus
        .loopback_requests
        .retain(|r| !matches!(r.route, LoopbackRegistryRoute::Tarball { .. }));
    let good_deps = build_package_host_port_contract_deps(
        build_in_memory_package_host_port_substitute(
            InMemoryPackageHostPortSubstituteOverrides::default(),
        )
        .into_shared_port(),
        PackageHostPortContractDepsOverrides::default(),
    );

    // Act
    let head_err = poll_ready(run_package_host_port_contract(
        &head_deps,
        params,
        payload.clone(),
    ))
    .expect("ready")
    .expect_err("HEAD /-/ping refusal must fail contract");
    let admit_err = poll_ready(run_package_host_port_contract(&admit_deps, params, payload))
        .expect("ready")
        .expect_err("admitted unregistered tarball must fail contract");
    let empty_cov_err = poll_ready(run_package_host_port_contract(
        &good_deps,
        params,
        no_tarball_payload,
    ))
    .expect("ready")
    .expect_err("missing tarball fixture must fail contract");

    // Assert
    assert_eq!(
        head_err,
        PackageHostPortContractViolation::ExpectedSuccessRefused {
            check: PackageHostPortContractCheck::LoopbackReadinessAndServing,
            source: PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        }
    );
    assert_eq!(
        admit_err,
        PackageHostPortContractViolation::ExpectedRefusalAdmitted {
            check: PackageHostPortContractCheck::UnregisteredAliasAndBoundaryRefusal,
            operation_kind: PackageHostOperationKind::ServeLoopbackRequest,
        }
    );
    assert_eq!(
        empty_cov_err,
        PackageHostPortContractViolation::EmptyFixtureCoverage {
            check: PackageHostPortContractCheck::LoopbackReadinessAndServing,
        }
    );
} // port_contract_detects_loopback_and_unregistered_violations

/// Covers: XA-01, PR-02, BRANCH-PORT-CONTRACT-ALIAS-ORDER-OR-COMPETING-ROOTS-VIOLATION
/// Contract: run_package_host_port_contract detects registration-order-dependent competing-root refusals and missing CompetingAliasRoots detail on unsigned SignedStatementOnly refusals after producer/consumer contracts pass.
/// Arrange: faulty wrappers for OrderDependentAlias (passing producer/consumer contracts while varying competing_roots with candidate order) and StripCompetingRootsOnUnsigned.
/// Act: invoke run_package_host_port_contract on each wrapper.
/// Assert: OrderDependentAlias returns exact AliasOrderDependenceDetected, and StripCompetingRootsOnUnsigned returns exact MissingCompetingRootsRefusal.
#[test]
fn port_contract_detects_alias_order_and_competing_roots_violations() {
    // Arrange
    let params = build_package_host_port_contract_params(PackageHostPortContractParamsOverrides {
        cases_per_form: Some(1),
        ..PackageHostPortContractParamsOverrides::default()
    });
    let payload = build_package_host_port_contract_payload(
        PackageHostPortContractPayloadOverrides::default(),
    );
    let expected_competing_alias = payload
        .corpus
        .competing_alias_queries
        .values()
        .next()
        .and_then(|queries| queries.first())
        .expect("default corpus contains a competing alias query")
        .alias_key
        .clone();
    let expected_unsigned_alias = payload.unsigned_decrypted_alias_query.alias_key.clone();
    let order_deps = deps_for_fault(FaultMode::OrderDependentAlias);
    let strip_deps = deps_for_fault(FaultMode::StripCompetingRootsOnUnsigned);

    // Act
    let order_err = poll_ready(run_package_host_port_contract(
        &order_deps,
        params,
        payload.clone(),
    ))
    .expect("ready")
    .expect_err("order-dependent alias port must fail contract");
    let strip_err = poll_ready(run_package_host_port_contract(&strip_deps, params, payload))
        .expect("ready")
        .expect_err("stripped competing roots must fail contract");

    // Assert
    assert_eq!(
        order_err,
        PackageHostPortContractViolation::AliasOrderDependenceDetected {
            alias_key: expected_competing_alias,
        }
    );
    assert_eq!(
        strip_err,
        PackageHostPortContractViolation::MissingCompetingRootsRefusal {
            alias_key: expected_unsigned_alias,
            source: PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::KeyPayloadMismatch,
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
        }
    );
} // port_contract_detects_alias_order_and_competing_roots_violations

/// Covers: XA-01, PR-09, BRANCH-PORT-CONTRACT-PACKUMENT-PORTABILITY-VIOLATION
/// Contract: run_package_host_port_contract detects when an online Available packument synthesis unexpectedly admits a dangling dist-tag after producer/consumer contracts pass.
/// Arrange: faulty wrapper AdmitDanglingOnlinePackument triggered solely by a distinct port-only dangling dist-tag placed on payload.offline_packument_input so producer and consumer contracts pass first.
/// Act: invoke run_package_host_port_contract.
/// Assert: contract fails closed with exact ExpectedRefusalAdmitted on OfflineAndOnlinePackumentPortability and SynthesizePortablePackument.
#[test]
fn port_contract_detects_packument_portability_violation() {
    // Arrange
    let params = build_package_host_port_contract_params(PackageHostPortContractParamsOverrides {
        cases_per_form: Some(1),
        ..PackageHostPortContractParamsOverrides::default()
    });
    let mut payload = build_package_host_port_contract_payload(
        PackageHostPortContractPayloadOverrides::default(),
    );
    payload.offline_packument_input.source_dist_tags.insert(
        build_dist_tag_name(DistTagNameConstructorParamsOverrides {
            tag: Some(PORT_ONLY_DANGLING_TAG.to_owned()),
        }),
        build_package_version(PackageVersionConstructorParamsOverrides {
            version: Some("3.0.0".to_owned()),
        }),
    );
    let deps = deps_for_fault(FaultMode::AdmitDanglingOnlinePackument);

    // Act
    let err = poll_ready(run_package_host_port_contract(&deps, params, payload))
        .expect("ready")
        .expect_err("admitting dangling online packument must fail contract");

    // Assert
    assert_eq!(
        err,
        PackageHostPortContractViolation::ExpectedRefusalAdmitted {
            check: PackageHostPortContractCheck::OfflineAndOnlinePackumentPortability,
            operation_kind: PackageHostOperationKind::SynthesizePortablePackument,
        }
    );
} // port_contract_detects_packument_portability_violation

/// Covers: XA-01, BRANCH-PORT-CONTRACT-DIRECT-PORT-AUTHORITY-OR-RECOVERY-VIOLATION
/// Contract: DirectPortLeastAuthorityAndRecovery invokes registered.port().invoke directly and catches a port that drops moved SingleUseWrapper inputs on pre-effect refusal.
/// Arrange: faulty wrapper DropDirectSingleUseInputs (passing call_package_host consumer checks because call_package_host gates single_use_inputs first, then failing direct port.invoke).
/// Act: invoke run_package_host_port_contract.
/// Assert: returns exact DirectPortSingleUseRecoveryMismatch with LoopbackInboundRequest Unscoped IdentitySigningKey(32) in expected_forms and empty actual_forms.
#[test]
fn port_contract_detects_direct_port_single_use_recovery_violation() {
    // Arrange
    let params = build_package_host_port_contract_params(PackageHostPortContractParamsOverrides {
        cases_per_form: Some(1),
        ..PackageHostPortContractParamsOverrides::default()
    });
    let payload = build_package_host_port_contract_payload(
        PackageHostPortContractPayloadOverrides::default(),
    );
    let deps = deps_for_fault(FaultMode::DropDirectSingleUseInputs);

    // Act
    let err = poll_ready(run_package_host_port_contract(&deps, params, payload))
        .expect("ready")
        .expect_err("dropped direct single-use inputs must fail contract");

    // Assert
    assert_eq!(
        err,
        PackageHostPortContractViolation::DirectPortSingleUseRecoveryMismatch {
            expected_forms: BTreeMap::from([(
                PackageHostInputSlot::LoopbackInboundRequest,
                SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::IdentitySigningKey {
                        declared_byte_length: 32,
                    },
                },
            )]),
            actual_forms: BTreeMap::new(),
        }
    );
} // port_contract_detects_direct_port_single_use_recovery_violation
