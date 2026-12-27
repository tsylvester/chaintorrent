//! Unit tests for `read_base_service_declaration` pre-probe fail-closed guards and `IBaseCapabilityProbePort` delegation (`IC-05`, `LC-01`, `LC-03`, `FF-04`, `LI-01`, `R10`, `LC-11`, `LC08`, `S23`, `R-14`, `X33@v2`, `XA-04`, `XA-11@v2`).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use chain_port::declaration::{
    ChainAccessScopeOverrides, ChainNamespaceTargetScope, ChainOperation, build_chain_access_scope,
};
use chain_port::error::{
    BaseAdmittedReleaseForm, ServiceDeclarationRefusal, ValidServiceDeclarationFailure,
    ValidServiceDeclarationRefusalParams,
};
use chain_port::ledger_views::{
    BaseSettlementReferenceOverrides, ChainIdentifier, build_base_settlement_reference,
};
use chain_port::port::{
    ReadServiceDeclarationParamsOverrides, ReadServiceDeclarationPayloadOverrides,
    build_read_service_declaration_params, build_read_service_declaration_payload,
};
use protocol_products::compatibility_suite::{
    ReleaseCompatibilitySetConstructorParamsOverrides, ReleaseCompatibilitySetFormDescriptor,
    build_release_compatibility_set_product,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    TlsProfileDescriptorConstructorParamsOverrides, TlsProfileDescriptorFormDescriptor,
    build_tls_profile_descriptor,
};

use crate::settings::{BASE_MAINNET_CHAIN_ID, BASE_SEPOLIA_CHAIN_ID};

use super::{
    BaseEndpointProbeError, BaseEndpointProbeFailureKind, BaseEndpointProbeSnapshotOverrides,
    BaseServiceDeclarationDeps, BaseServiceDeclarationParamsOverrides,
    BaseServiceDeclarationPayloadOverrides, EvaluateBaseProbeQuorumFn,
    ReadBaseServiceDeclarationFn, StubBaseCapabilityProbePortOverrides,
    build_base_endpoint_probe_snapshot, build_base_service_declaration_params,
    build_base_service_declaration_payload, build_stub_base_capability_probe_port,
    evaluate_base_probe_quorum, mock_evaluate_base_probe_quorum,
    mock_read_base_service_declaration, read_base_service_declaration,
};

fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(value) => value,
        Poll::Pending => unreachable!("in-memory stub future completes on first poll"),
    }
}

/// Covers: IC-05, LC-01, BRANCH-READ-PREPROBE-CHAIN-OR-CHAIN-ID-MISMATCH
/// Contract: read_base_service_declaration refuses non-Base expected_chain or mismatched expected_caip2_chain_id strictly before invoking deps.probe_port (zero probe calls).
/// Arrange: StubBaseCapabilityProbePort and two invalid requests: (a) expected_chain == ChainPq, and (b) expected_caip2_chain_id == eip155:84532 against mainnet settings.
/// Act: invoke read_base_service_declaration on both requests and poll to completion.
/// Assert: both return ChainIdMismatch and stub.probe_call_count() remains 0.
#[test]
fn read_service_declaration_refuses_non_base_chain_or_caip2_mismatch_before_probing() {
    // Arrange
    let stub =
        build_stub_base_capability_probe_port(StubBaseCapabilityProbePortOverrides::default());
    let deps = BaseServiceDeclarationDeps { probe_port: &stub };
    let wrong_chain_params =
        build_base_service_declaration_params(BaseServiceDeclarationParamsOverrides {
            request: Some(build_read_service_declaration_params(
                ReadServiceDeclarationParamsOverrides {
                    expected_chain: Some(ChainIdentifier::ChainPq),
                    ..ReadServiceDeclarationParamsOverrides::default()
                },
            )),
            ..BaseServiceDeclarationParamsOverrides::default()
        });
    let default_payload =
        build_base_service_declaration_payload(BaseServiceDeclarationPayloadOverrides::default());
    let default_params =
        build_base_service_declaration_params(BaseServiceDeclarationParamsOverrides::default());
    let wrong_caip2_payload =
        build_base_service_declaration_payload(BaseServiceDeclarationPayloadOverrides {
            request: Some(build_read_service_declaration_payload(
                ReadServiceDeclarationPayloadOverrides {
                    expected_caip2_chain_id: Some(build_caip2_chain_id(
                        Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::Eip155),
                            chain_id: Some(BASE_SEPOLIA_CHAIN_ID),
                        },
                    )),
                    ..ReadServiceDeclarationPayloadOverrides::default()
                },
            )),
        });

    // Act
    let chain_res = poll_ready(read_base_service_declaration(
        deps,
        wrong_chain_params,
        default_payload,
    ));
    let caip2_res = poll_ready(read_base_service_declaration(
        deps,
        default_params,
        wrong_caip2_payload,
    ));

    // Assert
    assert_eq!(stub.probe_call_count(), 0);
    assert_eq!(
        chain_res,
        Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::ChainIdMismatch {
                    expected_chain: ChainIdentifier::Base,
                    observed_chain_id: Some(BASE_MAINNET_CHAIN_ID),
                },
                member_source: None,
            }
        ))
    );
    assert_eq!(
        caip2_res,
        Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::ChainIdMismatch {
                    expected_chain: ChainIdentifier::Base,
                    observed_chain_id: Some(BASE_SEPOLIA_CHAIN_ID),
                },
                member_source: None,
            }
        ))
    );
} // read_service_declaration_refuses_non_base_chain_or_caip2_mismatch_before_probing

/// Covers: IC-05, XA-04, BRANCH-READ-PREPROBE-SCOPE-OR-RELEASE-SET-REFUSAL
/// Contract: read_base_service_declaration refuses wrong scope chain, wrong scope CAIP-2 ID, scope omitting ReadServiceDeclaration, PostQuantumOnly release form (release_form: None), and DualStage set failing decode_receipt (release_form: Some(DualStage)) with zero probe calls.
/// Arrange: StubBaseCapabilityProbePort and five invalid pre-probe scope / release-set fixtures.
/// Act: invoke read_base_service_declaration on each fixture.
/// Assert: each returns exact CapabilityPolicyViolation and stub.probe_call_count() remains 0.
#[test]
fn read_service_declaration_refuses_invalid_scope_or_release_set_before_probing() {
    // Arrange
    let stub =
        build_stub_base_capability_probe_port(StubBaseCapabilityProbePortOverrides::default());
    let deps = BaseServiceDeclarationDeps { probe_port: &stub };
    let default_payload =
        build_base_service_declaration_payload(BaseServiceDeclarationPayloadOverrides::default());

    let pq_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::ChainPq),
        ..ChainAccessScopeOverrides::default()
    });
    let sepolia_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        caip2_chain_id: Some(build_caip2_chain_id(
            Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::Eip155),
                chain_id: Some(BASE_SEPOLIA_CHAIN_ID),
            },
        )),
        ..ChainAccessScopeOverrides::default()
    });
    let missing_op_scope = build_chain_access_scope(ChainAccessScopeOverrides {
        chain_identifier: Some(ChainIdentifier::Base),
        allowed_operations: Some(BTreeSet::from([ChainOperation::CurrentSettlementReference])),
        namespace_scope: Some(ChainNamespaceTargetScope::NoAliasNamespaceReads),
        ..ChainAccessScopeOverrides::default()
    });
    let pq_release_product = build_release_compatibility_set_product(
        ReleaseCompatibilitySetConstructorParamsOverrides {
            form_descriptor: Some(ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly),
            ..ReleaseCompatibilitySetConstructorParamsOverrides::default()
        },
    );

    let pq_scope_params =
        build_base_service_declaration_params(BaseServiceDeclarationParamsOverrides {
            request: Some(build_read_service_declaration_params(
                ReadServiceDeclarationParamsOverrides {
                    required_access_scope: Some(pq_scope),
                    ..ReadServiceDeclarationParamsOverrides::default()
                },
            )),
            ..BaseServiceDeclarationParamsOverrides::default()
        });
    let sepolia_scope_params =
        build_base_service_declaration_params(BaseServiceDeclarationParamsOverrides {
            request: Some(build_read_service_declaration_params(
                ReadServiceDeclarationParamsOverrides {
                    required_access_scope: Some(sepolia_scope),
                    ..ReadServiceDeclarationParamsOverrides::default()
                },
            )),
            ..BaseServiceDeclarationParamsOverrides::default()
        });
    let missing_op_params =
        build_base_service_declaration_params(BaseServiceDeclarationParamsOverrides {
            request: Some(build_read_service_declaration_params(
                ReadServiceDeclarationParamsOverrides {
                    required_access_scope: Some(missing_op_scope),
                    ..ReadServiceDeclarationParamsOverrides::default()
                },
            )),
            ..BaseServiceDeclarationParamsOverrides::default()
        });
    let pq_form_params =
        build_base_service_declaration_params(BaseServiceDeclarationParamsOverrides {
            request: Some(build_read_service_declaration_params(
                ReadServiceDeclarationParamsOverrides {
                    release_compatibility_form: Some(
                        ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                    ),
                    ..ReadServiceDeclarationParamsOverrides::default()
                },
            )),
            ..BaseServiceDeclarationParamsOverrides::default()
        });
    let mismatched_release_payload =
        build_base_service_declaration_payload(BaseServiceDeclarationPayloadOverrides {
            request: Some(build_read_service_declaration_payload(
                ReadServiceDeclarationPayloadOverrides {
                    release_compatibility_set: Some(Some(pq_release_product)),
                    ..ReadServiceDeclarationPayloadOverrides::default()
                },
            )),
        });

    // Act
    let r1 = poll_ready(read_base_service_declaration(
        deps,
        pq_scope_params,
        default_payload.clone(),
    ));
    let r2 = poll_ready(read_base_service_declaration(
        deps,
        sepolia_scope_params,
        default_payload.clone(),
    ));
    let r3 = poll_ready(read_base_service_declaration(
        deps,
        missing_op_params,
        default_payload.clone(),
    ));
    let r4 = poll_ready(read_base_service_declaration(
        deps,
        pq_form_params,
        default_payload,
    ));
    let r5 = poll_ready(read_base_service_declaration(
        deps,
        build_base_service_declaration_params(BaseServiceDeclarationParamsOverrides::default()),
        mismatched_release_payload,
    ));

    // Assert
    assert_eq!(stub.probe_call_count(), 0);
    let none_release_refusal =
        ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
            failure: ValidServiceDeclarationFailure::BaseCapabilityPolicy {
                release_form: None,
                hash_card_form: None,
                declaration_error: None,
            },
            member_source: None,
        });
    let dual_stage_refusal =
        ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
            failure: ValidServiceDeclarationFailure::BaseCapabilityPolicy {
                release_form: Some(BaseAdmittedReleaseForm::DualStage),
                hash_card_form: None,
                declaration_error: None,
            },
            member_source: None,
        });
    assert_eq!(r1.as_ref(), Err(&dual_stage_refusal));
    assert_eq!(r2.as_ref(), Err(&dual_stage_refusal));
    assert_eq!(r3.as_ref(), Err(&dual_stage_refusal));
    assert_eq!(r4.as_ref(), Err(&none_release_refusal));
    assert_eq!(r5.as_ref(), Err(&dual_stage_refusal));
} // read_service_declaration_refuses_invalid_scope_or_release_set_before_probing

/// Covers: XA-11@v2, IC-05, BRANCH-READ-PREPROBE-TLS-PROFILE-REFUSAL
/// Contract: read_base_service_declaration refuses mismatched expected_tls_profile_form or mismatched active_tls_profile strictly before invoking deps.probe_port (zero probe calls).
/// Arrange: StubBaseCapabilityProbePort and two TLS mismatch fixtures (expected form mismatch and active_tls_profile form mismatch).
/// Act: invoke read_base_service_declaration on both fixtures.
/// Assert: both return TlsProfileRejected { expected_profile_form: PinnedMlDsa87Channel } with stub.probe_call_count() == 0.
#[test]
fn read_service_declaration_refuses_tls_profile_mismatch_before_probing() {
    // Arrange
    let stub =
        build_stub_base_capability_probe_port(StubBaseCapabilityProbePortOverrides::default());
    let deps = BaseServiceDeclarationDeps { probe_port: &stub };
    let default_params =
        build_base_service_declaration_params(BaseServiceDeclarationParamsOverrides::default());
    let default_payload =
        build_base_service_declaration_payload(BaseServiceDeclarationPayloadOverrides::default());

    let wrong_form_params =
        build_base_service_declaration_params(BaseServiceDeclarationParamsOverrides {
            request: Some(build_read_service_declaration_params(
                ReadServiceDeclarationParamsOverrides {
                    expected_tls_profile_form: Some(
                        TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
                    ),
                    ..ReadServiceDeclarationParamsOverrides::default()
                },
            )),
            ..BaseServiceDeclarationParamsOverrides::default()
        });
    let webpki_profile =
        build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
            ..TlsProfileDescriptorConstructorParamsOverrides::default()
        });
    let wrong_active_payload =
        build_base_service_declaration_payload(BaseServiceDeclarationPayloadOverrides {
            request: Some(build_read_service_declaration_payload(
                ReadServiceDeclarationPayloadOverrides {
                    active_tls_profile: Some(Some(webpki_profile)),
                    ..ReadServiceDeclarationPayloadOverrides::default()
                },
            )),
        });

    // Act
    let r1 = poll_ready(read_base_service_declaration(
        deps,
        wrong_form_params,
        default_payload,
    ));
    let r2 = poll_ready(read_base_service_declaration(
        deps,
        default_params,
        wrong_active_payload,
    ));

    // Assert
    assert_eq!(stub.probe_call_count(), 0);
    let expected = ServiceDeclarationRefusal::from_valid(ValidServiceDeclarationRefusalParams {
        failure: ValidServiceDeclarationFailure::TlsProfileRejected {
            chain_identifier: ChainIdentifier::Base,
            expected_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        },
        member_source: None,
    });
    assert_eq!(r1, Err(expected));
    assert_eq!(
        r2,
        Err(ServiceDeclarationRefusal::from_valid(
            ValidServiceDeclarationRefusalParams {
                failure: ValidServiceDeclarationFailure::TlsProfileRejected {
                    chain_identifier: ChainIdentifier::Base,
                    expected_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                },
                member_source: None,
            }
        ))
    );
} // read_service_declaration_refuses_tls_profile_mismatch_before_probing

/// Covers: IC-05, LC-01, LC-03, FF-04, LI-01, R10, LC-11, LC08, S23, R-14, X33@v2, XA-04, XA-11@v2, BRANCH-READ-PROBE-AND-DELEGATE-QUORUM
/// Contract: read_base_service_declaration probes every configured quorum RPC endpoint through dyn IBaseCapabilityProbePort, delegates to evaluate_base_probe_quorum, formats descriptor-only Debug on deps, and matches ReadBaseServiceDeclarationFn / EvaluateBaseProbeQuorumFn.
/// Arrange: StubBaseCapabilityProbePort scripted with 1 Unreachable endpoint and 2 agreeing endpoints at heights 300 and 302, plus function-pointer bindings for real and mock functions.
/// Act: invoke read_base_service_declaration and format Debug on BaseServiceDeclarationDeps.
/// Assert: stub.probe_call_count() == 3, output head height == 302, Debug contains BaseServiceDeclarationDeps, and function aliases compile cleanly.
#[test]
fn read_service_declaration_probes_all_configured_endpoints_and_delegates_to_quorum() {
    // Arrange
    let head_300 = build_base_settlement_reference(BaseSettlementReferenceOverrides {
        block_height: Some(300),
        ..BaseSettlementReferenceOverrides::default()
    });
    let head_302 = build_base_settlement_reference(BaseSettlementReferenceOverrides {
        block_height: Some(302),
        ..BaseSettlementReferenceOverrides::default()
    });
    let mut scripted = BTreeMap::new();
    scripted.insert(
        "https://base-rpc-1.example.invalid".to_owned(),
        Ok(build_base_endpoint_probe_snapshot(
            BaseEndpointProbeSnapshotOverrides {
                observed_head_reference: Some(head_300),
                ..BaseEndpointProbeSnapshotOverrides::default()
            },
        )),
    );
    scripted.insert(
        "https://base-rpc-2.example.invalid".to_owned(),
        Err(BaseEndpointProbeError::from_kind(
            BaseEndpointProbeFailureKind::Unreachable,
        )),
    );
    scripted.insert(
        "https://base-rpc-3.example.invalid".to_owned(),
        Ok(build_base_endpoint_probe_snapshot(
            BaseEndpointProbeSnapshotOverrides {
                observed_head_reference: Some(head_302),
                ..BaseEndpointProbeSnapshotOverrides::default()
            },
        )),
    );
    let stub = build_stub_base_capability_probe_port(StubBaseCapabilityProbePortOverrides {
        scripted_by_url: Some(scripted),
        ..StubBaseCapabilityProbePortOverrides::default()
    });
    let deps = BaseServiceDeclarationDeps { probe_port: &stub };
    let params =
        build_base_service_declaration_params(BaseServiceDeclarationParamsOverrides::default());
    let payload =
        build_base_service_declaration_payload(BaseServiceDeclarationPayloadOverrides::default());
    let real_read: ReadBaseServiceDeclarationFn = read_base_service_declaration;
    let mock_read: ReadBaseServiceDeclarationFn = mock_read_base_service_declaration;
    let _real_eval: EvaluateBaseProbeQuorumFn = evaluate_base_probe_quorum;
    let _mock_eval: EvaluateBaseProbeQuorumFn = mock_evaluate_base_probe_quorum;

    // Act
    let debug_text = format!("{deps:?}");
    let output = poll_ready(real_read(deps, params.clone(), payload.clone()))
        .expect("2-of-3 agreeing probe outcomes must admit");
    let mock_output =
        poll_ready(mock_read(deps, params, payload)).expect("mock reader must succeed");

    // Assert
    assert_eq!(stub.probe_call_count(), 3);
    assert_eq!(
        output.observed_head_reference,
        head_302.into_settlement_reference()
    );
    assert_eq!(
        output.member_declaration.identifier(),
        ChainIdentifier::Base
    );
    assert_eq!(
        mock_output.member_declaration.identifier(),
        ChainIdentifier::Base
    );
    assert!(debug_text.contains("BaseServiceDeclarationDeps"));
} // read_service_declaration_probes_all_configured_endpoints_and_delegates_to_quorum
