//! Unit tests covering `VerifiedPackageHostOutputView::verified_asset_binding`, `PackageHostPortPayload::admit_for_invocation`, and `dyn IPackageHostPort` `Send`-future dispatch.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    StageIdempotencyKeyNarrowing, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, DeploymentIdFormDescriptor, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::declaration::{
    AliasEvidenceKind, AliasResolutionRecordView, LoopbackOutboundResponseView,
    LoopbackRegistryProductConstructorParamsOverrides, LoopbackRegistryView,
    PackageHostAuthorityScope, PackageHostInputSlot, PackageHostStagePlanParamsOverrides,
    PackageNamespaceIdentifier, build_assembled_packument_view,
    build_client_evidence_alias_product, build_loopback_registry_product, build_package_alias_key,
    build_package_host_stage_plan_params, build_package_integrity_digest, build_package_name,
    build_portable_packument_product,
};
use crate::error::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostError, PackageHostSlot,
    PreEffectPackageHostRefusalDetail, PreEffectRefusalErrorParams,
};

use super::interface::{
    AdmittedPackageHostInvocation, IPackageHostPort, PackageHostCallFuture, PackageHostInput,
    PackageHostOutput, PackageHostPortParams, PackageHostPortPayload,
    VerifiedPackageHostAssetBinding, VerifiedPackageHostOutputView,
};
use super::mock::{
    AdmittedPackageHostInvocationOverrides, PackageHostPortParamsOverrides,
    PackageHostPortPayloadOverrides, VerifiedPackageHostAssetBindingOverrides,
    build_admitted_package_host_invocation, build_package_host_port_params,
    build_package_host_port_payload, build_verified_package_host_asset_binding,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-02, BRANCH-ADMIT-REFUSE-SINGLE-USE-INPUT-ON-READ-ONLY-SLOT
/// Contract: admit_for_invocation refuses non-empty single_use_inputs using lowest-ordered slot's form_descriptor and returns every SingleUseWrapper intact by move without exposing secret bytes.
/// Arrange: PackageHostPortPayload holding secret-backed SingleUseWrapper on AliasLookupQuery and public SingleUseWrapper on PackumentSynthesisInput.
/// Act: format payload via Debug and call payload.admit_for_invocation(params).
/// Assert: Debug hides sentinel secret bytes, error equals expected LeastAuthorityViolation naming AliasLookupQuery, and into_unconsumed_single_use_inputs recovers both wrappers intact.
#[test]
fn admit_refuses_single_use_inputs_and_recovers_all_wrappers_intact() {
    // Arrange
    assert_send_sync_static::<PackageHostPortPayload>();
    let sentinel = b"SECRET-SINGLE-USE-SENTINEL-BYTES";
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: sentinel.len(),
    };
    let alias_single_use_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let alias_single_use = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(alias_single_use_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(sentinel.to_vec()),
            },
        ))),
    });
    let packument_single_use = build_public_single_use_wrapper(Default::default());

    let params = build_package_host_port_params(PackageHostPortParamsOverrides::default());
    let payload = build_package_host_port_payload(PackageHostPortPayloadOverrides {
        single_use_inputs: Some(BTreeMap::from([
            (
                PackageHostInputSlot::PackumentSynthesisInput,
                packument_single_use,
            ),
            (PackageHostInputSlot::AliasLookupQuery, alias_single_use),
        ])),
        ..Default::default()
    });
    let expected_recovered = BTreeMap::from([
        (
            PackageHostInputSlot::AliasLookupQuery,
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(alias_single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(sentinel.to_vec()),
                    },
                ))),
            }),
        ),
        (
            PackageHostInputSlot::PackumentSynthesisInput,
            build_public_single_use_wrapper(Default::default()),
        ),
    ]);
    let expected_error = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
            scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            violation: PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
                slot: PackageHostInputSlot::AliasLookupQuery,
                single_use_form: alias_single_use_form,
            },
        },
        unconsumed_single_use_inputs: BTreeMap::from([
            (
                PackageHostInputSlot::AliasLookupQuery,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(alias_single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(sentinel.to_vec()),
                        },
                    ))),
                }),
            ),
            (
                PackageHostInputSlot::PackumentSynthesisInput,
                build_public_single_use_wrapper(Default::default()),
            ),
        ]),
    });

    // Act
    let payload_debug = format!("{payload:?}");
    let result = payload.admit_for_invocation(params);

    // Assert
    assert!(!payload_debug.contains("SECRET-SINGLE-USE-SENTINEL-BYTES"));
    assert_eq!(result, Err(expected_error));
    if let Err(err) = result {
        assert_eq!(err.disposition(), PackageHostDisposition::ValueRefusal);
        assert_eq!(err.into_unconsumed_single_use_inputs(), expected_recovered);
    }
} // admit_refuses_single_use_inputs_and_recovers_all_wrappers_intact

/// Covers: XA-02, BRANCH-ADMIT-REFUSE-NON-EXECUTION-IDEMPOTENCY-SCOPE
/// Contract: admit_for_invocation refuses top-level SagaRun StageIdempotencyKey with ValueRefusal LeastAuthorityViolation(NonExecutionIdempotencyScope).
/// Arrange: PackageHostPortPayload with empty single_use_inputs and IdempotencyScopeKind::SagaRun key.
/// Act: call payload.admit_for_invocation(params).
/// Assert: returns Err matching whole expected LeastAuthorityViolation(NonExecutionIdempotencyScope { scope_kind: SagaRun }) with empty single-use inputs.
#[test]
fn admit_refuses_saga_run_idempotency_scope() {
    // Arrange
    let params = build_package_host_port_params(PackageHostPortParamsOverrides::default());
    let saga_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let payload = build_package_host_port_payload(PackageHostPortPayloadOverrides {
        idempotency_key: Some(saga_key),
        ..Default::default()
    });
    let expected = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
            scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
            violation: PackageHostAuthorityViolation::NonExecutionIdempotencyScope {
                scope_kind: IdempotencyScopeKind::SagaRun,
            },
        },
        unconsumed_single_use_inputs: BTreeMap::new(),
    });

    // Act
    let result = payload.admit_for_invocation(params);

    // Assert
    assert_eq!(result, Err(expected));
    if let Err(err) = result {
        assert!(err.into_unconsumed_single_use_inputs().is_empty());
    }
} // admit_refuses_saga_run_idempotency_scope

/// Covers: PR-02, PR-09, BRANCH-ADMIT-REFUSE-UNSUPPORTED-COMMITMENT-SCHEME
/// Contract: admit_for_invocation refuses Blake3Bao1k commitment posture ahead of input-slot projection.
/// Arrange: valid execution-scoped payload with mismatched alias input paired against Blake3Bao1k loopback params.
/// Act: call payload.admit_for_invocation(params).
/// Assert: returns Err matching whole expected UnsupportedCommitmentOrDeploymentForm with empty single-use inputs.
#[test]
fn admit_refuses_unsupported_commitment_scheme_ahead_of_slot_projection() {
    // Arrange
    let params = build_package_host_port_params(PackageHostPortParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                ..Default::default()
            },
        )),
    });
    let payload = build_package_host_port_payload(PackageHostPortPayloadOverrides {
        input: Some(PackageHostInput::ResolveClientEvidenceAlias {
            alias_lookup: build_client_evidence_alias_product(Default::default()),
        }),
        ..Default::default()
    });
    let expected = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::UnsupportedCommitmentOrDeploymentForm {
            namespace: PackageNamespaceIdentifier::Npm,
            commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        },
        unconsumed_single_use_inputs: BTreeMap::new(),
    });

    // Act
    let result = payload.admit_for_invocation(params);

    // Assert
    assert_eq!(result, Err(expected));
    if let Err(err) = result {
        assert!(err.into_unconsumed_single_use_inputs().is_empty());
    }
} // admit_refuses_unsupported_commitment_scheme_ahead_of_slot_projection

/// Covers: XA-01, BRANCH-ADMIT-REFUSE-INPUT-SLOT-OR-FORM-MISMATCH
/// Contract: admit_for_invocation refuses mismatched input slot or outbound descriptor polarity under valid execution key and posture.
/// Arrange: valid execution-scoped payload carrying ResolveClientEvidenceAlias against ServeLoopbackRequest params.
/// Act: call payload.admit_for_invocation(params).
/// Assert: returns Err matching whole expected ReceiptFormRefusal naming Input(LoopbackInboundRequest) with empty single-use inputs.
#[test]
fn admit_refuses_mismatched_input_slot() {
    // Arrange
    let params = build_package_host_port_params(PackageHostPortParamsOverrides::default());
    let payload = build_package_host_port_payload(PackageHostPortPayloadOverrides {
        input: Some(PackageHostInput::ResolveClientEvidenceAlias {
            alias_lookup: build_client_evidence_alias_product(Default::default()),
        }),
        ..Default::default()
    });
    let expected = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
            expected_slot: PackageHostSlot::Input(PackageHostInputSlot::LoopbackInboundRequest),
        },
        unconsumed_single_use_inputs: BTreeMap::new(),
    });

    // Act
    let result = payload.admit_for_invocation(params);

    // Assert
    assert_eq!(result, Err(expected));
    if let Err(err) = result {
        assert!(err.into_unconsumed_single_use_inputs().is_empty());
    }
} // admit_refuses_mismatched_input_slot

/// Covers: XA-01, XA-02, PR-01, PR-02, PR-09, BRANCH-ADMIT-INVOCATION-SUCCESS
/// Contract: admit_for_invocation narrows execution key, projects input forms, and binds expected output forms, while Box<dyn IPackageHostPort> dispatches a Send PackageHostCallFuture resolving to PackageHostOutput.
/// Arrange: valid loopback params, execution-scoped payload, and an in-test dyn IPackageHostPort implementation calling admit_for_invocation and returning ReadinessAck.
/// Act: call admit_for_invocation directly and invoke the port via Box<dyn IPackageHostPort>, polling the Send future.
/// Assert: admit_for_invocation equals expected AdmittedPackageHostInvocation and Box<dyn IPackageHostPort>::invoke resolves to Ok(LoopbackRequestServed).
#[test]
fn admit_succeeds_and_dyn_package_host_port_dispatches_send_future() {
    // Arrange
    struct ReadyLoopbackPort;

    impl IPackageHostPort for ReadyLoopbackPort {
        fn invoke<'a>(
            &'a self,
            params: PackageHostPortParams,
            payload: PackageHostPortPayload,
        ) -> PackageHostCallFuture<'a> {
            let outcome = payload.admit_for_invocation(params).map(|admitted| {
                let _ = admitted.execution_key;
                PackageHostOutput::LoopbackRequestServed {
                    loopback_response: build_loopback_registry_product(
                        LoopbackRegistryProductConstructorParamsOverrides {
                            form_descriptor: Some(admitted.expected_output_forms.loopback_response),
                            view: Some(LoopbackRegistryView::OutboundResponse(
                                LoopbackOutboundResponseView::ReadinessAck {
                                    namespace: params.plan_params.namespace,
                                    authority_scope: params.plan_params.authority_scope,
                                },
                            )),
                        },
                    ),
                }
            });
            Box::pin(async move { outcome })
        }
    }

    let params = build_package_host_port_params(PackageHostPortParamsOverrides::default());
    let payload = build_package_host_port_payload(PackageHostPortPayloadOverrides::default());
    let execution_key = match payload.idempotency_key.into_narrowing() {
        StageIdempotencyKeyNarrowing::Execution(key) => key,
        StageIdempotencyKeyNarrowing::SagaRun(_) => {
            unreachable!("default payload carries StageExecution key")
        }
    };
    let expected_admitted: AdmittedPackageHostInvocation =
        build_admitted_package_host_invocation(AdmittedPackageHostInvocationOverrides {
            execution_key: Some(execution_key),
            input_forms: Some(params.expected_input_forms()),
            expected_output_forms: Some(params.expected_output_forms()),
            input: Some(payload.input.clone()),
        });
    let expected_output = PackageHostOutput::LoopbackRequestServed {
        loopback_response: build_loopback_registry_product(
            LoopbackRegistryProductConstructorParamsOverrides {
                form_descriptor: Some(params.expected_output_forms().loopback_response),
                view: Some(LoopbackRegistryView::OutboundResponse(
                    LoopbackOutboundResponseView::ReadinessAck {
                        namespace: PackageNamespaceIdentifier::Npm,
                        authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                    },
                )),
            },
        ),
    };
    let port: Box<dyn IPackageHostPort> = Box::new(ReadyLoopbackPort);

    // Act
    let admitted = payload.admit_for_invocation(params);
    let mut future = port.invoke(
        params,
        build_package_host_port_payload(PackageHostPortPayloadOverrides::default()),
    );
    let mut cx = Context::from_waker(Waker::noop());
    let resolved = match Pin::as_mut(&mut future).poll(&mut cx) {
        Poll::Ready(res) => Some(res),
        Poll::Pending => None,
    };

    // Assert
    assert_eq!(admitted, Ok(expected_admitted));
    assert_eq!(resolved, Some(Ok(expected_output)));
} // admit_succeeds_and_dyn_package_host_port_dispatches_send_future

/// Covers: PR-01, PR-02, BRANCH-VERIFIED-OUTPUT-ASSET-BINDING-PRESENT
/// Contract: VerifiedPackageHostOutputView::verified_asset_binding projects VerifiedPackageHostAssetBinding from TarballServed and SelectedByClientEvidence views.
/// Arrange: TarballServed loopback view and SelectedByClientEvidence alias view carrying distinct Option C1 asset roots and deployment IDs.
/// Act: call verified_asset_binding() on both verified views.
/// Assert: each returns Some(VerifiedPackageHostAssetBinding) matching its exact asset_root and deployment_id.
#[test]
fn verified_output_projects_asset_binding_for_tarball_and_selected_alias() {
    // Arrange
    let tarball_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x31_u8; 64]),
    });
    let tarball_dep = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let tarball_view = VerifiedPackageHostOutputView::LoopbackResponse(
        LoopbackOutboundResponseView::TarballServed {
            alias_key: build_package_alias_key(Default::default()),
            asset_root: tarball_root,
            deployment_id: tarball_dep.clone(),
            integrity: build_package_integrity_digest(Default::default()),
            tarball_bytes: vec![0x1F_u8, 0x8B_u8, 0x08_u8],
        },
    );
    let alias_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x42_u8; 64]),
    });
    let alias_dep = build_deployment_id(DeploymentIdConstructorParamsOverrides::default());
    let alias_view = VerifiedPackageHostOutputView::AliasResolution(
        AliasResolutionRecordView::SelectedByClientEvidence {
            alias_key: build_package_alias_key(Default::default()),
            asset_root: alias_root,
            deployment_id: alias_dep.clone(),
            evidence_kind: AliasEvidenceKind::VerifiedSignedStatement,
        },
    );
    let expected_tarball_binding =
        build_verified_package_host_asset_binding(VerifiedPackageHostAssetBindingOverrides {
            asset_root: Some(tarball_root),
            deployment_id: Some(tarball_dep),
        });
    let expected_alias_binding =
        build_verified_package_host_asset_binding(VerifiedPackageHostAssetBindingOverrides {
            asset_root: Some(alias_root),
            deployment_id: Some(alias_dep),
        });

    // Act
    let tarball_binding = tarball_view.verified_asset_binding();
    let alias_binding = alias_view.verified_asset_binding();

    // Assert
    assert_eq!(tarball_binding, Some(expected_tarball_binding));
    assert_eq!(alias_binding, Some(expected_alias_binding));
} // verified_output_projects_asset_binding_for_tarball_and_selected_alias

/// Covers: PR-01, PR-02, PR-09, BRANCH-VERIFIED-OUTPUT-ASSET-BINDING-ABSENT
/// Contract: VerifiedPackageHostOutputView::verified_asset_binding returns None for ReadinessAck, PackumentServed, AbsentFromLedger, and AssembledPackument views.
/// Arrange: all four non-single-asset VerifiedPackageHostOutputView shapes.
/// Act: call verified_asset_binding() on each view.
/// Assert: every call returns None.
#[test]
fn verified_output_returns_none_asset_binding_when_not_single_selected_asset() {
    // Arrange
    let readiness = VerifiedPackageHostOutputView::LoopbackResponse(
        LoopbackOutboundResponseView::ReadinessAck {
            namespace: PackageNamespaceIdentifier::Npm,
            authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
        },
    );
    let packument_served = VerifiedPackageHostOutputView::LoopbackResponse(
        LoopbackOutboundResponseView::PackumentServed {
            package_name: build_package_name(Default::default()),
            packument: build_portable_packument_product(Default::default()),
        },
    );
    let absent_alias = VerifiedPackageHostOutputView::AliasResolution(
        AliasResolutionRecordView::AbsentFromLedger {
            alias_key: build_package_alias_key(Default::default()),
        },
    );
    let assembled = VerifiedPackageHostOutputView::AssembledPackument(
        build_assembled_packument_view(Default::default()),
    );

    // Act
    let results: [Option<VerifiedPackageHostAssetBinding>; 4] = [
        readiness.verified_asset_binding(),
        packument_served.verified_asset_binding(),
        absent_alias.verified_asset_binding(),
        assembled.verified_asset_binding(),
    ];

    // Assert
    assert_eq!(results, [None, None, None, None]);
} // verified_output_returns_none_asset_binding_when_not_single_selected_asset
