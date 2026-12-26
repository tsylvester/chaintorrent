//! Unit tests covering member-lookup, timestamp, least-authority, member-error propagation, exit-boundary conformance, and successful dispatch branches of [`super::call_package_host`].

use std::collections::BTreeMap;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_wrapper,
};

use crate::declaration::{
    PackageHostDeclarationError, PackageHostIdentifier, PackageHostInputSlot,
    PackageHostOperationKind, PackageHostOutputSlot, PackageHostStagePlanParamsOverrides,
    build_client_evidence_alias_product, build_package_host_stage_plan_params,
    build_portable_packument_product,
};
use crate::error::{
    PackageHostAuthorityViolation, PackageHostDisposition, PackageHostError, PackageHostSlot,
    PostCustodyMemberErrorParams, PostCustodyPackageHostDisposition, PreEffectMemberErrorParams,
    PreEffectPackageHostDisposition, PreEffectPackageHostRefusalDetail,
    PreEffectRefusalErrorParams, SamplePackageHostMemberError,
};
use crate::port::{PackageHostInput, VerifiedPackageHostOutputView};

use super::call_package_host;
use super::interface::{CallPackageHostFn, EmptyPackageHostCallDepsParams, PackageHostCallDeps};
use super::mock::{
    PackageHostCallParamsOverrides, PackageHostCallPayloadOverrides,
    SinglePackageHostMemberDepsParamsOverrides, build_package_host_call_params,
    build_package_host_call_payload, build_single_package_host_member_deps_params,
};
use super::test_harness::{InMemoryTestPort, TestPortFaultMode, poll_ready};

/// Covers: XA-01@v3, PR-01@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// Contract: call_package_host refuses unregistered identifiers ahead of timestamp, acceptance, or port work and recovers all moved SingleUseWrappers intact.
/// Arrange: empty PackageHostCallDeps and a payload carrying a secret-backed SingleUseWrapper sentinel plus observed_at_unix_millis == 0.
/// Act: invoke call_package_host and extract unconsumed single-use inputs.
/// Assert: error equals UnselectedIdentifier with ValueRefusal and single-use wrapper recovers intact.
#[test]
fn call_refuses_unselected_identifier_and_recovers_single_use_intact() -> Result<(), Box<dyn Error>>
{
    // Arrange
    let _: CallPackageHostFn = call_package_host;
    let deps = PackageHostCallDeps::from_empty(EmptyPackageHostCallDepsParams {});
    let sentinel = b"UNSELECTED-SECRET-SENTINEL-00001";
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: sentinel.len(),
    };
    let su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let params = build_package_host_call_params(PackageHostCallParamsOverrides::default());
    let payload = build_package_host_call_payload(PackageHostCallPayloadOverrides {
        observed_at_unix_millis: Some(0),
        single_use_inputs: Some(BTreeMap::from([(
            PackageHostInputSlot::LoopbackInboundRequest,
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(sentinel.to_vec()),
                    },
                ))),
            }),
        )])),
        ..Default::default()
    });

    // Act
    let result = poll_ready(call_package_host(&deps, params, payload))?;

    // Assert
    let expected = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::UnselectedIdentifier {
            identifier: PackageHostIdentifier::Npm,
        },
        unconsumed_single_use_inputs: BTreeMap::from([(
            PackageHostInputSlot::LoopbackInboundRequest,
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(sentinel.to_vec()),
                    },
                ))),
            }),
        )]),
    });
    assert_eq!(result, Err(expected));
    let Err(err) = result else {
        return Err("expected UnselectedIdentifier refusal".into());
    };
    assert_eq!(err.disposition(), PackageHostDisposition::ValueRefusal);
    let recovered = err.into_unconsumed_single_use_inputs();
    assert_eq!(recovered.len(), 1);
    assert_eq!(
        recovered.get(&PackageHostInputSlot::LoopbackInboundRequest),
        Some(&build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(su_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(sentinel.to_vec()),
                    },
                ))),
            }
        ))
    );
    Ok(())
} // call_refuses_unselected_identifier_and_recovers_single_use_intact

/// Covers: XA-01@v3, BRANCH-CALL-ZERO-OBSERVED-TIMESTAMP-REFUSAL@v3
/// Contract: call_package_host refuses observed_at_unix_millis == 0 with Declaration(IdempotencyPrimitive(ZeroObservationTimestamp)) and recovers moved single-use inputs.
/// Arrange: registered Npm member and payload with observed_at_unix_millis == 0 and a public SingleUseWrapper.
/// Act: invoke call_package_host.
/// Assert: whole error equals ZeroObservationTimestamp refusal and single-use input recovers intact.
#[test]
fn call_refuses_zero_observed_timestamp_and_recovers_single_use() -> Result<(), Box<dyn Error>> {
    // Arrange
    let deps =
        PackageHostCallDeps::from_single_member(build_single_package_host_member_deps_params(
            InMemoryTestPort::with_mode(TestPortFaultMode::Compliant),
            SinglePackageHostMemberDepsParamsOverrides::default(),
        ));
    let params = build_package_host_call_params(PackageHostCallParamsOverrides::default());
    let payload = build_package_host_call_payload(PackageHostCallPayloadOverrides {
        observed_at_unix_millis: Some(0),
        single_use_inputs: Some(BTreeMap::from([(
            PackageHostInputSlot::AliasLookupQuery,
            build_public_single_use_wrapper(Default::default()),
        )])),
        ..Default::default()
    });

    // Act
    let result = poll_ready(call_package_host(&deps, params, payload))?;

    // Assert
    let expected = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::Declaration(
            PackageHostDeclarationError::IdempotencyPrimitive(
                IdempotencyPrimitiveError::ZeroObservationTimestamp,
            ),
        ),
        unconsumed_single_use_inputs: BTreeMap::from([(
            PackageHostInputSlot::AliasLookupQuery,
            build_public_single_use_wrapper(Default::default()),
        )]),
    });
    assert_eq!(result, Err(expected));
    let Err(err) = result else {
        return Err("expected ZeroObservationTimestamp refusal".into());
    };
    let recovered = err.into_unconsumed_single_use_inputs();
    assert_eq!(
        recovered.get(&PackageHostInputSlot::AliasLookupQuery),
        Some(&build_public_single_use_wrapper(Default::default()))
    );
    Ok(())
} // call_refuses_zero_observed_timestamp_and_recovers_single_use

/// Covers: XA-01@v3, PR-01@v3, BRANCH-CALL-LEAST-AUTHORITY-SINGLE-USE-OR-SCOPE-REFUSAL@v3
/// Contract: call_package_host refuses non-empty single_use_inputs and non-execution idempotency scopes (SagaRun, SagaCompensation, SagaFinalizer) as LeastAuthorityViolation while returning single-use wrappers intact.
/// Arrange: registered Npm member, one payload with a secret-backed SingleUseWrapper, and three payloads with SagaRun, SagaCompensation, and SagaFinalizer keys.
/// Act: invoke call_package_host on all four payloads.
/// Assert: single-use payload returns SingleUseInputOnReadOnlySlot and recovers the moved wrapper intact; each disallowed scope returns NonExecutionIdempotencyScope with its exact IdempotencyScopeKind.
#[test]
fn call_refuses_single_use_inputs_and_disallowed_idempotency_scopes() -> Result<(), Box<dyn Error>>
{
    // Arrange
    let deps =
        PackageHostCallDeps::from_single_member(build_single_package_host_member_deps_params(
            InMemoryTestPort::with_mode(TestPortFaultMode::Compliant),
            SinglePackageHostMemberDepsParamsOverrides::default(),
        ));
    let params = build_package_host_call_params(PackageHostCallParamsOverrides::default());
    let su = build_single_use_wrapper(Default::default());
    let su_form = su.form_descriptor();
    let su_payload = build_package_host_call_payload(PackageHostCallPayloadOverrides {
        single_use_inputs: Some(BTreeMap::from([(
            PackageHostInputSlot::LoopbackInboundRequest,
            su,
        )])),
        ..Default::default()
    });

    // Act
    let su_res = poll_ready(call_package_host(&deps, params, su_payload))?;

    // Assert
    let expected_su_err = PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        detail: PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
            scope: params.plan_params.authority_scope,
            violation: PackageHostAuthorityViolation::SingleUseInputOnReadOnlySlot {
                slot: PackageHostInputSlot::LoopbackInboundRequest,
                single_use_form: su_form,
            },
        },
        unconsumed_single_use_inputs: BTreeMap::from([(
            PackageHostInputSlot::LoopbackInboundRequest,
            build_single_use_wrapper(Default::default()),
        )]),
    });
    assert_eq!(su_res, Err(expected_su_err));
    let Err(su_err) = su_res else {
        return Err("expected SingleUseInputOnReadOnlySlot refusal".into());
    };
    assert_eq!(
        su_err.into_unconsumed_single_use_inputs(),
        BTreeMap::from([(
            PackageHostInputSlot::LoopbackInboundRequest,
            build_single_use_wrapper(Default::default()),
        )])
    );

    for bad_scope in [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ] {
        let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(bad_scope),
            ..Default::default()
        });
        let scope_payload = build_package_host_call_payload(PackageHostCallPayloadOverrides {
            idempotency_key: Some(key),
            ..Default::default()
        });
        let scope_res = poll_ready(call_package_host(&deps, params, scope_payload))?;
        let expected_scope_err =
            PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
                detail: PreEffectPackageHostRefusalDetail::LeastAuthorityViolation {
                    scope: params.plan_params.authority_scope,
                    violation: PackageHostAuthorityViolation::NonExecutionIdempotencyScope {
                        scope_kind: bad_scope,
                    },
                },
                unconsumed_single_use_inputs: BTreeMap::new(),
            });
        assert_eq!(scope_res, Err(expected_scope_err));
    }
    Ok(())
} // call_refuses_single_use_inputs_and_disallowed_idempotency_scopes

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CALL-MEMBER-ERROR-PROPAGATED-INTACT@v3
/// Contract: call_package_host surfaces member errors completely unchanged (preserving disposition, opaque MemberSource downcasting, and PreParseRequestSizeBounds detail).
/// Arrange: three deps tables backed by OpaquePreEffectMemberError, OpaquePostCustodyMemberError, and PreParseSizeBoundsRefusal test ports.
/// Act: invoke call_package_host against each table.
/// Assert: all three outcomes match whole expected outer PackageHostError values via assert_eq! and opaque member errors downcast to exact SamplePackageHostMemberError labels.
#[test]
fn call_propagates_member_errors_intact_with_downcast() -> Result<(), Box<dyn Error>> {
    // Arrange
    let params = build_package_host_call_params(PackageHostCallParamsOverrides::default());
    let pre_deps =
        PackageHostCallDeps::from_single_member(build_single_package_host_member_deps_params(
            InMemoryTestPort::with_mode(TestPortFaultMode::OpaquePreEffectMemberError),
            SinglePackageHostMemberDepsParamsOverrides::default(),
        ));
    let post_deps =
        PackageHostCallDeps::from_single_member(build_single_package_host_member_deps_params(
            InMemoryTestPort::with_mode(TestPortFaultMode::OpaquePostCustodyMemberError),
            SinglePackageHostMemberDepsParamsOverrides::default(),
        ));
    let bound_deps =
        PackageHostCallDeps::from_single_member(build_single_package_host_member_deps_params(
            InMemoryTestPort::with_mode(TestPortFaultMode::PreParseSizeBoundsRefusal),
            SinglePackageHostMemberDepsParamsOverrides::default(),
        ));

    // Act
    let pre_res = poll_ready(call_package_host(
        &pre_deps,
        params,
        build_package_host_call_payload(PackageHostCallPayloadOverrides::default()),
    ))?;
    let post_res = poll_ready(call_package_host(
        &post_deps,
        params,
        build_package_host_call_payload(PackageHostCallPayloadOverrides::default()),
    ))?;
    let bound_res = poll_ready(call_package_host(
        &bound_deps,
        params,
        build_package_host_call_payload(PackageHostCallPayloadOverrides::default()),
    ))?;

    // Assert
    let expected_pre_err = PackageHostError::from_pre_effect_member(PreEffectMemberErrorParams {
        member: PackageHostIdentifier::Npm,
        disposition: PreEffectPackageHostDisposition::PreEffectFailure,
        source: Box::new(SamplePackageHostMemberError {
            label: "opaque_pre_effect_test_error".to_owned(),
        }),
        unconsumed_single_use_inputs: BTreeMap::new(),
    });
    assert_eq!(pre_res, Err(expected_pre_err));
    let Err(pre_err) = pre_res else {
        return Err("expected pre-effect opaque member error".into());
    };
    assert_eq!(
        pre_err.downcast_member_source::<SamplePackageHostMemberError>(),
        Some(&SamplePackageHostMemberError {
            label: "opaque_pre_effect_test_error".to_owned(),
        })
    );

    let expected_post_err =
        PackageHostError::from_post_custody_member(PostCustodyMemberErrorParams {
            member: PackageHostIdentifier::Npm,
            disposition: PostCustodyPackageHostDisposition::SettledPostEffect,
            source: Box::new(SamplePackageHostMemberError {
                label: "opaque_post_custody_test_error".to_owned(),
            }),
        });
    assert_eq!(post_res, Err(expected_post_err));
    let Err(post_err) = post_res else {
        return Err("expected post-custody opaque member error".into());
    };
    assert_eq!(
        post_err.downcast_member_source::<SamplePackageHostMemberError>(),
        Some(&SamplePackageHostMemberError {
            label: "opaque_post_custody_test_error".to_owned(),
        })
    );

    let expected_bound_err =
        PackageHostError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::PreParseRequestSizeBounds {
                actual_bytes: 99_999,
                ceiling: params.plan_params.pre_parse_ceiling,
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
    assert_eq!(bound_res, Err(expected_bound_err));
    Ok(())
} // call_propagates_member_errors_intact_with_downcast

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CALL-OUTPUT-CONFORMANCE-REFUSAL@v3
/// Contract: call_package_host fails closed when the member returns a wrong-slot output or an output carrying a mismatched form descriptor, returning ReceiptFormRefusal on the expected output slot.
/// Arrange: deps tables backed by WrongOutputSlot and WrongOutputFormDescriptor test ports.
/// Act: invoke call_package_host against both tables.
/// Assert: both invocations return ValueRefusal with ReceiptFormRefusal targeting Output(LoopbackOutboundResponse).
#[test]
fn call_refuses_nonconforming_member_outputs_at_exit_boundary() -> Result<(), Box<dyn Error>> {
    // Arrange
    let params = build_package_host_call_params(PackageHostCallParamsOverrides::default());
    let wrong_slot_deps =
        PackageHostCallDeps::from_single_member(build_single_package_host_member_deps_params(
            InMemoryTestPort::with_mode(TestPortFaultMode::WrongOutputSlot),
            SinglePackageHostMemberDepsParamsOverrides::default(),
        ));
    let wrong_form_deps =
        PackageHostCallDeps::from_single_member(build_single_package_host_member_deps_params(
            InMemoryTestPort::with_mode(TestPortFaultMode::WrongOutputFormDescriptor),
            SinglePackageHostMemberDepsParamsOverrides::default(),
        ));

    // Act
    let r_slot = poll_ready(call_package_host(
        &wrong_slot_deps,
        params,
        build_package_host_call_payload(PackageHostCallPayloadOverrides::default()),
    ))?;
    let r_form = poll_ready(call_package_host(
        &wrong_form_deps,
        params,
        build_package_host_call_payload(PackageHostCallPayloadOverrides::default()),
    ))?;

    // Assert
    let expected = Err(PackageHostError::from_pre_effect_refusal(
        PreEffectRefusalErrorParams {
            detail: PreEffectPackageHostRefusalDetail::ReceiptFormRefusal {
                expected_slot: PackageHostSlot::Output(
                    PackageHostOutputSlot::LoopbackOutboundResponse,
                ),
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        },
    ));
    assert_eq!(r_slot, expected);
    assert_eq!(r_form, expected);
    Ok(())
} // call_refuses_nonconforming_member_outputs_at_exit_boundary

/// Covers: XA-01@v3, PR-01@v3, PR-02@v3, PR-09@v3, BRANCH-CALL-DISPATCH-AND-OUTPUT-VERIFIED-SUCCESS@v3
/// Contract: call_package_host admits valid invocations across ServeLoopbackRequest, ResolveClientEvidenceAlias, and SynthesizePortablePackument, verifies outputs via decode_verified_output, and returns Ok(output) directly.
/// Arrange: compliant registered Npm member and valid call params + payloads for all three operations.
/// Act: invoke call_package_host across all three operations and decode each output.
/// Assert: all three calls return Ok with verified views.
#[test]
fn call_dispatches_and_verifies_outputs_across_all_three_operations() -> Result<(), Box<dyn Error>>
{
    // Arrange
    let deps =
        PackageHostCallDeps::from_single_member(build_single_package_host_member_deps_params(
            InMemoryTestPort::with_mode(TestPortFaultMode::Compliant),
            SinglePackageHostMemberDepsParamsOverrides::default(),
        ));
    let loopback_params = build_package_host_call_params(PackageHostCallParamsOverrides::default());
    let alias_params = build_package_host_call_params(PackageHostCallParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::ResolveClientEvidenceAlias),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let packument_params = build_package_host_call_params(PackageHostCallParamsOverrides {
        plan_params: Some(build_package_host_stage_plan_params(
            PackageHostStagePlanParamsOverrides {
                operation_kind: Some(PackageHostOperationKind::SynthesizePortablePackument),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    let alias_payload = build_package_host_call_payload(PackageHostCallPayloadOverrides {
        input: Some(PackageHostInput::ResolveClientEvidenceAlias {
            alias_lookup: build_client_evidence_alias_product(Default::default()),
        }),
        ..Default::default()
    });
    let packument_payload = build_package_host_call_payload(PackageHostCallPayloadOverrides {
        input: Some(PackageHostInput::SynthesizePortablePackument {
            packument_input: build_portable_packument_product(
                crate::declaration::PortablePackumentProductConstructorParamsOverrides {
                    form_descriptor: Some(
                        packument_params
                            .port_params()
                            .expected_input_forms()
                            .packument_input,
                    ),
                    view: None,
                },
            ),
        }),
        ..Default::default()
    });

    // Act
    let lb_out = poll_ready(call_package_host(
        &deps,
        loopback_params,
        build_package_host_call_payload(PackageHostCallPayloadOverrides::default()),
    ))??;
    let alias_out = poll_ready(call_package_host(&deps, alias_params, alias_payload))??;
    let pack_out = poll_ready(call_package_host(
        &deps,
        packument_params,
        packument_payload,
    ))??;

    // Assert
    let lb_view = lb_out.decode_verified_output(loopback_params.port_params())?;
    let alias_view = alias_out.decode_verified_output(alias_params.port_params())?;
    let pack_view = pack_out.decode_verified_output(packument_params.port_params())?;
    assert!(matches!(
        lb_view,
        VerifiedPackageHostOutputView::LoopbackResponse(_)
    ));
    assert!(matches!(
        alias_view,
        VerifiedPackageHostOutputView::AliasResolution(_)
    ));
    assert!(matches!(
        pack_view,
        VerifiedPackageHostOutputView::AssembledPackument(_)
    ));
    Ok(())
} // call_dispatches_and_verifies_outputs_across_all_three_operations
