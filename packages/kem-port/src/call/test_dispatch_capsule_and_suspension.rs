//! Unit tests for [`super::call_kem`] `Encapsulate` and `Decapsulate` dispatch and secret-free structured `tracing` success telemetry.

use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, CapsuleProductReceiptParamsOverrides, EncapsulatedKeyFormDescriptor,
    SingleUseEncapsulatedKeyProductReceiptParamsOverrides, build_capsule_product_receipt_params,
    build_single_use_encapsulated_key_product_receipt_params,
};
use protocol_products::credential_forms::IdentityScope;
use protocol_products::delivery_statements::DeliveryPurpose;

use crate::declaration::{
    KemIdentifier, KemOperation, KemStagePlanParamsOverrides, build_kem_stage_plan_params,
};
use crate::port::{
    KemDecapsulateInputOverrides, KemEncapsulateInputOverrides, KemIssueInputOverrides,
    KemPortInput, KemPortOutput, build_kem_decapsulate_input, build_kem_encapsulate_input,
    build_kem_issue_input,
};

use super::test::{CallTelemetrySubscriber, CapturedCallTelemetry, poll_ready};
use super::test_dispatch::{ExpectedOkStageTelemetry, assert_ok_span_and_event};
use super::{
    KemCallDepsOverrides, KemCallParamsOverrides, KemCallPayloadOverrides, KemInvocationEnvelope,
    build_kem_call_deps, build_kem_call_params, build_kem_call_payload, call_kem,
};

/// Covers: CR-08, BRANCH-CALL-DISPATCH-ENCAPSULATE
/// Contract: call_kem dispatches KemOperation::Encapsulate inside kem_port.call to the selected member, emits a structured INFO success event recording capsule_form and encapsulated_key_form, and returns Ok(KemPortOutput::Encapsulate) with receipt-conforming O(1) capsule and key products.
/// Arrange: run Setup on C12MpCat3 under IdentityScope::Asset and build an Encapsulate payload with the emitted ParameterSetProduct.
/// Act: invoke call_kem for KemOperation::Encapsulate inside CallTelemetrySubscriber::capture_ok_call.
/// Assert: resolves to Ok(KemPortOutput::Encapsulate) whose capsule and encapsulated_key decode under C12MpCat3Asset sharing Setup's ParameterSetDigest, and emits one INFO event in kem_port.call carrying capsule_c12_mp_cat3_asset and encapsulated_key_c12_mp_cat3_asset.
#[test]
fn call_kem_dispatches_encapsulate_to_selected_member() {
    // Arrange
    let deps = build_kem_call_deps(KemCallDepsOverrides::default());
    let id = KemIdentifier::C12MpCat3;
    let KemPortOutput::Setup(setup_out) = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(id),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Setup),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(None),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides::default()),
    ))
    .expect("C12MpCat3 Setup succeeds") else {
        panic!("expected Setup output");
    };
    // Act
    let CapturedCallTelemetry {
        outcome: encap_outcome,
        span,
        event,
    } = CallTelemetrySubscriber::capture_ok_call(|| {
        call_kem(
            &deps,
            build_kem_call_params(KemCallParamsOverrides {
                identifier: Some(id),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(KemOperation::Encapsulate),
                    identity_scope: Some(IdentityScope::Asset),
                    delivery_purpose: Some(None),
                })),
            }),
            build_kem_call_payload(KemCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Encapsulate(
                    build_kem_encapsulate_input(KemEncapsulateInputOverrides {
                        parameter_set: Some(setup_out.parameter_set),
                        ..KemEncapsulateInputOverrides::default()
                    }),
                ))),
            }),
        )
    });
    let KemPortOutput::Encapsulate(encap_out) = encap_outcome else {
        panic!("expected Encapsulate output");
    };

    // Assert
    let cap_view = encap_out
        .capsule
        .decode_receipt(build_capsule_product_receipt_params(
            CapsuleProductReceiptParamsOverrides {
                accepted_form: Some(CapsuleFormDescriptor::C12MpCat3Asset),
            },
        ))
        .expect("C12MpCat3Asset capsule decodes");
    let key_view = encap_out
        .encapsulated_key
        .decode_receipt(build_single_use_encapsulated_key_product_receipt_params(
            SingleUseEncapsulatedKeyProductReceiptParamsOverrides {
                accepted_form: Some(EncapsulatedKeyFormDescriptor::C12MpCat3Asset),
            },
        ))
        .expect("C12MpCat3Asset encapsulated key decodes");
    assert_eq!(
        cap_view.parameter_set_digest(),
        &setup_out.parameter_set_digest
    );
    assert_eq!(
        key_view.parameter_set_digest,
        setup_out.parameter_set_digest
    );
    assert_ok_span_and_event(
        &span,
        &event,
        &ExpectedOkStageTelemetry {
            identifier: "c12_mp_cat3",
            operation: "encapsulate",
            identity_scope: "asset_scope",
            delivery_purpose: None,
        },
    );
    assert_eq!(
        event.fields.str_field("capsule_form"),
        Some("capsule_c12_mp_cat3_asset")
    );
    assert_eq!(
        event.fields.str_field("encapsulated_key_form"),
        Some("encapsulated_key_c12_mp_cat3_asset")
    );
} // call_kem_dispatches_encapsulate_to_selected_member

/// Covers: CR-08, BRANCH-CALL-DISPATCH-DECAPSULATE
/// Contract: call_kem dispatches KemOperation::Decapsulate inside kem_port.call to the selected member, emits a structured INFO success event recording encapsulated_key_form, and returns Ok(KemPortOutput::Decapsulate) agreeing with Encapsulate's shared key.
/// Arrange: run Setup, Issue, and Encapsulate on Bb1Bls12_381Arkworks under IdentityScope::Asset, then build a Decapsulate payload with the emitted capsule and issued credential.
/// Act: invoke call_kem for KemOperation::Decapsulate inside CallTelemetrySubscriber::capture_ok_call.
/// Assert: resolves to Ok(KemPortOutput::Decapsulate) whose decoded EncapsulatedKeyView equals Encapsulate's EncapsulatedKeyView, and emits one INFO event in kem_port.call carrying encapsulated_key_boneh_boyen_bls12_381_asset.
#[test]
fn call_kem_dispatches_decapsulate_and_agrees_with_encapsulated_key() {
    // Arrange
    let deps = build_kem_call_deps(KemCallDepsOverrides::default());
    let id = KemIdentifier::Bb1Bls12_381Arkworks;
    let KemPortOutput::Setup(setup_out) = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(id),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Setup),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(None),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides::default()),
    ))
    .expect("Setup succeeds") else {
        panic!("expected Setup output");
    };
    let KemPortOutput::Issue(issue_out) = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(id),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Issue),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(Some(DeliveryPurpose::Mint)),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Issue(
                build_kem_issue_input(KemIssueInputOverrides {
                    parameter_set: Some(setup_out.parameter_set.clone()),
                    issuance_secret: Some(setup_out.issuance_secret),
                    ..KemIssueInputOverrides::default()
                }),
            ))),
        }),
    ))
    .expect("Issue succeeds") else {
        panic!("expected Issue output");
    };
    let KemPortOutput::Encapsulate(encap_out) = poll_ready(call_kem(
        &deps,
        build_kem_call_params(KemCallParamsOverrides {
            identifier: Some(id),
            plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                operation: Some(KemOperation::Encapsulate),
                identity_scope: Some(IdentityScope::Asset),
                delivery_purpose: Some(None),
            })),
        }),
        build_kem_call_payload(KemCallPayloadOverrides {
            idempotency_key: None,
            envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Encapsulate(
                build_kem_encapsulate_input(KemEncapsulateInputOverrides {
                    parameter_set: Some(setup_out.parameter_set.clone()),
                    ..KemEncapsulateInputOverrides::default()
                }),
            ))),
        }),
    ))
    .expect("Encapsulate succeeds") else {
        panic!("expected Encapsulate output");
    };

    // Act
    let CapturedCallTelemetry {
        outcome: decap_outcome,
        span,
        event,
    } = CallTelemetrySubscriber::capture_ok_call(|| {
        call_kem(
            &deps,
            build_kem_call_params(KemCallParamsOverrides {
                identifier: Some(id),
                plan_params: Some(build_kem_stage_plan_params(KemStagePlanParamsOverrides {
                    operation: Some(KemOperation::Decapsulate),
                    identity_scope: Some(IdentityScope::Asset),
                    delivery_purpose: Some(None),
                })),
            }),
            build_kem_call_payload(KemCallPayloadOverrides {
                idempotency_key: None,
                envelope: Some(KemInvocationEnvelope::Fresh(KemPortInput::Decapsulate(
                    build_kem_decapsulate_input(KemDecapsulateInputOverrides {
                        parameter_set: Some(setup_out.parameter_set),
                        credential: Some(issue_out.issued_credential),
                        capsule: Some(encap_out.capsule),
                        ..KemDecapsulateInputOverrides::default()
                    }),
                ))),
            }),
        )
    });
    let KemPortOutput::Decapsulate(decap_out) = decap_outcome else {
        panic!("expected Decapsulate output");
    };

    // Assert
    let encap_view = encap_out
        .encapsulated_key
        .decode_receipt(build_single_use_encapsulated_key_product_receipt_params(
            SingleUseEncapsulatedKeyProductReceiptParamsOverrides {
                accepted_form: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
            },
        ))
        .expect("encapsulated key decodes");
    let decap_view = decap_out
        .encapsulated_key
        .decode_receipt(build_single_use_encapsulated_key_product_receipt_params(
            SingleUseEncapsulatedKeyProductReceiptParamsOverrides {
                accepted_form: Some(EncapsulatedKeyFormDescriptor::BonehBoyenBls12_381Asset),
            },
        ))
        .expect("decapsulated key decodes");
    assert_eq!(encap_view, decap_view);
    assert_ok_span_and_event(
        &span,
        &event,
        &ExpectedOkStageTelemetry {
            identifier: "bb1_bls12_381_arkworks",
            operation: "decapsulate",
            identity_scope: "asset_scope",
            delivery_purpose: None,
        },
    );
    assert_eq!(
        event.fields.str_field("encapsulated_key_form"),
        Some("encapsulated_key_boneh_boyen_bls12_381_asset")
    );
} // call_kem_dispatches_decapsulate_and_agrees_with_encapsulated_key
