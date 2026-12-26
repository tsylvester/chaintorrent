//! Unit tests covering pre-dispatch refusal branches of [`super::call_artifact_verifier`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use crate::acceptance::{
    ArtifactVerifierCompositionRefusal,
    ArtifactVerifierCompositionRefusalConstructorParamsOverrides,
    ArtifactVerifierCompositionRefusalReason, build_artifact_verifier_composition_refusal,
};
use crate::declaration::{
    ArtifactVerifierDeclarationConstructorParamsOverrides,
    ArtifactVerifierExecutionContextConstructorParamsOverrides, ArtifactVerifierIdentifier,
    ArtifactVerifierInputOverrides, ArtifactVerifierPlanParamsConstructorParamsOverrides,
    SignedArtifactBundleConstructorParamsOverrides, SignedArtifactBundleFormDescriptor,
    SingleUseTicketRequirement, build_artifact_verifier_declaration,
    build_artifact_verifier_execution_context, build_artifact_verifier_input,
    build_artifact_verifier_plan_params, build_signed_artifact_bundle,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierRecoveryAction,
    ArtifactVerifierRefusalDetail, ArtifactVerifierSlotForm, build_artifact_verifier_error,
};
use crate::port::IArtifactVerifierPort;

use super::test_harness::{ConfigurableTestPort, TestPortFault, poll_send_future};
use super::{
    ArtifactVerifierCallDepsConstructorParamsOverrides, ArtifactVerifierCallParamsOverrides,
    ArtifactVerifierCallPayloadOverrides, CallArtifactVerifierFn,
    RegisteredArtifactVerifierMemberOverrides, build_artifact_verifier_call_deps,
    build_artifact_verifier_call_params, build_artifact_verifier_call_payload,
    build_registered_artifact_verifier_member, call_artifact_verifier,
};

fn assert_recovered_ticket_bytes(err: ArtifactVerifierError, expected_bytes: &[u8]) {
    let recovered = err
        .split_unconsumed_single_use_ticket()
        .unconsumed_single_use_ticket
        .expect("ticket must be preserved unconsumed");
    assert_eq!(recovered.expose_secret_bytes(), expected_bytes);
}

/// Covers: SI-04@v3, S30@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// Contract: `call_artifact_verifier` refuses an unregistered identifier ahead of port dispatch with `PreEffectFailure`, `UnselectedIdentifier`, `VerifyConfigurationAndRetry`, and intact unconsumed `SingleUseWrapper` move recovery.
/// Arrange: deps registering only `Authenticode`, call params selecting `Sigstore`, and a payload carrying a `VerificationSecret` ticket `"UNSEL_SECRET_16!"`.
/// Act: invoke `call_artifact_verifier` via `CallArtifactVerifierFn` and poll to completion.
/// Assert: `Authenticode` port call count remains `0`, returned error equals the whole expected `ArtifactVerifierError`, recovery action equals `VerifyConfigurationAndRetry`, and splitting yields the exact unconsumed secret bytes.
#[test]
fn call_refuses_unselected_identifier_and_preserves_single_use_ticket() {
    // Arrange
    let auth_port = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Authenticode,
        TestPortFault::None,
    ));
    let auth_port_dyn: Arc<dyn IArtifactVerifierPort> =
        Arc::<ConfigurableTestPort>::clone(&auth_port);
    let deps =
        build_artifact_verifier_call_deps(ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Authenticode,
                build_registered_artifact_verifier_member(
                    auth_port_dyn,
                    RegisteredArtifactVerifierMemberOverrides {
                        declaration: Some(build_artifact_verifier_declaration(
                            ArtifactVerifierDeclarationConstructorParamsOverrides {
                                identifier: Some(ArtifactVerifierIdentifier::Authenticode),
                                ..Default::default()
                            },
                        )),
                    },
                ),
            )])),
        });
    let call_fn: CallArtifactVerifierFn = call_artifact_verifier;
    let secret_bytes = b"UNSEL_SECRET_16!";
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: secret_bytes.len(),
    };
    let params = build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides {
        identifier: Some(ArtifactVerifierIdentifier::Sigstore),
        plan_params: Some(build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                single_use_ticket_policy: Some(
                    SingleUseTicketRequirement::RequireVerificationSecret,
                ),
                ..Default::default()
            },
        )),
    });
    let payload = build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides {
        input: Some(build_artifact_verifier_input(
            ArtifactVerifierInputOverrides {
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(secret_bytes.to_vec()),
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let result = poll_send_future(call_fn(&deps, params, payload));

    // Assert
    assert_eq!(auth_port.call_count(), 0);
    let err = result.expect_err("unselected identifier must fail");
    let expected = build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
        disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
        cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
            ArtifactVerifierRefusalDetail::UnselectedIdentifier {
                identifier: ArtifactVerifierIdentifier::Sigstore,
            },
        )),
        unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(secret_bytes.to_vec()),
                    },
                ))),
            },
        ))),
    });
    assert_eq!(err, expected);
    assert_eq!(
        err.recovery_action(),
        ArtifactVerifierRecoveryAction::VerifyConfigurationAndRetry
    );
    assert_recovered_ticket_bytes(err, secret_bytes);
} // call_refuses_unselected_identifier_and_preserves_single_use_ticket

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CALL-RECEIPT-SLOT-FORM-REFUSED@v3
/// Contract: when pre-decode `admit_artifact_verifier_composition` refuses an input slot, `call_artifact_verifier` refuses dispatch with `ValueRefusal`, `ReceiptFormRefusal { verifier: Some(id), slot_form }`, and unconsumed ticket recovery.
/// Arrange: `Sigstore` deps, Linux plan, payload supplying an incompatible `AuthenticodeSignedBinary` bundle alongside a `PresenceConfirmationNonce` ticket.
/// Act: invoke `call_artifact_verifier` and poll to completion.
/// Assert: port call count remains `0`, returned error equals the whole expected `ReceiptFormRefusal` on `SignedBundle`, and the unconsumed ticket bytes match identically.
#[test]
fn call_refuses_unaccepted_input_slot_ahead_of_port_dispatch() {
    // Arrange
    let port = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let port_dyn: Arc<dyn IArtifactVerifierPort> = Arc::<ConfigurableTestPort>::clone(&port);
    let deps =
        build_artifact_verifier_call_deps(ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Sigstore,
                build_registered_artifact_verifier_member(
                    port_dyn,
                    RegisteredArtifactVerifierMemberOverrides::default(),
                ),
            )])),
        });
    let nonce_bytes = b"SLOT_NONCE_16_BY";
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: nonce_bytes.len(),
    };
    let params = build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides {
        plan_params: Some(build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                single_use_ticket_policy: Some(
                    SingleUseTicketRequirement::RequirePresenceConfirmationNonce,
                ),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides {
        execution_context: Some(build_artifact_verifier_execution_context(
            ArtifactVerifierExecutionContextConstructorParamsOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::InnerFamilyCall),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
        input: Some(build_artifact_verifier_input(
            ArtifactVerifierInputOverrides {
                signed_bundle: Some(build_signed_artifact_bundle(
                    SignedArtifactBundleConstructorParamsOverrides {
                        form_descriptor: Some(
                            SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                        ),
                        view: None,
                    },
                )),
                single_use_ticket: Some(Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(nonce_form),
                        material: Some(SingleUseMaterial::Public(nonce_bytes.to_vec())),
                    },
                ))),
                ..Default::default()
            },
        )),
    });

    // Act
    let result = poll_send_future(call_artifact_verifier(&deps, params, payload));

    // Assert
    assert_eq!(port.call_count(), 0);
    let err = result.expect_err("incompatible bundle form must be refused before dispatch");
    let expected = build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
        disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
        cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
            ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                slot_form: ArtifactVerifierSlotForm::SignedBundle {
                    received_form: SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
                },
            },
        )),
        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(nonce_bytes.to_vec())),
            },
        ))),
    });
    assert_eq!(err, expected);
    assert_eq!(
        err.refusal_detail(),
        Some(&ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
            verifier: Some(ArtifactVerifierIdentifier::Sigstore),
            slot_form: ArtifactVerifierSlotForm::SignedBundle {
                received_form: SignedArtifactBundleFormDescriptor::AuthenticodeSignedBinary,
            },
        })
    );
    assert_recovered_ticket_bytes(err, nonce_bytes);
} // call_refuses_unaccepted_input_slot_ahead_of_port_dispatch

/// Covers: IC-02@v3, XA-08@v3, S30@v3, BRANCH-CALL-RECEIPT-STAGE-POLICY-REFUSED@v4
/// Contract: when pre-decode `admit_artifact_verifier_composition` refuses a stage-level invariant (`failed_slot() == None`), `call_artifact_verifier` carries `ArtifactVerifierCompositionRefusal` intact as member source under `ValueRefusal` and preserves any single-use ticket.
/// Arrange: `Sigstore` deps, Linux plan, and a `SagaCompensation`-scoped execution context carrying a `VerificationSecret` ticket.
/// Act: invoke `call_artifact_verifier` and poll to completion.
/// Assert: port call count remains `0`, error disposition is `ValueRefusal`, `downcast_member_source_ref::<ArtifactVerifierCompositionRefusal>` recovers the exact `DisallowedExecutionScope` refusal, and ticket bytes match identically.
#[test]
fn call_refuses_stage_policy_mismatch_with_downcastable_composition_refusal() {
    // Arrange
    let port = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::None,
    ));
    let port_dyn: Arc<dyn IArtifactVerifierPort> = Arc::<ConfigurableTestPort>::clone(&port);
    let deps =
        build_artifact_verifier_call_deps(ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Sigstore,
                build_registered_artifact_verifier_member(
                    port_dyn,
                    RegisteredArtifactVerifierMemberOverrides::default(),
                ),
            )])),
        });
    let secret_bytes = b"STAGE_SECRET_16!";
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: secret_bytes.len(),
    };
    let params = build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides {
        plan_params: Some(build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                single_use_ticket_policy: Some(
                    SingleUseTicketRequirement::RequireVerificationSecret,
                ),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides {
        execution_context: Some(build_artifact_verifier_execution_context(
            ArtifactVerifierExecutionContextConstructorParamsOverrides {
                idempotency_key: Some(build_stage_idempotency_key(
                    StageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(IdempotencyScopeKind::SagaCompensation),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        )),
        input: Some(build_artifact_verifier_input(
            ArtifactVerifierInputOverrides {
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(secret_bytes.to_vec()),
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            },
        )),
    });

    // Act
    let result = poll_send_future(call_artifact_verifier(&deps, params, payload));

    // Assert
    assert_eq!(port.call_count(), 0);
    let err = result.expect_err("SagaCompensation scope must be refused before dispatch");
    let expected_refusal = build_artifact_verifier_composition_refusal(
        ArtifactVerifierCompositionRefusalConstructorParamsOverrides {
            verifier: Some(ArtifactVerifierIdentifier::Sigstore),
            reason: Some(
                ArtifactVerifierCompositionRefusalReason::DisallowedExecutionScope {
                    execution_scope: IdempotencyScopeKind::SagaCompensation,
                },
            ),
        },
    );
    let expected = build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
        disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
        cause: Some(ArtifactVerifierErrorCause::MemberSource {
            verifier: ArtifactVerifierIdentifier::Sigstore,
            source: Box::new(expected_refusal),
        }),
        unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(secret_bytes.to_vec()),
                    },
                ))),
            },
        ))),
    });
    assert_eq!(err, expected);
    assert_eq!(
        err.downcast_member_source_ref::<ArtifactVerifierCompositionRefusal>(),
        Some(&expected_refusal)
    );
    assert_recovered_ticket_bytes(err, secret_bytes);
} // call_refuses_stage_policy_mismatch_with_downcastable_composition_refusal
