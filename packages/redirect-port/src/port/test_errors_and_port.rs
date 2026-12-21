//! Unit tests for [`RedirectPortValidationError`], [`RedirectPortAdmissionError`], [`RedirectPortPreEffectErrorParams`], secret-free diagnostics, test equality, and [`IRedirectPort`] dynamic dispatch in [`super`].

use std::error::Error;
use std::mem::size_of;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use crate::declaration::{
    RedirectBackupPolicy, RedirectDeclarationError, RedirectExecutionPayload,
    RedirectExecutionPayloadOverrides, RedirectOperationKind, RedirectOutputOverrides,
    RedirectOutputSlotFormsOverrides, RedirectScope, RedirectSnapshotLifecycleState,
    build_redirect_execution_payload, build_redirect_output, build_redirect_output_slot_forms,
};
use crate::error::{
    RedirectDisposition, RedirectErrorCause, RedirectErrorConstructorParamsOverrides,
    RedirectPreEffectDisposition, RedirectReceiptSlot, RedirectRefusalDetail, build_redirect_error,
};

use super::interface::{
    RedirectPortAdmissionError, RedirectPortDomain, RedirectSettlementObservation,
};
use super::interface_port::{
    IRedirectPort, RedirectObserveParams, RedirectObservePayload, RedirectPortCallFuture,
    RedirectPortObserveFuture, RedirectPortParams, RedirectPortPreEffectErrorParams,
    RedirectPortValidationError,
};
use super::mock::{
    RedirectObserveParamsOverrides, RedirectObservePayloadOverrides, RedirectPortParamsOverrides,
    RedirectPortPreEffectErrorParamsOverrides, build_redirect_observe_params,
    build_redirect_observe_payload, build_redirect_port_params,
    build_redirect_port_pre_effect_error_params,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_trait_object_send_sync<T: Send + Sync + ?Sized>() {}

/// Covers: SI-07, IC-06, BRANCH-VALIDATION-ERROR-SLOT-AND-DECLARATION-INSPECT
/// Contract: RedirectPortValidationError maps every variant totally to its RedirectReceiptSlot, borrows Some(&RedirectDeclarationError) solely on DeclarationReceipt, satisfies Send + Sync + 'static, and stays pointer-sized (<= 16 bytes).
/// Arrange: all eight variants of RedirectPortValidationError with their expected RedirectReceiptSlot and declaration_error presence.
/// Act: evaluate receipt_slot(), declaration_error(), size_of::<RedirectPortValidationError>(), and Send + Sync + 'static bounds.
/// Assert: every variant maps to its exact slot and optional declaration_error reference, and size_of::<RedirectPortValidationError>() <= 16.
#[test]
fn validation_error_maps_slots_declaration_error_and_stays_compact() {
    // Arrange
    assert_send_sync_static::<RedirectPortValidationError>();
    assert_send_sync_static::<RedirectPortAdmissionError>();
    assert_send_sync_static::<RedirectPortPreEffectErrorParams>();
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(11) });
    let inner_decl = RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 80 };
    let cases = [
        (
            RedirectPortValidationError::ReclaimedLeaseRequiresResumeByKey {
                fencing_token: token,
            },
            RedirectReceiptSlot::ExecutionIdempotencyScope,
            None,
        ),
        (
            RedirectPortValidationError::DisallowedObserveExecutionScope {
                operation: RedirectOperationKind::BackupAndApply,
                scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
            },
            RedirectReceiptSlot::ExecutionIdempotencyScope,
            None,
        ),
        (
            RedirectPortValidationError::ScopeDisagreesWithPlan {
                plan_scope: RedirectScope::Project,
                form_scope: RedirectScope::User,
            },
            RedirectReceiptSlot::InputScopeTarget,
            None,
        ),
        (
            RedirectPortValidationError::BackupPolicyDisagreesWithPlan {
                plan_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
                form_policy: RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
            },
            RedirectReceiptSlot::InputScopeTarget,
            None,
        ),
        (
            RedirectPortValidationError::UnexpectedPriorSnapshotForApply,
            RedirectReceiptSlot::InputPriorSnapshot,
            None,
        ),
        (
            RedirectPortValidationError::MissingPriorSnapshotForTransition {
                operation: RedirectOperationKind::CompensateRestore,
            },
            RedirectReceiptSlot::InputPriorSnapshot,
            None,
        ),
        (
            RedirectPortValidationError::InvalidPriorSnapshotLifecycle {
                operation: RedirectOperationKind::FinalizeRedirect,
                lifecycle_state: RedirectSnapshotLifecycleState::FinalizedActive,
            },
            RedirectReceiptSlot::InputPriorSnapshot,
            None,
        ),
        (
            RedirectPortValidationError::DeclarationReceipt {
                expected_slot: RedirectReceiptSlot::OutputBackupSnapshot,
                source: Box::new(inner_decl.clone()),
            },
            RedirectReceiptSlot::OutputBackupSnapshot,
            Some(inner_decl),
        ),
    ];

    // Act
    let error_byte_size = size_of::<RedirectPortValidationError>();
    let projected: Vec<_> = cases
        .iter()
        .map(|(err, _, _)| (err.receipt_slot(), err.declaration_error().cloned()))
        .collect();

    // Assert
    assert!(error_byte_size <= 16);
    for ((_, expected_slot, expected_decl), (actual_slot, actual_decl)) in
        cases.into_iter().zip(projected)
    {
        assert_eq!(actual_slot, expected_slot);
        assert_eq!(actual_decl, expected_decl);
    }
} // validation_error_maps_slots_declaration_error_and_stays_compact

/// Covers: SI-07, IC-06, BRANCH-VALIDATION-ERROR-INTO-REDIRECT-ERROR
/// Contract: RedirectPortValidationError::into_redirect_error widens pre-effect dispositions into RedirectError carrying ReceiptFormRefusal, unboxes any RedirectDeclarationError source chain intact, and preserves any unconsumed SingleUseWrapper for caller recovery.
/// Arrange: one DeclarationReceipt error and one local ScopeDisagreesWithPlan error paired with RedirectPortPreEffectErrorParams carrying ValueRefusal + SingleUseWrapper and PreEffectFailure + None.
/// Act: convert both errors via into_redirect_error.
/// Assert: both converted errors equal their whole expected RedirectError values, DeclarationReceipt preserves the inner RedirectDeclarationError in find_source_in_chain alongside exact SingleUseWrapper recovery, and local port errors produce declaration_error == None with no unconsumed single-use wrapper.
#[test]
fn validation_error_into_redirect_error_preserves_declaration_chain_and_single_use_recovery() {
    // Arrange
    let inner_decl = RedirectDeclarationError::OutputOperationMismatch {
        expected_operation: RedirectOperationKind::BackupAndApply,
        actual_operation: RedirectOperationKind::FinalizeRedirect,
    };
    let declaration_receipt_err = RedirectPortValidationError::DeclarationReceipt {
        expected_slot: RedirectReceiptSlot::OutputOperation,
        source: Box::new(inner_decl.clone()),
    };
    let local_err = RedirectPortValidationError::ScopeDisagreesWithPlan {
        plan_scope: RedirectScope::Workspace,
        form_scope: RedirectScope::User,
    };
    let descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let expected_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(descriptor),
            material: Some(SingleUseMaterial::Public(vec![0x9A_u8; 16])),
        });
    let expected_receipt_error = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::ValueRefusal),
        cause: Some(RedirectErrorCause::RefusalDetail(
            RedirectRefusalDetail::ReceiptFormRefusal {
                expected_slot: RedirectReceiptSlot::OutputOperation,
                declaration_error: Some(inner_decl.clone()),
            },
        )),
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(descriptor),
                material: Some(SingleUseMaterial::Public(vec![0x9A_u8; 16])),
            },
        ))),
    });
    let expected_local_error = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: Some(RedirectErrorCause::RefusalDetail(
            RedirectRefusalDetail::ReceiptFormRefusal {
                expected_slot: RedirectReceiptSlot::InputScopeTarget,
                declaration_error: None,
            },
        )),
        unconsumed_single_use: Some(None),
    });
    let params_with_wrapper =
        build_redirect_port_pre_effect_error_params(RedirectPortPreEffectErrorParamsOverrides {
            disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
            unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(descriptor),
                    material: Some(SingleUseMaterial::Public(vec![0x9A_u8; 16])),
                },
            ))),
        });
    let params_without_wrapper =
        build_redirect_port_pre_effect_error_params(RedirectPortPreEffectErrorParamsOverrides {
            disposition: Some(RedirectPreEffectDisposition::PreEffectFailure),
            unconsumed_single_use: Some(None),
        });

    // Act
    let converted_receipt = declaration_receipt_err.into_redirect_error(params_with_wrapper);
    let converted_local = local_err.into_redirect_error(params_without_wrapper);

    // Assert
    assert_eq!(converted_receipt, expected_receipt_error);
    assert_eq!(
        converted_receipt.find_source_in_chain::<RedirectDeclarationError>(),
        Some(&inner_decl)
    );
    let split = converted_receipt.take_unconsumed_single_use();
    assert_eq!(split.unconsumed_single_use, Some(expected_wrapper));
    assert!(!split.error.has_unconsumed_single_use());

    assert_eq!(converted_local, expected_local_error);
    assert_eq!(
        converted_local.find_source_in_chain::<RedirectDeclarationError>(),
        None
    );
    assert_eq!(converted_local.into_unconsumed_single_use(), None);
} // validation_error_into_redirect_error_preserves_declaration_chain_and_single_use_recovery

/// Covers: SI-07, IC-06, BRANCH-PORT-ERRORS-DEBUG-DISPLAY-AND-SOURCE-CHAIN
/// Contract: RedirectPortAdmissionError, RedirectPortValidationError, and RedirectPortPreEffectErrorParams format canonical spellings, fencing sequence metadata, declaration errors, and form descriptors without leaking single-use or secret bytes, and preserve Error::source chains accurately.
/// Arrange: both RedirectPortAdmissionError variants, all eight RedirectPortValidationError variants, and RedirectPortPreEffectErrorParams carrying public sentinel bytes, secret sentinel bytes, and None.
/// Act: format each value via Debug and Display and inspect std::error::Error::source on admission and validation errors.
/// Assert: Display/Debug contain canonical names and omit sentinel payload bytes, admission and local validation errors return source() == None, and DeclarationReceipt returns source() == Some(&RedirectDeclarationError).
#[test]
fn port_errors_and_pre_effect_params_format_secret_free_and_preserve_source_chain() {
    // Arrange
    let admission_name = RedirectPortAdmissionError::UnrecognizedIdentifierName {
        domain: RedirectPortDomain::ObservationKind,
        unrecognized_name: "bad_kind".to_owned(),
    };
    let admission_tag = RedirectPortAdmissionError::OutOfRangeIdentifierTag {
        domain: RedirectPortDomain::Domain,
        tag: 99_u8,
    };
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(42) });
    let inner_decl = RedirectDeclarationError::UnexpectedPriorSnapshotForApply;
    let validation_cases = [
        (
            RedirectPortValidationError::ReclaimedLeaseRequiresResumeByKey {
                fencing_token: token,
            },
            "42",
            false,
        ),
        (
            RedirectPortValidationError::DisallowedObserveExecutionScope {
                operation: RedirectOperationKind::BackupAndApply,
                scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
            },
            "backup_and_apply",
            false,
        ),
        (
            RedirectPortValidationError::ScopeDisagreesWithPlan {
                plan_scope: RedirectScope::Project,
                form_scope: RedirectScope::User,
            },
            "project",
            false,
        ),
        (
            RedirectPortValidationError::BackupPolicyDisagreesWithPlan {
                plan_policy: RedirectBackupPolicy::FailClosedOnConfigDrift,
                form_policy: RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift,
            },
            "fail_closed_on_config_drift",
            false,
        ),
        (
            RedirectPortValidationError::UnexpectedPriorSnapshotForApply,
            "backup_and_apply",
            false,
        ),
        (
            RedirectPortValidationError::MissingPriorSnapshotForTransition {
                operation: RedirectOperationKind::CompensateRestore,
            },
            "compensate_restore",
            false,
        ),
        (
            RedirectPortValidationError::InvalidPriorSnapshotLifecycle {
                operation: RedirectOperationKind::FinalizeRedirect,
                lifecycle_state: RedirectSnapshotLifecycleState::CompensatedRestored,
            },
            "compensated_restored",
            false,
        ),
        (
            RedirectPortValidationError::DeclarationReceipt {
                expected_slot: RedirectReceiptSlot::InputPriorSnapshot,
                source: Box::new(inner_decl.clone()),
            },
            "input_prior_snapshot",
            true,
        ),
    ];

    let public_sentinel = b"PUBLIC_NONCE_16B";
    let public_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: public_sentinel.len(),
            }),
            material: Some(SingleUseMaterial::Public(public_sentinel.to_vec())),
        });
    let secret_sentinel = b"SECRET_KEY_32_BYTES_SENSITIVE___";
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: secret_sentinel.len(),
    };
    let secret_wrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(secret_sentinel.to_vec()),
    });
    let secret_single_use = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret_wrapper)),
    });

    let public_params =
        build_redirect_port_pre_effect_error_params(RedirectPortPreEffectErrorParamsOverrides {
            unconsumed_single_use: Some(Some(public_wrapper)),
            ..Default::default()
        });
    let secret_params =
        build_redirect_port_pre_effect_error_params(RedirectPortPreEffectErrorParamsOverrides {
            disposition: Some(RedirectPreEffectDisposition::PreEffectFailure),
            unconsumed_single_use: Some(Some(secret_single_use)),
        });
    let empty_params =
        build_redirect_port_pre_effect_error_params(RedirectPortPreEffectErrorParamsOverrides {
            unconsumed_single_use: Some(None),
            ..Default::default()
        });

    // Act
    let admission_name_text = admission_name.to_string();
    let admission_tag_text = admission_tag.to_string();
    let public_debug = format!("{public_params:?}");
    let secret_debug = format!("{secret_params:?}");
    let empty_debug = format!("{empty_params:?}");

    // Assert
    assert!(admission_name_text.contains("observation_kind"));
    assert!(admission_name_text.contains("bad_kind"));
    assert!(admission_name.source().is_none());
    assert!(admission_tag_text.contains("domain"));
    assert!(admission_tag_text.contains("99"));
    assert!(admission_tag.source().is_none());

    for (err, expected_token, expects_source) in validation_cases {
        let display_text = err.to_string();
        let debug_text = format!("{err:?}");
        assert!(display_text.contains(expected_token));
        assert!(!debug_text.is_empty());
        if expects_source {
            let downcast = err
                .source()
                .and_then(|src| src.downcast_ref::<RedirectDeclarationError>());
            assert_eq!(downcast, Some(&inner_decl));
        } else {
            assert!(err.source().is_none());
        }
    }

    assert!(public_debug.contains("value_refusal"));
    assert!(public_debug.contains("PresenceConfirmationNonce"));
    assert!(!public_debug.contains("PUBLIC_NONCE_16B"));

    assert!(secret_debug.contains("pre_effect_failure"));
    assert!(secret_debug.contains("WrappingKey"));
    assert!(!secret_debug.contains("SECRET_KEY_32_BYTES_SENSITIVE___"));

    assert!(empty_debug.contains("value_refusal"));
    assert!(empty_debug.contains("None"));
} // port_errors_and_pre_effect_params_format_secret_free_and_preserve_source_chain

/// Covers: SI-07, IC-06, BRANCH-TEST-PRE-EFFECT-ERROR-PARAMS-EQUALITY
/// Contract: under test/test-support, RedirectPortPreEffectErrorParams PartialEq/Eq matches on equal disposition and single-use wrapper bytes and rejects any mismatch in disposition, presence, or payload bytes.
/// Arrange: pairs of RedirectPortPreEffectErrorParams with identical values, different dispositions, different single-use payload bytes, and Some vs None.
/// Act: compare each pair via == and !=.
/// Assert: equal pairs compare true and every mismatched pair compares false.
#[test]
fn test_pre_effect_error_params_equality_delegates_to_constant_time_single_use_eq() {
    // Arrange
    let left_same = build_redirect_port_pre_effect_error_params(
        RedirectPortPreEffectErrorParamsOverrides::default(),
    );
    let right_same = build_redirect_port_pre_effect_error_params(
        RedirectPortPreEffectErrorParamsOverrides::default(),
    );
    let diff_bytes =
        build_redirect_port_pre_effect_error_params(RedirectPortPreEffectErrorParamsOverrides {
            unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: 32,
                    }),
                    material: Some(SingleUseMaterial::Public(vec![0x22_u8; 32])),
                },
            ))),
            ..Default::default()
        });
    let diff_disposition =
        build_redirect_port_pre_effect_error_params(RedirectPortPreEffectErrorParamsOverrides {
            disposition: Some(RedirectPreEffectDisposition::PreEffectFailure),
            ..Default::default()
        });
    let none_left =
        build_redirect_port_pre_effect_error_params(RedirectPortPreEffectErrorParamsOverrides {
            unconsumed_single_use: Some(None),
            ..Default::default()
        });
    let none_right =
        build_redirect_port_pre_effect_error_params(RedirectPortPreEffectErrorParamsOverrides {
            unconsumed_single_use: Some(None),
            ..Default::default()
        });

    // Act
    let same_some_eq = left_same == right_same;
    let same_none_eq = none_left == none_right;
    let diff_bytes_ne = left_same != diff_bytes;
    let diff_disp_ne = left_same != diff_disposition;
    let some_vs_none_ne = left_same != none_left;

    // Assert
    assert!(same_some_eq);
    assert!(same_none_eq);
    assert!(diff_bytes_ne);
    assert!(diff_disp_ne);
    assert!(some_vs_none_ne);
} // test_pre_effect_error_params_equality_delegates_to_constant_time_single_use_eq

struct LocalContractCheckPort;

impl IRedirectPort for LocalContractCheckPort {
    fn invoke<'a>(
        &'a self,
        params: RedirectPortParams,
        payload: RedirectExecutionPayload,
    ) -> RedirectPortCallFuture<'a> {
        Box::pin(async move {
            let _scope = params.validate_payload(&payload).map_err(|err| {
                err.into_redirect_error(build_redirect_port_pre_effect_error_params(
                    RedirectPortPreEffectErrorParamsOverrides {
                        unconsumed_single_use: Some(payload.into_unconsumed_single_use()),
                        ..Default::default()
                    },
                ))
            })?;
            Ok(build_redirect_output(RedirectOutputOverrides::default()))
        })
    }

    fn observe_settlement<'a>(
        &'a self,
        params: RedirectObserveParams,
        payload: RedirectObservePayload,
    ) -> RedirectPortObserveFuture<'a> {
        Box::pin(async move {
            let _view = params.validate_payload(&payload).map_err(|err| {
                err.into_redirect_error(build_redirect_port_pre_effect_error_params(
                    RedirectPortPreEffectErrorParamsOverrides {
                        unconsumed_single_use: Some(None),
                        ..Default::default()
                    },
                ))
            })?;
            Ok(RedirectSettlementObservation::CommittedOutput(Box::new(
                build_redirect_output(RedirectOutputOverrides::default()),
            )))
        })
    }
}

/// Covers: SI-07, IC-06, BRANCH-PORT-PARAMS-VALID, BRANCH-OBSERVE-PARAMS-VALID, BRANCH-OBSERVATION-COMMITTED-OUTPUT-VALID
/// Contract: IRedirectPort is dyn-compatible across &dyn IRedirectPort and Box<dyn IRedirectPort>, satisfies Send + Sync, and returns Send futures for both invoke and observe_settlement.
/// Arrange: LocalContractCheckPort behind Box<dyn IRedirectPort> plus valid default invoke and observe params/payloads.
/// Act: dispatch invoke and observe_settlement through &dyn IRedirectPort and poll both returned Send futures to completion.
/// Assert: dyn IRedirectPort satisfies Send + Sync, invoke resolves to Ok(RedirectOutput), and observe_settlement resolves to Ok(CommittedOutput) passing verify_receipt.
#[test]
fn redirect_port_trait_dispatches_dynamically_with_send_futures() {
    // Arrange
    assert_trait_object_send_sync::<dyn IRedirectPort>();
    let boxed_port: Box<dyn IRedirectPort> = Box::new(LocalContractCheckPort);
    let port_ref: &dyn IRedirectPort = boxed_port.as_ref();
    let invoke_params = build_redirect_port_params(RedirectPortParamsOverrides::default());
    let invoke_payload =
        build_redirect_execution_payload(RedirectExecutionPayloadOverrides::default());
    let observe_params = build_redirect_observe_params(RedirectObserveParamsOverrides::default());
    let observe_payload =
        build_redirect_observe_payload(RedirectObservePayloadOverrides::default());
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);

    // Act
    let mut invoke_fut = port_ref.invoke(invoke_params, invoke_payload);
    let mut observe_fut = port_ref.observe_settlement(observe_params, observe_payload);
    let invoke_poll = invoke_fut.as_mut().poll(&mut cx);
    let observe_poll = observe_fut.as_mut().poll(&mut cx);

    // Assert
    assert_eq!(
        invoke_poll,
        Poll::Ready(Ok(
            build_redirect_output(RedirectOutputOverrides::default())
        ))
    );
    let expected_forms =
        build_redirect_output_slot_forms(RedirectOutputSlotFormsOverrides::default());
    let Poll::Ready(Ok(observation)) = observe_poll else {
        assert!(matches!(observe_poll, Poll::Ready(Ok(_))));
        return;
    };
    assert_eq!(
        observation,
        RedirectSettlementObservation::CommittedOutput(Box::new(build_redirect_output(
            RedirectOutputOverrides::default()
        )))
    );
    assert!(observation.verify_receipt(&expected_forms).is_ok());
} // redirect_port_trait_dispatches_dynamically_with_send_futures
