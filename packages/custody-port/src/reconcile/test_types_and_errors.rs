//! Unit tests for closed-set ordering, secret-free `Debug`/`Display` diagnostics, test equality, consuming recovery, and `mock_reconcile_custody`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallParamsOverrides, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyStorePlanParamsOverrides,
    build_idempotency_namespace, build_idempotency_store_plan_params,
};
use idempotency_store_port::error::{
    RecoveredIssuanceSecretSlot, RecoveredRawWrapperSlot, RecoveredSingleUseInputsOverrides,
    build_recovered_single_use_inputs,
};
use protocol_products::credential_forms::{
    IssuanceSecretFormDescriptor, IssuanceSecretProductConstructorParamsOverrides,
    build_issuance_secret_product,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView,
};

use crate::declaration::{
    CustodyBlobVersion, CustodyIdentifier, CustodyOperationKind, CustodyStagePlanParamsOverrides,
    DeviceRole, build_custody_stage_plan_params,
};
use crate::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, CustodyFailedCapability,
    CustodyRecoveryAction, CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams,
    CustodyUnconsumedSlotSet, PreCustodyDisposition, SampleCustodyMemberError,
    SampleCustodyMemberErrorOverrides, build_opaque_custody_member_error,
};
use crate::port::{
    CustodyCallFuture, CustodyFamilyOutput, CustodyPortParams, CustodyPortPayload, ICustodyPort,
    ReadCustodiedMaterialResponseOverrides, build_read_custodied_material_response,
};

use super::test_support_ports::{ScriptedCustodyPort, poll_ready_future};
use super::{
    CustodyDefinitiveRefusalError, CustodyDefinitiveRefusalErrorOverrides, CustodyEscalationReason,
    CustodyReconcileDeps, CustodyReconcileDepsOverrides, CustodyReconcileError, CustodyReconcileFn,
    CustodyReconcileMember, CustodyReconcileMemberOverrides, CustodyReconcileParams,
    CustodyReconcileParamsOverrides, CustodyReconcilePayloadOverrides,
    CustodyReconcileSuccessReturn, CustodyReconciledCommitOutcomeOverrides,
    CustodySettledPostEffectErrorOverrides, CustodySettlementStoreFailureOverrides,
    CustodyUnresolvableReconcileErrorOverrides, FinalizeUpgradeReconcileExpectation,
    FinalizeUpgradeReconcileExpectationOverrides, build_custody_definitive_refusal_error,
    build_custody_reconcile_deps, build_custody_reconcile_member, build_custody_reconcile_params,
    build_custody_reconcile_payload, build_custody_reconciled_commit_outcome,
    build_custody_settled_post_effect_error, build_custody_settlement_store_failure,
    build_custody_unresolvable_reconcile_error, build_finalize_upgrade_reconcile_expectation,
    mock_reconcile_custody,
};

struct NonDebugCustodyPort {
    private_token: &'static str,
}

impl ICustodyPort for NonDebugCustodyPort {
    fn invoke<'a>(
        &'a self,
        _params: CustodyPortParams,
        _payload: CustodyPortPayload,
    ) -> CustodyCallFuture<'a> {
        let _ = self.private_token;
        panic!("NonDebugCustodyPort::invoke must not be called in Debug formatting tests")
    }
}

fn sample_member_custody_error(generation: u64) -> CustodyError {
    CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: Some(CustodyIdentifier::Keyring),
        operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
        spec: CustodyErrorSpec::PreCustodyMemberSource {
            disposition: PreCustodyDisposition::PreEffectFailure,
            failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
            recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
            source: build_opaque_custody_member_error(SampleCustodyMemberErrorOverrides {
                capability: Some(CustodyFailedCapability::WrappingKeyAndUserPresence),
                generation: Some(generation),
            }),
            unconsumed_inputs: CustodyUnconsumedInputs::new(
                CustodyUnconsumedInputsInfallibleParams {
                    slots: CustodyUnconsumedSlotSet::Empty,
                },
            ),
        },
    })
}

/// Covers: XA-03@v3, IW-02@v3, IW-04@v3, IW-05@v3, BRANCH-RECONCILE-CLOSED-SET-AND-PARAMS-ORDER
/// Contract: CustodyEscalationReason::ALL yields distinct canonical snake-case names in strictly ascending Ord order, and CustodyReconcileParams and FinalizeUpgradeReconcileExpectation order deterministically in BTreeSet.
/// Arrange: reversed CustodyEscalationReason::ALL, two CustodyReconcileParams differing in namespace ("stage.alpha" vs "stage.zeta"), and two FinalizeUpgradeReconcileExpectation values differing in principal bytes.
/// Act: collect names, compare adjacent pairs, and insert all three sets into BTreeSets.
/// Assert: names match the exact five canonical spellings, BTreeSet iteration matches ALL and canonical field order, and strict `<` ordering holds.
#[test]
fn escalation_reason_all_and_reconcile_params_follow_canonical_ord() {
    // Arrange
    let expected_names = [
        "ambiguous_port_failure",
        "emitted_output_form_rejected",
        "output_receipt_decode_failed",
        "upgrade_binding_or_envelope_mismatch",
        "recovery_principal_or_anchor_mismatch",
    ];
    let reversed_reasons: Vec<CustodyEscalationReason> =
        CustodyEscalationReason::ALL.into_iter().rev().collect();

    let params_alpha = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        store_params: Some(build_idempotency_store_call_params(
            IdempotencyStoreCallParamsOverrides {
                identifier: None,
                plan_params: Some(build_idempotency_store_plan_params(
                    IdempotencyStorePlanParamsOverrides {
                        namespace: Some(build_idempotency_namespace(
                            IdempotencyNamespaceOverrides {
                                namespace: Some("stage.alpha".to_owned()),
                            },
                        )),
                        ..Default::default()
                    },
                )),
            },
        )),
        ..Default::default()
    });
    let params_zeta = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
        store_params: Some(build_idempotency_store_call_params(
            IdempotencyStoreCallParamsOverrides {
                identifier: None,
                plan_params: Some(build_idempotency_store_plan_params(
                    IdempotencyStorePlanParamsOverrides {
                        namespace: Some(build_idempotency_namespace(
                            IdempotencyNamespaceOverrides {
                                namespace: Some("stage.zeta".to_owned()),
                            },
                        )),
                        ..Default::default()
                    },
                )),
            },
        )),
        ..Default::default()
    });

    let principal_low = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x11_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("valid low EvmBytes20 principal");
    let principal_high = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0xEE_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("valid high EvmBytes20 principal");
    let fin_low = build_finalize_upgrade_reconcile_expectation(
        FinalizeUpgradeReconcileExpectationOverrides {
            expected_principal: Some(principal_low),
            expected_active_blob_version: Some(CustodyBlobVersion::V1),
        },
    );
    let fin_high = build_finalize_upgrade_reconcile_expectation(
        FinalizeUpgradeReconcileExpectationOverrides {
            expected_principal: Some(principal_high),
            expected_active_blob_version: Some(CustodyBlobVersion::V1),
        },
    );

    // Act
    let actual_names: Vec<&'static str> = CustodyEscalationReason::ALL
        .into_iter()
        .map(CustodyEscalationReason::name)
        .collect();
    let ordered_reasons: Vec<CustodyEscalationReason> = reversed_reasons
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_params: Vec<CustodyReconcileParams> =
        BTreeSet::from([params_zeta.clone(), params_alpha.clone()])
            .into_iter()
            .collect();
    let ordered_fin: Vec<FinalizeUpgradeReconcileExpectation> =
        BTreeSet::from([fin_high.clone(), fin_low.clone()])
            .into_iter()
            .collect();

    // Assert
    assert_eq!(actual_names.as_slice(), expected_names.as_slice());
    assert_eq!(
        ordered_reasons.as_slice(),
        CustodyEscalationReason::ALL.as_slice()
    );
    for pair in CustodyEscalationReason::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(
        ordered_params,
        vec![params_alpha.clone(), params_zeta.clone()]
    );
    assert!(params_alpha < params_zeta);
    assert_eq!(ordered_fin, vec![fin_low.clone(), fin_high.clone()]);
    assert!(fin_low < fin_high);
} // escalation_reason_all_and_reconcile_params_follow_canonical_ord

/// Covers: XA-03@v3, IW-04@v3, BRANCH-RECONCILE-DIAGNOSTICS-SECRET-FREE
/// Contract: CustodyReconcileMember, CustodyReconcileDeps, outcomes, and error records format secret-free Debug/Display diagnostics without requiring Debug on dyn ICustodyPort and support test-config PartialEq.
/// Arrange: a non-Debug ICustodyPort with sentinel text, an IssuanceSecretProduct and PresenceConfirmationNonce carrying ASCII marker bytes, and populated outcome/error records.
/// Act: format Debug and Display across every member, deps, outcome, and error record, and compare equal vs distinct test instances via PartialEq.
/// Assert: no raw secret or adapter sentinel bytes appear in any Debug or Display output, member/deps Debug names declaration metadata, and test-config PartialEq distinguishes equal vs distinct values.
#[test]
fn diagnostics_format_secret_free_and_support_test_equality() {
    // Arrange
    let port: Arc<dyn ICustodyPort> = Arc::new(NonDebugCustodyPort {
        private_token: "ADAPTER_SECRET_SENTINEL_88FF",
    });
    let member: CustodyReconcileMember = build_custody_reconcile_member(
        Arc::clone(&port),
        CustodyReconcileMemberOverrides::default(),
    );
    let deps: CustodyReconcileDeps = build_custody_reconcile_deps(CustodyReconcileDepsOverrides {
        custody_members: Some(BTreeMap::from([(
            CustodyIdentifier::Keyring,
            member.clone(),
        )])),
        idempotency_store: None,
    });

    let issuance_secret =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
            view: None,
        });
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let nonce = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: nonce_form,
        material: SingleUseMaterial::Public(b"RAW_NONCE_SENTINEL_DO_NOT_LEAK!!".to_vec()),
    })
    .expect("valid presence nonce");
    let released = build_recovered_single_use_inputs(RecoveredSingleUseInputsOverrides {
        issuance_secrets: Some(vec![RecoveredIssuanceSecretSlot {
            slot_index: 0,
            slot_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            product: issuance_secret,
        }]),
        raw_wrappers: Some(vec![RecoveredRawWrapperSlot {
            slot_index: 1,
            slot_form: nonce_form,
            wrapper: nonce,
        }]),
        ..Default::default()
    });
    let def_err = build_custody_definitive_refusal_error(CustodyDefinitiveRefusalErrorOverrides {
        released_single_use_inputs: Some(released),
        custody_error: Some(sample_member_custody_error(7)),
        ..Default::default()
    });
    let post_err =
        build_custody_settled_post_effect_error(CustodySettledPostEffectErrorOverrides::default());
    let store_fail =
        build_custody_settlement_store_failure(CustodySettlementStoreFailureOverrides::default());
    let unres_err = build_custody_unresolvable_reconcile_error(
        CustodyUnresolvableReconcileErrorOverrides::default(),
    );
    let read_output =
        build_read_custodied_material_response(ReadCustodiedMaterialResponseOverrides::default());
    let commit_outcome_a =
        build_custody_reconciled_commit_outcome(CustodyReconciledCommitOutcomeOverrides {
            custody_output: Some(CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                read_output,
            ))),
            ..Default::default()
        });
    let commit_outcome_b =
        build_custody_reconciled_commit_outcome(CustodyReconciledCommitOutcomeOverrides {
            custody_output: Some(CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_response(
                    ReadCustodiedMaterialResponseOverrides::default(),
                ),
            ))),
            ..Default::default()
        });
    let commit_outcome_other =
        build_custody_reconciled_commit_outcome(CustodyReconciledCommitOutcomeOverrides {
            settled_at_unix_millis: Some(commit_outcome_a.settled_at_unix_millis.saturating_add(1)),
            ..Default::default()
        });

    // Act
    let rendered = [
        format!("{member:?}"),
        format!("{deps:?}"),
        format!("{commit_outcome_a:?}"),
        format!(
            "{:?}",
            CustodyReconcileSuccessReturn::ReconciledCommit(Box::new(commit_outcome_b))
        ),
        format!("{def_err:?}"),
        format!("{def_err}"),
        format!("{post_err:?}"),
        format!("{post_err}"),
        format!("{store_fail:?}"),
        format!("{store_fail}"),
        format!("{unres_err:?}"),
        format!("{unres_err}"),
        format!(
            "{:?}",
            CustodyReconcileError::DefinitiveNoEffectSettled(Box::new(def_err))
        ),
        format!("{}", CustodyReconcileError::ZeroStartTimestamp),
        format!(
            "{}",
            CustodyReconcileError::UnsupportedOutcomeRecordVersion {
                record_version: SettlementOutcomeRecordVersion::V1,
                identifier: CustodyIdentifier::Keyring,
            }
        ),
    ];

    // Assert
    assert!(rendered[0].contains("CustodyReconcileMember"));
    assert!(rendered[0].contains("Keyring"));
    assert!(rendered[1].contains("CustodyReconcileDeps"));
    for text in &rendered {
        assert!(!text.contains("ADAPTER_SECRET_SENTINEL_88FF"));
        assert!(!text.contains("RAW_NONCE_SENTINEL_DO_NOT_LEAK"));
    }
    assert_eq!(
        commit_outcome_a,
        build_custody_reconciled_commit_outcome(CustodyReconciledCommitOutcomeOverrides {
            custody_output: Some(CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_response(
                    ReadCustodiedMaterialResponseOverrides::default(),
                ),
            ))),
            ..Default::default()
        })
    );
    assert_ne!(commit_outcome_a, commit_outcome_other);
} // diagnostics_format_secret_free_and_support_test_equality

/// Covers: IW-04@v3, XA-03@v3, BRANCH-RECONCILE-RECOVER-RELEASED-SINGLE-USE-INPUTS
/// Contract: CustodyDefinitiveRefusalError::into_released_single_use_inputs and into_parts move released IssuanceSecretProduct and PresenceConfirmationNonce wrappers and unchanged CustodyError out by value.
/// Arrange: two CustodyDefinitiveRefusalError instances carrying an IssuanceSecretProduct, a PresenceConfirmationNonce SingleUseWrapper, and a SampleCustodyMemberError-backed CustodyError, plus independent expected single-use inputs and CustodyError.
/// Act: consume the first via into_released_single_use_inputs() and the second via into_parts().
/// Assert: both recover the exact single-use payloads intact under constant-time equality, and into_parts preserves stage_key, tokens, settled/retention timestamps, whole CustodyError, and downcastable SampleCustodyMemberError.
#[test]
fn definitive_refusal_recovers_released_single_use_inputs_and_parts_by_move() {
    // Arrange
    let make_released = || {
        let issuance =
            build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                view: None,
            });
        let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 16,
        };
        let nonce = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: nonce_form,
            material: SingleUseMaterial::Public(vec![0x5A_u8; 16]),
        })
        .expect("valid presence confirmation nonce");
        build_recovered_single_use_inputs(RecoveredSingleUseInputsOverrides {
            issuance_secrets: Some(vec![RecoveredIssuanceSecretSlot {
                slot_index: 0,
                slot_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
                product: issuance,
            }]),
            raw_wrappers: Some(vec![RecoveredRawWrapperSlot {
                slot_index: 1,
                slot_form: nonce_form,
                wrapper: nonce,
            }]),
            ..Default::default()
        })
    };
    let make_err = || -> CustodyDefinitiveRefusalError {
        build_custody_definitive_refusal_error(CustodyDefinitiveRefusalErrorOverrides {
            released_single_use_inputs: Some(make_released()),
            custody_error: Some(sample_member_custody_error(42)),
            ..Default::default()
        })
    };
    let err_for_inputs = make_err();
    let err_for_parts = make_err();
    let expected_stage_key = err_for_parts.stage_key;
    let expected_settled_token = err_for_parts.settled_fencing_token;
    let expected_prev_token = err_for_parts.previous_lapsed_token;
    let expected_settled_at = err_for_parts.settled_at_unix_millis;
    let expected_retention_expires_at = err_for_parts.retention_expires_at_unix_millis;
    let expected_released_for_inputs = make_released();
    let expected_released_for_parts = make_released();
    let expected_custody_error = sample_member_custody_error(42);

    // Act
    let recovered_inputs = err_for_inputs.into_released_single_use_inputs();
    let parts = err_for_parts.into_parts();

    // Assert
    assert_eq!(recovered_inputs, expected_released_for_inputs);
    assert_eq!(parts.stage_key, expected_stage_key);
    assert_eq!(parts.settled_fencing_token, expected_settled_token);
    assert_eq!(parts.previous_lapsed_token, expected_prev_token);
    assert_eq!(parts.settled_at_unix_millis, expected_settled_at);
    assert_eq!(
        parts.retention_expires_at_unix_millis,
        expected_retention_expires_at
    );
    assert_eq!(
        parts.released_single_use_inputs,
        expected_released_for_parts
    );
    assert_eq!(parts.custody_error, expected_custody_error);
    assert_eq!(
        parts
            .custody_error
            .downcast_member_source::<SampleCustodyMemberError>(),
        Some(&SampleCustodyMemberError {
            capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
            generation: 42,
        })
    );
} // definitive_refusal_recovers_released_single_use_inputs_and_parts_by_move

/// Covers: XA-03@v3, IW-02@v3, IW-04@v3, IW-05@v3, BRANCH-RECONCILE-COMMITTED-SUCCESS@v3
/// Contract: mock_reconcile_custody satisfies CustodyReconcileFn with zero extra parameters and emits ReconciledCommit aligned with params.custody_plan_params.operation_kind().
/// Arrange: CustodyReconcileFn function pointer bound to mock_reconcile_custody, deps, and params for each CustodyOperationKind.
/// Act: invoke mock_reconcile_custody via CustodyReconcileFn and poll the returned future.
/// Assert: resolves to Ok(ReconciledCommit) whose custody_output.operation_kind() matches the planned operation and settled_fencing_token > previous_lapsed_token.
#[test]
fn mock_reconcile_custody_implements_fn_signature_and_aligns_output_operation() {
    // Arrange
    let func: CustodyReconcileFn = mock_reconcile_custody;
    let port = ScriptedCustodyPort::from_outcomes(Vec::new());
    let deps = build_custody_reconcile_deps(CustodyReconcileDepsOverrides {
        custody_members: Some(BTreeMap::from([(
            CustodyIdentifier::Keyring,
            build_custody_reconcile_member(port, CustodyReconcileMemberOverrides::default()),
        )])),
        idempotency_store: None,
    });
    let payload = build_custody_reconcile_payload(CustodyReconcilePayloadOverrides::default());

    for &op in &CustodyOperationKind::ALL {
        let params = build_custody_reconcile_params(CustodyReconcileParamsOverrides {
            custody_plan_params: Some(build_custody_stage_plan_params(
                CustodyStagePlanParamsOverrides {
                    device_role: Some(DeviceRole::Root),
                    operation_kind: Some(op),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

        // Act
        let outcome = poll_ready_future(func(&deps, params, payload.clone()));

        // Assert
        match outcome {
            Ok(CustodyReconcileSuccessReturn::ReconciledCommit(commit)) => {
                assert_eq!(commit.custody_output.operation_kind(), op);
                assert_eq!(commit.stage_key, payload.stage_key);
                assert!(commit.settled_fencing_token > commit.previous_lapsed_token);
            }
            other => {
                panic!("mock_reconcile_custody returned unexpected outcome for {op:?}: {other:?}")
            }
        }
    }
} // mock_reconcile_custody_implements_fn_signature_and_aligns_output_operation
