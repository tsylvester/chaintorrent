//! Unit tests for closed-set ordering/spelling, secret-free diagnostics, and shared helpers in [`super`].

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, FencingToken, IdempotencyScopeKind,
    STAGE_IDENTITY_DIGEST_BYTE_LENGTH, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};

use crate::call::{CustodyCallMemberOverrides, build_custody_call_member};
use crate::declaration::{
    CustodyOperationKind, CustodyRecordKind, CustodyUserPresenceMode, DeviceRole,
};
use crate::error::{
    CustodyUnconsumedInputs, CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet,
};

use super::interface::{
    CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES, CustodyPortContractCheck, CustodyPortContractError,
    CustodyPortContractParams, CustodyPortContractPayload, CustodyPortContractReport,
    CustodySubstituteMemberError, CustodySubstituteSetupError, CustodySubstituteState,
    CustodySubstituteStateTransitioned, InspectCustodySubstituteSnapshotParams,
    InspectCustodySubstituteSnapshotPayload, PrepareCustodyPortContractSubjectParams,
    PrepareCustodyPortContractSubjectPayload, SetCustodyContractFaultStateParams,
    SetCustodyContractFaultStatePayload, TransitionCustodySubstituteStateParams,
    TransitionCustodySubstituteStatePayload,
};
use super::mock::{
    CustodyPortContractDepsOverrides, CustodyPortContractParamsOverrides,
    CustodyPortContractPayloadOverrides, CustodyPortContractReportOverrides,
    CustodyPortSubstituteConstructorParamsOverrides, CustodySubstituteFromFactoryParamsOverrides,
    CustodySubstituteSnapshotOverrides, CustodySubstituteStateTransitionedOverrides,
    CustodySubstituteSubjectFactoryConstructorParamsOverrides,
    InspectCustodySubstituteSnapshotParamsOverrides,
    InspectCustodySubstituteSnapshotPayloadOverrides,
    PrepareCustodyPortContractSubjectParamsOverrides,
    PrepareCustodyPortContractSubjectPayloadOverrides, PreparedCustodyPortContractSubjectOverrides,
    SetCustodyContractFaultStateParamsOverrides, SetCustodyContractFaultStatePayloadOverrides,
    TransitionCustodySubstituteStateParamsOverrides,
    TransitionCustodySubstituteStatePayloadOverrides, build_custody_port_contract_deps,
    build_custody_port_contract_params, build_custody_port_contract_payload,
    build_custody_port_contract_report, build_custody_port_substitute,
    build_custody_port_substitute_constructor_params, build_custody_substitute_from_factory_params,
    build_custody_substitute_snapshot, build_custody_substitute_state_transitioned,
    build_custody_substitute_subject_factory,
    build_custody_substitute_subject_factory_constructor_params,
    build_inspect_custody_substitute_snapshot_params,
    build_inspect_custody_substitute_snapshot_payload,
    build_prepare_custody_port_contract_subject_params,
    build_prepare_custody_port_contract_subject_payload,
    build_prepared_custody_port_contract_subject, build_set_custody_contract_fault_state_params,
    build_set_custody_contract_fault_state_payload,
    build_transition_custody_substitute_state_params,
    build_transition_custody_substitute_state_payload,
};

pub(super) fn poll_ready<F: Future + Unpin>(mut fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    match std::pin::Pin::new(&mut fut).poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("custody substitute future must resolve synchronously"),
    }
}

pub(super) fn keyed_stage_idempotency_key(
    tag: u8,
    scope_kind: IdempotencyScopeKind,
) -> StageIdempotencyKey {
    let fill = if tag == 0_u8 { 0x11_u8 } else { tag };
    StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
        scope_kind,
        correlation_id: [fill; CORRELATION_ID_BYTE_LENGTH],
        stage_identity_digest: [fill.wrapping_add(1_u8).max(1_u8);
            STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
        issued_at_unix_millis: 1_700_000_000_000_u64.saturating_add(u64::from(fill)),
    })
    .unwrap_or_else(|_| {
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(scope_kind),
            ..Default::default()
        })
    })
}

pub(super) fn marker_wrapping_key(
    marker: &[u8; CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES],
) -> SecretWrapper {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES,
        },
        secret_bytes: marker.to_vec(),
    })
    .expect("valid 32-byte wrapping key")
}

pub(super) fn empty_unconsumed_inputs() -> CustodyUnconsumedInputs {
    CustodyUnconsumedInputs::new(CustodyUnconsumedInputsInfallibleParams {
        slots: CustodyUnconsumedSlotSet::Empty,
    })
}

/// Covers: IW-02@v3, IW-04@v3, IW-05@v3, CR-07@v3, XA-03@v3, BRANCH-SUBSTITUTE-CLOSED-SET-ORDER-AND-SPELLING
/// Contract: CustodySubstituteState::ALL, CustodyPortContractCheck::ALL, and all ordered control/contract records maintain strictly ascending Ord ordering and distinct lowercase snake-case spellings.
/// Arrange: reversed closed-set arrays and single-field-differing ordered control and contract records.
/// Act: insert into BTreeSets, project name(), and compare adjacent entries.
/// Assert: BTreeSet iteration reproduces ALL verbatim with exact canonical spellings and deterministic single-field ordering across every record type.
#[test]
fn closed_sets_and_ordered_records_preserve_canonical_ord_and_spelling() {
    // Arrange
    let states_rev: Vec<CustodySubstituteState> =
        CustodySubstituteState::ALL.into_iter().rev().collect();
    let checks_rev: Vec<CustodyPortContractCheck> =
        CustodyPortContractCheck::ALL.into_iter().rev().collect();
    let trans_lo = build_transition_custody_substitute_state_params(
        TransitionCustodySubstituteStateParamsOverrides {
            target_state: Some(CustodySubstituteState::Healthy),
        },
    );
    let trans_hi = build_transition_custody_substitute_state_params(
        TransitionCustodySubstituteStateParamsOverrides {
            target_state: Some(CustodySubstituteState::BackingStoreOffline),
        },
    );
    let transitioned_lo =
        build_custody_substitute_state_transitioned(CustodySubstituteStateTransitionedOverrides {
            previous_state: Some(CustodySubstituteState::Healthy),
            active_state: Some(CustodySubstituteState::LockedKeyring),
        });
    let transitioned_hi =
        build_custody_substitute_state_transitioned(CustodySubstituteStateTransitionedOverrides {
            previous_state: Some(CustodySubstituteState::LockedKeyring),
            active_state: Some(CustodySubstituteState::Healthy),
        });
    let fault_lo = build_set_custody_contract_fault_state_params(
        SetCustodyContractFaultStateParamsOverrides {
            target_state: Some(CustodySubstituteState::Healthy),
        },
    );
    let fault_hi = build_set_custody_contract_fault_state_params(
        SetCustodyContractFaultStateParamsOverrides {
            target_state: Some(CustodySubstituteState::ContendedLease),
        },
    );
    let prep_lo = build_prepare_custody_port_contract_subject_params(
        PrepareCustodyPortContractSubjectParamsOverrides {
            initial_state: Some(CustodySubstituteState::Healthy),
            initial_unix_millis: Some(1_000),
        },
    );
    let prep_hi = build_prepare_custody_port_contract_subject_params(
        PrepareCustodyPortContractSubjectParamsOverrides {
            initial_state: Some(CustodySubstituteState::Healthy),
            initial_unix_millis: Some(2_000),
        },
    );
    let params_lo = build_custody_port_contract_params(CustodyPortContractParamsOverrides {
        seed: Some(1),
        sample_count: Some(2),
        initial_unix_millis: Some(1_000),
    });
    let params_hi = build_custody_port_contract_params(CustodyPortContractParamsOverrides {
        seed: Some(2),
        sample_count: Some(2),
        initial_unix_millis: Some(1_000),
    });
    let report_lo = build_custody_port_contract_report(CustodyPortContractReportOverrides {
        verified_case_count: Some(10),
        outer_edge_fault_checks_executed: Some(false),
        ..Default::default()
    });
    let report_hi = build_custody_port_contract_report(CustodyPortContractReportOverrides {
        verified_case_count: Some(10),
        outer_edge_fault_checks_executed: Some(true),
        ..Default::default()
    });

    // Act
    let states_ordered: Vec<CustodySubstituteState> = states_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let checks_ordered: Vec<CustodyPortContractCheck> = checks_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let state_names: Vec<&'static str> = states_ordered
        .iter()
        .copied()
        .map(CustodySubstituteState::name)
        .collect();
    let check_names: Vec<&'static str> = checks_ordered
        .iter()
        .copied()
        .map(CustodyPortContractCheck::name)
        .collect();
    let trans_set: Vec<TransitionCustodySubstituteStateParams> =
        BTreeSet::from([trans_hi, trans_lo]).into_iter().collect();
    let transitioned_set: Vec<CustodySubstituteStateTransitioned> =
        BTreeSet::from([transitioned_hi, transitioned_lo])
            .into_iter()
            .collect();
    let fault_set: Vec<SetCustodyContractFaultStateParams> =
        BTreeSet::from([fault_hi, fault_lo]).into_iter().collect();
    let prep_set: Vec<PrepareCustodyPortContractSubjectParams> =
        BTreeSet::from([prep_hi, prep_lo]).into_iter().collect();
    let params_set: Vec<CustodyPortContractParams> =
        BTreeSet::from([params_hi, params_lo]).into_iter().collect();
    let report_set: Vec<CustodyPortContractReport> =
        BTreeSet::from([report_hi, report_lo]).into_iter().collect();
    let unit_records_ok = BTreeSet::from([
        build_transition_custody_substitute_state_payload(
            TransitionCustodySubstituteStatePayloadOverrides,
        ),
        TransitionCustodySubstituteStatePayload,
    ])
    .len()
        == 1
        && BTreeSet::from([
            build_inspect_custody_substitute_snapshot_params(
                InspectCustodySubstituteSnapshotParamsOverrides,
            ),
            InspectCustodySubstituteSnapshotParams,
        ])
        .len()
            == 1
        && BTreeSet::from([
            build_inspect_custody_substitute_snapshot_payload(
                InspectCustodySubstituteSnapshotPayloadOverrides,
            ),
            InspectCustodySubstituteSnapshotPayload,
        ])
        .len()
            == 1
        && BTreeSet::from([
            build_set_custody_contract_fault_state_payload(
                SetCustodyContractFaultStatePayloadOverrides,
            ),
            SetCustodyContractFaultStatePayload,
        ])
        .len()
            == 1
        && BTreeSet::from([
            build_prepare_custody_port_contract_subject_payload(
                PrepareCustodyPortContractSubjectPayloadOverrides,
            ),
            PrepareCustodyPortContractSubjectPayload,
        ])
        .len()
            == 1
        && BTreeSet::from([
            build_custody_port_contract_payload(CustodyPortContractPayloadOverrides),
            CustodyPortContractPayload,
        ])
        .len()
            == 1;

    // Assert
    assert_eq!(
        states_ordered.as_slice(),
        CustodySubstituteState::ALL.as_slice()
    );
    assert_eq!(
        checks_ordered.as_slice(),
        CustodyPortContractCheck::ALL.as_slice()
    );
    assert_eq!(
        state_names,
        vec![
            "healthy",
            "locked_keyring",
            "upgrade_identity_mismatch",
            "held_envelope_decryption_failed",
            "recovery_principal_conflict",
            "interrupted_in_flight",
            "contended_lease",
            "backing_store_offline",
        ]
    );
    assert_eq!(
        check_names,
        vec![
            "producer_baseline",
            "consumer_refusals",
            "root_role_confinement",
            "single_use_issuance_storage",
            "entitlement_envelope_persistence",
            "in_place_upgrade_rollback_and_finalization",
            "fresh_profile_root_recovery",
            "revoked_device_local_purge",
            "outer_edge_fault_handling",
            "lapsed_lease_reconciliation",
        ]
    );
    assert_eq!(trans_set, vec![trans_lo, trans_hi]);
    assert_eq!(transitioned_set, vec![transitioned_lo, transitioned_hi]);
    assert_eq!(fault_set, vec![fault_lo, fault_hi]);
    assert_eq!(prep_set, vec![prep_lo, prep_hi]);
    assert_eq!(params_set, vec![params_lo, params_hi]);
    assert_eq!(report_set, vec![report_lo, report_hi]);
    assert!(unit_records_ok);
} // closed_sets_and_ordered_records_preserve_canonical_ord_and_spelling

/// Covers: IW-02@v3, CR-07@v3, BRANCH-SUBSTITUTE-DIAGNOSTICS-SECRET-FREE
/// Contract: Debug and Display formatting across substitute, constructor/factory params, snapshot, prepared subject, deps, and all error types emit metadata and form descriptors while omitting raw secret bytes.
/// Arrange: substitute, factory, constructor/from-factory params carrying marker wrapping key bytes, snapshot, prepared subject, deps, and every setup/member/contract error variant.
/// Act: render Debug and Display across every diagnostic surface.
/// Assert: zero formatted strings contain the raw wrapping-key sentinel text while expected type and state names appear.
#[test]
fn diagnostics_format_metadata_and_omit_raw_secret_bytes() {
    // Arrange
    let sentinel = *b"SENTINEL_CUSTODY_WRAP_KEY_998877";
    let key = marker_wrapping_key(&sentinel);
    let ctor_params = build_custody_port_substitute_constructor_params(
        CustodyPortSubstituteConstructorParamsOverrides {
            wrapping_key: Some(key.clone()),
            ..Default::default()
        },
    );
    let factory_ctor = build_custody_substitute_subject_factory_constructor_params(
        CustodySubstituteSubjectFactoryConstructorParamsOverrides {
            wrapping_key: Some(key.clone()),
            ..Default::default()
        },
    );
    let factory = build_custody_substitute_subject_factory(
        CustodySubstituteSubjectFactoryConstructorParamsOverrides {
            wrapping_key: Some(key.clone()),
            ..Default::default()
        },
    );
    let from_factory =
        build_custody_substitute_from_factory_params(CustodySubstituteFromFactoryParamsOverrides {
            factory: Some(factory.clone()),
            ..Default::default()
        });
    let substitute =
        build_custody_port_substitute(CustodyPortSubstituteConstructorParamsOverrides {
            wrapping_key: Some(key),
            ..Default::default()
        });
    let snapshot = build_custody_substitute_snapshot(CustodySubstituteSnapshotOverrides::default());
    let prepared = build_prepared_custody_port_contract_subject(
        build_custody_call_member(
            Arc::new(substitute.clone()),
            CustodyCallMemberOverrides::default(),
        ),
        PreparedCustodyPortContractSubjectOverrides::default(),
    );
    let deps = build_custody_port_contract_deps(
        Arc::new(factory.clone()),
        CustodyPortContractDepsOverrides,
    );
    let setup_errs = [
        CustodySubstituteSetupError::ZeroInitialTimestamp,
        CustodySubstituteSetupError::AllZeroWrappingKeyMaterial,
        CustodySubstituteSetupError::InvalidWrappingKeyForm {
            actual_form: SecretFormDescriptor::HolderSeed {
                declared_byte_length: 32,
            },
        },
    ];
    let member_errs = [
        CustodySubstituteMemberError::KeyringLocked {
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            user_presence_mode: CustodyUserPresenceMode::InteractiveDaemonConfirmation,
        },
        CustodySubstituteMemberError::BackingStoreUnavailable {
            operation_kind: CustodyOperationKind::ReadCustodiedMaterial,
        },
        CustodySubstituteMemberError::InFlightMutationInterrupted {
            operation_kind: CustodyOperationKind::VerifyAndStageInPlaceUpgrade,
        },
        CustodySubstituteMemberError::MissingCustodiedRecord {
            device_role: DeviceRole::Root,
            record_kind: CustodyRecordKind::HolderSeed,
        },
        CustodySubstituteMemberError::CipherIntegrityCorrupted {
            record_kind: CustodyRecordKind::ErasedRzIssuanceSecret,
        },
        CustodySubstituteMemberError::KeyGenerationOverflow {
            last_generation: u64::MAX,
        },
        CustodySubstituteMemberError::FencingSequenceExhausted {
            last_token: FencingToken::initial(),
        },
    ];
    let contract_err = CustodyPortContractError::UnconsumedRecoveryMismatch {
        check: CustodyPortContractCheck::OuterEdgeFaultHandling,
        operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        expected_inputs: Box::new(CustodyUnconsumedInputs::new(
            CustodyUnconsumedInputsInfallibleParams {
                slots: CustodyUnconsumedSlotSet::HolderAndAuthoritySecrets {
                    holder_seed: Some(
                        SecretWrapper::try_new(SecretWrapperConstructorParams {
                            form_descriptor: SecretFormDescriptor::HolderSeed {
                                declared_byte_length: 32,
                            },
                            secret_bytes: sentinel.to_vec(),
                        })
                        .expect("holder seed"),
                    ),
                    signing_secret: None,
                    pq_anchor_secret: None,
                    publisher_seed: None,
                },
            },
        )),
        actual_inputs: Box::new(empty_unconsumed_inputs()),
    };

    // Act
    let mut outputs = vec![
        format!("{ctor_params:?}"),
        format!("{factory_ctor:?}"),
        format!("{factory:?}"),
        format!("{from_factory:?}"),
        format!("{substitute:?}"),
        format!("{snapshot:?}"),
        format!("{prepared:?}"),
        format!("{deps:?}"),
        format!("{contract_err:?}"),
        format!("{contract_err}"),
    ];
    for err in setup_errs {
        outputs.push(format!("{err:?}"));
        outputs.push(format!("{err}"));
    }
    for err in member_errs {
        outputs.push(format!("{err:?}"));
        outputs.push(format!("{err}"));
    }

    // Assert
    for rendered in &outputs {
        assert!(!rendered.contains("SENTINEL_CUSTODY_WRAP_KEY"));
    }
    assert!(outputs[4].contains("CustodyPortSubstitute"));
    assert!(outputs[6].contains("PreparedCustodyPortContractSubject"));
    assert!(outputs[7].contains("CustodyPortContractDeps"));
    assert!(outputs[9].contains("outer_edge_fault_handling"));
} // diagnostics_format_metadata_and_omit_raw_secret_bytes
