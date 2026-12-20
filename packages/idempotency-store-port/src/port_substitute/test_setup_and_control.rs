//! Unit tests for substitute and factory construction, namespace confinement, state transitions, virtual clock control, snapshot inspection, and contract-clock delegation in [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};

use super::{
    AdvancePortContractClockParamsOverrides, AdvancePortContractClockPayloadOverrides,
    AdvanceSubstituteClockParamsOverrides, AdvanceSubstituteClockPayloadOverrides,
    IIdempotencyStorePortContractSubjectFactory, IdempotencyStorePortSubstitute,
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteMemberError,
    IdempotencyStoreSubstituteSetupError, IdempotencyStoreSubstituteState,
    IdempotencyStoreSubstituteSubjectFactory,
    IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides,
    InspectSubstituteSnapshotParamsOverrides, InspectSubstituteSnapshotPayloadOverrides,
    PreparePortContractSubjectParamsOverrides, PreparePortContractSubjectPayloadOverrides,
    SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES, ScopeSubstituteNamespaceParamsOverrides,
    ScopeSubstituteNamespacePayloadOverrides, SubstituteClockAdvanced,
    SubstituteFromFactoryParamsOverrides, SubstituteStateTransitioned,
    TransitionSubstituteStateParamsOverrides, TransitionSubstituteStatePayloadOverrides,
    build_advance_port_contract_clock_params, build_advance_port_contract_clock_payload,
    build_advance_substitute_clock_params, build_advance_substitute_clock_payload,
    build_idempotency_store_port_substitute,
    build_idempotency_store_port_substitute_constructor_params,
    build_idempotency_store_substitute_subject_factory,
    build_idempotency_store_substitute_subject_factory_constructor_params,
    build_inspect_substitute_snapshot_params, build_inspect_substitute_snapshot_payload,
    build_prepare_port_contract_subject_params, build_prepare_port_contract_subject_payload,
    build_scope_substitute_namespace_params, build_scope_substitute_namespace_payload,
    build_substitute_from_factory_params, build_transition_substitute_state_params,
    build_transition_substitute_state_payload,
};
use crate::call::{
    IIdempotencyStoreContractSubjectFactory, PrepareRegisteredMemberParams,
    PrepareRegisteredMemberPayload,
};
use crate::declaration::{
    IdempotencyNamespaceOverrides, IdempotencyStoreDeclarationError,
    IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, build_idempotency_namespace,
    build_idempotency_store_declaration,
};
use crate::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStoreUniversalSlotKind, OperationScopedReceiptSlot, PreCustodyMemberErrorParams,
    PreCustodyReceiptRefusalErrorParams, ReceiptFormRefusalContext, ScopedReceiptFormRefusalParams,
};

/// Covers: XA-03@v2, BRANCH-SETUP-ZERO-INITIAL-TIMESTAMP
/// Contract: try_new on both IdempotencyStorePortSubstitute and IdempotencyStoreSubstituteSubjectFactory rejects initial timestamp 0 with ZeroInitialTimestamp.
/// Arrange: valid constructor params overridden with initial_unix_millis = 0 and default_initial_unix_millis = 0.
/// Act: invoke IdempotencyStorePortSubstitute::try_new and IdempotencyStoreSubstituteSubjectFactory::try_new.
/// Assert: both return Err(IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp).
#[test]
fn setup_rejects_zero_initial_timestamp() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let sub_params = build_idempotency_store_port_substitute_constructor_params(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(0_u64),
            ..Default::default()
        },
    );
    let factory_params = build_idempotency_store_substitute_subject_factory_constructor_params(
        IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides {
            default_initial_unix_millis: Some(0_u64),
            ..Default::default()
        },
    );

    // Act
    let Err(sub_err) = IdempotencyStorePortSubstitute::try_new(sub_params) else {
        return Err("expected ZeroInitialTimestamp on substitute".into());
    };
    let Err(factory_err) = IdempotencyStoreSubstituteSubjectFactory::try_new(factory_params) else {
        return Err("expected ZeroInitialTimestamp on factory".into());
    };

    // Assert
    assert_eq!(
        sub_err,
        IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp
    );
    assert_eq!(
        factory_err,
        IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp
    );
    Ok(())
} // setup_rejects_zero_initial_timestamp

/// Covers: XA-03@v2, BRANCH-SETUP-INVALID-WRAPPING-KEY-FORM
/// Contract: try_new refuses any SecretWrapper whose form_descriptor is not SecretFormDescriptor::WrappingKey { declared_byte_length: 32 }.
/// Arrange: non-WrappingKey and 16-byte WrappingKey SecretWrappers inside substitute and factory constructor params.
/// Act: invoke IdempotencyStorePortSubstitute::try_new and IdempotencyStoreSubstituteSubjectFactory::try_new.
/// Assert: both return Err(InvalidWrappingKeyForm { actual_form }) preserving exact actual_form.
#[test]
fn setup_rejects_non_32_byte_wrapping_key_form() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let wrong_kind_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
    };
    let wrong_len_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let wrong_kind_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(wrong_kind_form),
        secret_bytes: Some(vec![0x11_u8; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES]),
    });
    let wrong_len_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(wrong_len_form),
        secret_bytes: Some(vec![0x22_u8; 16]),
    });
    let sub_params = build_idempotency_store_port_substitute_constructor_params(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            wrapping_key: Some(wrong_kind_key),
            ..Default::default()
        },
    );
    let factory_params = build_idempotency_store_substitute_subject_factory_constructor_params(
        IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides {
            wrapping_key: Some(wrong_len_key),
            ..Default::default()
        },
    );

    // Act
    let Err(sub_err) = IdempotencyStorePortSubstitute::try_new(sub_params) else {
        return Err("expected InvalidWrappingKeyForm on substitute".into());
    };
    let Err(factory_err) = IdempotencyStoreSubstituteSubjectFactory::try_new(factory_params) else {
        return Err("expected InvalidWrappingKeyForm on factory".into());
    };

    // Assert
    assert_eq!(
        sub_err,
        IdempotencyStoreSubstituteSetupError::InvalidWrappingKeyForm {
            actual_form: wrong_kind_form,
        }
    );
    assert_eq!(
        factory_err,
        IdempotencyStoreSubstituteSetupError::InvalidWrappingKeyForm {
            actual_form: wrong_len_form,
        }
    );
    Ok(())
} // setup_rejects_non_32_byte_wrapping_key_form

/// Covers: XA-03@v2, BRANCH-SETUP-ALL-ZERO-WRAPPING-KEY
/// Contract: try_new rejects a 32-byte WrappingKey filled with all 0_u8 bytes with AllZeroWrappingKeyMaterial.
/// Arrange: 32-byte WrappingKey carrying [0_u8; 32] in both substitute and factory constructor params.
/// Act: invoke IdempotencyStorePortSubstitute::try_new and IdempotencyStoreSubstituteSubjectFactory::try_new.
/// Assert: both return Err(IdempotencyStoreSubstituteSetupError::AllZeroWrappingKeyMaterial).
#[test]
fn setup_rejects_all_zero_wrapping_key_material() -> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let zero_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0_u8; SUBSTITUTE_AT_REST_WRAPPING_KEY_BYTES]),
    });
    let sub_params = build_idempotency_store_port_substitute_constructor_params(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            wrapping_key: Some(zero_key.clone()),
            ..Default::default()
        },
    );
    let factory_params = build_idempotency_store_substitute_subject_factory_constructor_params(
        IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides {
            wrapping_key: Some(zero_key),
            ..Default::default()
        },
    );

    // Act
    let Err(sub_err) = IdempotencyStorePortSubstitute::try_new(sub_params) else {
        return Err("expected AllZeroWrappingKeyMaterial on substitute".into());
    };
    let Err(factory_err) = IdempotencyStoreSubstituteSubjectFactory::try_new(factory_params) else {
        return Err("expected AllZeroWrappingKeyMaterial on factory".into());
    };

    // Assert
    assert_eq!(
        sub_err,
        IdempotencyStoreSubstituteSetupError::AllZeroWrappingKeyMaterial
    );
    assert_eq!(
        factory_err,
        IdempotencyStoreSubstituteSetupError::AllZeroWrappingKeyMaterial
    );
    Ok(())
} // setup_rejects_all_zero_wrapping_key_material

/// Covers: XA-03@v2, BRANCH-SETUP-VALID, BRANCH-SUBSTITUTE-FROM-SUBJECT-FACTORY
/// Contract: valid try_new initializes substitute and factory, and from_subject_factory constructs a substitute infallibly with the factory's declaration, requested state, NonZeroU64 timestamp, and namespace.
/// Arrange: valid constructor params for substitute and factory with overridden max_scan_batch_records = 128, plus SubstituteFromFactoryParams with confined namespace and PreCustodyUnavailable state.
/// Act: construct via try_new and from_subject_factory, then inspect snapshots and factory accessors.
/// Assert: both initialized substitutes expose exact initial state, timestamp, empty record tables, and factory accessors match the independent expected declaration.
#[test]
fn valid_try_new_and_from_subject_factory_initialize_clean_state()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let ns = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("holder.setup".to_owned()),
    });
    let sub_params = build_idempotency_store_port_substitute_constructor_params(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(1_700_000_000_500),
            confined_namespace: Some(Some(ns.clone())),
            ..Default::default()
        },
    );
    let factory_params = build_idempotency_store_substitute_subject_factory_constructor_params(
        IdempotencyStoreSubstituteSubjectFactoryConstructorParamsOverrides {
            declaration: Some(build_idempotency_store_declaration(
                IdempotencyStoreDeclarationOverrides {
                    max_scan_batch_records: Some(128),
                    ..Default::default()
                },
            )),
            default_initial_unix_millis: Some(1_700_000_000_900),
            ..Default::default()
        },
    );
    let expected_decl = build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
        max_scan_batch_records: Some(128),
        ..Default::default()
    });
    let Some(nonzero_ts) = NonZeroU64::new(1_700_000_001_234) else {
        return Err("non-zero constant expected".into());
    };

    // Act
    let substitute = IdempotencyStorePortSubstitute::try_new(sub_params)?;
    let factory = IdempotencyStoreSubstituteSubjectFactory::try_new(factory_params)?;
    let from_factory = IdempotencyStorePortSubstitute::from_subject_factory(
        build_substitute_from_factory_params(SubstituteFromFactoryParamsOverrides {
            factory: Some(factory.clone()),
            initial_state: Some(IdempotencyStoreSubstituteState::PreCustodyUnavailable),
            initial_unix_millis: Some(nonzero_ts),
            confined_namespace: Some(Some(ns.clone())),
        }),
    );
    let snap_direct = substitute.inspect_snapshot(
        build_inspect_substitute_snapshot_params(
            InspectSubstituteSnapshotParamsOverrides::default(),
        ),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );
    let snap_factory = from_factory.inspect_snapshot(
        build_inspect_substitute_snapshot_params(
            InspectSubstituteSnapshotParamsOverrides::default(),
        ),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );

    // Assert
    assert_eq!(factory.declaration(), &expected_decl);
    assert_eq!(factory.default_initial_unix_millis(), 1_700_000_000_900);
    assert_eq!(
        factory.default_initial_nonzero_unix_millis().get(),
        1_700_000_000_900
    );
    assert_eq!(
        snap_direct.active_state,
        IdempotencyStoreSubstituteState::Healthy
    );
    assert_eq!(snap_direct.current_unix_millis, 1_700_000_000_500);
    assert_eq!(snap_direct.confined_namespace, Some(ns.clone()));
    assert_eq!(snap_direct.stage_record_count, 0);
    assert_eq!(snap_direct.saga_record_count, 0);
    assert_eq!(
        snap_factory.active_state,
        IdempotencyStoreSubstituteState::PreCustodyUnavailable
    );
    assert_eq!(snap_factory.current_unix_millis, 1_700_000_001_234);
    assert_eq!(snap_factory.confined_namespace, Some(ns));
    Ok(())
} // valid_try_new_and_from_subject_factory_initialize_clean_state

/// Covers: XA-03@v2, BRANCH-SCOPE-NAMESPACE-DERIVED, BRANCH-SCOPE-NAMESPACE-WIDENING-REFUSED
/// Contract: scope_to_namespace derives a shared-backing confined handle from an unconfined or identically-confined handle and refuses lateral re-scoping to a distinct namespace.
/// Arrange: an unconfined IdempotencyStorePortSubstitute initialized at 1_700_000_000_000 and two distinct namespaces "holder.a" and "holder.b".
/// Act: scope unconfined handle to "holder.a", re-scope to "holder.a" again, attempt to re-scope to "holder.b", advance clock by 250ms on the derived handle, and inspect both handles.
/// Assert: same-namespace re-scoping succeeds and both handles observe current_unix_millis == 1_700_000_000_250; distinct-namespace re-scoping returns Err(NamespaceScopeWideningForbidden).
#[test]
fn scope_to_namespace_derives_shared_handle_and_refuses_widening()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let root = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(1_700_000_000_000),
            ..Default::default()
        },
    );
    let ns_a = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("holder.a".to_owned()),
    });
    let ns_b = build_idempotency_namespace(IdempotencyNamespaceOverrides {
        namespace: Some("holder.b".to_owned()),
    });

    // Act
    let scoped_a = root.scope_to_namespace(
        build_scope_substitute_namespace_params(ScopeSubstituteNamespaceParamsOverrides {
            confined_namespace: Some(ns_a.clone()),
        }),
        build_scope_substitute_namespace_payload(ScopeSubstituteNamespacePayloadOverrides),
    )?;
    let rescoped_same = scoped_a.scope_to_namespace(
        build_scope_substitute_namespace_params(ScopeSubstituteNamespaceParamsOverrides {
            confined_namespace: Some(ns_a.clone()),
        }),
        build_scope_substitute_namespace_payload(ScopeSubstituteNamespacePayloadOverrides),
    )?;
    let Err(widening_err) = scoped_a.scope_to_namespace(
        build_scope_substitute_namespace_params(ScopeSubstituteNamespaceParamsOverrides {
            confined_namespace: Some(ns_b.clone()),
        }),
        build_scope_substitute_namespace_payload(ScopeSubstituteNamespacePayloadOverrides),
    ) else {
        return Err("expected NamespaceScopeWideningForbidden".into());
    };
    let _ = rescoped_same.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(250),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    )?;
    let root_snap = root.inspect_snapshot(
        build_inspect_substitute_snapshot_params(Default::default()),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );
    let scoped_snap = rescoped_same.inspect_snapshot(
        build_inspect_substitute_snapshot_params(Default::default()),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );

    // Assert
    assert_eq!(
        widening_err,
        IdempotencyStoreSubstituteControlError::NamespaceScopeWideningForbidden {
            existing_namespace: ns_a.clone(),
            requested_namespace: ns_b,
        }
    );
    assert_eq!(scoped_snap.confined_namespace, Some(ns_a));
    assert_eq!(root_snap.current_unix_millis, 1_700_000_000_250);
    assert_eq!(scoped_snap.current_unix_millis, 1_700_000_000_250);
    Ok(())
} // scope_to_namespace_derives_shared_handle_and_refuses_widening

/// Covers: XA-03@v2, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-VIRTUAL-CLOCK-ADVANCE-SUCCESS, BRANCH-VIRTUAL-CLOCK-OVERFLOW, BRANCH-INSPECT-SNAPSHOT-FILTERED-OR-ALL
/// Contract: transition_service_state records previous and active state, advance_virtual_clock advances within u64 and refuses overflow without mutation, and inspect_snapshot reports scoped metrics.
/// Arrange: a substitute initialized at 18_446_744_073_709_551_605 in Healthy state.
/// Act: transition state to CorruptedRetainedRecordVersion, advance clock by 5, attempt overflow advance by 10, and inspect a namespace-filtered snapshot.
/// Assert: transition reports exact previous/active states, valid advance reaches 18_446_744_073_709_551_610, overflow returns VirtualClockOverflow without changing timestamp, and snapshot reflects updated state and clock.
#[test]
fn transition_state_virtual_clock_and_snapshot_obey_control_contract()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let substitute = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(18_446_744_073_709_551_605_u64),
            ..Default::default()
        },
    );

    // Act
    let transitioned = substitute.transition_service_state(
        build_transition_substitute_state_params(TransitionSubstituteStateParamsOverrides {
            target_state: Some(IdempotencyStoreSubstituteState::CorruptedRetainedRecordVersion),
        }),
        build_transition_substitute_state_payload(TransitionSubstituteStatePayloadOverrides),
    );
    let advanced = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(5),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    )?;
    let Err(overflow_err) = substitute.advance_virtual_clock(
        build_advance_substitute_clock_params(AdvanceSubstituteClockParamsOverrides {
            delta_millis: Some(10),
        }),
        build_advance_substitute_clock_payload(AdvanceSubstituteClockPayloadOverrides),
    ) else {
        return Err("expected VirtualClockOverflow".into());
    };
    let snapshot = substitute.inspect_snapshot(
        build_inspect_substitute_snapshot_params(InspectSubstituteSnapshotParamsOverrides {
            namespace_filter: Some(Some(build_idempotency_namespace(
                IdempotencyNamespaceOverrides {
                    namespace: Some("holder.filter".to_owned()),
                },
            ))),
        }),
        build_inspect_substitute_snapshot_payload(InspectSubstituteSnapshotPayloadOverrides),
    );

    // Assert
    assert_eq!(
        transitioned,
        SubstituteStateTransitioned {
            previous_state: IdempotencyStoreSubstituteState::Healthy,
            active_state: IdempotencyStoreSubstituteState::CorruptedRetainedRecordVersion,
        }
    );
    assert_eq!(
        advanced,
        SubstituteClockAdvanced {
            previous_unix_millis: 18_446_744_073_709_551_605_u64,
            current_unix_millis: 18_446_744_073_709_551_610_u64,
        }
    );
    assert_eq!(
        overflow_err,
        IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: 18_446_744_073_709_551_610_u64,
            delta_millis: 10,
        }
    );
    assert_eq!(
        snapshot.active_state,
        IdempotencyStoreSubstituteState::CorruptedRetainedRecordVersion
    );
    assert_eq!(snapshot.current_unix_millis, 18_446_744_073_709_551_610_u64);
    assert_eq!(snapshot.stage_record_count, 0);
    assert_eq!(snapshot.saga_record_count, 0);
    Ok(())
} // transition_state_virtual_clock_and_snapshot_obey_control_contract

/// Covers: XA-03@v2, BRANCH-FACTORY-PREPARE-REGISTERED-MEMBER, BRANCH-FACTORY-PREPARE-ZERO-INITIAL-TIMESTAMP, BRANCH-FACTORY-PREPARE-PORT-CONTRACT-SUBJECT, BRANCH-CONTRACT-CLOCK-ADVANCE-SUCCESS, BRANCH-CONTRACT-CLOCK-ADVANCE-OVERFLOW
/// Contract: subject factory prepares registered members and port-contract subjects, rejects zero initial timestamps with TimingWindow ReceiptFormRefusal, and contract clock advances deterministically while mapping overflow to PreEffectFailure DeadlineArithmeticOverflow.
/// Arrange: validated IdempotencyStoreSubstituteSubjectFactory and expected outer TimingWindow and DeadlineArithmeticOverflow IdempotencyStoreError values.
/// Act: call prepare_registered_member, prepare_port_contract_subject with 0 and with 18_446_744_073_709_551_610, then call advance_subject_clock with delta 3 and delta 10.
/// Assert: prepare_registered_member returns matching declaration, zero timestamp equals the whole expected TimingWindow ReceiptFormRefusal error, valid advance returns 18_446_744_073_709_551_613, and overflow equals the whole expected PreEffectFailure error downcastable to DeadlineArithmeticOverflow.
#[test]
fn subject_factory_and_contract_clock_handle_valid_and_refusal_paths()
-> Result<(), Box<dyn std::error::Error>> {
    // Arrange
    let factory = build_idempotency_store_substitute_subject_factory(Default::default());
    let expected_zero_ts_err = IdempotencyStoreError::from_pre_custody_receipt_refusal(
        PreCustodyReceiptRefusalErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            receipt_refusal: ReceiptFormRefusalContext::from_scoped_slot(
                ScopedReceiptFormRefusalParams {
                    target: OperationScopedReceiptSlot::Universal {
                        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
                        rejected_slot: IdempotencyStoreUniversalSlotKind::TimingWindow,
                    },
                    declaration_error: Some(
                        IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp,
                    ),
                },
            ),
            unconsumed_single_use_slots: Vec::new(),
        },
    );
    let expected_clock_overflow_err =
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(
                IdempotencyStoreSubstituteMemberError::DeadlineArithmeticOverflow {
                    observed_at_unix_millis: 18_446_744_073_709_551_613_u64,
                    duration_millis: 10,
                },
            ),
            unconsumed_single_use_slots: Vec::new(),
        });

    // Act
    let baseline_member = factory.prepare_registered_member(
        PrepareRegisteredMemberParams,
        PrepareRegisteredMemberPayload,
    )?;
    let Err(zero_ts_err) = factory.prepare_port_contract_subject(
        build_prepare_port_contract_subject_params(PreparePortContractSubjectParamsOverrides {
            initial_unix_millis: Some(0_u64),
            confined_namespace: Some(None),
        }),
        build_prepare_port_contract_subject_payload(PreparePortContractSubjectPayloadOverrides),
    ) else {
        return Err("expected TimingWindow ReceiptFormRefusal".into());
    };
    let subject = factory.prepare_port_contract_subject(
        build_prepare_port_contract_subject_params(PreparePortContractSubjectParamsOverrides {
            initial_unix_millis: Some(18_446_744_073_709_551_610_u64),
            confined_namespace: Some(Some(build_idempotency_namespace(
                IdempotencyNamespaceOverrides {
                    namespace: Some("holder.contract".to_owned()),
                },
            ))),
        }),
        build_prepare_port_contract_subject_payload(PreparePortContractSubjectPayloadOverrides),
    )?;
    let advanced_ts = subject.clock_driver.advance_subject_clock(
        build_advance_port_contract_clock_params(AdvancePortContractClockParamsOverrides {
            delta_millis: Some(3),
        }),
        build_advance_port_contract_clock_payload(AdvancePortContractClockPayloadOverrides),
    )?;
    let Err(clock_overflow_err) = subject.clock_driver.advance_subject_clock(
        build_advance_port_contract_clock_params(AdvancePortContractClockParamsOverrides {
            delta_millis: Some(10),
        }),
        build_advance_port_contract_clock_payload(AdvancePortContractClockPayloadOverrides),
    ) else {
        return Err("expected DeadlineArithmeticOverflow".into());
    };

    // Assert
    assert_eq!(
        baseline_member.declaration,
        build_idempotency_store_declaration(Default::default())
    );
    assert_eq!(zero_ts_err, expected_zero_ts_err);
    assert_eq!(subject.current_unix_millis, 18_446_744_073_709_551_610_u64);
    assert_eq!(advanced_ts, 18_446_744_073_709_551_613_u64);
    assert_eq!(clock_overflow_err, expected_clock_overflow_err);
    assert_eq!(
        clock_overflow_err.downcast_member_source::<IdempotencyStoreSubstituteMemberError>(),
        Some(
            &IdempotencyStoreSubstituteMemberError::DeadlineArithmeticOverflow {
                observed_at_unix_millis: 18_446_744_073_709_551_613_u64,
                duration_millis: 10,
            }
        )
    );
    Ok(())
} // subject_factory_and_contract_clock_handle_valid_and_refusal_paths
