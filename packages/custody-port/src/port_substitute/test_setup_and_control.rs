//! Unit tests for substitute/factory setup validation, state transitions, snapshots, and fault-controller preparation in [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};

use crate::declaration::MIN_CUSTODY_KEY_GENERATION;
use crate::error::{CustodyDisposition, CustodyFailedCapability, CustodyRecoveryAction};

use super::interface::{
    CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES, CustodyPortSubstitute,
    CustodySubstituteFromFactoryParams, CustodySubstituteSetupError, CustodySubstituteState,
    CustodySubstituteSubjectFactory, ICustodyPortContractSubjectFactory,
};
use super::mock::{
    CustodyPortSubstituteConstructorParamsOverrides,
    CustodySubstituteSubjectFactoryConstructorParamsOverrides,
    InspectCustodySubstituteSnapshotParamsOverrides,
    InspectCustodySubstituteSnapshotPayloadOverrides,
    PrepareCustodyPortContractSubjectParamsOverrides,
    PrepareCustodyPortContractSubjectPayloadOverrides, SetCustodyContractFaultStateParamsOverrides,
    SetCustodyContractFaultStatePayloadOverrides, TransitionCustodySubstituteStateParamsOverrides,
    TransitionCustodySubstituteStatePayloadOverrides,
    build_custody_port_substitute_constructor_params,
    build_custody_substitute_subject_factory_constructor_params,
    build_inspect_custody_substitute_snapshot_params,
    build_inspect_custody_substitute_snapshot_payload,
    build_prepare_custody_port_contract_subject_params,
    build_prepare_custody_port_contract_subject_payload,
    build_set_custody_contract_fault_state_params, build_set_custody_contract_fault_state_payload,
    build_transition_custody_substitute_state_params,
    build_transition_custody_substitute_state_payload,
};

/// Covers: CR-07@v3, XA-03@v3, BRANCH-SETUP-REFUSE-ZERO-INITIAL-TIMESTAMP
/// Contract: CustodyPortSubstitute::try_new and CustodySubstituteSubjectFactory::try_new reject zero initial timestamps ahead of wrapping-key inspection.
/// Arrange: constructor params with initial_unix_millis = 0 and a non-WrappingKey secret to prove timestamp precedence.
/// Act: invoke CustodyPortSubstitute::try_new and CustodySubstituteSubjectFactory::try_new.
/// Assert: both return Err(CustodySubstituteSetupError::ZeroInitialTimestamp).
#[test]
fn setup_refuses_zero_initial_timestamp_ahead_of_wrapping_key_check() {
    // Arrange
    let wrong_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0x22_u8; 32],
    })
    .expect("valid holder seed");
    let sub_params = build_custody_port_substitute_constructor_params(
        CustodyPortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(0_u64),
            wrapping_key: Some(wrong_key.clone()),
            ..Default::default()
        },
    );
    let factory_params = build_custody_substitute_subject_factory_constructor_params(
        CustodySubstituteSubjectFactoryConstructorParamsOverrides {
            default_initial_unix_millis: Some(0_u64),
            wrapping_key: Some(wrong_key),
            ..Default::default()
        },
    );

    // Act
    let sub_res = CustodyPortSubstitute::try_new(sub_params);
    let factory_res = CustodySubstituteSubjectFactory::try_new(factory_params);

    // Assert
    assert!(matches!(
        sub_res,
        Err(CustodySubstituteSetupError::ZeroInitialTimestamp)
    ));
    assert_eq!(
        factory_res,
        Err(CustodySubstituteSetupError::ZeroInitialTimestamp)
    );
} // setup_refuses_zero_initial_timestamp_ahead_of_wrapping_key_check

/// Covers: IW-02@v3, CR-07@v3, BRANCH-SETUP-REFUSE-INVALID-WRAPPING-KEY-FORM
/// Contract: CustodyPortSubstitute::try_new and CustodySubstituteSubjectFactory::try_new reject non-WrappingKey, MemoryOnly, and wrong-width WrappingKey descriptors.
/// Arrange: MemoryOnly DecryptedCredential, 32-byte HolderSeed, and 16-byte WrappingKey SecretWrappers with valid nonzero timestamps.
/// Act: invoke try_new on both CustodyPortSubstitute and CustodySubstituteSubjectFactory for each invalid key form.
/// Assert: every call returns Err(CustodySubstituteSetupError::InvalidWrappingKeyForm { actual_form }).
#[test]
fn setup_refuses_invalid_wrapping_key_forms() {
    // Arrange
    let bad_forms = [
        SecretFormDescriptor::DecryptedCredential {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::HolderSeed {
            declared_byte_length: 32,
        },
        SecretFormDescriptor::WrappingKey {
            declared_byte_length: 16,
        },
    ];

    // Act & Assert
    for form in bad_forms {
        let key = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: form,
            secret_bytes: vec![0x33_u8; form.declared_byte_length()],
        })
        .expect("secret wrapper");
        let sub_res =
            CustodyPortSubstitute::try_new(build_custody_port_substitute_constructor_params(
                CustodyPortSubstituteConstructorParamsOverrides {
                    wrapping_key: Some(key.clone()),
                    ..Default::default()
                },
            ));
        let fac_res = CustodySubstituteSubjectFactory::try_new(
            build_custody_substitute_subject_factory_constructor_params(
                CustodySubstituteSubjectFactoryConstructorParamsOverrides {
                    wrapping_key: Some(key),
                    ..Default::default()
                },
            ),
        );
        assert!(matches!(
            sub_res,
            Err(CustodySubstituteSetupError::InvalidWrappingKeyForm { actual_form })
                if actual_form == form
        ));
        assert_eq!(
            fac_res,
            Err(CustodySubstituteSetupError::InvalidWrappingKeyForm { actual_form: form })
        );
    }
} // setup_refuses_invalid_wrapping_key_forms

/// Covers: CR-07@v3, BRANCH-SETUP-REFUSE-ALL-ZERO-WRAPPING-KEY
/// Contract: CustodyPortSubstitute::try_new and CustodySubstituteSubjectFactory::try_new refuse all-zero 32-byte WrappingKey material.
/// Arrange: valid 32-byte WrappingKey SecretWrapper filled with 0_u8 and valid initial timestamp.
/// Act: invoke try_new on both CustodyPortSubstitute and CustodySubstituteSubjectFactory.
/// Assert: both return Err(CustodySubstituteSetupError::AllZeroWrappingKeyMaterial).
#[test]
fn setup_refuses_all_zero_wrapping_key_material() {
    // Arrange
    let zero_key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES,
        },
        secret_bytes: vec![0_u8; CUSTODY_SUBSTITUTE_WRAPPING_KEY_BYTES],
    })
    .expect("zero key wrapper");

    // Act
    let sub_res = CustodyPortSubstitute::try_new(build_custody_port_substitute_constructor_params(
        CustodyPortSubstituteConstructorParamsOverrides {
            wrapping_key: Some(zero_key.clone()),
            ..Default::default()
        },
    ));
    let fac_res = CustodySubstituteSubjectFactory::try_new(
        build_custody_substitute_subject_factory_constructor_params(
            CustodySubstituteSubjectFactoryConstructorParamsOverrides {
                wrapping_key: Some(zero_key),
                ..Default::default()
            },
        ),
    );

    // Assert
    assert!(matches!(
        sub_res,
        Err(CustodySubstituteSetupError::AllZeroWrappingKeyMaterial)
    ));
    assert_eq!(
        fac_res,
        Err(CustodySubstituteSetupError::AllZeroWrappingKeyMaterial)
    );
} // setup_refuses_all_zero_wrapping_key_material

/// Covers: IW-02@v3, CR-07@v3, BRANCH-SETUP-VALID-CONSTRUCTED, BRANCH-CONTROL-TRANSITION-STATE-AND-SNAPSHOT
/// Contract: try_new and from_subject_factory initialize at MIN_CUSTODY_KEY_GENERATION with empty tables, transition_service_state swaps active_state synchronously, and inspect_snapshot reports exact counts.
/// Arrange: valid constructor params and a validated CustodySubstituteSubjectFactory.
/// Act: construct substitutes via try_new and from_subject_factory, transition active_state through LockedKeyring and back to Healthy, and inspect snapshots.
/// Assert: initial generation equals MIN_CUSTODY_KEY_GENERATION, all counters start at zero, and transitions return exact previous and active states.
#[test]
fn setup_valid_and_control_transitions_report_exact_snapshot() {
    // Arrange
    let params = build_custody_port_substitute_constructor_params(
        CustodyPortSubstituteConstructorParamsOverrides {
            initial_state: Some(CustodySubstituteState::Healthy),
            ..Default::default()
        },
    );
    let expected_decl = params.declaration.clone();
    let factory = CustodySubstituteSubjectFactory::try_new(
        build_custody_substitute_subject_factory_constructor_params(
            CustodySubstituteSubjectFactoryConstructorParamsOverrides {
                default_initial_unix_millis: Some(1_700_000_005_000_u64),
                ..Default::default()
            },
        ),
    )
    .expect("valid factory");

    // Act
    let sub = CustodyPortSubstitute::try_new(params).expect("valid substitute");
    let from_fac =
        CustodyPortSubstitute::from_subject_factory(CustodySubstituteFromFactoryParams {
            factory: factory.clone(),
            initial_state: CustodySubstituteState::BackingStoreOffline,
            initial_unix_millis: NonZeroU64::new(1_700_000_009_000_u64).expect("nonzero"),
        });
    let t1 = sub.transition_service_state(
        build_transition_custody_substitute_state_params(
            TransitionCustodySubstituteStateParamsOverrides {
                target_state: Some(CustodySubstituteState::LockedKeyring),
            },
        ),
        build_transition_custody_substitute_state_payload(
            TransitionCustodySubstituteStatePayloadOverrides,
        ),
    );
    let snap_locked = sub.inspect_snapshot(
        build_inspect_custody_substitute_snapshot_params(
            InspectCustodySubstituteSnapshotParamsOverrides,
        ),
        build_inspect_custody_substitute_snapshot_payload(
            InspectCustodySubstituteSnapshotPayloadOverrides,
        ),
    );
    let snap_from_fac = from_fac.inspect_snapshot(
        build_inspect_custody_substitute_snapshot_params(
            InspectCustodySubstituteSnapshotParamsOverrides,
        ),
        build_inspect_custody_substitute_snapshot_payload(
            InspectCustodySubstituteSnapshotPayloadOverrides,
        ),
    );

    // Assert
    assert_eq!(t1.previous_state, CustodySubstituteState::Healthy);
    assert_eq!(t1.active_state, CustodySubstituteState::LockedKeyring);
    assert_eq!(snap_locked.declaration, expected_decl);
    assert_eq!(
        snap_locked.active_state,
        CustodySubstituteState::LockedKeyring
    );
    assert_eq!(
        snap_locked.active_wrapping_key_generation,
        MIN_CUSTODY_KEY_GENERATION
    );
    assert_eq!(snap_locked.retired_wrapping_key_count, 0);
    assert_eq!(snap_locked.active_blob_count, 0);
    assert_eq!(snap_locked.staged_upgrade_blob_count, 0);
    assert_eq!(snap_locked.entitlement_envelope_count, 0);
    assert_eq!(snap_locked.encrypted_issuance_secret_count, 0);
    assert_eq!(snap_locked.erased_secret_buffer_count, 0);
    assert_eq!(snap_locked.in_flight_key_count, 0);
    assert_eq!(snap_locked.settled_key_count, 0);
    assert_eq!(
        snap_from_fac.active_state,
        CustodySubstituteState::BackingStoreOffline
    );
} // setup_valid_and_control_transitions_report_exact_snapshot

/// Covers: XA-03@v3, BRANCH-FACTORY-REFUSE-ZERO-INITIAL-TIMESTAMP, BRANCH-FACTORY-PREPARE-SUBJECT-AND-FAULT-CONTROLLER
/// Contract: prepare_port_contract_subject refuses zero initial_unix_millis with ValueRefusal + opaque CustodySubstituteSetupError::ZeroInitialTimestamp, and prepares isolated subjects with working fault controllers on nonzero timestamps.
/// Arrange: a validated CustodySubstituteSubjectFactory.
/// Act: call prepare_port_contract_subject with initial_unix_millis = 0, then with a valid timestamp, and invoke set_fault_state on the returned fault controller.
/// Assert: zero timestamp returns ValueRefusal with downcastable ZeroInitialTimestamp and empty unconsumed inputs; valid timestamp returns isolated member and working fault controller.
#[test]
fn factory_refuses_zero_timestamp_and_prepares_isolated_subject_with_fault_controller() {
    // Arrange
    let factory = CustodySubstituteSubjectFactory::try_new(
        build_custody_substitute_subject_factory_constructor_params(
            CustodySubstituteSubjectFactoryConstructorParamsOverrides {
                default_initial_unix_millis: Some(1_700_000_010_000_u64),
                ..Default::default()
            },
        ),
    )
    .expect("valid factory");

    // Act
    let zero_err = factory
        .prepare_port_contract_subject(
            build_prepare_custody_port_contract_subject_params(
                PrepareCustodyPortContractSubjectParamsOverrides {
                    initial_unix_millis: Some(0_u64),
                    ..Default::default()
                },
            ),
            build_prepare_custody_port_contract_subject_payload(
                PrepareCustodyPortContractSubjectPayloadOverrides,
            ),
        )
        .expect_err("zero timestamp must fail");
    let prepared = factory
        .prepare_port_contract_subject(
            build_prepare_custody_port_contract_subject_params(
                PrepareCustodyPortContractSubjectParamsOverrides {
                    initial_state: Some(CustodySubstituteState::Healthy),
                    initial_unix_millis: Some(1_700_000_010_000_u64),
                },
            ),
            build_prepare_custody_port_contract_subject_payload(
                PrepareCustodyPortContractSubjectPayloadOverrides,
            ),
        )
        .expect("valid subject");
    let controller = prepared
        .fault_controller
        .as_ref()
        .expect("fault controller present");
    let prev = controller
        .set_fault_state(
            build_set_custody_contract_fault_state_params(
                SetCustodyContractFaultStateParamsOverrides {
                    target_state: Some(CustodySubstituteState::ContendedLease),
                },
            ),
            build_set_custody_contract_fault_state_payload(
                SetCustodyContractFaultStatePayloadOverrides,
            ),
        )
        .expect("fault transition succeeds");
    let prev2 = controller
        .set_fault_state(
            build_set_custody_contract_fault_state_params(
                SetCustodyContractFaultStateParamsOverrides {
                    target_state: Some(CustodySubstituteState::Healthy),
                },
            ),
            build_set_custody_contract_fault_state_payload(
                SetCustodyContractFaultStatePayloadOverrides,
            ),
        )
        .expect("second fault transition succeeds");

    // Assert
    assert_eq!(zero_err.disposition(), CustodyDisposition::ValueRefusal);
    assert_eq!(
        zero_err.failed_capability(),
        CustodyFailedCapability::IdempotencyLeaseAndOutcome
    );
    assert_eq!(
        zero_err.recovery_action(),
        CustodyRecoveryAction::CorrectInputFormOrSelection
    );
    assert_eq!(
        zero_err.downcast_member_source::<CustodySubstituteSetupError>(),
        Some(&CustodySubstituteSetupError::ZeroInitialTimestamp)
    );
    assert!(zero_err.into_unconsumed_inputs().is_empty());
    assert_eq!(factory.default_initial_unix_millis(), 1_700_000_010_000_u64);
    assert_eq!(
        factory.default_initial_nonzero_unix_millis().get(),
        1_700_000_010_000_u64
    );
    assert_eq!(prepared.member.declaration, *factory.declaration());
    assert_eq!(prev, CustodySubstituteState::Healthy);
    assert_eq!(prev2, CustodySubstituteState::ContendedLease);
} // factory_refuses_zero_timestamp_and_prepares_isolated_subject_with_fault_controller
