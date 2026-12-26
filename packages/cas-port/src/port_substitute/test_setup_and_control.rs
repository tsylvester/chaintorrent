//! Unit tests for substitute/factory setup validation, control/clock/lease/snapshot methods, and subject-factory/clock traits in [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::declaration::{MAX_LEASE_DURATION_MILLIS, MIN_LEASE_DURATION_MILLIS};

use crate::declaration::{CasIdentifier, CasOperationKind};
use crate::error::CasDisposition;

use super::interface::{
    AdvanceCasContractClockParams, AdvanceCasContractClockPayload, AdvanceCasSubstituteClockParams,
    AdvanceCasSubstituteClockPayload, CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
    CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES, CasPortContractSubjectScenario, CasPortSubstitute,
    CasSubstituteClockAdvanced, CasSubstituteControlError, CasSubstituteFromFactoryParams,
    CasSubstituteLeaseConfigured, CasSubstituteMemberError, CasSubstituteSetupError,
    CasSubstituteState, CasSubstituteStateTransitioned, CasSubstituteSubjectFactory,
    ConfigureCasSubstituteLeaseParams, ConfigureCasSubstituteLeasePayload,
    ICasPortContractSubjectFactory, InspectCasSubstituteSnapshotParams,
    InspectCasSubstituteSnapshotPayload, PrepareCasPortContractSubjectParams,
    PrepareCasPortContractSubjectPayload, TransitionCasSubstituteStateParams,
    TransitionCasSubstituteStatePayload,
};
use super::mock::{
    CasPortSubstituteConstructorParamsOverrides,
    CasSubstituteSubjectFactoryConstructorParamsOverrides, build_cas_port_substitute,
    build_cas_port_substitute_constructor_params, build_cas_substitute_subject_factory,
    build_cas_substitute_subject_factory_constructor_params,
};
use super::test::TEST_BASE_TS;

/// Covers: PR-04@v3, XA-03@v3, BRANCH-SETUP-ZERO-INITIAL-TIMESTAMP, BRANCH-SETUP-LEASE-DURATION-OUT-OF-BOUNDS, BRANCH-SETUP-INVALID-FINGERPRINT-KEY-FORM, BRANCH-SETUP-ALL-ZERO-FINGERPRINT-KEY, BRANCH-SETUP-VALID, BRANCH-SUBSTITUTE-FROM-SUBJECT-FACTORY
/// Contract: try_new on CasPortSubstitute and CasSubstituteSubjectFactory rejects zero timestamps, out-of-bounds lease windows, wrong key forms, and all-zero keys, and succeeds on valid inputs; from_subject_factory initializes infallibly.
/// Arrange: constructor parameter sets covering every setup error arm and valid inputs.
/// Act: call CasPortSubstitute::try_new, CasSubstituteSubjectFactory::try_new, and CasPortSubstitute::from_subject_factory.
/// Assert: each invalid input returns the exact CasSubstituteSetupError variant and valid/factory construction exposes exact accessors.
#[test]
fn setup_validation_covers_zero_timestamp_lease_bounds_key_form_all_zero_and_valid() {
    // Arrange
    let wrong_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES,
    };
    let wrong_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(wrong_form),
        secret_bytes: Some(vec![0x77; CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES]),
    });
    let zero_key = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES,
        }),
        secret_bytes: Some(vec![0_u8; CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES]),
    });

    // Act
    let zero_ts = CasPortSubstitute::try_new(build_cas_port_substitute_constructor_params(
        CasPortSubstituteConstructorParamsOverrides {
            initial_unix_millis: Some(0),
            ..Default::default()
        },
    ));
    let low_lease = CasPortSubstitute::try_new(build_cas_port_substitute_constructor_params(
        CasPortSubstituteConstructorParamsOverrides {
            lease_duration_millis: Some(MIN_LEASE_DURATION_MILLIS.saturating_sub(1)),
            ..Default::default()
        },
    ));
    let high_lease = CasSubstituteSubjectFactory::try_new(
        build_cas_substitute_subject_factory_constructor_params(
            CasSubstituteSubjectFactoryConstructorParamsOverrides {
                default_lease_duration_millis: Some(MAX_LEASE_DURATION_MILLIS.saturating_add(1)),
                ..Default::default()
            },
        ),
    );
    let invalid_form = CasPortSubstitute::try_new(build_cas_port_substitute_constructor_params(
        CasPortSubstituteConstructorParamsOverrides {
            fingerprint_key: Some(wrong_key),
            ..Default::default()
        },
    ));
    let all_zero = CasSubstituteSubjectFactory::try_new(
        build_cas_substitute_subject_factory_constructor_params(
            CasSubstituteSubjectFactoryConstructorParamsOverrides {
                fingerprint_key: Some(zero_key),
                ..Default::default()
            },
        ),
    );
    let factory = CasSubstituteSubjectFactory::try_new(
        build_cas_substitute_subject_factory_constructor_params(
            CasSubstituteSubjectFactoryConstructorParamsOverrides {
                default_initial_unix_millis: Some(TEST_BASE_TS),
                default_lease_duration_millis: Some(CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS),
                ..Default::default()
            },
        ),
    )
    .expect("valid factory");
    let from_factory = CasPortSubstitute::from_subject_factory(CasSubstituteFromFactoryParams {
        factory: factory.clone(),
        initial_state: CasSubstituteState::SymlinkEntryDetected,
        initial_unix_millis: NonZeroU64::new(TEST_BASE_TS + 500).expect("nonzero"),
    });
    let snap = from_factory.inspect_snapshot(
        InspectCasSubstituteSnapshotParams {
            target_root_filter: None,
        },
        InspectCasSubstituteSnapshotPayload,
    );

    // Assert
    assert_eq!(
        zero_ts.expect_err("zero timestamp rejected"),
        CasSubstituteSetupError::ZeroInitialTimestamp
    );
    assert_eq!(
        low_lease.expect_err("sub-min lease rejected"),
        CasSubstituteSetupError::LeaseDurationOutOfBounds {
            requested_millis: MIN_LEASE_DURATION_MILLIS.saturating_sub(1),
            min_millis: MIN_LEASE_DURATION_MILLIS,
            max_millis: MAX_LEASE_DURATION_MILLIS,
        }
    );
    assert_eq!(
        high_lease.expect_err("over-max lease rejected"),
        CasSubstituteSetupError::LeaseDurationOutOfBounds {
            requested_millis: MAX_LEASE_DURATION_MILLIS.saturating_add(1),
            min_millis: MIN_LEASE_DURATION_MILLIS,
            max_millis: MAX_LEASE_DURATION_MILLIS,
        }
    );
    assert_eq!(
        invalid_form.expect_err("wrong form rejected"),
        CasSubstituteSetupError::InvalidFingerprintKeyForm {
            actual_form: wrong_form,
        }
    );
    assert_eq!(
        all_zero.expect_err("all-zero key rejected"),
        CasSubstituteSetupError::AllZeroFingerprintKeyMaterial
    );
    assert_eq!(factory.default_initial_unix_millis(), TEST_BASE_TS);
    assert_eq!(
        factory.default_initial_nonzero_unix_millis(),
        NonZeroU64::new(TEST_BASE_TS).expect("nonzero")
    );
    assert_eq!(
        factory.default_lease_duration_millis(),
        CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS
    );
    assert_eq!(
        factory.fingerprint_key_form(),
        SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: CAS_SUBSTITUTE_FINGERPRINT_KEY_BYTES,
        }
    );
    assert_eq!(
        factory.declaration().identifier(),
        CasIdentifier::Filesystem
    );
    assert_eq!(snap.active_state, CasSubstituteState::SymlinkEntryDetected);
    assert_eq!(snap.current_unix_millis, TEST_BASE_TS + 500);
    assert_eq!(
        snap.lease_duration_millis,
        CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS
    );
} // setup_validation_covers_zero_timestamp_lease_bounds_key_form_all_zero_and_valid

/// Covers: PR-04@v3, PR-05@v3, XA-03@v3, BRANCH-TRANSITION-SERVICE-STATE, BRANCH-VIRTUAL-CLOCK-OVERFLOW, BRANCH-VIRTUAL-CLOCK-ADVANCE-SUCCESS, BRANCH-CONFIGURE-LEASE-OUTSIDE-BOUNDS, BRANCH-CONFIGURE-LEASE-SUCCESS, BRANCH-INSPECT-SNAPSHOT-FILTERED-OR-ALL, BRANCH-FACTORY-PREPARE-INVALID-TIMING, BRANCH-FACTORY-PREPARE-PORT-CONTRACT-SUBJECT, BRANCH-CONTRACT-CLOCK-ADVANCE-OVERFLOW, BRANCH-CONTRACT-CLOCK-ADVANCE-SUCCESS
/// Contract: transition_service_state, advance_virtual_clock, configure_lease_duration, inspect_snapshot, prepare_port_contract_subject, and advance_subject_clock enforce overflow/bounds without mutating state on error.
/// Arrange: fresh CasPortSubstitute and CasSubstituteSubjectFactory.
/// Act: exercise valid transitions/clock/lease updates, overflow/out-of-bounds refusals, snapshot inspection, and factory/clock trait methods across both scenarios.
/// Assert: return structs and snapshots match exact values, invalid updates leave state unchanged, and factory/clock errors downcast to CasSubstituteMemberError::DeadlineArithmeticOverflow.
#[test]
fn control_methods_and_subject_factory_clock_handle_valid_and_overflow_bounds() {
    // Arrange
    let sub = build_cas_port_substitute(CasPortSubstituteConstructorParamsOverrides {
        initial_unix_millis: Some(TEST_BASE_TS),
        ..Default::default()
    });
    let factory = build_cas_substitute_subject_factory(Default::default());

    // Act
    let transitioned = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::PreCustodyBackendOffline,
        },
        TransitionCasSubstituteStatePayload,
    );
    let advanced = sub
        .advance_virtual_clock(
            AdvanceCasSubstituteClockParams {
                delta_millis: 1_250,
            },
            AdvanceCasSubstituteClockPayload,
        )
        .expect("clock advances");
    let overflow = sub.advance_virtual_clock(
        AdvanceCasSubstituteClockParams {
            delta_millis: u64::MAX,
        },
        AdvanceCasSubstituteClockPayload,
    );
    let bad_lease = sub.configure_lease_duration(
        ConfigureCasSubstituteLeaseParams {
            lease_duration_millis: MIN_LEASE_DURATION_MILLIS - 1,
        },
        ConfigureCasSubstituteLeasePayload,
    );
    let configured = sub
        .configure_lease_duration(
            ConfigureCasSubstituteLeaseParams {
                lease_duration_millis: 60_000,
            },
            ConfigureCasSubstituteLeasePayload,
        )
        .expect("lease configured");
    let snapshot = sub.inspect_snapshot(
        InspectCasSubstituteSnapshotParams {
            target_root_filter: None,
        },
        InspectCasSubstituteSnapshotPayload,
    );
    let zero_err = factory
        .prepare_port_contract_subject(
            PrepareCasPortContractSubjectParams {
                scenario: CasPortContractSubjectScenario::Healthy,
                initial_unix_millis: 0,
                lease_duration_millis: CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
            },
            PrepareCasPortContractSubjectPayload,
        )
        .expect_err("zero timestamp rejected by factory");
    let lease_err = factory
        .prepare_port_contract_subject(
            PrepareCasPortContractSubjectParams {
                scenario: CasPortContractSubjectScenario::SymlinkContaminatedStaging,
                initial_unix_millis: TEST_BASE_TS,
                lease_duration_millis: MAX_LEASE_DURATION_MILLIS + 1,
            },
            PrepareCasPortContractSubjectPayload,
        )
        .expect_err("invalid lease rejected by factory");
    let prepared = factory
        .prepare_port_contract_subject(
            PrepareCasPortContractSubjectParams {
                scenario: CasPortContractSubjectScenario::Healthy,
                initial_unix_millis: TEST_BASE_TS,
                lease_duration_millis: 45_000,
            },
            PrepareCasPortContractSubjectPayload,
        )
        .expect("valid subject prepared");
    let ticked = prepared
        .clock_driver
        .advance_subject_clock(
            AdvanceCasContractClockParams { delta_millis: 500 },
            AdvanceCasContractClockPayload,
        )
        .expect("contract clock advances");
    let clock_overflow = prepared
        .clock_driver
        .advance_subject_clock(
            AdvanceCasContractClockParams {
                delta_millis: u64::MAX,
            },
            AdvanceCasContractClockPayload,
        )
        .expect_err("contract clock overflow refused");

    // Assert
    assert_eq!(
        transitioned,
        CasSubstituteStateTransitioned {
            previous_state: CasSubstituteState::Healthy,
            active_state: CasSubstituteState::PreCustodyBackendOffline,
        }
    );
    assert_eq!(
        advanced,
        CasSubstituteClockAdvanced {
            previous_unix_millis: TEST_BASE_TS,
            current_unix_millis: TEST_BASE_TS + 1_250,
        }
    );
    assert_eq!(
        overflow.expect_err("clock overflow refused"),
        CasSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: TEST_BASE_TS + 1_250,
            delta_millis: u64::MAX,
        }
    );
    assert_eq!(
        bad_lease.expect_err("out-of-bounds lease refused"),
        CasSubstituteControlError::LeaseDurationOutsideBounds {
            requested_millis: MIN_LEASE_DURATION_MILLIS - 1,
            min_millis: MIN_LEASE_DURATION_MILLIS,
            max_millis: MAX_LEASE_DURATION_MILLIS,
        }
    );
    assert_eq!(
        configured,
        CasSubstituteLeaseConfigured {
            previous_lease_duration_millis: CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
            lease_duration_millis: 60_000,
        }
    );
    assert_eq!(
        snapshot.active_state,
        CasSubstituteState::PreCustodyBackendOffline
    );
    assert_eq!(snapshot.current_unix_millis, TEST_BASE_TS + 1_250);
    assert_eq!(snapshot.lease_duration_millis, 60_000);
    assert_eq!(snapshot.filtered_root_visibility, None);
    assert!(snapshot.filtered_root_resolving_projects.is_empty());
    assert_eq!(zero_err.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(zero_err.operation(), CasOperationKind::InspectCachePolicy);
    assert_eq!(
        zero_err.downcast_member_source::<CasSubstituteMemberError>(),
        Some(&CasSubstituteMemberError::DeadlineArithmeticOverflow {
            current_unix_millis: 0,
            lease_duration_millis: CAS_SUBSTITUTE_DEFAULT_LEASE_DURATION_MILLIS,
        })
    );
    assert_eq!(lease_err.disposition(), CasDisposition::ValueRefusal);
    assert_eq!(
        lease_err.downcast_member_source::<CasSubstituteMemberError>(),
        Some(&CasSubstituteMemberError::DeadlineArithmeticOverflow {
            current_unix_millis: TEST_BASE_TS,
            lease_duration_millis: MAX_LEASE_DURATION_MILLIS + 1,
        })
    );
    assert_eq!(ticked, TEST_BASE_TS + 500);
    assert_eq!(
        clock_overflow.disposition(),
        CasDisposition::PreEffectFailure
    );
    assert_eq!(
        clock_overflow.downcast_member_source::<CasSubstituteMemberError>(),
        Some(&CasSubstituteMemberError::DeadlineArithmeticOverflow {
            current_unix_millis: TEST_BASE_TS + 500,
            lease_duration_millis: u64::MAX,
        })
    );
} // control_methods_and_subject_factory_clock_handle_valid_and_overflow_bounds
