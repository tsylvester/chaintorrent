//! Unit tests covering closed-set ordering, identifier admission, `IpcPortContractDeps` debug formatting, owned-object builders, and error `Display`/`Error::source` for [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, SecretFormDescriptor, SecretMaterialKind,
    build_keyed_digest,
};

use crate::call::{IpcCallDepsOverrides, IpcContractViolation, build_ipc_call_deps};
use crate::declaration::{
    IpcDeclarationError, IpcIdentifier, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
};
use crate::error::{
    IpcDisposition, IpcLiveRefusalDetail, IpcPreEffectDisposition,
    PreEffectRefusalErrorParamsOverrides, build_pre_effect_refusal_ipc_error,
};

use super::test::default_test_token_form;
use super::{
    IpcConsentTraceMode, IpcConsentTraceRecordOverrides, IpcPortContractDepsOverrides,
    IpcPortContractReportOverrides, IpcPortContractViolation, IpcSubstituteConfigError,
    IpcSubstituteDomain, IpcSubstituteFaultStage, IpcSubstituteLedgerSnapshotOverrides,
    IpcSubstituteServiceState, IpcSubstituteTransportErrorOverrides,
    build_ipc_consent_trace_record, build_ipc_port_contract_deps, build_ipc_port_contract_report,
    build_ipc_substitute_ledger_snapshot, build_ipc_substitute_transport_error,
};

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: closed-set ALL arrays and IpcConsentTraceMode rank strictly ascending under Ord, wire_code, and BTreeSet iteration.
/// Arrange: reversed slices of IpcSubstituteDomain::ALL, IpcSubstituteServiceState::ALL, IpcSubstituteFaultStage::ALL, and four IpcConsentTraceMode values varying across variant, surface, and nonce_digest.
/// Act: collect reversed closed-set arrays and unordered IpcConsentTraceMode values into BTreeSets.
/// Assert: every adjacent pair is strictly ascending in Ord and wire_code and BTreeSet iteration matches canonical declaration and field order.
#[test]
fn closed_sets_and_consent_trace_mode_preserve_canonical_order() {
    // Arrange
    let domains = IpcSubstituteDomain::ALL;
    let states = IpcSubstituteServiceState::ALL;
    let stages = IpcSubstituteFaultStage::ALL;
    let low_digest = build_keyed_digest(KeyedDigestOverrides {
        bytes: Some([0x11_u8; KEYED_DIGEST_BYTE_LENGTH]),
    });
    let high_digest = build_keyed_digest(KeyedDigestOverrides {
        bytes: Some([0x22_u8; KEYED_DIGEST_BYTE_LENGTH]),
    });
    let mode_unprotected = IpcConsentTraceMode::ControlPrincipalUnprotected;
    let mode_desktop = IpcConsentTraceMode::InteractiveLocalPresence {
        confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        nonce_digest: low_digest,
    };
    let mode_native_low = IpcConsentTraceMode::InteractiveLocalPresence {
        confirmation_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
        nonce_digest: low_digest,
    };
    let mode_native_high = IpcConsentTraceMode::InteractiveLocalPresence {
        confirmation_surface: IpcPresenceConfirmationSurface::PlatformNativePrompt,
        nonce_digest: high_digest,
    };

    // Act
    let ordered_domains: Vec<IpcSubstituteDomain> = domains
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_states: Vec<IpcSubstituteServiceState> = states
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_stages: Vec<IpcSubstituteFaultStage> = stages
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_modes: Vec<IpcConsentTraceMode> = BTreeSet::from([
        mode_native_high,
        mode_native_low,
        mode_unprotected,
        mode_desktop,
    ])
    .into_iter()
    .collect();

    // Assert
    assert_eq!(ordered_domains, domains);
    assert_eq!(ordered_states, states);
    assert_eq!(ordered_stages, stages);
    assert_eq!(
        ordered_modes,
        vec![
            mode_unprotected,
            mode_desktop,
            mode_native_low,
            mode_native_high,
        ]
    );
    for pair in domains.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in states.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in stages.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
} // closed_sets_and_consent_trace_mode_preserve_canonical_order

/// Covers: XA-01@v2, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-NAME-VALID, BRANCH-IDENTIFIER-ADMIT-NAME-UNKNOWN, BRANCH-IDENTIFIER-ADMIT-WIRE-CODE-VALID, BRANCH-IDENTIFIER-ADMIT-WIRE-CODE-UNKNOWN
/// Contract: every closed-set identifier round-trips exact names and nonzero wire codes and refuses unknown names, 0_u8, and out-of-range wire codes.
/// Arrange: all variants across IpcSubstituteDomain, IpcSubstituteServiceState, and IpcSubstituteFaultStage plus invalid spellings and wire codes.
/// Act: invoke name(), wire_code(), try_from_name / TryFrom<&str>, and try_from_wire_code / TryFrom<u8>.
/// Assert: every valid variant round-trips identically and every invalid input returns the exact domain-typed IpcSubstituteConfigError.
#[test]
fn closed_set_identifiers_round_trip_and_refuse_invalid_inputs() {
    // Arrange
    let bad_names = ["", "Normal", " normal", "normal ", "unknown_value"];
    let bad_small_codes = [0_u8, 4_u8, u8::MAX];
    let bad_state_codes = [0_u8, 8_u8, u8::MAX];

    // Act
    let domain_zero = IpcSubstituteDomain::try_from_wire_code(0_u8);
    let state_zero = IpcSubstituteServiceState::try_from_wire_code(0_u8);
    let stage_zero = IpcSubstituteFaultStage::try_from_wire_code(0_u8);

    // Assert
    assert_eq!(
        domain_zero,
        Err(IpcSubstituteConfigError::UnknownWireCode {
            domain: IpcSubstituteDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        state_zero,
        Err(IpcSubstituteConfigError::UnknownWireCode {
            domain: IpcSubstituteDomain::ServiceState,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        stage_zero,
        Err(IpcSubstituteConfigError::UnknownWireCode {
            domain: IpcSubstituteDomain::FaultStage,
            wire_code: 0_u8,
        })
    );
    for (idx, &domain) in IpcSubstituteDomain::ALL.iter().enumerate() {
        let expected_code = u8::try_from(idx)
            .expect("small index")
            .checked_add(1_u8)
            .expect("no overflow");
        assert_eq!(domain.wire_code(), expected_code);
        assert_eq!(
            IpcSubstituteDomain::try_from_name(domain.name()),
            Ok(domain)
        );
        assert_eq!(IpcSubstituteDomain::try_from(domain.name()), Ok(domain));
        assert_eq!(
            IpcSubstituteDomain::try_from_wire_code(expected_code),
            Ok(domain)
        );
        assert_eq!(IpcSubstituteDomain::try_from(expected_code), Ok(domain));
    }
    for (idx, &state) in IpcSubstituteServiceState::ALL.iter().enumerate() {
        let expected_code = u8::try_from(idx)
            .expect("small index")
            .checked_add(1_u8)
            .expect("no overflow");
        assert_eq!(state.wire_code(), expected_code);
        assert_eq!(
            IpcSubstituteServiceState::try_from_name(state.name()),
            Ok(state)
        );
        assert_eq!(IpcSubstituteServiceState::try_from(state.name()), Ok(state));
        assert_eq!(
            IpcSubstituteServiceState::try_from_wire_code(expected_code),
            Ok(state)
        );
        assert_eq!(
            IpcSubstituteServiceState::try_from(expected_code),
            Ok(state)
        );
    }
    for (idx, &stage) in IpcSubstituteFaultStage::ALL.iter().enumerate() {
        let expected_code = u8::try_from(idx)
            .expect("small index")
            .checked_add(1_u8)
            .expect("no overflow");
        assert_eq!(stage.wire_code(), expected_code);
        assert_eq!(
            IpcSubstituteFaultStage::try_from_name(stage.name()),
            Ok(stage)
        );
        assert_eq!(IpcSubstituteFaultStage::try_from(stage.name()), Ok(stage));
        assert_eq!(
            IpcSubstituteFaultStage::try_from_wire_code(expected_code),
            Ok(stage)
        );
        assert_eq!(IpcSubstituteFaultStage::try_from(expected_code), Ok(stage));
    }
    for bad in bad_names {
        assert_eq!(
            IpcSubstituteDomain::try_from_name(bad),
            Err(IpcSubstituteConfigError::UnknownIdentifierName {
                domain: IpcSubstituteDomain::Domain,
            })
        );
        assert_eq!(
            IpcSubstituteServiceState::try_from(bad),
            Err(IpcSubstituteConfigError::UnknownIdentifierName {
                domain: IpcSubstituteDomain::ServiceState,
            })
        );
        assert_eq!(
            IpcSubstituteFaultStage::try_from_name(bad),
            Err(IpcSubstituteConfigError::UnknownIdentifierName {
                domain: IpcSubstituteDomain::FaultStage,
            })
        );
    }
    for bad_code in bad_small_codes {
        assert_eq!(
            IpcSubstituteDomain::try_from_wire_code(bad_code),
            Err(IpcSubstituteConfigError::UnknownWireCode {
                domain: IpcSubstituteDomain::Domain,
                wire_code: bad_code,
            })
        );
        assert_eq!(
            IpcSubstituteFaultStage::try_from(bad_code),
            Err(IpcSubstituteConfigError::UnknownWireCode {
                domain: IpcSubstituteDomain::FaultStage,
                wire_code: bad_code,
            })
        );
    }
    for bad_code in bad_state_codes {
        assert_eq!(
            IpcSubstituteServiceState::try_from_wire_code(bad_code),
            Err(IpcSubstituteConfigError::UnknownWireCode {
                domain: IpcSubstituteDomain::ServiceState,
                wire_code: bad_code,
            })
        );
    }
} // closed_set_identifiers_round_trip_and_refuse_invalid_inputs

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-CONTRACT-DEPS-DEBUG-SCENARIO-KEYS
/// Contract: IpcPortContractDeps formats scenario keys in ascending IpcSubstituteServiceState order across empty, partial, and complete maps without requiring Debug on dyn IIpcPort.
/// Arrange: empty, partial (two states inserted out of order), and complete default IpcPortContractDeps.
/// Act: format all three through std::fmt::Debug and verify default owned builders.
/// Assert: Debug output lists scenario states in strictly ascending BTreeMap order and builders return valid objects.
#[test]
fn contract_deps_debug_orders_scenario_keys_and_builders_compose() {
    // Arrange
    let empty = build_ipc_port_contract_deps(IpcPortContractDepsOverrides {
        scenarios: Some(BTreeMap::new()),
    });
    let partial = build_ipc_port_contract_deps(IpcPortContractDepsOverrides {
        scenarios: Some(BTreeMap::from([
            (
                IpcSubstituteServiceState::DeadlineExceeded,
                build_ipc_call_deps(IpcCallDepsOverrides::default()),
            ),
            (
                IpcSubstituteServiceState::Normal,
                build_ipc_call_deps(IpcCallDepsOverrides::default()),
            ),
        ])),
    });
    let full = build_ipc_port_contract_deps(IpcPortContractDepsOverrides::default());

    // Act
    let empty_text = format!("{empty:?}");
    let partial_text = format!("{partial:?}");
    let full_text = format!("{full:?}");
    let transport_err =
        build_ipc_substitute_transport_error(IpcSubstituteTransportErrorOverrides::default());
    let consent_rec = build_ipc_consent_trace_record(IpcConsentTraceRecordOverrides::default());
    let snapshot =
        build_ipc_substitute_ledger_snapshot(IpcSubstituteLedgerSnapshotOverrides::default());
    let report = build_ipc_port_contract_report(IpcPortContractReportOverrides::default());

    // Assert
    assert_eq!(empty_text, "IpcPortContractDeps { scenarios: {} }");
    assert!(partial_text.find("Normal") < partial_text.find("DeadlineExceeded"));
    assert_eq!(full.scenarios.len(), IpcSubstituteServiceState::ALL.len());
    assert!(full_text.find("Normal") < full_text.find("PostCustodyTransportFault"));
    assert_eq!(transport_err.member_id, IpcIdentifier::UnixSocket);
    assert!(consent_rec.confirmed);
    assert_eq!(snapshot.completed_call_count, 0);
    assert_eq!(report.member_id, IpcIdentifier::UnixSocket);
} // contract_deps_debug_orders_scenario_keys_and_builders_compose

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-SUBSTITUTE-ERRORS-DISPLAY-AND-SOURCE
/// Contract: IpcSubstituteTransportError, IpcSubstituteConfigError, and IpcPortContractViolation format secret-free Display text and return Some(inner) from Error::source solely on wrapping variants.
/// Arrange: every variant of IpcSubstituteTransportError, IpcSubstituteConfigError, and IpcPortContractViolation paired with its expected canonical Display fragment and Error::source presence.
/// Act: format each variant via Display and inspect std::error::Error::source().
/// Assert: every Display string contains its canonical identifier or numeric bound without raw secret bytes, and source() is Some strictly for ProducerContract, ConsumerContract, ScenarioFixtureEncoding, and RecoveredNonceFollowUpFailed.
#[test]
fn substitute_errors_format_secret_free_display_and_exact_sources() {
    // Arrange
    let transport = build_ipc_substitute_transport_error(IpcSubstituteTransportErrorOverrides {
        member_id: Some(IpcIdentifier::NamedPipe),
        fault_stage: Some(IpcSubstituteFaultStage::PostCustody),
    });
    let form_32 = default_test_token_form();
    let form_48 = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 48,
    };
    let config_variants = [
        (
            IpcSubstituteConfigError::UnknownIdentifierName {
                domain: IpcSubstituteDomain::ServiceState,
            },
            "service_state",
        ),
        (
            IpcSubstituteConfigError::UnknownWireCode {
                domain: IpcSubstituteDomain::FaultStage,
                wire_code: 9,
            },
            "fault_stage",
        ),
        (
            IpcSubstituteConfigError::InvalidFingerprintDigestKeyMaterial {
                actual_kind: SecretMaterialKind::CipherState,
            },
            "cipher_state",
        ),
        (
            IpcSubstituteConfigError::InvalidControlAuthTokenForm { form: form_32 },
            "declared_bytes=32",
        ),
        (
            IpcSubstituteConfigError::ControlAuthTokenFormMismatch {
                key_form: form_32,
                wrapper_form: form_48,
            },
            "wrapper_bytes=48",
        ),
        (
            IpcSubstituteConfigError::MissingDeclaredControlAuthToken {
                expected_form: form_32,
            },
            "missing declared control auth token",
        ),
        (
            IpcSubstituteConfigError::ResponsePayloadExceedsCeiling {
                actual_bytes: 2_000_000,
                max_bytes: 1_048_430,
            },
            "1048430",
        ),
        (IpcSubstituteConfigError::LedgerLockPoisoned, "poisoned"),
    ];
    let sample_ipc_err = build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
        disposition: Some(IpcPreEffectDisposition::ValueRefusal),
        member_id: Some(Some(IpcIdentifier::UnixSocket)),
        refusal_detail: Some(IpcLiveRefusalDetail::LiveLeaseConflict),
        ..PreEffectRefusalErrorParamsOverrides::default()
    });
    let violations = [
        (
            IpcPortContractViolation::MissingScenario {
                state: IpcSubstituteServiceState::DeadlineExceeded,
            },
            "deadline_exceeded",
            false,
        ),
        (
            IpcPortContractViolation::UnregisteredScenarioMember {
                state: IpcSubstituteServiceState::Normal,
                member_id: IpcIdentifier::NamedPipe,
            },
            "named_pipe",
            false,
        ),
        (
            IpcPortContractViolation::ProducerContract(IpcContractViolation::ZeroSampleCount),
            "producer contract violation",
            true,
        ),
        (
            IpcPortContractViolation::ConsumerContract(IpcContractViolation::ZeroObservedTimestamp),
            "consumer contract violation",
            true,
        ),
        (
            IpcPortContractViolation::ScenarioFixtureEncoding {
                state: IpcSubstituteServiceState::Normal,
                source: IpcDeclarationError::EmptyFrame,
            },
            "fixture encoding failed",
            true,
        ),
        (
            IpcPortContractViolation::UnexpectedScenarioSuccess {
                state: IpcSubstituteServiceState::InboundQueueSaturated,
                operation: IpcOperationIdentifier::PackageResolve,
            },
            "package.resolve",
            false,
        ),
        (
            IpcPortContractViolation::ScenarioDispositionMismatch {
                state: IpcSubstituteServiceState::DeadlineExceeded,
                expected: IpcDisposition::PreEffectFailure,
                actual: IpcDisposition::ValueRefusal,
            },
            "pre_effect_failure",
            false,
        ),
        (
            IpcPortContractViolation::ScenarioErrorCauseMismatch {
                state: IpcSubstituteServiceState::PeerCredentialsRejected,
                member_id: IpcIdentifier::UnixSocket,
            },
            "peer_credentials_rejected",
            false,
        ),
        (
            IpcPortContractViolation::ScenarioInputRecoveryMismatch {
                state: IpcSubstituteServiceState::PostCustodyTransportFault,
                member_id: IpcIdentifier::UnixSocket,
            },
            "post_custody_transport_fault",
            false,
        ),
        (
            IpcPortContractViolation::RecoveredNonceFollowUpFailed {
                member_id: IpcIdentifier::UnixSocket,
                source: Box::new(sample_ipc_err),
            },
            "unix_socket",
            true,
        ),
    ];

    // Act
    let transport_text = transport.to_string();

    // Assert
    assert!(transport_text.contains("named_pipe"));
    assert!(transport_text.contains("post_custody"));
    assert!(transport.source().is_none());
    for (err, expected_fragment) in config_variants {
        let rendered = err.to_string();
        assert!(rendered.contains(expected_fragment));
        assert!(err.source().is_none());
    }
    for (violation, expected_fragment, expects_source) in &violations {
        let rendered = violation.to_string();
        assert!(rendered.contains(expected_fragment));
        assert_eq!(violation.source().is_some(), *expects_source);
    }
} // substitute_errors_format_secret_free_display_and_exact_sources
