//! Unit tests covering [`super::IpcOperatorEscalationAdapter::try_new`], accessors, [`super::IpcOperatorEscalationAdapterSetupError`] `Display`/`Error::source`, and secret-free `Debug` (`XA-03`, `XA-04`, `RO-05`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use clock_port::call::{CallClockDeps, WiredClockMember};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclaration, ClockDeclarationConstructorParams, ClockIdentifier,
    ClockRequestForm,
};
use clock_port::port_substitute::{
    ClockPortSubstitute, ClockPortSubstituteConstructorParams, ClockSubstituteServiceState,
    DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS, DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{IdempotencyStoreCallDeps, IdempotencyStoreRegisteredMember};
use idempotency_store_port::declaration::{
    IdempotencyRecordTableKind, IdempotencyStoreDeclarationOverrides, IdempotencyStoreIdentifier,
    IdempotencyStoreOperationKind, build_idempotency_store_declaration,
};
use idempotency_store_port::port::IIdempotencyStorePort;
use idempotency_store_port::port_substitute::{
    IdempotencyStorePortSubstituteConstructorParamsOverrides,
    build_idempotency_store_port_substitute,
};
use operator_escalation_port::declaration::{
    EscalationCrashRepetition, MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
    OperatorEscalationAlertFormDescriptor, OperatorEscalationIdentifier,
    OperatorEscalationInnerDependencyKind, OperatorEscalationMemberDeclaration,
    OperatorEscalationTypedDeclarationParams,
};
use operator_escalation_port::reconcile::{
    EscalationDigestKeyMaterial, EscalationDigestKeyMaterialOverrides,
    build_escalation_digest_key_material,
};

use crate::declaration::{
    IpcOperatorEscalationDeclarationOverrides, build_ipc_operator_escalation_declaration,
};
use crate::settings::{
    EscalationSinkEndpoint, EscalationSinkEndpointParams, EscalationSinkTransportKind,
    IpcOperatorEscalationSettingsOverrides, build_ipc_operator_escalation_settings,
};

use super::interface::{IpcOperatorEscalationAdapter, IpcOperatorEscalationAdapterSetupError};
use super::mock::{
    IpcOperatorEscalationAdapterConstructorParamsOverrides, build_ipc_operator_escalation_adapter,
    build_ipc_operator_escalation_adapter_constructor_params,
};

/// Covers: XA-04, RO-05, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
/// Contract: every closed variant of IpcOperatorEscalationAdapterSetupError formats canonical identifier spellings and numeric bounds without secrets and exposes Error::source only on IncompatibleIdempotencyStoreDeclaration.
/// Arrange: all eleven variants of IpcOperatorEscalationAdapterSetupError including an IncompatibleIdempotencyStoreDeclaration wrapping a real IdempotencyStoreCompositionRefusal.
/// Act: render each variant via Display and inspect std::error::Error::source.
/// Assert: Display strings are non-empty, name expected identifiers/bounds, and Error::source returns Some downcastable to IdempotencyStoreCompositionRefusal strictly on IncompatibleIdempotencyStoreDeclaration.
#[test]
fn setup_error_display_and_source_cover_all_variants() {
    // Arrange
    let refusal = IdempotencyStoreCompositionRefusal::UnsupportedTableForHolder {
        member: IdempotencyStoreIdentifier::Redb,
        table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
    };
    let variants = [
        (
            IpcOperatorEscalationAdapterSetupError::OverrideMemberIdentifierMismatch {
                actual_identifier: OperatorEscalationIdentifier::Ipc,
            },
            OperatorEscalationIdentifier::Ipc.name(),
            false,
        ),
        (
            IpcOperatorEscalationAdapterSetupError::OverrideInnerDependenciesMismatch,
            "inner_dependencies",
            false,
        ),
        (
            IpcOperatorEscalationAdapterSetupError::OverrideAcceptedFormsWidened,
            "accepted_forms",
            false,
        ),
        (
            IpcOperatorEscalationAdapterSetupError::AllZeroDigestSecretMaterial,
            "digest_secret",
            false,
        ),
        (
            IpcOperatorEscalationAdapterSetupError::EmptyDigestKey,
            "digest_key",
            false,
        ),
        (
            IpcOperatorEscalationAdapterSetupError::DigestKeyExceedsMaximum {
                actual_bytes: 2_048,
                max_bytes: MAX_DIGEST_KEY_BYTE_LENGTH,
            },
            "2048",
            false,
        ),
        (
            IpcOperatorEscalationAdapterSetupError::TranscriptContextExceedsMaximum {
                actual_bytes: 40_000,
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            },
            "40000",
            false,
        ),
        (
            IpcOperatorEscalationAdapterSetupError::MissingIdempotencyStoreMember {
                expected_identifier: IdempotencyStoreIdentifier::Redb,
            },
            IdempotencyStoreIdentifier::Redb.name(),
            false,
        ),
        (
            IpcOperatorEscalationAdapterSetupError::IncompatibleIdempotencyStoreDeclaration {
                refusal: Box::new(refusal.clone()),
            },
            IdempotencyStoreIdentifier::Redb.name(),
            true,
        ),
        (
            IpcOperatorEscalationAdapterSetupError::MissingClockMember {
                expected_identifier: ClockIdentifier::OsClock,
            },
            ClockIdentifier::OsClock.name(),
            false,
        ),
        (
            IpcOperatorEscalationAdapterSetupError::IncompatibleClockDeclaration {
                required_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                granted_scope: ClockAuthorityScope::MonotonicReadOnly,
            },
            ClockAuthorityScope::MonotonicReadOnly.name(),
            false,
        ),
    ];

    // Act & Assert
    for (err, expected_substr, expects_source) in variants {
        let rendered = err.to_string();
        assert!(
            rendered.contains(expected_substr),
            "Display '{rendered}' must contain '{expected_substr}'"
        );
        if expects_source {
            let src = err
                .source()
                .and_then(|s| s.downcast_ref::<IdempotencyStoreCompositionRefusal>());
            assert_eq!(src, Some(&refusal));
        } else {
            assert!(err.source().is_none());
        }
    }
} // setup_error_display_and_source_cover_all_variants

/// Covers: XA-04, BRANCH-ADAPTER-DEBUG-SECRET-FREE
/// Contract: Debug on IpcOperatorEscalationAdapterConstructorParams and IpcOperatorEscalationAdapter omits raw sink endpoint strings and raw digest_witness bytes while surfacing safe metadata.
/// Arrange: constructor params carrying a recognizable raw Unix socket path and secret digest key sentinel bytes.
/// Act: format both params and constructed adapter via std::fmt::Debug.
/// Assert: Debug output names the struct and transport kind while omitting the raw socket path and raw digest key sentinel.
#[test]
fn adapter_and_params_debug_omit_raw_endpoint_and_digest_secrets() {
    // Arrange
    let sentinel_path = "/run/chaintorrent/private-endpoint-sentinel-9876.sock";
    let sentinel_key = "SUPER_SECRET_DIGEST_KEY_SENTINEL_ABCD";
    let endpoint = EscalationSinkEndpoint::try_new(EscalationSinkEndpointParams {
        transport: EscalationSinkTransportKind::UnixDomainSocket,
        address: sentinel_path.to_owned(),
    })
    .expect("endpoint valid");
    let settings = build_ipc_operator_escalation_settings(IpcOperatorEscalationSettingsOverrides {
        sink_endpoint: Some(endpoint),
        ..Default::default()
    });
    let declaration =
        build_ipc_operator_escalation_declaration(IpcOperatorEscalationDeclarationOverrides {
            settings: Some(settings),
            ..Default::default()
        });
    let witness = build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides {
        digest_key: Some(sentinel_key.as_bytes().to_vec()),
        ..Default::default()
    });
    let params = build_ipc_operator_escalation_adapter_constructor_params(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            declaration: Some(declaration),
            digest_witness: Some(witness),
            ..Default::default()
        },
    );

    // Act
    let params_debug = format!("{params:?}");
    let adapter = IpcOperatorEscalationAdapter::try_new(params).expect("adapter valid");
    let adapter_debug = format!("{adapter:?}");

    // Assert
    assert!(params_debug.contains("IpcOperatorEscalationAdapterConstructorParams"));
    assert!(params_debug.contains("UnixDomainSocket"));
    assert!(!params_debug.contains(sentinel_path));
    assert!(!params_debug.contains(sentinel_key));
    assert!(adapter_debug.contains("IpcOperatorEscalationAdapter"));
    assert!(adapter_debug.contains("UnixDomainSocket"));
    assert!(!adapter_debug.contains(sentinel_path));
    assert!(!adapter_debug.contains(sentinel_key));
} // adapter_and_params_debug_omit_raw_endpoint_and_digest_secrets

/// Covers: XA-03, XA-04, BRANCH-TRY-NEW-OVERRIDE-INVALID
/// Contract: try_new refuses member_declaration_override values that alter declared_inner_dependencies ahead of digest-witness and collaborator validation.
/// Arrange: constructor params with member_declaration_override omitting ProcessClock from declared_inner_dependencies.
/// Act: invoke IpcOperatorEscalationAdapter::try_new.
/// Assert: returns Err(IpcOperatorEscalationAdapterSetupError::OverrideInnerDependenciesMismatch).
#[test]
fn try_new_refuses_override_with_mismatched_inner_dependencies() {
    // Arrange
    let bad_override =
        OperatorEscalationMemberDeclaration::new(OperatorEscalationTypedDeclarationParams {
            identifier: OperatorEscalationIdentifier::Ipc,
            primary_accepted_alert_form:
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            additional_accepted_alert_forms: BTreeSet::new(),
            declared_inner_dependencies: BTreeSet::from([
                OperatorEscalationInnerDependencyKind::IdempotencyStore,
            ]),
            crash_repetition: EscalationCrashRepetition::KeyDeduplicated,
            can_fail_after_plan_admission: true,
        });
    let params = build_ipc_operator_escalation_adapter_constructor_params(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            member_declaration_override: Some(Some(bad_override)),
            ..Default::default()
        },
    );

    // Act
    let result = IpcOperatorEscalationAdapter::try_new(params);

    // Assert
    assert_eq!(
        result.err(),
        Some(IpcOperatorEscalationAdapterSetupError::OverrideInnerDependenciesMismatch),
    );
} // try_new_refuses_override_with_mismatched_inner_dependencies

/// Covers: XA-04, BRANCH-TRY-NEW-DIGEST-WITNESS-INVALID
/// Contract: try_new refuses all-zero key_secret, empty digest_key, oversized digest_key, and oversized transcript_context ahead of collaborator checks.
/// Arrange: four constructor parameter sets isolating each invalid EscalationDigestKeyMaterial bound.
/// Act: invoke IpcOperatorEscalationAdapter::try_new on each parameter set.
/// Assert: returns exact AllZeroDigestSecretMaterial, EmptyDigestKey, DigestKeyExceedsMaximum, and TranscriptContextExceedsMaximum errors.
#[test]
fn try_new_refuses_invalid_digest_witness_cases() {
    // Arrange
    let zero_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: 32,
        },
        secret_bytes: vec![0_u8; 32],
    })
    .expect("zero secret wrapper builds");
    let valid_witness =
        build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides::default());

    let cases = [
        (
            EscalationDigestKeyMaterial {
                key_secret: zero_secret,
                digest_key: valid_witness.digest_key.clone(),
                transcript_context: valid_witness.transcript_context.clone(),
            },
            IpcOperatorEscalationAdapterSetupError::AllZeroDigestSecretMaterial,
        ),
        (
            EscalationDigestKeyMaterial {
                key_secret: valid_witness.key_secret.clone(),
                digest_key: Vec::new(),
                transcript_context: valid_witness.transcript_context.clone(),
            },
            IpcOperatorEscalationAdapterSetupError::EmptyDigestKey,
        ),
        (
            EscalationDigestKeyMaterial {
                key_secret: valid_witness.key_secret.clone(),
                digest_key: vec![0xAB_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1],
                transcript_context: valid_witness.transcript_context.clone(),
            },
            IpcOperatorEscalationAdapterSetupError::DigestKeyExceedsMaximum {
                actual_bytes: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
                max_bytes: MAX_DIGEST_KEY_BYTE_LENGTH,
            },
        ),
        (
            EscalationDigestKeyMaterial {
                key_secret: valid_witness.key_secret,
                digest_key: valid_witness.digest_key,
                transcript_context: vec![0xCD_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1],
            },
            IpcOperatorEscalationAdapterSetupError::TranscriptContextExceedsMaximum {
                actual_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1,
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            },
        ),
    ];

    // Act & Assert
    for (witness, expected_err) in cases {
        let params = build_ipc_operator_escalation_adapter_constructor_params(
            IpcOperatorEscalationAdapterConstructorParamsOverrides {
                digest_witness: Some(witness),
                ..Default::default()
            },
        );
        assert_eq!(
            IpcOperatorEscalationAdapter::try_new(params).err(),
            Some(expected_err)
        );
    }
} // try_new_refuses_invalid_digest_witness_cases

/// Covers: XA-03, BRANCH-TRY-NEW-IDEMPOTENCY-STORE-MISSING-OR-INCOMPATIBLE
/// Contract: try_new refuses missing Redb idempotency-store registrations and declarations that fail accept_idempotency_store_forms against the adapter's plan params.
/// Arrange: one IdempotencyStoreCallDeps with an empty map and one whose Redb declaration omits SettleStageOutcome.
/// Act: invoke IpcOperatorEscalationAdapter::try_new on both.
/// Assert: empty map returns MissingIdempotencyStoreMember { Redb } and incomplete declaration returns IncompatibleIdempotencyStoreDeclaration with UnsupportedOperation refusal.
#[test]
fn try_new_refuses_missing_or_incompatible_idempotency_store() {
    // Arrange
    let missing_params = build_ipc_operator_escalation_adapter_constructor_params(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            idempotency_store: Some(IdempotencyStoreCallDeps {
                members: BTreeMap::new(),
            }),
            ..Default::default()
        },
    );
    let incomplete_ops = BTreeSet::from([
        IdempotencyStoreOperationKind::AcquireStageLease,
        IdempotencyStoreOperationKind::ResumeStageByKey,
        IdempotencyStoreOperationKind::RenewStageLease,
    ]);
    let bad_store_decl =
        build_idempotency_store_declaration(IdempotencyStoreDeclarationOverrides {
            supported_operations: Some(incomplete_ops),
            ..Default::default()
        });
    let store_sub = build_idempotency_store_port_substitute(
        IdempotencyStorePortSubstituteConstructorParamsOverrides {
            declaration: Some(bad_store_decl.clone()),
            ..Default::default()
        },
    );
    let store_port: Arc<dyn IIdempotencyStorePort> = Arc::new(store_sub);
    let incompat_params = build_ipc_operator_escalation_adapter_constructor_params(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            idempotency_store: Some(IdempotencyStoreCallDeps {
                members: BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    IdempotencyStoreRegisteredMember {
                        declaration: bad_store_decl,
                        port: store_port,
                    },
                )]),
            }),
            ..Default::default()
        },
    );

    // Act
    let missing_res = IpcOperatorEscalationAdapter::try_new(missing_params);
    let incompat_res = IpcOperatorEscalationAdapter::try_new(incompat_params);

    // Assert
    assert_eq!(
        missing_res.err(),
        Some(
            IpcOperatorEscalationAdapterSetupError::MissingIdempotencyStoreMember {
                expected_identifier: IdempotencyStoreIdentifier::Redb,
            }
        ),
    );
    assert_eq!(
        incompat_res.err(),
        Some(
            IpcOperatorEscalationAdapterSetupError::IncompatibleIdempotencyStoreDeclaration {
                refusal: Box::new(
                    IdempotencyStoreCompositionRefusal::UnsupportedOperationForHolder {
                        member: IdempotencyStoreIdentifier::Redb,
                        operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                    }
                ),
            }
        ),
    );
} // try_new_refuses_missing_or_incompatible_idempotency_store

/// Covers: XA-03, RO-05, BRANCH-TRY-NEW-CLOCK-MISSING-OR-INCOMPATIBLE
/// Contract: try_new refuses missing OsClock registrations and clock declarations lacking WallAndMonotonicReadOnly scope or required sample forms.
/// Arrange: one CallClockDeps with an empty map and one whose OsClock declaration grants MonotonicReadOnly only.
/// Act: invoke IpcOperatorEscalationAdapter::try_new on both.
/// Assert: empty map returns MissingClockMember { OsClock } and narrow scope returns IncompatibleClockDeclaration.
#[test]
fn try_new_refuses_missing_or_incompatible_clock() {
    // Arrange
    let missing_params = build_ipc_operator_escalation_adapter_constructor_params(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            clock: Some(CallClockDeps {
                members: BTreeMap::new(),
            }),
            ..Default::default()
        },
    );
    let mono_decl = ClockDeclaration::try_new(ClockDeclarationConstructorParams {
        identifier: ClockIdentifier::OsClock,
        granted_authority_scope: ClockAuthorityScope::MonotonicReadOnly,
        accepted_request_forms: BTreeSet::from([ClockRequestForm::MonotonicSample]),
        can_raise_post_admission_refusal_or_failure: true,
    })
    .expect("monotonic clock declaration valid");
    let mono_sub = ClockPortSubstitute::try_new(ClockPortSubstituteConstructorParams {
        declaration: mono_decl.clone(),
        initial_service_state: ClockSubstituteServiceState::Operational,
        initial_wall_unix_millis: DEFAULT_SUBSTITUTE_INITIAL_WALL_UNIX_MILLIS,
        initial_monotonic_millis: DEFAULT_SUBSTITUTE_INITIAL_MONOTONIC_MILLIS,
        auto_step_millis: 0_u64,
        couple_retry_wait_to_wall_clock: false,
        queued_faults: Vec::new(),
    })
    .expect("clock substitute valid");
    let incompat_params = build_ipc_operator_escalation_adapter_constructor_params(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            clock: Some(CallClockDeps {
                members: BTreeMap::from([(
                    ClockIdentifier::OsClock,
                    WiredClockMember {
                        declaration: mono_decl,
                        port: Box::new(mono_sub),
                    },
                )]),
            }),
            ..Default::default()
        },
    );

    // Act
    let missing_res = IpcOperatorEscalationAdapter::try_new(missing_params);
    let incompat_res = IpcOperatorEscalationAdapter::try_new(incompat_params);

    // Assert
    assert_eq!(
        missing_res.err(),
        Some(IpcOperatorEscalationAdapterSetupError::MissingClockMember {
            expected_identifier: ClockIdentifier::OsClock,
        }),
    );
    assert_eq!(
        incompat_res.err(),
        Some(
            IpcOperatorEscalationAdapterSetupError::IncompatibleClockDeclaration {
                required_scope: ClockAuthorityScope::WallAndMonotonicReadOnly,
                granted_scope: ClockAuthorityScope::MonotonicReadOnly,
            }
        ),
    );
} // try_new_refuses_missing_or_incompatible_clock

/// Covers: XA-03, XA-04, RO-05, BRANCH-TRY-NEW-VALID, BRANCH-ADAPTER-INSPECT
/// Contract: try_new admits a valid monotonic narrowing override and exposes both declaration() and narrowed effective_member_declaration() without mutation.
/// Arrange: valid constructor params with member_declaration_override narrowed to HostProcessUnresolvableLease alone.
/// Act: build adapter via build_ipc_operator_escalation_adapter and inspect declaration() and effective_member_declaration().
/// Assert: declaration() retains all six canonical forms while effective_member_declaration() retains only HostProcessUnresolvableLease.
#[test]
fn try_new_admits_monotonic_narrowing_and_exposes_inspectors() {
    // Arrange
    let narrowed =
        OperatorEscalationMemberDeclaration::new(OperatorEscalationTypedDeclarationParams {
            identifier: OperatorEscalationIdentifier::Ipc,
            primary_accepted_alert_form:
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            additional_accepted_alert_forms: BTreeSet::new(),
            declared_inner_dependencies: BTreeSet::from(OperatorEscalationInnerDependencyKind::ALL),
            crash_repetition: EscalationCrashRepetition::KeyDeduplicated,
            can_fail_after_plan_admission: true,
        });

    // Act
    let adapter = build_ipc_operator_escalation_adapter(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            member_declaration_override: Some(Some(narrowed.clone())),
            ..Default::default()
        },
    );

    // Assert
    assert_eq!(
        adapter.declaration().identifier(),
        OperatorEscalationIdentifier::Ipc,
    );
    assert_eq!(
        adapter
            .declaration()
            .member_declaration()
            .accepted_incident_alert_forms()
            .len(),
        6,
    );
    assert_eq!(adapter.effective_member_declaration(), &narrowed);
} // try_new_admits_monotonic_narrowing_and_exposes_inspectors
