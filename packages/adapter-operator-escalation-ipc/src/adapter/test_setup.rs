//! Unit tests covering [`super::IpcOperatorEscalationAdapter::try_new`], accessors, [`super::IpcOperatorEscalationAdapterSetupError`] `Display`/`Error::source`, and secret-free `Debug` (`XA-03`, `XA-04`, `RO-05`).

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ObservedSettlementFactKind;
use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_KEY_BYTE_LENGTH, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use clock_port::call::{
    CallClockDepsOverrides, WiredClockMemberOverrides, build_call_clock_deps,
    build_wired_clock_member,
};
use clock_port::declaration::{
    ClockAuthorityScope, ClockDeclarationOverrides, ClockIdentifier, build_clock_declaration,
};
use clock_port::port_substitute::{
    ClockPortSubstituteConstructorParamsOverrides, build_clock_port_substitute,
};
use idempotency_store_port::acceptance::IdempotencyStoreCompositionRefusal;
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, IdempotencyStoreRegisteredMemberOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_registered_member,
};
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
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationIdentifier, OperatorEscalationInnerDependencyKind,
    OperatorEscalationMemberDeclaration, OperatorEscalationMemberDeclarationParamsOverrides,
    OperatorEscalationTypedDeclarationParamsOverrides,
    build_operator_escalation_member_declaration,
    build_operator_escalation_typed_declaration_params,
};
use operator_escalation_port::reconcile::{
    EscalationDigestKeyMaterialOverrides, build_escalation_digest_key_material,
};

use crate::declaration::{
    IpcOperatorEscalationDeclarationOverrides, build_ipc_operator_escalation_declaration,
};
use crate::settings::{
    EscalationSinkEndpointOverrides, EscalationSinkTransportKind,
    IpcOperatorEscalationSettingsOverrides, build_escalation_sink_endpoint,
    build_ipc_operator_escalation_settings,
};

use super::interface::{
    IpcOperatorEscalationAdapter, IpcOperatorEscalationAdapterSetupError, IpcWireOperation,
    IpcWireResponseStatus,
};
use super::mock::{
    IpcOperatorEscalationAdapterConstructorParamsOverrides, build_ipc_operator_escalation_adapter,
    build_ipc_operator_escalation_adapter_constructor_params,
};
use super::mock_sink::{ListenerCommand, ScriptedSinkFault};

/// Covers: XA-04@v5, RO-05@v3, BRANCH-SETUP-ERROR-DISPLAY-AND-SOURCE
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

/// Covers: XA-04@v5, BRANCH-ADAPTER-DEBUG-SECRET-FREE
/// Contract: Debug on IpcOperatorEscalationAdapterConstructorParams and IpcOperatorEscalationAdapter omits raw sink endpoint strings and raw digest_witness bytes while surfacing safe metadata.
/// Arrange: constructor params carrying a recognizable raw Unix socket path and secret digest key sentinel bytes.
/// Act: format both params and constructed adapter via std::fmt::Debug.
/// Assert: Debug output names the struct and transport kind while omitting the raw socket path and raw digest key sentinel.
#[test]
fn adapter_and_params_debug_omit_raw_endpoint_and_digest_secrets() {
    // Arrange
    let sentinel_path = "/run/chaintorrent/private-endpoint-sentinel-9876.sock";
    let sentinel_key = "SUPER_SECRET_DIGEST_KEY_SENTINEL_ABCD";
    let endpoint = build_escalation_sink_endpoint(EscalationSinkEndpointOverrides {
        transport: Some(EscalationSinkTransportKind::UnixDomainSocket),
        address: Some(sentinel_path.to_owned()),
    });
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

/// Covers: XA-03@v3, XA-04@v5, BRANCH-TRY-NEW-OVERRIDE-INVALID
/// Contract: try_new refuses member_declaration_override values that alter declared_inner_dependencies ahead of digest-witness and collaborator validation.
/// Arrange: constructor params with member_declaration_override omitting ProcessClock from declared_inner_dependencies.
/// Act: invoke IpcOperatorEscalationAdapter::try_new.
/// Assert: returns Err(IpcOperatorEscalationAdapterSetupError::OverrideInnerDependenciesMismatch).
#[test]
fn try_new_refuses_override_with_mismatched_inner_dependencies() {
    // Arrange
    let bad_override = OperatorEscalationMemberDeclaration::new(
        build_operator_escalation_typed_declaration_params(
            OperatorEscalationTypedDeclarationParamsOverrides {
                declared_inner_dependencies: Some(BTreeSet::from([
                    OperatorEscalationInnerDependencyKind::IdempotencyStore,
                ])),
                ..Default::default()
            },
        ),
    );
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

/// Covers: XA-04@v5, BRANCH-TRY-NEW-DIGEST-WITNESS-INVALID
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

    let cases = [
        (
            build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides {
                key_secret: Some(zero_secret),
                ..Default::default()
            }),
            IpcOperatorEscalationAdapterSetupError::AllZeroDigestSecretMaterial,
        ),
        (
            build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides {
                digest_key: Some(Vec::new()),
                ..Default::default()
            }),
            IpcOperatorEscalationAdapterSetupError::EmptyDigestKey,
        ),
        (
            build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides {
                digest_key: Some(vec![0xAB_u8; MAX_DIGEST_KEY_BYTE_LENGTH + 1]),
                ..Default::default()
            }),
            IpcOperatorEscalationAdapterSetupError::DigestKeyExceedsMaximum {
                actual_bytes: MAX_DIGEST_KEY_BYTE_LENGTH + 1,
                max_bytes: MAX_DIGEST_KEY_BYTE_LENGTH,
            },
        ),
        (
            build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides {
                transcript_context: Some(vec![0xCD_u8; MAX_PRODUCT_DIGEST_CONTEXT_BYTES + 1]),
                ..Default::default()
            }),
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

/// Covers: XA-03@v3, BRANCH-TRY-NEW-IDEMPOTENCY-STORE-MISSING-OR-INCOMPATIBLE
/// Contract: try_new refuses missing Redb idempotency-store registrations and declarations that fail accept_idempotency_store_forms against the adapter's plan params.
/// Arrange: one IdempotencyStoreCallDeps with an empty map and one whose Redb declaration omits SettleStageOutcome.
/// Act: invoke IpcOperatorEscalationAdapter::try_new on both.
/// Assert: empty map returns MissingIdempotencyStoreMember { Redb } and incomplete declaration returns IncompatibleIdempotencyStoreDeclaration with UnsupportedOperation refusal.
#[test]
fn try_new_refuses_missing_or_incompatible_idempotency_store() {
    // Arrange
    let missing_params = build_ipc_operator_escalation_adapter_constructor_params(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            idempotency_store: Some(build_idempotency_store_call_deps(
                IdempotencyStoreCallDepsOverrides::default(),
            )),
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
            idempotency_store: Some(build_idempotency_store_call_deps(
                IdempotencyStoreCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        IdempotencyStoreIdentifier::Redb,
                        build_idempotency_store_registered_member(
                            store_port,
                            IdempotencyStoreRegisteredMemberOverrides {
                                declaration: Some(bad_store_decl),
                            },
                        ),
                    )])),
                },
            )),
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

/// Covers: XA-03@v3, RO-05@v3, BRANCH-TRY-NEW-CLOCK-MISSING-OR-INCOMPATIBLE
/// Contract: try_new refuses missing OsClock registrations and clock declarations lacking WallAndMonotonicReadOnly scope or required sample forms.
/// Arrange: one CallClockDeps with an empty map and one whose OsClock declaration grants MonotonicReadOnly only.
/// Act: invoke IpcOperatorEscalationAdapter::try_new on both.
/// Assert: empty map returns MissingClockMember { OsClock } and narrow scope returns IncompatibleClockDeclaration.
#[test]
fn try_new_refuses_missing_or_incompatible_clock() {
    // Arrange
    let missing_params = build_ipc_operator_escalation_adapter_constructor_params(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            clock: Some(build_call_clock_deps(
                BTreeMap::new(),
                CallClockDepsOverrides::default(),
            )),
            ..Default::default()
        },
    );
    let mono_decl = build_clock_declaration(ClockDeclarationOverrides {
        granted_authority_scope: Some(ClockAuthorityScope::MonotonicReadOnly),
        ..Default::default()
    });
    let mono_sub = build_clock_port_substitute(ClockPortSubstituteConstructorParamsOverrides {
        declaration: Some(mono_decl.clone()),
        auto_step_millis: Some(0_u64),
        couple_retry_wait_to_wall_clock: Some(false),
        ..Default::default()
    });
    let incompat_params = build_ipc_operator_escalation_adapter_constructor_params(
        IpcOperatorEscalationAdapterConstructorParamsOverrides {
            clock: Some(build_call_clock_deps(
                BTreeMap::from([(
                    ClockIdentifier::OsClock,
                    build_wired_clock_member(
                        Box::new(mono_sub),
                        WiredClockMemberOverrides {
                            declaration: Some(mono_decl),
                        },
                    ),
                )]),
                CallClockDepsOverrides::default(),
            )),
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

/// Covers: XA-03@v3, XA-04@v5, RO-05@v3, BRANCH-TRY-NEW-VALID, BRANCH-ADAPTER-INSPECT
/// Contract: try_new admits a valid monotonic narrowing override and exposes both declaration() and narrowed effective_member_declaration() without mutation.
/// Arrange: valid constructor params with member_declaration_override narrowed to HostProcessUnresolvableLease alone.
/// Act: build adapter via build_ipc_operator_escalation_adapter and inspect declaration() and effective_member_declaration().
/// Assert: declaration() retains all six canonical forms while effective_member_declaration() retains only HostProcessUnresolvableLease.
#[test]
fn try_new_admits_monotonic_narrowing_and_exposes_inspectors() {
    // Arrange
    let narrowed = build_operator_escalation_member_declaration(
        OperatorEscalationMemberDeclarationParamsOverrides {
            accepted_incident_alert_forms: Some(BTreeSet::from([
                OperatorEscalationAlertFormDescriptor::HostProcessUnresolvableLease,
            ])),
            ..Default::default()
        },
    );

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

/// Covers: XA-03@v3, XA-04@v5, RO-05@v3, BRANCH-TRY-NEW-VALID
/// Contract: internal closed-set enums (IpcWireOperation, IpcWireResponseStatus, ListenerCommand, ScriptedSinkFault) derive total Ord matching their declared ALL / wire-code / variant-then-field order.
/// Arrange: ALL arrays for IpcWireOperation, IpcWireResponseStatus, and ListenerCommand, plus one value of each ScriptedSinkFault variant in declared order and single-field pairs for each parameterized variant.
/// Act: compare adjacent members under derived Ord and inspect IpcWireOperation::wire_code and IpcWireResponseStatus::from_wire_code.
/// Assert: every ALL array is strictly ascending under Ord, wire codes ascend over ALL, ScriptedSinkFault variants ascend in declared order, and parameterized variants order by their field.
#[test]
fn internal_closed_set_types_preserve_strict_ascending_order() {
    // Arrange
    let ops = IpcWireOperation::ALL;
    let statuses = IpcWireResponseStatus::ALL;
    let commands = ListenerCommand::ALL;
    let faults = [
        ScriptedSinkFault::UnsupportedWireVersion,
        ScriptedSinkFault::UnsupportedStatusTag,
        ScriptedSinkFault::OversizedReceiptFramePrefix {
            announced_receipt_len: 1_u32,
        },
        ScriptedSinkFault::TruncatedReceiptBody,
        ScriptedSinkFault::MismatchedReceiptForm,
        ScriptedSinkFault::MismatchedReceiptKey,
        ScriptedSinkFault::MismatchedReceiptFencingToken,
        ScriptedSinkFault::MismatchedReceiptFingerprint,
        ScriptedSinkFault::InvalidSupersededToken {
            active_sequence: 1_u64,
        },
        ScriptedSinkFault::UnexpectedAbsentOnRetry,
        ScriptedSinkFault::UnexpectedNewlyRecordedOnProbe,
        ScriptedSinkFault::HoldOpenUntilClientCloses,
        ScriptedSinkFault::ReplayedObservedRejection(
            ObservedSettlementFactKind::CounterpartyStateOccupied,
        ),
        ScriptedSinkFault::DropBeforeReply,
    ];

    // Act
    let ops_asc = ops
        .windows(2)
        .all(|w| w[0] < w[1] && w[0].wire_code() < w[1].wire_code());
    let statuses_asc = statuses.windows(2).all(|w| w[0] < w[1]);
    let status_round_trip: Vec<Option<IpcWireResponseStatus>> = (1_u8..=8_u8)
        .map(IpcWireResponseStatus::from_wire_code)
        .collect();
    let commands_asc = commands.windows(2).all(|w| w[0] < w[1]);
    let faults_asc = faults.windows(2).all(|w| w[0] < w[1]);

    // Assert
    assert!(ops_asc);
    assert!(statuses_asc);
    assert_eq!(
        status_round_trip,
        statuses.into_iter().map(Some).collect::<Vec<_>>(),
    );
    assert!(commands_asc);
    assert!(faults_asc);
    assert!(
        ScriptedSinkFault::OversizedReceiptFramePrefix {
            announced_receipt_len: 1_u32,
        } < ScriptedSinkFault::OversizedReceiptFramePrefix {
            announced_receipt_len: 2_u32,
        }
    );
    assert!(
        ScriptedSinkFault::InvalidSupersededToken {
            active_sequence: 1_u64,
        } < ScriptedSinkFault::InvalidSupersededToken {
            active_sequence: 2_u64,
        }
    );
    assert!(
        ScriptedSinkFault::ReplayedObservedRejection(ObservedSettlementFactKind::NoEffectObserved,)
            < ScriptedSinkFault::ReplayedObservedRejection(
                ObservedSettlementFactKind::CounterpartyStateOccupied,
            )
    );
} // internal_closed_set_types_preserve_strict_ascending_order
