//! Unit tests covering inspection, opaque-source downcasting, single-use extraction, outer equality, and secret-safe formatting in [`super`].

use std::error::Error as _;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_observed_service_settlement, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    PlatformPathsIdentifier, PlatformPathsInputSlot, PlatformPathsSlot, StoreRootKind,
};

use super::{
    NonRecoveryPlatformPathsDisposition, PlatformPathsDisposition, PlatformPathsError,
    PlatformPathsErrorAdmissionError, PlatformPathsErrorCause, PlatformPathsErrorConstructionError,
    PlatformPathsErrorConstructionErrorOverrides, PlatformPathsErrorConstructorParamsOverrides,
    PlatformPathsErrorDomain, PlatformPathsErrorInvalidRecoveryReason,
    PlatformPathsFailedCapability, PlatformPathsFailureContextOverrides,
    PlatformPathsRecoveryAction, PlatformPathsRefusalDetail, build_platform_paths_error,
    build_platform_paths_error_construction_error, build_platform_paths_failure_context,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InspectionPrimaryAdapterError {
    code: u16,
}

impl std::fmt::Display for InspectionPrimaryAdapterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "inspection primary adapter refusal code {}", self.code)
    }
}

impl std::error::Error for InspectionPrimaryAdapterError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InspectionSecondaryAdapterError;

impl std::fmt::Display for InspectionSecondaryAdapterError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("inspection secondary adapter failure")
    }
}

impl std::error::Error for InspectionSecondaryAdapterError {}

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-INSPECT-MEMBER-SOURCE-AND-DOWNCAST-HIT, BRANCH-INSPECT-MEMBER-SOURCE-DOWNCAST-MISMATCH, BRANCH-INSPECT-REFUSAL-DETAIL
/// Contract: member-source errors expose source() and downcast to the matching concrete type while returning None on type mismatch and refusal_detail(); refusal-detail errors expose refusal_detail() and return false/None on member-source and Error::source() accessors.
/// Arrange: one PlatformPathsError carrying InspectionPrimaryAdapterError and one carrying PlatformPathsRefusalDetail::LiveLeaseConflict.
/// Act: query has_member_source, member_source, Error::source, downcast_member_source (matching and mismatched), and refusal_detail on both errors.
/// Assert: matching downcast returns Some(&InspectionPrimaryAdapterError), mismatched downcast returns None while Error::source() is Some, refusal-detail error exposes Some(&LiveLeaseConflict) with None source, and all error types satisfy Send + Sync + 'static.
#[test]
fn inspection_and_downcasting_distinguish_member_source_hit_mismatch_and_refusal_detail() {
    // Arrange
    assert_send_sync_static::<PlatformPathsError>();
    assert_send_sync_static::<PlatformPathsErrorAdmissionError>();
    assert_send_sync_static::<PlatformPathsErrorConstructionError>();

    let concrete = InspectionPrimaryAdapterError { code: 99 };
    let member_error = build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
        cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(concrete))),
        ..Default::default()
    });
    let refusal_error = build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
        disposition: Some(PlatformPathsDisposition::ValueRefusal),
        cause: Some(PlatformPathsErrorCause::RefusalDetail(
            PlatformPathsRefusalDetail::LiveLeaseConflict,
        )),
        ..Default::default()
    });

    // Act
    let member_has_source = member_error.has_member_source();
    let member_borrowed = member_error.member_source();
    let member_std_source = member_error.source();
    let member_hit = member_error.downcast_member_source::<InspectionPrimaryAdapterError>();
    let member_miss = member_error.downcast_member_source::<InspectionSecondaryAdapterError>();
    let member_detail = member_error.refusal_detail();

    let refusal_has_source = refusal_error.has_member_source();
    let refusal_borrowed = refusal_error.member_source();
    let refusal_std_source = refusal_error.source();
    let refusal_downcast = refusal_error.downcast_member_source::<InspectionPrimaryAdapterError>();
    let refusal_detail = refusal_error.refusal_detail();

    // Assert
    assert!(member_has_source);
    assert!(member_borrowed.is_some());
    assert!(member_std_source.is_some());
    assert_eq!(member_hit, Some(&concrete));
    assert_eq!(member_miss, None);
    assert_eq!(member_detail, None);

    assert!(!refusal_has_source);
    assert!(refusal_borrowed.is_none());
    assert!(refusal_std_source.is_none());
    assert_eq!(refusal_downcast, None);
    assert_eq!(
        refusal_detail,
        Some(&PlatformPathsRefusalDetail::LiveLeaseConflict)
    );
} // inspection_and_downcasting_distinguish_member_source_hit_mismatch_and_refusal_detail

/// Covers: SI-05, XA-04, BRANCH-INSPECT-AND-EXTRACT-SINGLE-USE-INPUTS
/// Contract: single-use inspection reports exact wrapper count, projects SingleUseFormDescriptor for every wrapper and SecretFormDescriptor only for secret-backed wrappers, and extracts all wrappers unchanged by move.
/// Arrange: one secret-backed SingleUseWrapper and one public unscoped SingleUseWrapper attached to a pre-effect PlatformPathsError.
/// Act: inspect unconsumed_single_use_count(), unconsumed_single_use_forms(), unconsumed_secret_forms(), and consume via into_unconsumed_single_use_inputs().
/// Assert: count is 2, single-use forms include both descriptors in order, secret forms contain only the secret-backed descriptor, and extracted wrappers equal the expected instances.
#[test]
fn single_use_inspection_projects_secret_and_public_form_descriptors_and_extracts_by_move() {
    // Arrange
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let secret_single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let public_single_use_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let expected_secret_wrapper =
        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(secret_single_use_form),
            ..Default::default()
        });
    let expected_public_wrapper =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(public_single_use_form),
            ..Default::default()
        });
    let error = build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
        disposition: Some(PlatformPathsDisposition::PreEffectFailure),
        unconsumed_single_use_inputs: Some(vec![
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_single_use_form),
                ..Default::default()
            }),
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(public_single_use_form),
                ..Default::default()
            }),
        ]),
        ..Default::default()
    });

    // Act
    let count = error.unconsumed_single_use_count();
    let single_use_forms = error.unconsumed_single_use_forms();
    let secret_forms = error.unconsumed_secret_forms();
    let extracted = error.into_unconsumed_single_use_inputs();

    // Assert
    assert_eq!(count, 2);
    assert_eq!(
        single_use_forms,
        vec![secret_single_use_form, public_single_use_form]
    );
    assert_eq!(secret_forms, vec![secret_form]);
    assert_eq!(
        extracted,
        vec![expected_secret_wrapper, expected_public_wrapper]
    );
} // single_use_inspection_projects_secret_and_public_form_descriptors_and_extracts_by_move

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-OUTER-EQUALITY
/// Contract: PartialEq/Eq on PlatformPathsError compares disposition, every context field, cause arm (treating any two MemberSource arms as equal without comparing opaque sources, and comparing RefusalDetail values), and SingleUseFormDescriptor sequences without reading secret bytes; PlatformPathsErrorConstructionError compares reason and SingleUseFormDescriptor sequences.
/// Arrange: pairs of PlatformPathsError and PlatformPathsErrorConstructionError varying across opaque member types, secret payload bytes under identical form descriptors, disposition, context fields, cause arms, refusal details, and form-descriptor sequences.
/// Act: evaluate equality comparisons across each pair.
/// Assert: outer equality returns true iff all non-opaque fields and SingleUseFormDescriptor sequences match.
#[test]
fn outer_equality_compares_all_non_opaque_fields_and_form_descriptor_sequences() {
    // Arrange
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 32,
    };
    let secret_a = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![0x11_u8; 32]),
    });
    let secret_b = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_form),
        secret_bytes: Some(vec![0x22_u8; 32]),
    });
    let wrapper_a = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret_a)),
    });
    let wrapper_b = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(secret_b)),
    });
    let base_err = build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
        disposition: Some(PlatformPathsDisposition::PreEffectFailure),
        cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
            InspectionPrimaryAdapterError { code: 1 },
        ))),
        unconsumed_single_use_inputs: Some(vec![wrapper_a]),
        ..Default::default()
    });
    let same_outer_different_opaque_and_bytes =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::PreEffectFailure),
            cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
                InspectionSecondaryAdapterError,
            ))),
            unconsumed_single_use_inputs: Some(vec![wrapper_b]),
            ..Default::default()
        });
    let diff_disposition =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::ValueRefusal),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
            ..Default::default()
        });
    let diff_context_cleared =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            context: Some(build_platform_paths_failure_context(
                PlatformPathsFailureContextOverrides {
                    member: Some(None),
                    ..Default::default()
                },
            )),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
            ..Default::default()
        });
    let diff_context_key =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            context: Some(build_platform_paths_failure_context(
                PlatformPathsFailureContextOverrides {
                    execution_key: Some(Some(build_execution_stage_idempotency_key(
                        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                            issued_at_unix_millis: Some(9_999_999),
                            ..Default::default()
                        },
                    ))),
                    ..Default::default()
                },
            )),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
            ..Default::default()
        });
    let mixed_cause = build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
        disposition: Some(PlatformPathsDisposition::PreEffectFailure),
        cause: Some(PlatformPathsErrorCause::RefusalDetail(
            PlatformPathsRefusalDetail::LiveLeaseConflict,
        )),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
        ..Default::default()
    });
    let other_refusal = build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
        disposition: Some(PlatformPathsDisposition::PreEffectFailure),
        cause: Some(PlatformPathsErrorCause::RefusalDetail(
            PlatformPathsRefusalDetail::KeyPayloadMismatch,
        )),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
        ..Default::default()
    });
    let diff_wrapper_form =
        build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
            disposition: Some(PlatformPathsDisposition::PreEffectFailure),
            unconsumed_single_use_inputs: Some(vec![build_public_single_use_wrapper(
                Default::default(),
            )]),
            ..Default::default()
        });

    let constr_a = build_platform_paths_error_construction_error(
        PlatformPathsErrorConstructionErrorOverrides {
            reason: Some(
                PlatformPathsErrorInvalidRecoveryReason::DisallowedDisposition {
                    disposition: NonRecoveryPlatformPathsDisposition::SettledPostEffect,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
        },
    );
    let constr_same = build_platform_paths_error_construction_error(
        PlatformPathsErrorConstructionErrorOverrides {
            reason: Some(
                PlatformPathsErrorInvalidRecoveryReason::DisallowedDisposition {
                    disposition: NonRecoveryPlatformPathsDisposition::SettledPostEffect,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
        },
    );
    let constr_diff_reason = build_platform_paths_error_construction_error(
        PlatformPathsErrorConstructionErrorOverrides {
            reason: Some(PlatformPathsErrorInvalidRecoveryReason::ReplayedFailureCarry),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(Default::default())]),
        },
    );
    let constr_diff_forms = build_platform_paths_error_construction_error(
        PlatformPathsErrorConstructionErrorOverrides {
            reason: Some(
                PlatformPathsErrorInvalidRecoveryReason::DisallowedDisposition {
                    disposition: NonRecoveryPlatformPathsDisposition::SettledPostEffect,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![build_public_single_use_wrapper(
                Default::default(),
            )]),
        },
    );

    // Act
    let outer_same = base_err == same_outer_different_opaque_and_bytes;
    let outer_diff_disp = base_err == diff_disposition;
    let outer_diff_ctx = base_err == diff_context_cleared;
    let outer_diff_key = base_err == diff_context_key;
    let outer_mixed_cause = base_err == mixed_cause;
    let outer_diff_refusal = mixed_cause == other_refusal;
    let outer_diff_forms = base_err == diff_wrapper_form;
    let constr_equal = constr_a == constr_same;
    let constr_reason_eq = constr_a == constr_diff_reason;
    let constr_forms_eq = constr_a == constr_diff_forms;

    // Assert
    assert!(outer_same);
    assert!(!outer_diff_disp);
    assert!(!outer_diff_ctx);
    assert!(!outer_diff_key);
    assert!(!outer_mixed_cause);
    assert!(!outer_diff_refusal);
    assert!(!outer_diff_forms);
    assert!(constr_equal);
    assert!(!constr_reason_eq);
    assert!(!constr_forms_eq);
} // outer_equality_compares_all_non_opaque_fields_and_form_descriptor_sequences

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-SECRET-SAFE-DISPLAY-AND-DEBUG
/// Contract: Display and Debug on PlatformPathsError, PlatformPathsErrorAdmissionError, and PlatformPathsErrorConstructionError render canonical identifier spellings and form descriptors without exposing raw secret bytes, and leaf admission/construction errors return None from Error::source().
/// Arrange: secret-backed SingleUseWrapper carrying a distinct ASCII secret canary, PlatformPathsError variants across MemberSource and all six PlatformPathsRefusalDetail variants, both PlatformPathsErrorAdmissionError variants, and both PlatformPathsErrorConstructionError reasons.
/// Act: format each error via Display and Debug and query Error::source() on leaf admission and construction errors.
/// Assert: every formatted output is non-empty, names canonical spellings and form descriptors, omits the secret canary bytes, and leaf errors return None from Error::source().
#[test]
fn display_debug_and_error_source_render_canonical_identifiers_without_leaking_secret_bytes() {
    // Arrange
    let canary_str = "SECRET-CANARY-DO-NOT-EMIT-987654";
    let canary_bytes = canary_str.as_bytes().to_vec();
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: canary_bytes.len(),
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let form_display = single_use_form.to_string();

    let full_context = build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
        member: Some(Some(PlatformPathsIdentifier::Macos)),
        principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
        store_root: Some(Some(StoreRootKind::PlaintextCas)),
        failed_capability: Some(PlatformPathsFailedCapability::HolderPrincipalScope),
        recovery_action: Some(PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions),
        ..Default::default()
    });
    let minimal_context =
        build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
            execution_key: Some(None),
            member: Some(None),
            principal_form: Some(None),
            store_root: Some(None),
            failed_capability: Some(PlatformPathsFailedCapability::StoreRootDirectoryLayout),
            recovery_action: Some(PlatformPathsRecoveryAction::ConfigureDistinctBoundedStoreRoots),
        });
    let member_err = build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
        disposition: Some(PlatformPathsDisposition::PreEffectFailure),
        context: Some(full_context),
        cause: Some(PlatformPathsErrorCause::MemberSource(Box::new(
            InspectionPrimaryAdapterError { code: 503 },
        ))),
        unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(canary_bytes.clone()),
                    },
                ))),
            },
        )]),
    });

    let observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            ..Default::default()
        });
    let replayed_outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            observation: Some(observation),
            ..Default::default()
        });
    let refusal_cases: [(PlatformPathsRefusalDetail, &str); 6] = [
        (
            PlatformPathsRefusalDetail::ReceiptFormRefusal {
                expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal),
            },
            "holder_principal",
        ),
        (
            PlatformPathsRefusalDetail::UnselectedIdentifier {
                identifier: PlatformPathsIdentifier::Windows,
            },
            "windows",
        ),
        (
            PlatformPathsRefusalDetail::ReplayedFailure {
                outcome: replayed_outcome,
            },
            "reverted_on_service_state",
        ),
        (
            PlatformPathsRefusalDetail::LiveLeaseConflict,
            "live_lease_conflict",
        ),
        (
            PlatformPathsRefusalDetail::KeyPayloadMismatch,
            "key_payload_mismatch",
        ),
        (
            PlatformPathsRefusalDetail::AlreadyClaimedSingleUseOutput,
            "already_claimed_single_use_output",
        ),
    ];

    let admission_name_err = PlatformPathsErrorAdmissionError::UnrecognizedIdentifierName {
        domain: PlatformPathsErrorDomain::FailedCapability,
    };
    let admission_code_err = PlatformPathsErrorAdmissionError::OutOfRangeWireCode {
        domain: PlatformPathsErrorDomain::RecoveryAction,
        wire_code: 99_u8,
    };
    let constr_disallowed = build_platform_paths_error_construction_error(
        PlatformPathsErrorConstructionErrorOverrides {
            reason: Some(
                PlatformPathsErrorInvalidRecoveryReason::DisallowedDisposition {
                    disposition: NonRecoveryPlatformPathsDisposition::AmbiguousInFlight,
                },
            ),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(canary_bytes.clone()),
                        },
                    ))),
                },
            )]),
        },
    );
    let constr_replayed = build_platform_paths_error_construction_error(
        PlatformPathsErrorConstructionErrorOverrides {
            reason: Some(PlatformPathsErrorInvalidRecoveryReason::ReplayedFailureCarry),
            unconsumed_single_use_inputs: Some(vec![build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(canary_bytes),
                        },
                    ))),
                },
            )]),
        },
    );

    // Act
    let member_display = member_err.to_string();
    let member_debug = format!("{member_err:?}");
    let refusal_outputs: Vec<(String, String, &str)> = refusal_cases
        .into_iter()
        .map(|(detail, token)| {
            let err = build_platform_paths_error(PlatformPathsErrorConstructorParamsOverrides {
                disposition: Some(PlatformPathsDisposition::ValueRefusal),
                context: Some(minimal_context),
                cause: Some(PlatformPathsErrorCause::RefusalDetail(detail)),
                unconsumed_single_use_inputs: Some(Vec::new()),
            });
            (err.to_string(), format!("{err:?}"), token)
        })
        .collect();
    let admission_name_display = admission_name_err.to_string();
    let admission_code_display = admission_code_err.to_string();
    let constr_disallowed_display = constr_disallowed.to_string();
    let constr_disallowed_debug = format!("{constr_disallowed:?}");
    let constr_replayed_display = constr_replayed.to_string();
    let constr_replayed_debug = format!("{constr_replayed:?}");

    // Assert
    for rendered in [&member_display, &member_debug] {
        assert!(!rendered.is_empty());
        assert!(rendered.contains("pre_effect_failure"));
        assert!(rendered.contains("holder_principal_scope"));
        assert!(rendered.contains("verify_holder_principal_permissions"));
        assert!(rendered.contains("macos"));
        assert!(rendered.contains("evm_bytes20"));
        assert!(rendered.contains("plaintext_cas"));
        assert!(!rendered.contains(canary_str));
    }
    assert!(member_display.contains(&form_display));
    assert!(member_debug.contains("IdentitySigningKey"));

    for (display, debug, expected_token) in refusal_outputs {
        assert!(display.contains("store_root_directory_layout"));
        assert!(display.contains("configure_distinct_bounded_store_roots"));
        assert!(display.contains(expected_token));
        assert!(!debug.is_empty());
        assert!(!display.contains(canary_str));
        assert!(!debug.contains(canary_str));
    }

    assert!(admission_name_display.contains("failed_capability"));
    assert!(admission_code_display.contains("recovery_action"));
    assert!(admission_code_display.contains("99"));
    assert!(admission_name_err.source().is_none());
    assert!(admission_code_err.source().is_none());

    for rendered in [
        &constr_disallowed_display,
        &constr_disallowed_debug,
        &constr_replayed_display,
        &constr_replayed_debug,
    ] {
        assert!(!rendered.is_empty());
        assert!(!rendered.contains(canary_str));
    }
    assert!(constr_disallowed_display.contains("ambiguous_in_flight_failure"));
    assert!(constr_disallowed_display.contains(&form_display));
    assert!(constr_replayed_display.contains("replayed"));
    assert!(constr_replayed_display.contains(&form_display));
    assert!(constr_disallowed.source().is_none());
    assert!(constr_replayed.source().is_none());
} // display_debug_and_error_source_render_canonical_identifiers_without_leaking_secret_bytes
