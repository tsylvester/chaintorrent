//! Unit tests for [`super::IngestError`] inspection, opaque-source downcasting, single-use recovery, outer equality, secret-free formatting, `std::error::Error::source` chaining, and thread-safety bounds.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_public_single_use_wrapper, build_single_use_wrapper,
};

use crate::declaration::{
    IngestDeclarationError, IngestIdentifier, IngestInputSlot, IngestOperationKind,
};

use super::interface::{
    IngestDisposition, IngestError, IngestErrorCauseRef, IngestErrorConstructionError,
    IngestErrorDomain, IngestErrorValidationError, IngestFailedCapability, IngestRecoveryAction,
    IngestRefusalDetail, PostCustodyIngestDisposition, PreEffectIngestDisposition,
    RecoverableIngestRefusalDetail, SyntheticIngestMemberError,
};
use super::mock::{
    DecomposedIngestErrorOverrides, IngestErrorConstructionErrorOverrides,
    IngestErrorConstructorParamsOverrides, PostCustodyMemberIngestErrorParamsOverrides,
    PreEffectMemberIngestErrorParamsOverrides, RecoverableRefusalIngestErrorParamsOverrides,
    SyntheticIngestMemberErrorOverrides, build_decomposed_ingest_error, build_ingest_error,
    build_ingest_error_construction_error, build_post_custody_member_ingest_error,
    build_pre_effect_member_ingest_error, build_recoverable_refusal_ingest_error,
    build_synthetic_ingest_member_error,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct UnrelatedMemberError;

impl Display for UnrelatedMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("unrelated member error")
    }
}

impl Error for UnrelatedMemberError {}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: XA-04, BRANCH-CAUSE-AND-OPAQUE-MEMBER-DOWNCAST
/// Contract: IngestError exposes exact metadata, cause(), refusal_detail(), member_source(), and downcast_member_source::<E>() returning Some(&E) solely on matching MemberSource concrete types and None on type mismatch or RefusalDetail, and all public error types are Send + Sync + 'static.
/// Arrange: one MemberSource IngestError wrapping SyntheticIngestMemberError(detail_code: 909) and one RefusalDetail IngestError wrapping MutableUpstreamResponse.
/// Act: inspect metadata accessors, cause(), refusal_detail(), member_source(), and downcast_member_source::<SyntheticIngestMemberError>() / downcast_member_source::<UnrelatedMemberError>() on both errors.
/// Assert: MemberSource exposes exact metadata, MemberSource ref, None refusal_detail, Some(&SyntheticIngestMemberError), and None for UnrelatedMemberError; RefusalDetail exposes exact metadata, RefusalDetail ref, None member_source, and None for any downcast; all error types satisfy Send + Sync + 'static.
#[test]
fn cause_and_opaque_member_downcast_preserve_concrete_type_by_reference() {
    // Arrange
    assert_send_sync_static::<IngestError>();
    assert_send_sync_static::<IngestErrorConstructionError>();
    assert_send_sync_static::<IngestErrorValidationError>();
    assert_send_sync_static::<SyntheticIngestMemberError>();

    let expected_member =
        build_synthetic_ingest_member_error(SyntheticIngestMemberErrorOverrides {
            failed_operation: Some(IngestOperationKind::VerifyReleaseAttestation),
            detail_code: Some(909),
        });
    let member_error =
        build_pre_effect_member_ingest_error(PreEffectMemberIngestErrorParamsOverrides {
            operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
            disposition: Some(PreEffectIngestDisposition::PreEffectFailure),
            member_source: Some(Box::new(expected_member.clone())),
            ..Default::default()
        });
    let refusal_error =
        build_recoverable_refusal_ingest_error(RecoverableRefusalIngestErrorParamsOverrides {
            stage_idempotency_key: Some(None),
            detail: Some(RecoverableIngestRefusalDetail::MutableUpstreamResponse {
                source_id: IngestIdentifier::Npm,
            }),
            ..Default::default()
        });

    // Act
    let member_downcast_hit = member_error.downcast_member_source::<SyntheticIngestMemberError>();
    let member_downcast_miss = member_error.downcast_member_source::<UnrelatedMemberError>();
    let refusal_downcast = refusal_error.downcast_member_source::<SyntheticIngestMemberError>();

    // Assert
    assert_eq!(member_error.source_id(), IngestIdentifier::Npm);
    assert_eq!(
        member_error.operation_kind(),
        IngestOperationKind::VerifyReleaseAttestation
    );
    assert!(member_error.stage_idempotency_key().is_some());
    assert_eq!(
        member_error.disposition(),
        IngestDisposition::PreEffectFailure
    );
    assert_eq!(
        member_error.failed_capability(),
        IngestFailedCapability::UpstreamTransport
    );
    assert_eq!(
        member_error.recovery_action(),
        IngestRecoveryAction::FallbackToSwarmGrantOrCache
    );
    let member_cause_is_member = match member_error.cause() {
        IngestErrorCauseRef::MemberSource(_) => true,
        IngestErrorCauseRef::RefusalDetail(_) => false,
    };
    assert!(member_cause_is_member);
    assert!(member_error.member_source().is_some());
    assert_eq!(member_error.refusal_detail(), None);
    assert_eq!(member_downcast_hit, Some(&expected_member));
    assert_eq!(member_downcast_miss, None);

    assert_eq!(refusal_error.source_id(), IngestIdentifier::Npm);
    assert_eq!(
        refusal_error.operation_kind(),
        IngestOperationKind::FetchUpstreamTarball
    );
    assert!(refusal_error.stage_idempotency_key().is_none());
    assert_eq!(refusal_error.disposition(), IngestDisposition::ValueRefusal);
    assert_eq!(
        refusal_error.failed_capability(),
        IngestFailedCapability::TarballIntegrity
    );
    assert_eq!(
        refusal_error.recovery_action(),
        IngestRecoveryAction::InspectPackageSpecifierAndLockfile
    );
    let refusal_cause_matches = match refusal_error.cause() {
        IngestErrorCauseRef::RefusalDetail(detail) => {
            *detail
                == IngestRefusalDetail::MutableUpstreamResponse {
                    source_id: IngestIdentifier::Npm,
                }
        }
        IngestErrorCauseRef::MemberSource(_) => false,
    };
    assert!(refusal_cause_matches);
    assert!(refusal_error.member_source().is_none());
    assert_eq!(refusal_downcast, None);
} // cause_and_opaque_member_downcast_preserve_concrete_type_by_reference

/// Covers: XA-04, BRANCH-SINGLE-USE-INSPECTION-AND-CONSUMING-RECOVERY
/// Contract: non-consuming single-use inspectors project form descriptors and secret forms across empty, public-backed, and secret-backed entries without touching secret bytes, and into_unconsumed_single_use_inputs and decompose move all entries out by value.
/// Arrange: an empty IngestError and two populated IngestErrors each holding a secret-backed wrapper on TarballFetchRequest and a public-backed wrapper on AttestationVerificationQuery.
/// Act: inspect has_unconsumed_single_use_inputs, unconsumed_single_use_slot_count, unconsumed_single_use_forms, and unconsumed_secret_forms, then consume via into_unconsumed_single_use_inputs and decompose.
/// Assert: empty error reports false/0/empty maps; populated errors expose both single-use forms and only the secret-backed slot in unconsumed_secret_forms; both consuming extractors recover exact moved wrappers and metadata.
#[test]
fn single_use_inspection_and_consuming_recovery_project_forms_and_move_wrappers() {
    // Arrange
    let sentinel = b"TOP-SECRET-INGEST-RECOVERY-0001!";
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: sentinel.len(),
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let empty_error = build_ingest_error(IngestErrorConstructorParamsOverrides::default());

    let err_for_into =
        build_recoverable_refusal_ingest_error(RecoverableRefusalIngestErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(BTreeMap::from([
                (
                    IngestInputSlot::TarballFetchRequest,
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(single_use_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(sentinel.to_vec()),
                            },
                        ))),
                    }),
                ),
                (
                    IngestInputSlot::AttestationVerificationQuery,
                    build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides::default(),
                    ),
                ),
            ])),
            ..Default::default()
        });
    let err_for_decompose =
        build_recoverable_refusal_ingest_error(RecoverableRefusalIngestErrorParamsOverrides {
            unconsumed_single_use_inputs: Some(BTreeMap::from([
                (
                    IngestInputSlot::TarballFetchRequest,
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(single_use_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(sentinel.to_vec()),
                            },
                        ))),
                    }),
                ),
                (
                    IngestInputSlot::AttestationVerificationQuery,
                    build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides::default(),
                    ),
                ),
            ])),
            ..Default::default()
        });
    let expected_moved_map = BTreeMap::from([
        (
            IngestInputSlot::TarballFetchRequest,
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(sentinel.to_vec()),
                    },
                ))),
            }),
        ),
        (
            IngestInputSlot::AttestationVerificationQuery,
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides::default()),
        ),
    ]);
    let expected_decomposed = build_decomposed_ingest_error(DecomposedIngestErrorOverrides {
        unconsumed_single_use_inputs: Some(BTreeMap::from([
            (
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(sentinel.to_vec()),
                        },
                    ))),
                }),
            ),
            (
                IngestInputSlot::AttestationVerificationQuery,
                build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                ),
            ),
        ])),
        ..Default::default()
    });

    // Act
    let empty_has = empty_error.has_unconsumed_single_use_inputs();
    let empty_count = empty_error.unconsumed_single_use_slot_count();
    let empty_forms = empty_error.unconsumed_single_use_forms();
    let empty_secrets = empty_error.unconsumed_secret_forms();

    let populated_has = err_for_into.has_unconsumed_single_use_inputs();
    let populated_count = err_for_into.unconsumed_single_use_slot_count();
    let populated_forms = err_for_into.unconsumed_single_use_forms();
    let populated_secrets = err_for_into.unconsumed_secret_forms();
    let moved_map = err_for_into.into_unconsumed_single_use_inputs();
    let decomposed = err_for_decompose.decompose();

    // Assert
    assert!(!empty_has);
    assert_eq!(empty_count, 0);
    assert!(empty_forms.is_empty());
    assert!(empty_secrets.is_empty());

    assert!(populated_has);
    assert_eq!(populated_count, 2);
    assert_eq!(populated_forms.len(), 2);
    assert_eq!(populated_secrets.len(), 1);
    assert_eq!(
        populated_secrets.get(&IngestInputSlot::TarballFetchRequest),
        Some(&secret_form)
    );
    assert_eq!(moved_map, expected_moved_map);
    assert_eq!(decomposed, expected_decomposed);
} // single_use_inspection_and_consuming_recovery_project_forms_and_move_wrappers

/// Covers: XA-04, BRANCH-OUTER-EQUALITY
/// Contract: PartialEq on IngestError and IngestErrorConstructionError compares every metadata field, treats two MemberSource arms as outer-equal, distinguishes MemberSource from RefusalDetail, compares RefusalDetail structurally, and compares single-use wrapper maps in constant time under test configuration.
/// Arrange: pairs of IngestError differing in metadata, cause arm, RefusalDetail payload, and secret single-use buffer content, plus two pairs of IngestErrorConstructionError.
/// Act: evaluate == and != across each pair.
/// Assert: identical outer errors and two MemberSource errors with identical metadata compare equal, while any difference in metadata, arm, refusal detail, or single-use buffer compares unequal.
#[test]
fn outer_equality_compares_metadata_cause_arms_and_single_use_maps() {
    // Arrange
    let member_a =
        build_pre_effect_member_ingest_error(PreEffectMemberIngestErrorParamsOverrides {
            member_source: Some(Box::new(build_synthetic_ingest_member_error(
                SyntheticIngestMemberErrorOverrides {
                    detail_code: Some(101),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        });
    let member_b =
        build_pre_effect_member_ingest_error(PreEffectMemberIngestErrorParamsOverrides {
            member_source: Some(Box::new(UnrelatedMemberError)),
            ..Default::default()
        });
    let member_diff_op =
        build_pre_effect_member_ingest_error(PreEffectMemberIngestErrorParamsOverrides {
            operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
            ..Default::default()
        });
    let refusal_a = build_ingest_error(IngestErrorConstructorParamsOverrides::default());
    let refusal_b =
        build_recoverable_refusal_ingest_error(RecoverableRefusalIngestErrorParamsOverrides {
            detail: Some(RecoverableIngestRefusalDetail::MutableUpstreamResponse {
                source_id: IngestIdentifier::Npm,
            }),
            ..Default::default()
        });

    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 32,
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };
    let secret_err_1 = build_ingest_error(IngestErrorConstructorParamsOverrides {
        unconsumed_single_use_inputs: Some(BTreeMap::from([(
            IngestInputSlot::TarballFetchRequest,
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(b"SECRET-A-00000000000000000000001".to_vec()),
                    },
                ))),
            }),
        )])),
        ..Default::default()
    });
    let secret_err_2 = build_ingest_error(IngestErrorConstructorParamsOverrides {
        unconsumed_single_use_inputs: Some(BTreeMap::from([(
            IngestInputSlot::TarballFetchRequest,
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(single_use_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(b"SECRET-B-00000000000000000000002".to_vec()),
                    },
                ))),
            }),
        )])),
        ..Default::default()
    });

    let construct_1a =
        build_ingest_error_construction_error(IngestErrorConstructionErrorOverrides {
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(b"SECRET-A-00000000000000000000001".to_vec()),
                        },
                    ))),
                }),
            )])),
            ..Default::default()
        });
    let construct_1b =
        build_ingest_error_construction_error(IngestErrorConstructionErrorOverrides {
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(b"SECRET-A-00000000000000000000001".to_vec()),
                        },
                    ))),
                }),
            )])),
            ..Default::default()
        });
    let construct_2 =
        build_ingest_error_construction_error(IngestErrorConstructionErrorOverrides {
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(b"SECRET-B-00000000000000000000002".to_vec()),
                        },
                    ))),
                }),
            )])),
            ..Default::default()
        });

    // Act
    let comparisons = [
        member_a == member_b,
        member_a != member_diff_op,
        member_a != refusal_a,
        refusal_a != refusal_b,
        secret_err_1 != secret_err_2,
        construct_1a == construct_1b,
        construct_1a != construct_2,
    ];

    // Assert
    assert_eq!(comparisons, [true; 7]);
} // outer_equality_compares_metadata_cause_arms_and_single_use_maps

/// Covers: FF-01, PC-02, XA-04, BRANCH-DISPLAY-AND-DEBUG-SECRET-FREE
/// Contract: Display and Debug on IngestError, IngestErrorConstructionError, and IngestErrorValidationError emit canonical identifier spellings and form descriptors without leaking any private secret bytes or suggesting TLS/digest/attestation bypasses.
/// Arrange: secret-carrying IngestError and IngestErrorConstructionError with ASCII sentinel secret bytes "SECRET_SENTINEL_NEVER_LEAK_98765", plus all IngestErrorValidationError variants.
/// Act: format Display and Debug strings for every value.
/// Assert: formatted outputs contain canonical spellings and form descriptor labels, omit every sentinel secret substring (ASCII and hex), and omit any insecure bypass suggestion.
#[test]
fn display_and_debug_render_secret_free_and_bypass_free_diagnostics() {
    // Arrange
    let sentinel_str = "SECRET_SENTINEL_NEVER_LEAK_98765";
    let sentinel_bytes = sentinel_str.as_bytes();
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: sentinel_bytes.len(),
    };
    let single_use_form = SingleUseFormDescriptor::AssetScoped { secret_form };

    let ingest_error =
        build_recoverable_refusal_ingest_error(RecoverableRefusalIngestErrorParamsOverrides {
            detail: Some(
                RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                    error: IngestDeclarationError::TarballIntegrityMismatch,
                },
            ),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(sentinel_bytes.to_vec()),
                        },
                    ))),
                }),
            )])),
            ..Default::default()
        });

    let construction_error =
        build_ingest_error_construction_error(IngestErrorConstructionErrorOverrides {
            reason: Some(
                IngestErrorValidationError::SingleUseInputsForbiddenForDisposition {
                    disposition: IngestDisposition::AmbiguousInFlightFailure,
                    slot_count: 1,
                },
            ),
            unconsumed_single_use_inputs: Some(BTreeMap::from([(
                IngestInputSlot::TarballFetchRequest,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(single_use_form),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(secret_form),
                            secret_bytes: Some(sentinel_bytes.to_vec()),
                        },
                    ))),
                }),
            )])),
        });

    let validation_errors = [
        IngestErrorValidationError::UnknownIdentifierName {
            domain: IngestErrorDomain::Disposition,
            unrecognized_name: "bogus".to_owned(),
        },
        IngestErrorValidationError::UnknownWireCode {
            domain: IngestErrorDomain::RecoveryAction,
            wire_code: 0_u8,
        },
        IngestErrorValidationError::SingleUseInputsForbiddenForDisposition {
            disposition: IngestDisposition::SettledPostEffectFailure,
            slot_count: 1,
        },
        IngestErrorValidationError::SingleUseInputsForbiddenForRefusalDetail { slot_count: 2 },
        IngestErrorValidationError::RefusalDetailMetadataMismatch {
            expected_disposition: IngestDisposition::ValueRefusal,
            actual_disposition: IngestDisposition::PreEffectFailure,
            expected_capability: IngestFailedCapability::UpstreamTransport,
            actual_capability: IngestFailedCapability::FamilyDispatch,
            expected_recovery: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
            actual_recovery: IngestRecoveryAction::CorrectAdmittedPlanSelection,
        },
    ];

    // Act
    let err_display = format!("{ingest_error}");
    let err_debug = format!("{ingest_error:?}");
    let constr_display = format!("{construction_error}");
    let constr_debug = format!("{construction_error:?}");
    let val_displays: Vec<String> = validation_errors.iter().map(|e| format!("{e}")).collect();
    let val_debugs: Vec<String> = validation_errors.iter().map(|e| format!("{e:?}")).collect();

    // Assert
    for rendered in [&err_display, &err_debug, &constr_display, &constr_debug]
        .into_iter()
        .chain(val_displays.iter())
        .chain(val_debugs.iter())
    {
        assert!(!rendered.contains(sentinel_str));
        assert!(!rendered.contains("53454352"));
        assert!(!rendered.to_ascii_lowercase().contains("disable tls"));
        assert!(!rendered.to_ascii_lowercase().contains("skip digest"));
        assert!(!rendered.to_ascii_lowercase().contains("bypass attestation"));
    }
    assert!(err_display.contains(IngestDisposition::ValueRefusal.name()));
    assert!(err_display.contains(IngestFailedCapability::TarballIntegrity.name()));
    assert!(err_display.contains(IngestRecoveryAction::InspectPackageSpecifierAndLockfile.name()));
    assert!(err_display.contains("tarball_fetch_request"));
    assert!(err_debug.contains("unconsumed_single_use_forms"));
    assert!(constr_display.contains(IngestDisposition::AmbiguousInFlightFailure.name()));
    assert!(constr_debug.contains("unconsumed_single_use_forms"));
    assert!(val_displays[0].contains("disposition"));
    assert!(val_displays[1].contains("recovery_action"));
    assert!(val_displays[2].contains("settled_post_effect_failure"));
    assert!(val_displays[3].contains("2"));
    assert!(val_displays[4].contains("value_refusal"));
    assert!(val_debugs[0].contains("UnknownIdentifierName"));
} // display_and_debug_render_secret_free_and_bypass_free_diagnostics

/// Covers: XA-04, BRANCH-ERROR-SOURCE-CHAIN
/// Contract: std::error::Error::source returns Some(member_source) on MemberSource, Some(declaration_error) on DeclarationOrProductValidation, None on standalone RefusalDetail variants and IngestErrorValidationError, and Some(&self.reason) on IngestErrorConstructionError.
/// Arrange: a MemberSource IngestError, a DeclarationOrProductValidation IngestError, a standalone UpstreamPackageNotFound IngestError, an IngestErrorConstructionError, and an IngestErrorValidationError.
/// Act: query std::error::Error::source() on each error and downcast the returned trait object where present.
/// Assert: MemberSource chains to SyntheticIngestMemberError, DeclarationOrProductValidation chains to IngestDeclarationError, IngestErrorConstructionError chains to IngestErrorValidationError, and standalone refusal and validation errors return None.
#[test]
fn std_error_source_chain_preserves_member_declaration_and_validation_causes() {
    // Arrange
    let expected_member =
        build_synthetic_ingest_member_error(SyntheticIngestMemberErrorOverrides {
            detail_code: Some(612),
            ..Default::default()
        });
    let member_error =
        build_post_custody_member_ingest_error(PostCustodyMemberIngestErrorParamsOverrides {
            disposition: Some(PostCustodyIngestDisposition::SettledPostEffectFailure),
            member_source: Some(Box::new(expected_member.clone())),
            ..Default::default()
        });
    let expected_decl_err = IngestDeclarationError::ForgedOrInvalidAttestationSignature;
    let decl_error =
        build_recoverable_refusal_ingest_error(RecoverableRefusalIngestErrorParamsOverrides {
            detail: Some(
                RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                    error: expected_decl_err.clone(),
                },
            ),
            ..Default::default()
        });
    let standalone_refusal = build_ingest_error(IngestErrorConstructorParamsOverrides::default());
    let construction_error =
        build_ingest_error_construction_error(IngestErrorConstructionErrorOverrides::default());
    let validation_error = IngestErrorValidationError::UnknownWireCode {
        domain: IngestErrorDomain::Domain,
        wire_code: 99_u8,
    };

    // Act
    let member_source_downcast = member_error
        .source()
        .and_then(|s| s.downcast_ref::<SyntheticIngestMemberError>());
    let decl_source_downcast = decl_error
        .source()
        .and_then(|s| s.downcast_ref::<IngestDeclarationError>());
    let standalone_source = standalone_refusal.source();
    let construction_source_downcast = construction_error
        .source()
        .and_then(|s| s.downcast_ref::<IngestErrorValidationError>());
    let validation_source = validation_error.source();

    // Assert
    assert_eq!(member_source_downcast, Some(&expected_member));
    assert_eq!(decl_source_downcast, Some(&expected_decl_err));
    assert!(standalone_source.is_none());
    assert_eq!(
        construction_source_downcast,
        Some(construction_error.reason())
    );
    assert!(validation_source.is_none());
} // std_error_source_chain_preserves_member_declaration_and_validation_causes
