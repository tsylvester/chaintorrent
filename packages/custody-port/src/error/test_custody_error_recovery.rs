//! Unit tests for [`CustodyError`] opaque member-source downcasting, `std::error::Error::source`, by-value wrapper recovery, outer equality, and secret-free diagnostics.

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, InputFingerprintConstructorParamsOverrides,
    ObservedSettlementOutcomeConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token, build_input_fingerprint,
    build_observed_settlement_outcome, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KeyedDigestOverrides, SecretFormDescriptor, SecretWrapperConstructorParamsOverrides,
    build_keyed_digest, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdConstructorParamsOverrides,
    IntervalIndexConstructorParamsOverrides, ParameterSetDigestConstructorParamsOverrides,
    PrincipalIdConstructorParamsOverrides, build_entitlement_id, build_interval_index,
    build_parameter_set_digest, build_principal_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor,
};
use protocol_products::key_commitment::{PqKeyCommitmentFormDescriptor, SignatureSchemeId};

use crate::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyDerivationBranch, CustodyIdentifier,
    CustodyInputSlot, CustodyOperationKind, CustodyOutputSlot, CustodyRecordKind,
    CustodyRecoveryMode, DeviceRole,
};

use super::interface::{
    CustodyCause, CustodyDisposition, CustodyError, CustodyFailedCapability, CustodyRecoveryAction,
    CustodyRefusalDetail, CustodyRefusalDetailKind, CustodyRefusedSlot,
    EvaluatedRefusalDowncastOutcome, UpgradeIdentityComparison,
};
use super::mock::{
    CustodyErrorConstructorParamsOverrides, CustodyErrorPartsOverrides,
    CustodyUnconsumedInputsOverrides, SampleCustodyMemberError, SampleCustodyMemberErrorOverrides,
    build_custody_error, build_custody_error_parts, build_custody_unconsumed_inputs,
    build_sample_custody_member_error,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AlternateMemberError {
    code: u32,
}

impl Display for AlternateMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate member error {}", self.code)
    }
}

impl Error for AlternateMemberError {}

/// Covers: IW-02, CR-07, XA-04, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-MATCH, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-TYPE-MISMATCH, BRANCH-ERROR-DOWNCAST-MEMBER-SOURCE-NONE-ON-REFUSAL-DETAIL, BRANCH-ERROR-STD-SOURCE-OPAQUE-MEMBER, BRANCH-ERROR-STD-SOURCE-DECLARATION-CAUSE, BRANCH-ERROR-STD-SOURCE-NONE-ON-DATA-REFUSAL
/// Contract: member_source and downcast_member_source recover the exact typed member error on match, return None on mismatched type or RefusalDetail, and std::error::Error::source returns the opaque member error, CustodyDeclarationError on Declaration, and None on all 16 non-Declaration refusal details.
/// Arrange: a MemberSource CustodyError carrying SampleCustodyMemberError, a Declaration RefusalDetail CustodyError, and all 16 non-Declaration RefusalDetail CustodyErrors.
/// Act: invoke member_source(), downcast_member_source::<SampleCustodyMemberError>(), downcast_member_source::<AlternateMemberError>(), and std::error::Error::source().
/// Assert: every downcast and source() outcome matches the exact branch specification.
#[test]
fn custody_error_downcasting_and_std_error_source_cover_all_arms() {
    // Arrange
    let expected_member = build_sample_custody_member_error(SampleCustodyMemberErrorOverrides {
        capability: Some(CustodyFailedCapability::WrappingKeyAndUserPresence),
        generation: Some(42),
    });
    let member_error = build_custody_error(CustodyErrorConstructorParamsOverrides {
        cause: Some(CustodyCause::MemberSource {
            failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
            recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
            source: Box::new(expected_member),
        }),
        ..Default::default()
    });
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let fencing = build_fencing_token(FencingTokenConstructorParamsOverrides::default());
    let fp_a = build_input_fingerprint(InputFingerprintConstructorParamsOverrides::default());
    let fp_b = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x77_u8; BYTES64_IDENTIFIER_BYTES]),
        })),
    });
    let principal_a = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let principal_b = build_principal_id(PrincipalIdConstructorParamsOverrides::default());
    let digest_a =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let digest_b =
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
    let entitlement = build_entitlement_id(EntitlementIdConstructorParamsOverrides::default());
    let interval = build_interval_index(IntervalIndexConstructorParamsOverrides::default());
    let all_details = [
        CustodyRefusalDetail::ReceiptFormRefusal {
            refused_slot: CustodyRefusedSlot::Input(CustodyInputSlot::HolderSeedMaterial),
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
        },
        CustodyRefusalDetail::UnselectedIdentifier {
            identifier: CustodyIdentifier::Keyring,
        },
        CustodyRefusalDetail::ReplayedFailure { key, outcome },
        CustodyRefusalDetail::LiveLeaseConflict {
            key,
            active_fencing_token: fencing,
        },
        CustodyRefusalDetail::KeyPayloadMismatch {
            key: Box::new(key),
            recorded_fingerprint: fp_a,
            presented_fingerprint: fp_b,
        },
        CustodyRefusalDetail::AlreadyClaimedSingleUseOutput {
            key,
            output_slot: CustodyOutputSlot::CustodiedMaterialView,
            single_use_form: SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: 32,
                },
            },
        },
        CustodyRefusalDetail::InvalidExecutionIdempotencyKey { key },
        CustodyRefusalDetail::MissingInFlightResumeRecord { key },
        CustodyRefusalDetail::Declaration(CustodyDeclarationError::EmptyBlobHeaderBytes),
        CustodyRefusalDetail::MemoryOnlySecretPersistenceForbidden {
            input_slot: CustodyInputSlot::HolderSeedMaterial,
            secret_form: SecretFormDescriptor::DecryptedCredential {
                declared_byte_length: 32,
            },
        },
        CustodyRefusalDetail::RoleConfinementViolation {
            actual_role: DeviceRole::Reader,
            operation_kind: CustodyOperationKind::ProvisionRootAuthority,
            record_kind: Some(CustodyRecordKind::HolderSeed),
            derivation_branch: Some(CustodyDerivationBranch::ControlAuthority),
        },
        CustodyRefusalDetail::PairwisePairingMaterialForbidden {
            algebra: EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
        },
        CustodyRefusalDetail::IssuanceParameterSetDigestMismatch {
            credential_form: CredentialForm::C12MpCat5Asset,
            issuance_form: IssuanceSecretFormDescriptor::C12MpCat5Asset,
            expected_digest: digest_a,
            actual_digest: digest_b,
        },
        CustodyRefusalDetail::UpgradeIdentityBindingMismatch {
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
            mismatch: UpgradeIdentityComparison::Principal {
                expected_principal: principal_a.clone(),
                derived_principal: principal_b.clone(),
            },
        },
        CustodyRefusalDetail::HeldEnvelopeUpgradeVerificationFailed {
            source_blob_version: CustodyBlobVersion::V1,
            target_blob_version: CustodyBlobVersion::V1,
            entitlement_id: entitlement.clone(),
            interval_index: interval.clone(),
            credential_form: CredentialForm::C12MpCat5Asset,
            envelope_form: EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe,
            transient_credential_form: CredentialProductFormDescriptor::C12MpCat5Asset,
        },
        CustodyRefusalDetail::RootRecoveryBindingMismatch {
            recovery_mode: CustodyRecoveryMode::PreserveBindings,
            expected_principal: principal_a,
            recovered_principal: principal_b,
            signing_scheme: SignatureSchemeId::MlDsa87,
            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        },
        CustodyRefusalDetail::MissingCustodiedEntitlementEnvelope {
            device_role: DeviceRole::Reader,
            entitlement_id: entitlement,
            expected_interval: Some(interval),
        },
    ];
    let refusal_errors: Vec<(bool, CustodyError)> = all_details
        .into_iter()
        .map(|detail| {
            let is_declaration = matches!(detail, CustodyRefusalDetail::Declaration(_));
            let error = build_custody_error(CustodyErrorConstructorParamsOverrides {
                disposition: Some(CustodyDisposition::ValueRefusal),
                cause: Some(CustodyCause::RefusalDetail(detail)),
                ..Default::default()
            });
            (is_declaration, error)
        })
        .collect();

    // Act
    let borrowed_member = member_error.member_source();
    let matched_downcast = member_error.downcast_member_source::<SampleCustodyMemberError>();
    let mismatched_downcast = member_error.downcast_member_source::<AlternateMemberError>();
    let std_member_source = member_error.source();
    let refusal_outcomes: Vec<EvaluatedRefusalDowncastOutcome> = refusal_errors
        .iter()
        .map(|(is_declaration, error)| EvaluatedRefusalDowncastOutcome {
            is_declaration: *is_declaration,
            member_source_is_none: error.member_source().is_none(),
            downcast_sample: error
                .downcast_member_source::<SampleCustodyMemberError>()
                .copied(),
            std_source_is_none: error.source().is_none(),
            declaration_source: error
                .source()
                .and_then(|s| s.downcast_ref::<CustodyDeclarationError>())
                .cloned(),
        })
        .collect();

    // Assert
    assert!(borrowed_member.is_some());
    assert_eq!(matched_downcast, Some(&expected_member));
    assert_eq!(mismatched_downcast, None);
    assert_eq!(
        std_member_source.and_then(|s| s.downcast_ref::<SampleCustodyMemberError>()),
        Some(&expected_member)
    );
    assert_eq!(refusal_outcomes.len(), CustodyRefusalDetailKind::ALL.len());
    let mut non_declaration_count = 0_usize;
    for outcome in refusal_outcomes {
        assert!(outcome.member_source_is_none);
        assert_eq!(outcome.downcast_sample, None);
        if outcome.is_declaration {
            assert!(!outcome.std_source_is_none);
            assert_eq!(
                outcome.declaration_source,
                Some(CustodyDeclarationError::EmptyBlobHeaderBytes)
            );
        } else {
            non_declaration_count += 1;
            assert!(outcome.std_source_is_none);
        }
    }
    assert_eq!(non_declaration_count, 16);
} // custody_error_downcasting_and_std_error_source_cover_all_arms

/// Covers: IW-02, IW-04, IW-05, CR-07, BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS-AND-PARTS
/// Contract: into_unconsumed_inputs and into_parts unbox CustodyErrorInner and move every unconsumed secret and single-use wrapper out intact without copying.
/// Arrange: two identical pre-effect CustodyError instances carrying populated secret and single-use wrappers.
/// Act: consume the first via into_unconsumed_inputs and the second via into_parts.
/// Assert: recovered wrappers equal the expected unconsumed inputs and parts match build_custody_error_parts.
#[test]
fn custody_error_recovers_unconsumed_inputs_and_parts_by_value() {
    // Arrange
    let marker = vec![0x5E; 32];
    let first = build_custody_error(CustodyErrorConstructorParamsOverrides {
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(marker.clone()),
                        ..Default::default()
                    },
                )]),
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let second = build_custody_error(CustodyErrorConstructorParamsOverrides {
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(marker.clone()),
                        ..Default::default()
                    },
                )]),
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let expected_unconsumed = build_custody_unconsumed_inputs(CustodyUnconsumedInputsOverrides {
        secrets: Some(vec![build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                secret_bytes: Some(marker.clone()),
                ..Default::default()
            },
        )]),
        single_use_wrappers: Some(vec![build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides::default(),
        )]),
        ..Default::default()
    });
    let expected_parts = build_custody_error_parts(CustodyErrorPartsOverrides {
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        secret_bytes: Some(marker),
                        ..Default::default()
                    },
                )]),
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let recovered_inputs = first.into_unconsumed_inputs();
    let recovered_parts = second.into_parts();

    // Assert
    assert_eq!(recovered_inputs, expected_unconsumed);
    assert_eq!(recovered_parts, expected_parts);
} // custody_error_recovers_unconsumed_inputs_and_parts_by_value

/// Covers: CR-07, XA-04, BRANCH-ERROR-OUTER-EQUALITY-IGNORES-OPAQUE-SOURCE, BRANCH-ERROR-OUTER-EQUALITY-REFUSAL-AND-WRAPPERS, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: CustodyError outer PartialEq ignores opaque member-source payloads while comparing disposition, context, capability/recovery or refusal detail, and constant-time wrapper equality, and Debug/Display emit only secret-free closed identifiers and form descriptors.
/// Arrange: pairs of MemberSource errors with distinct opaque error types, differing capabilities and recovery actions, RefusalDetail errors, differing wrapper bytes, and an error carrying ASCII marker "ULTRA_SECRET_HOLDER_SEED_MARKER!".
/// Act: evaluate equality across all pairs and render Debug and Display on both MemberSource and RefusalDetail errors.
/// Assert: outer equality ignores opaque source types, distinguishes differing capabilities, recovery actions, refusal details, cross-arms, and wrapper content, and formatted output contains closed names while omitting raw secret bytes.
#[test]
fn custody_error_outer_equality_and_secret_free_diagnostics() {
    // Arrange
    let secret_marker = b"ULTRA_SECRET_HOLDER_SEED_MARKER!".to_vec();
    let holder_seed_form = SecretFormDescriptor::HolderSeed {
        declared_byte_length: 32,
    };
    let member_a = build_custody_error(CustodyErrorConstructorParamsOverrides {
        cause: Some(CustodyCause::MemberSource {
            failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
            recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
            source: Box::new(build_sample_custody_member_error(
                SampleCustodyMemberErrorOverrides {
                    generation: Some(1),
                    ..Default::default()
                },
            )),
        }),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(holder_seed_form),
                        secret_bytes: Some(secret_marker.clone()),
                    },
                )]),
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let member_b_diff_opaque = build_custody_error(CustodyErrorConstructorParamsOverrides {
        cause: Some(CustodyCause::MemberSource {
            failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
            recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
            source: Box::new(AlternateMemberError { code: 99 }),
        }),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(holder_seed_form),
                        secret_bytes: Some(secret_marker.clone()),
                    },
                )]),
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let member_d_diff_capability = build_custody_error(CustodyErrorConstructorParamsOverrides {
        cause: Some(CustodyCause::MemberSource {
            failed_capability: CustodyFailedCapability::InPlaceUpgradeVerification,
            recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
            source: Box::new(AlternateMemberError { code: 99 }),
        }),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(holder_seed_form),
                        secret_bytes: Some(secret_marker.clone()),
                    },
                )]),
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let member_e_diff_recovery = build_custody_error(CustodyErrorConstructorParamsOverrides {
        cause: Some(CustodyCause::MemberSource {
            failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
            recovery_action: CustodyRecoveryAction::RetainPreviousBlobAndRollbackUpgrade,
            source: Box::new(AlternateMemberError { code: 99 }),
        }),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(holder_seed_form),
                        secret_bytes: Some(secret_marker),
                    },
                )]),
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let member_c_diff_wrapper = build_custody_error(CustodyErrorConstructorParamsOverrides {
        cause: Some(CustodyCause::MemberSource {
            failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
            recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
            source: Box::new(AlternateMemberError { code: 99 }),
        }),
        unconsumed_inputs: Some(build_custody_unconsumed_inputs(
            CustodyUnconsumedInputsOverrides {
                secrets: Some(vec![build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(holder_seed_form),
                        secret_bytes: Some(vec![0xFF; 32]),
                    },
                )]),
                single_use_wrappers: Some(vec![build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides::default(),
                )]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let refusal_a = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::UnselectedIdentifier {
                identifier: CustodyIdentifier::Keyring,
            },
        )),
        ..Default::default()
    });
    let refusal_b = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::UnselectedIdentifier {
                identifier: CustodyIdentifier::Keyring,
            },
        )),
        ..Default::default()
    });
    let refusal_c = build_custody_error(CustodyErrorConstructorParamsOverrides {
        disposition: Some(CustodyDisposition::ValueRefusal),
        cause: Some(CustodyCause::RefusalDetail(
            CustodyRefusalDetail::Declaration(CustodyDeclarationError::EmptyBlobHeaderBytes),
        )),
        ..Default::default()
    });

    // Act
    let member_display = member_a.to_string();
    let member_debug = format!("{member_a:?}");
    let refusal_display = refusal_a.to_string();
    let refusal_debug = format!("{refusal_a:?}");

    // Assert
    assert_eq!(member_a, member_b_diff_opaque);
    assert_ne!(member_a, member_d_diff_capability);
    assert_ne!(member_a, member_e_diff_recovery);
    assert_ne!(member_a, member_c_diff_wrapper);
    assert_ne!(member_a, refusal_a);
    assert_eq!(refusal_a, refusal_b);
    assert_ne!(refusal_a, refusal_c);

    assert!(!member_display.contains("ULTRA_SECRET_HOLDER_SEED_MARKER"));
    assert!(!member_debug.contains("ULTRA_SECRET_HOLDER_SEED_MARKER"));
    assert!(member_display.contains("pre_effect_failure"));
    assert!(member_display.contains("keyring"));
    assert!(member_display.contains("provision_root_authority"));
    assert!(member_display.contains("wrapping_key_and_user_presence"));
    assert!(member_display.contains("unlock_keystore_or_confirm_presence"));
    assert!(member_display.contains("holder_seed:custody_protected:32B"));
    assert!(member_debug.contains("pre_effect_failure"));

    assert!(refusal_display.contains("value_refusal"));
    assert!(refusal_display.contains("unselected_identifier"));
    assert!(refusal_display.contains("correct_input_form_or_selection"));
    assert!(refusal_debug.contains("value_refusal"));
} // custody_error_outer_equality_and_secret_free_diagnostics
