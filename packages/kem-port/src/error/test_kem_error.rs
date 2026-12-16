//! Unit tests covering `KemError` and `KemErrorParts` construction, inspection, recovery consistency, move extraction, secret-free `Debug`/`Display`, `std::error::Error::source`, thread safety, and outer equality.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    SettlementOutcomeEnvelopeConstructorParamsOverrides, build_settlement_outcome_envelope,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::credential_forms::{
    BonehBoyenIssuanceSecretMaterialViewOverrides, IssuanceSecretFormDescriptor,
    IssuanceSecretProductConstructorParamsOverrides, IssuanceSecretView, PAIRING_SCALAR_BYTES,
    SingleUseCredentialProductConstructorParamsOverrides,
    build_boneh_boyen_issuance_secret_material_view, build_issuance_secret_product,
    build_single_use_credential_product,
};

use crate::declaration::{KemIdentifier, KemInputSlot, KemOperation};

use super::interface::{
    KemDisposition, KemError, KemErrorCause, KemErrorCauseKind, KemErrorParts, KemRefusalDetail,
    KemSingleUseProductKind, KemUnconsumedInput,
};
use super::mock::{
    KemErrorOverrides, KemErrorPartsOverrides, SampleKemMemberError, build_kem_error,
    build_kem_error_parts, build_kem_unconsumed_input_for_kind,
};

/// Covers: CD-08, CR-08, BRANCH-KEM-ERROR-CONSTRUCT-PRE-EFFECT-MEMBER-OR-REFUSAL, BRANCH-KEM-ERROR-INSPECT-PRE-EFFECT-AND-RECOVERY-CONSISTENCY
/// Contract: pre-effect KemError constructors preserve unconsumed single-use wrappers under ValueRefusal or PreEffectFailure, expose non-consuming cause and recovery projections, and flag inconsistent raw enum literals attaching wrappers to non-recoverable refusals.
/// Arrange: construct all six pre-effect member and refusal KemError values with unconsumed inputs alongside raw inconsistent ReplayedFailure and AlreadyClaimedSingleUseOutput literals carrying Some(_).
/// Act: inspect disposition, cause, cause_kind, member_source, downcast_member_source_ref, refusal_detail, unconsumed_single_use, has_unconsumed_single_use, and is_recovery_consistent.
/// Assert: each constructor equals its expected outer KemError, preserves its member source or refusal detail and unconsumed wrapper with is_recovery_consistent() == true, and both inconsistent raw literals return is_recovery_consistent() == false.
#[test]
fn kem_error_constructs_and_inspects_pre_effect_member_and_refusal_errors_with_recovery_consistency()
 {
    // Arrange
    let value_member = KemError::from_value_refusal_member(
        SampleKemMemberError::AlgebraicInvariantRefused,
        Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::Credential,
        )),
    );
    let pre_effect_member = KemError::from_pre_effect_member(
        SampleKemMemberError::InnerCollaboratorFailure,
        Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::IssuanceSecret,
        )),
    );
    let receipt_refusal = KemError::from_receipt_form_refusal(
        KemOperation::Reissue,
        None,
        Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::Credential,
        )),
    );
    let unselected_refusal = KemError::from_unselected_identifier(
        KemIdentifier::C12MpCat3,
        Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::ReissueWitness,
        )),
    );
    let lease_refusal = KemError::from_live_lease_conflict(Some(
        build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::EncapsulatedKey),
    ));
    let mismatch_refusal = KemError::from_key_payload_mismatch(Some(
        build_kem_unconsumed_input_for_kind(KemSingleUseProductKind::IssuanceSecret),
    ));

    let raw_inconsistent_claimed = KemError::ValueRefusal {
        cause: KemErrorCause::RefusalDetail(KemRefusalDetail::AlreadyClaimedSingleUseOutput),
        unconsumed_single_use: Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::Credential,
        )),
    };
    let raw_inconsistent_replay = KemError::ValueRefusal {
        cause: KemErrorCause::RefusalDetail(KemRefusalDetail::ReplayedFailure {
            outcome: build_settlement_outcome_envelope(
                SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
            ),
        }),
        unconsumed_single_use: Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::IssuanceSecret,
        )),
    };

    // Act & Assert
    assert_eq!(
        value_member,
        KemError::ValueRefusal {
            cause: KemErrorCause::from_member_error(
                SampleKemMemberError::AlgebraicInvariantRefused
            ),
            unconsumed_single_use: Some(build_kem_unconsumed_input_for_kind(
                KemSingleUseProductKind::Credential,
            )),
        }
    );
    assert_eq!(value_member.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(value_member.cause_kind(), KemErrorCauseKind::MemberSource);
    assert!(value_member.member_source().is_some());
    assert_eq!(
        value_member.downcast_member_source_ref::<SampleKemMemberError>(),
        Some(&SampleKemMemberError::AlgebraicInvariantRefused)
    );
    assert_eq!(value_member.refusal_detail(), None);
    assert!(value_member.has_unconsumed_single_use());
    assert_eq!(
        value_member
            .unconsumed_single_use()
            .map(KemUnconsumedInput::kind),
        Some(KemSingleUseProductKind::Credential)
    );
    assert!(value_member.is_recovery_consistent());

    assert_eq!(
        pre_effect_member.disposition(),
        KemDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_effect_member.downcast_member_source_ref::<SampleKemMemberError>(),
        Some(&SampleKemMemberError::InnerCollaboratorFailure)
    );
    assert!(pre_effect_member.has_unconsumed_single_use());
    assert!(pre_effect_member.is_recovery_consistent());

    assert_eq!(receipt_refusal.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(
        receipt_refusal.cause_kind(),
        KemErrorCauseKind::RefusalDetail
    );
    assert!(receipt_refusal.member_source().is_none());
    assert_eq!(
        receipt_refusal.refusal_detail(),
        Some(&KemRefusalDetail::ReceiptFormRefusal {
            operation: KemOperation::Reissue,
            expected_slot: None,
        })
    );
    assert!(receipt_refusal.is_recovery_consistent());

    assert_eq!(
        unselected_refusal.disposition(),
        KemDisposition::PreEffectFailure
    );
    assert_eq!(
        unselected_refusal.refusal_detail(),
        Some(&KemRefusalDetail::UnselectedIdentifier {
            identifier: KemIdentifier::C12MpCat3,
        })
    );
    assert!(unselected_refusal.is_recovery_consistent());

    assert_eq!(
        lease_refusal.disposition(),
        KemDisposition::PreEffectFailure
    );
    assert_eq!(
        lease_refusal.refusal_detail(),
        Some(&KemRefusalDetail::LiveLeaseConflict)
    );
    assert!(lease_refusal.is_recovery_consistent());

    assert_eq!(mismatch_refusal.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(
        mismatch_refusal.refusal_detail(),
        Some(&KemRefusalDetail::KeyPayloadMismatch)
    );
    assert!(mismatch_refusal.is_recovery_consistent());

    assert!(!raw_inconsistent_claimed.is_recovery_consistent());
    assert!(!raw_inconsistent_replay.is_recovery_consistent());
} // kem_error_constructs_and_inspects_pre_effect_member_and_refusal_errors_with_recovery_consistency

/// Covers: CR-08, BRANCH-KEM-ERROR-CONSTRUCT-POST-CUSTODY-OR-DEPLETED-REFUSAL, BRANCH-KEM-ERROR-INSPECT-POST-OR-IN-FLIGHT
/// Contract: post-settlement, ambiguous in-flight, replayed-failure, and already-claimed single-use constructors attach zero unconsumed single-use wrappers and report consistent post-custody or depleted inspection projections.
/// Arrange: construct from_settled_post_effect_member, from_ambiguous_in_flight_member, from_replayed_failure, and from_already_claimed_single_use_output.
/// Act: inspect disposition, cause_kind, downcast_member_source_ref, refusal_detail, unconsumed_single_use, has_unconsumed_single_use, and is_recovery_consistent across all four errors.
/// Assert: each error equals its expected outer KemError, preserves member downcasting or refusal details, and reports unconsumed_single_use() == None, has_unconsumed_single_use() == false, and is_recovery_consistent() == true.
#[test]
fn kem_error_constructs_and_inspects_post_custody_and_depleted_refusals_without_single_use_recovery()
 {
    // Arrange
    let settled_post =
        KemError::from_settled_post_effect_member(SampleKemMemberError::InnerCollaboratorFailure);
    let ambiguous_in_flight =
        KemError::from_ambiguous_in_flight_member(SampleKemMemberError::AlgebraicInvariantRefused);
    let replay_outcome = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );
    let expected_replay_outcome = build_settlement_outcome_envelope(
        SettlementOutcomeEnvelopeConstructorParamsOverrides::default(),
    );
    let replayed = KemError::from_replayed_failure(replay_outcome);
    let already_claimed = KemError::from_already_claimed_single_use_output();

    // Act & Assert
    assert_eq!(
        settled_post,
        KemError::SettledPostEffectFailure {
            cause: KemErrorCause::from_member_error(SampleKemMemberError::InnerCollaboratorFailure),
        }
    );
    assert_eq!(
        settled_post.disposition(),
        KemDisposition::SettledPostEffectFailure
    );
    assert_eq!(settled_post.cause_kind(), KemErrorCauseKind::MemberSource);
    assert_eq!(
        settled_post.downcast_member_source_ref::<SampleKemMemberError>(),
        Some(&SampleKemMemberError::InnerCollaboratorFailure)
    );
    assert_eq!(settled_post.refusal_detail(), None);
    assert!(settled_post.unconsumed_single_use().is_none());
    assert!(!settled_post.has_unconsumed_single_use());
    assert!(settled_post.is_recovery_consistent());

    assert_eq!(
        ambiguous_in_flight,
        KemError::AmbiguousInFlightFailure {
            cause: KemErrorCause::from_member_error(
                SampleKemMemberError::AlgebraicInvariantRefused
            ),
        }
    );
    assert_eq!(
        ambiguous_in_flight.disposition(),
        KemDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        ambiguous_in_flight.downcast_member_source_ref::<SampleKemMemberError>(),
        Some(&SampleKemMemberError::AlgebraicInvariantRefused)
    );
    assert!(ambiguous_in_flight.unconsumed_single_use().is_none());
    assert!(!ambiguous_in_flight.has_unconsumed_single_use());
    assert!(ambiguous_in_flight.is_recovery_consistent());

    assert_eq!(
        replayed,
        KemError::ValueRefusal {
            cause: KemErrorCause::RefusalDetail(KemRefusalDetail::ReplayedFailure {
                outcome: expected_replay_outcome.clone(),
            }),
            unconsumed_single_use: None,
        }
    );
    assert_eq!(replayed.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(
        replayed.refusal_detail(),
        Some(&KemRefusalDetail::ReplayedFailure {
            outcome: expected_replay_outcome,
        })
    );
    assert!(!replayed.has_unconsumed_single_use());
    assert!(replayed.is_recovery_consistent());

    assert_eq!(
        already_claimed,
        KemError::ValueRefusal {
            cause: KemErrorCause::RefusalDetail(KemRefusalDetail::AlreadyClaimedSingleUseOutput),
            unconsumed_single_use: None,
        }
    );
    assert_eq!(already_claimed.disposition(), KemDisposition::ValueRefusal);
    assert_eq!(
        already_claimed.refusal_detail(),
        Some(&KemRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert!(!already_claimed.has_unconsumed_single_use());
    assert!(already_claimed.is_recovery_consistent());
} // kem_error_constructs_and_inspects_post_custody_and_depleted_refusals_without_single_use_recovery

/// Covers: CR-08, BRANCH-KEM-ERROR-EXTRACT-UNCONSUMED-BY-MOVE, BRANCH-KEM-ERROR-EXTRACT-NONE-WHEN-ABSENT-OR-POST-EFFECT
/// Contract: into_unconsumed_single_use and into_parts transfer carried single-use wrappers intact by move on pre-effect errors and yield None when absent or on post-effect / in-flight dispositions.
/// Arrange: build pre-effect ValueRefusal and PreEffectFailure errors with Some(Credential) alongside AlreadyClaimedSingleUseOutput, SettledPostEffectFailure, and AmbiguousInFlightFailure errors.
/// Act: consume errors via into_unconsumed_single_use and into_parts and extract the moved SingleUseCredentialProduct.
/// Assert: pre-effect extractions yield the exact expected SingleUseCredentialProduct and KemErrorParts (preserving member downcast on parts.cause), while depleted and post-effect errors yield None.
#[test]
fn kem_error_extracts_unconsumed_single_use_and_parts_by_move_or_none_when_absent() {
    // Arrange
    let value_with_cred = KemError::from_receipt_form_refusal(
        KemOperation::Reissue,
        Some(KemInputSlot::SourceCredential),
        Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::Credential,
        )),
    );
    let pre_effect_with_cred = KemError::from_pre_effect_member(
        SampleKemMemberError::InnerCollaboratorFailure,
        Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::Credential,
        )),
    );
    let claimed_without_input = KemError::from_already_claimed_single_use_output();
    let settled_post =
        KemError::from_settled_post_effect_member(SampleKemMemberError::AlgebraicInvariantRefused);
    let ambiguous_in_flight =
        KemError::from_ambiguous_in_flight_member(SampleKemMemberError::InnerCollaboratorFailure);

    let expected_credential = build_single_use_credential_product(
        SingleUseCredentialProductConstructorParamsOverrides::default(),
    );
    let expected_parts = KemErrorParts {
        disposition: KemDisposition::PreEffectFailure,
        cause: KemErrorCause::from_member_error(SampleKemMemberError::InnerCollaboratorFailure),
        unconsumed_single_use: Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::Credential,
        )),
    };

    // Act
    let extracted_from_value = value_with_cred
        .into_unconsumed_single_use()
        .expect("pre-effect ValueRefusal must yield Some(KemUnconsumedInput)")
        .try_into_credential();
    let extracted_parts = pre_effect_with_cred.into_parts();
    let claimed_extracted = claimed_without_input.into_unconsumed_single_use();
    let settled_parts = settled_post.into_parts();
    let ambiguous_extracted = ambiguous_in_flight.into_unconsumed_single_use();

    // Assert
    assert_eq!(extracted_from_value, Ok(expected_credential));
    assert_eq!(extracted_parts, expected_parts);
    assert_eq!(
        extracted_parts
            .cause
            .downcast_member_source_ref::<SampleKemMemberError>(),
        Some(&SampleKemMemberError::InnerCollaboratorFailure)
    );
    assert!(claimed_extracted.is_none());
    assert_eq!(
        settled_parts,
        KemErrorParts {
            disposition: KemDisposition::SettledPostEffectFailure,
            cause: KemErrorCause::from_member_error(
                SampleKemMemberError::AlgebraicInvariantRefused
            ),
            unconsumed_single_use: None,
        }
    );
    assert!(ambiguous_extracted.is_none());
} // kem_error_extracts_unconsumed_single_use_and_parts_by_move_or_none_when_absent

const fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-08, BRANCH-KEM-ERROR-SECRET-FREE-DEBUG-AND-DISPLAY, BRANCH-KEM-ERROR-STD-ERROR-SOURCE-MEMBER, BRANCH-KEM-ERROR-STD-ERROR-SOURCE-REFUSAL-NONE
/// Contract: KemError satisfies Send + Sync + 'static, formats Debug and Display from disposition, cause, and form descriptors without exposing raw secrets, and surfaces Some(&**source) on MemberSource and None on RefusalDetail via std::error::Error::source.
/// Arrange: build a pre-effect MemberSource KemError carrying a 32-byte canary IssuanceSecretProduct and a KeyPayloadMismatch RefusalDetail KemError carrying None.
/// Act: format Debug and Display on both errors and query std::error::Error::source with reference downcasting.
/// Assert: formatted strings include disposition, cause, and form-descriptor metadata while omitting the raw secret canary, MemberSource downcasts via Error::source to Some(&InnerCollaboratorFailure), and RefusalDetail yields None.
#[test]
fn kem_error_formats_secret_free_diagnostics_and_surfaces_std_error_source() {
    // Arrange
    assert_send_sync_static::<KemError>();
    assert_send_sync_static::<KemErrorParts>();
    assert_send_sync_static::<KemUnconsumedInput>();
    assert_send_sync_static::<KemErrorCause>();

    let canary_secret = b"KEM_ERROR_SECRET_CANARY_BYTES_32";
    let canary_product =
        build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
            form_descriptor: Some(IssuanceSecretFormDescriptor::BonehBoyenBls12_381Asset),
            view: Some(IssuanceSecretView::BonehBoyenBls12_381Asset(
                build_boneh_boyen_issuance_secret_material_view(
                    BonehBoyenIssuanceSecretMaterialViewOverrides {
                        master_scalar_alpha: Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::IssuanceSecret {
                                    declared_byte_length: PAIRING_SCALAR_BYTES,
                                }),
                                secret_bytes: Some(canary_secret.to_vec()),
                            },
                        )),
                        ..Default::default()
                    },
                ),
            )),
        });
    let member_error = KemError::from_value_refusal_member(
        SampleKemMemberError::InnerCollaboratorFailure,
        Some(KemUnconsumedInput::IssuanceSecret(canary_product)),
    );
    let refusal_error = KemError::from_key_payload_mismatch(None);

    // Act
    let member_debug = format!("{member_error:?}");
    let member_display = member_error.to_string();
    let refusal_debug = format!("{refusal_error:?}");
    let refusal_display = refusal_error.to_string();
    let member_std_source = member_error
        .source()
        .and_then(|src| src.downcast_ref::<SampleKemMemberError>());
    let refusal_std_source = refusal_error.source();

    // Assert
    assert!(member_debug.contains("value_refusal"));
    assert!(member_debug.contains("BonehBoyenBls12_381Asset"));
    assert!(!member_debug.contains("KEM_ERROR_SECRET_CANARY_BYTES_32"));
    assert!(member_display.contains("value_refusal"));
    assert!(member_display.contains("inner collaborator failure"));
    assert!(member_display.contains("issuance_secret_boneh_boyen_bls12_381_asset"));
    assert!(!member_display.contains("KEM_ERROR_SECRET_CANARY_BYTES_32"));
    assert!(
        refusal_debug.contains("key_payload_mismatch")
            || refusal_debug.contains("KeyPayloadMismatch")
    );
    assert!(refusal_display.contains("value_refusal"));
    assert!(refusal_display.contains("key_payload_mismatch"));
    assert_eq!(
        member_std_source,
        Some(&SampleKemMemberError::InnerCollaboratorFailure)
    );
    assert!(refusal_std_source.is_none());
} // kem_error_formats_secret_free_diagnostics_and_surfaces_std_error_source

/// Covers: CR-08, BRANCH-KEM-ERROR-TEST-OUTER-EQUALITY
/// Contract: under test-support configuration, PartialEq on KemError and KemErrorParts compares disposition, outer cause, and constant-time single-use wrapper equality.
/// Arrange: build matching and differing KemError and KemErrorParts values across disposition, opaque member source vs refusal detail causes, and single-use wrapper payloads via build_kem_error and build_kem_error_parts.
/// Act: compare matching and differing pairs via PartialEq on KemError and KemErrorParts and dismantle default build_kem_error via into_parts.
/// Assert: matching outer disposition, cause arm, and wrapper compare equal (even across distinct opaque member error variants), while differing disposition, cause detail, or wrapper payload compare unequal.
#[test]
fn kem_error_and_parts_compare_outer_equality_across_disposition_cause_and_single_use_payload() {
    // Arrange
    let default_error_left = build_kem_error(KemErrorOverrides::default());
    let default_error_right = build_kem_error(KemErrorOverrides {
        cause: Some(KemErrorCause::from_member_error(
            SampleKemMemberError::InnerCollaboratorFailure,
        )),
        ..Default::default()
    });
    let different_disposition = build_kem_error(KemErrorOverrides {
        disposition: Some(KemDisposition::PreEffectFailure),
        ..Default::default()
    });
    let different_cause = build_kem_error(KemErrorOverrides {
        cause: Some(KemErrorCause::RefusalDetail(
            KemRefusalDetail::KeyPayloadMismatch,
        )),
        ..Default::default()
    });
    let different_wrapper = build_kem_error(KemErrorOverrides {
        unconsumed_single_use: Some(Some(build_kem_unconsumed_input_for_kind(
            KemSingleUseProductKind::Credential,
        ))),
        ..Default::default()
    });
    let without_wrapper = build_kem_error(KemErrorOverrides {
        unconsumed_single_use: Some(None),
        ..Default::default()
    });

    let default_parts = build_kem_error_parts(KemErrorPartsOverrides::default());
    let post_effect_error = build_kem_error(KemErrorOverrides {
        disposition: Some(KemDisposition::SettledPostEffectFailure),
        ..Default::default()
    });
    let post_effect_parts = build_kem_error_parts(KemErrorPartsOverrides {
        disposition: Some(KemDisposition::SettledPostEffectFailure),
        ..Default::default()
    });

    // Act & Assert
    assert_eq!(default_error_left, default_error_right);
    assert_ne!(default_error_left, different_disposition);
    assert_ne!(default_error_left, different_cause);
    assert_ne!(default_error_left, different_wrapper);
    assert_ne!(default_error_left, without_wrapper);
    assert_eq!(default_error_left.into_parts(), default_parts);
    assert_eq!(post_effect_error.into_parts(), post_effect_parts);
} // kem_error_and_parts_compare_outer_equality_across_disposition_cause_and_single_use_payload
