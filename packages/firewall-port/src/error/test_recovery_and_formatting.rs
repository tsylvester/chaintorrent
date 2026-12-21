//! Unit tests for single-use presence inspection/recovery, `KMAC256` keyed digesting, outer equality on [`FirewallError`] and [`FirewallErrorParts`], and secret-free diagnostics.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, ObservedServiceSettlementConstructorParamsOverrides,
    ObservedSettlementFactKind, ObservedSettlementOutcomeConstructorParamsOverrides,
    build_fencing_token, build_observed_service_settlement, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::SecretWrapperError;
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseWrapperError,
};

use crate::declaration::{
    FIREWALL_PRESENCE_NONCE_BYTES, FIREWALL_PRESENCE_NONCE_WIDE_BYTES, FirewallActivePresenceForm,
    FirewallDeclarationError, FirewallIdentifier, FirewallPresenceNonceConstructorParamsOverrides,
    FirewallPresenceSlotFormDescriptor, build_firewall_presence_nonce,
};

use super::interface::{
    FirewallDisposition, FirewallError, FirewallErrorCause, FirewallErrorConstructionError,
    FirewallErrorDomain, FirewallPostCustodyDisposition, FirewallPreEffectRefusalDetail,
    FirewallReceiptSlot, FirewallRefusalDetail,
};
use super::mock::{
    FirewallErrorConstructorParamsOverrides, FirewallErrorPartsOverrides,
    FirewallPostCustodyRefusalParamsOverrides, FirewallReplayedFailureParamsOverrides,
    FirewallUnconsumedDigestParamsOverrides, SampleFirewallMemberErrorOverrides,
    build_boxed_firewall_member_error, build_firewall_error, build_firewall_error_parts,
    build_firewall_post_custody_refusal_params, build_firewall_replayed_failure_params,
    build_firewall_unconsumed_digest_params,
};

/// Covers: SI-19, XA-04@v2, BRANCH-ERROR-UNCONSUMED-PRESENCE-SOME@v2, BRANCH-ERROR-UNCONSUMED-PRESENCE-NONE@v2
/// Contract: FirewallError projects active_form, slot_form, and SingleUseFormDescriptor non-consumingly through boxed storage and unboxes FirewallPresenceNonce via into_unconsumed_presence_nonce and into_parts when present, while reporting false/None across absent, post-custody, and replayed-failure states.
/// Arrange: pre-effect member and refusal FirewallError instances holding 64-byte FirewallPresenceNonce fixtures alongside absent pre-effect, post-custody member, post-custody refusal, and replayed-failure FirewallError instances.
/// Act: query all non-consuming presence accessors and consume each error via into_unconsumed_presence_nonce or into_parts.
/// Assert: present errors expose matching form descriptors and move out the exact constant-time-equal FirewallPresenceNonce; absent/post-custody/replayed errors return false and None everywhere across both consuming extractors.
#[test]
fn unconsumed_presence_inspection_and_consuming_recovery_match_present_and_absent_states() {
    // Arrange
    let wide = FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64;
    let nonce_bytes = [0x7B_u8; FIREWALL_PRESENCE_NONCE_WIDE_BYTES];
    let expected_nonce_direct =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(wide),
            nonce_bytes: Some(nonce_bytes.to_vec()),
        });
    let expected_nonce_parts =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(wide),
            nonce_bytes: Some(nonce_bytes.to_vec()),
        });
    let expected_nonce_member_parts =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            slot_form: Some(wide),
            nonce_bytes: Some(nonce_bytes.to_vec()),
        });
    let error_for_nonce = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        disposition: Some(FirewallDisposition::PreEffectFailure),
        unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                slot_form: Some(wide),
                nonce_bytes: Some(nonce_bytes.to_vec()),
            },
        ))),
        ..Default::default()
    });
    let error_for_member_parts = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        disposition: Some(FirewallDisposition::PreEffectFailure),
        unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                slot_form: Some(wide),
                nonce_bytes: Some(nonce_bytes.to_vec()),
            },
        ))),
        ..Default::default()
    });
    let expected_member_parts = build_firewall_error_parts(FirewallErrorPartsOverrides {
        disposition: Some(FirewallDisposition::PreEffectFailure),
        unconsumed_presence_nonce: Some(Some(expected_nonce_member_parts)),
        ..Default::default()
    });
    let error_for_parts = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        disposition: Some(FirewallDisposition::ValueRefusal),
        cause: Some(FirewallErrorCause::RefusalDetail(
            FirewallRefusalDetail::ReceiptFormRefusal {
                slot: FirewallReceiptSlot::InvocationEnvelope,
            },
        )),
        unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                slot_form: Some(wide),
                nonce_bytes: Some(nonce_bytes.to_vec()),
            },
        ))),
    });
    let expected_parts = build_firewall_error_parts(FirewallErrorPartsOverrides {
        disposition: Some(FirewallDisposition::ValueRefusal),
        cause: Some(FirewallErrorCause::RefusalDetail(
            FirewallRefusalDetail::ReceiptFormRefusal {
                slot: FirewallReceiptSlot::InvocationEnvelope,
            },
        )),
        unconsumed_presence_nonce: Some(Some(expected_nonce_parts)),
    });
    let absent_errors = [
        build_firewall_error(FirewallErrorConstructorParamsOverrides {
            disposition: Some(FirewallDisposition::PreEffectFailure),
            unconsumed_presence_nonce: Some(None),
            ..Default::default()
        }),
        build_firewall_error(FirewallErrorConstructorParamsOverrides {
            disposition: Some(FirewallDisposition::SettledPostEffectFailure),
            ..Default::default()
        }),
        FirewallError::from_post_custody_refusal(build_firewall_post_custody_refusal_params(
            Default::default(),
        )),
        FirewallError::from_replayed_failure(build_firewall_replayed_failure_params(
            Default::default(),
        )),
    ];

    let absent_parts_cases = [
        (
            build_firewall_error(FirewallErrorConstructorParamsOverrides {
                disposition: Some(FirewallDisposition::SettledPostEffectFailure),
                ..Default::default()
            }),
            build_firewall_error_parts(FirewallErrorPartsOverrides {
                disposition: Some(FirewallDisposition::SettledPostEffectFailure),
                unconsumed_presence_nonce: Some(None),
                ..Default::default()
            }),
        ),
        (
            FirewallError::from_post_custody_refusal(build_firewall_post_custody_refusal_params(
                Default::default(),
            )),
            build_firewall_error_parts(FirewallErrorPartsOverrides {
                disposition: Some(FirewallDisposition::SettledPostEffectFailure),
                cause: Some(FirewallErrorCause::RefusalDetail(
                    FirewallRefusalDetail::AlreadyClaimedSingleUseOutput,
                )),
                unconsumed_presence_nonce: Some(None),
            }),
        ),
        (
            FirewallError::from_replayed_failure(build_firewall_replayed_failure_params(
                Default::default(),
            )),
            build_firewall_error_parts(FirewallErrorPartsOverrides {
                disposition: Some(FirewallDisposition::SettledPostEffectFailure),
                cause: Some(FirewallErrorCause::RefusalDetail(
                    FirewallRefusalDetail::ReplayedFailure {
                        outcome: build_observed_settlement_outcome(Default::default()),
                    },
                )),
                unconsumed_presence_nonce: Some(None),
            }),
        ),
    ];

    // Act
    let has_nonce = error_for_nonce.has_unconsumed_presence_nonce();
    let borrowed_eq = error_for_nonce.unconsumed_presence_nonce() == Some(&expected_nonce_direct);
    let active_form = error_for_nonce.unconsumed_presence_active_form();
    let slot_form = error_for_nonce.unconsumed_presence_slot_form();
    let single_use_form = error_for_nonce.unconsumed_single_use_form_descriptor();
    let recovered_nonce = error_for_nonce.into_unconsumed_presence_nonce();
    let actual_member_parts = error_for_member_parts.into_parts();
    let actual_parts = error_for_parts.into_parts();

    // Assert
    assert!(has_nonce);
    assert!(borrowed_eq);
    assert_eq!(
        active_form,
        Some(FirewallActivePresenceForm::SingleUsePresenceNonce64)
    );
    assert_eq!(
        slot_form,
        Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64)
    );
    assert_eq!(
        single_use_form,
        Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: FIREWALL_PRESENCE_NONCE_WIDE_BYTES,
        })
    );
    assert_eq!(recovered_nonce, Some(expected_nonce_direct));
    assert_eq!(actual_member_parts, expected_member_parts);
    assert_eq!(actual_parts, expected_parts);

    for (absent_parts_error, expected_absent_parts) in absent_parts_cases {
        // Act
        let absent_parts = absent_parts_error.into_parts();

        // Assert
        assert_eq!(absent_parts, expected_absent_parts);
        assert_eq!(absent_parts.unconsumed_presence_nonce, None);
    }

    for absent_error in absent_errors {
        // Act
        let absent_has = absent_error.has_unconsumed_presence_nonce();
        let absent_borrow = absent_error.unconsumed_presence_nonce().is_some();
        let absent_active = absent_error.unconsumed_presence_active_form();
        let absent_slot = absent_error.unconsumed_presence_slot_form();
        let absent_single_use = absent_error.unconsumed_single_use_form_descriptor();
        let absent_recovered = absent_error.into_unconsumed_presence_nonce();

        // Assert
        assert!(!absent_has);
        assert!(!absent_borrow);
        assert_eq!(absent_active, None);
        assert_eq!(absent_slot, None);
        assert_eq!(absent_single_use, None);
        assert_eq!(absent_recovered, None);
    }
} // unconsumed_presence_inspection_and_consuming_recovery_match_present_and_absent_states

/// Covers: SI-19, XA-04@v2, BRANCH-ERROR-UNCONSUMED-KEYED-DIGEST-NONE, BRANCH-ERROR-UNCONSUMED-KEYED-DIGEST-REFUSAL, BRANCH-ERROR-UNCONSUMED-KEYED-DIGEST-VALID
/// Contract: unconsumed_presence_keyed_digest returns Ok(None) without checking digest_key bounds when absent, surfaces FirewallDeclarationError unchanged on empty digest_key while leaving self intact, and computes a matching 64-byte KMAC256 KeyedDigest when present with valid bounds.
/// Arrange: one post-custody FirewallError (no nonce) and one pre-effect FirewallError holding a known 32-byte FirewallPresenceNonce alongside an identical reference FirewallPresenceNonce.
/// Act: call unconsumed_presence_keyed_digest with an empty key on both errors and with a valid key and context on the present error.
/// Assert: absent error returns Ok(None) even with empty key, present error with empty key returns the exact whole SecretWrapper(EmptyDigestKey) refusal leaving the nonce intact, and valid bounds produce Ok(Some(expected_digest)).
#[test]
fn unconsumed_presence_keyed_digest_handles_absent_invalid_bounds_and_valid_digest() {
    // Arrange
    let nonce_bytes = vec![0x42_u8; FIREWALL_PRESENCE_NONCE_BYTES];
    let reference_nonce =
        build_firewall_presence_nonce(FirewallPresenceNonceConstructorParamsOverrides {
            nonce_bytes: Some(nonce_bytes.clone()),
            ..Default::default()
        });
    let present_error = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        disposition: Some(FirewallDisposition::PreEffectFailure),
        unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(nonce_bytes),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let absent_error = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        disposition: Some(FirewallDisposition::SettledPostEffectFailure),
        ..Default::default()
    });
    let empty_params = build_firewall_unconsumed_digest_params(
        b"",
        b"ctx",
        FirewallUnconsumedDigestParamsOverrides,
    );
    let valid_key = b"chaintorrent-firewall-error-digest-key-01";
    let valid_ctx = b"retry-audit-context";
    let valid_params = build_firewall_unconsumed_digest_params(
        valid_key,
        valid_ctx,
        FirewallUnconsumedDigestParamsOverrides,
    );
    let expected_digest = reference_nonce.keyed_digest(valid_key, valid_ctx);

    // Act
    let absent_result = absent_error.unconsumed_presence_keyed_digest(empty_params);
    let refusal_result = present_error.unconsumed_presence_keyed_digest(empty_params);
    let valid_result = present_error.unconsumed_presence_keyed_digest(valid_params);
    let still_present = present_error.has_unconsumed_presence_nonce();

    // Assert
    assert_eq!(absent_result, Ok(None));
    assert_eq!(
        refusal_result,
        Err(FirewallDeclarationError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(SecretWrapperError::EmptyDigestKey),
        ))
    );
    assert!(still_present);
    assert!(valid_result.as_ref().is_ok_and(Option::is_some));
    assert_eq!(valid_result, expected_digest.map(Some));
} // unconsumed_presence_keyed_digest_handles_absent_invalid_bounds_and_valid_digest

/// Covers: SI-19, XA-04@v2, BRANCH-ERROR-OUTER-EQUALITY-MATCH, BRANCH-ERROR-OUTER-EQUALITY-MISMATCH
/// Contract: PartialEq/Eq on FirewallError and FirewallErrorParts matches identical dispositions, outer-equal causes (ignoring opaque member-source payloads), and constant-time-equal unconsumed presence nonces, while rejecting any disposition, cause, presence-option, form, or nonce-byte mismatch.
/// Arrange: baseline pre-effect member FirewallError and FirewallErrorParts alongside matching distinct-payload peer and mismatches across disposition, cause arm, refusal detail, nonce presence, nonce form, and nonce content byte.
/// Act: compare matching and mismatched FirewallError and FirewallErrorParts pairs via PartialEq.
/// Assert: matching outer pairs compare equal while every single-dimension mismatch compares unequal.
#[test]
fn outer_equality_matches_opaque_member_sources_and_rejects_outer_or_nonce_mismatches() {
    // Arrange
    let baseline_bytes = [0x2A_u8; FIREWALL_PRESENCE_NONCE_BYTES];
    let mut flipped_bytes = baseline_bytes;
    flipped_bytes[0] ^= 0x01_u8;

    let base_error = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        cause: Some(FirewallErrorCause::MemberSource(
            build_boxed_firewall_member_error(SampleFirewallMemberErrorOverrides {
                reason_code: Some(101),
                detail_label: Some("first_backend".to_owned()),
            }),
        )),
        ..Default::default()
    });
    let matching_peer = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        cause: Some(FirewallErrorCause::MemberSource(
            build_boxed_firewall_member_error(SampleFirewallMemberErrorOverrides {
                reason_code: Some(202),
                detail_label: Some("second_backend".to_owned()),
            }),
        )),
        ..Default::default()
    });
    let diff_disposition = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        disposition: Some(FirewallDisposition::ValueRefusal),
        ..Default::default()
    });
    let diff_cause_arm = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        cause: Some(FirewallErrorCause::RefusalDetail(
            FirewallRefusalDetail::LiveLeaseConflict,
        )),
        ..Default::default()
    });
    let matching_refusal_peer = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        cause: Some(FirewallErrorCause::RefusalDetail(
            FirewallRefusalDetail::LiveLeaseConflict,
        )),
        ..Default::default()
    });
    let diff_refusal_detail = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        cause: Some(FirewallErrorCause::RefusalDetail(
            FirewallRefusalDetail::KeyPayloadMismatch,
        )),
        ..Default::default()
    });
    let diff_presence_none = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        unconsumed_presence_nonce: Some(None),
        ..Default::default()
    });
    let diff_presence_form = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                slot_form: Some(FirewallPresenceSlotFormDescriptor::SingleUsePresenceNonce64),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let nonce_base_error = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(baseline_bytes.to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let diff_presence_byte = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(flipped_bytes.to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let parts_a = build_firewall_error_parts(FirewallErrorPartsOverrides {
        cause: Some(FirewallErrorCause::MemberSource(
            build_boxed_firewall_member_error(SampleFirewallMemberErrorOverrides {
                reason_code: Some(1),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let parts_b = build_firewall_error_parts(FirewallErrorPartsOverrides {
        cause: Some(FirewallErrorCause::MemberSource(
            build_boxed_firewall_member_error(SampleFirewallMemberErrorOverrides {
                reason_code: Some(2),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let nonce_parts_base = build_firewall_error_parts(FirewallErrorPartsOverrides {
        unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(baseline_bytes.to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });
    let parts_mismatch = build_firewall_error_parts(FirewallErrorPartsOverrides {
        unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(flipped_bytes.to_vec()),
                ..Default::default()
            },
        ))),
        ..Default::default()
    });

    // Act
    let member_eq = base_error == matching_peer;
    let refusal_eq = diff_cause_arm == matching_refusal_peer;
    let parts_eq = parts_a == parts_b;

    // Assert
    assert!(member_eq);
    assert!(refusal_eq);
    assert!(parts_eq);
    assert_ne!(base_error, diff_disposition);
    assert_ne!(base_error, diff_cause_arm);
    assert_ne!(diff_cause_arm, diff_refusal_detail);
    assert_ne!(base_error, diff_presence_none);
    assert_ne!(base_error, diff_presence_form);
    assert_ne!(nonce_base_error, diff_presence_byte);
    assert_ne!(nonce_parts_base, parts_mismatch);
} // outer_equality_matches_opaque_member_sources_and_rejects_outer_or_nonce_mismatches

/// Covers: SI-19, ST-06, XA-04@v2, BRANCH-REFUSAL-DETAIL-DISPLAY-DIAGNOSTIC, BRANCH-ERROR-DEBUG-AND-DISPLAY-DESCRIPTOR-ONLY, BRANCH-CONSTRUCTION-ERROR-DISPLAY-AND-SOURCE
/// Contract: Display and Debug on FirewallRefusalDetail, FirewallError, and FirewallErrorConstructionError emit canonical closed-set diagnostics without raw nonce bytes, raw observed fact bytes, or insecure firewall bypass suggestions, and FirewallErrorConstructionError::source returns None.
/// Arrange: all six FirewallRefusalDetail variants (including ReplayedFailure with a distinct raw fact sentinel), FirewallError instances with and without an identifiable presence nonce, and all three FirewallErrorConstructionError variants.
/// Act: format each value via Display and Debug and query FirewallErrorConstructionError::source().
/// Assert: every formatted diagnostic contains its expected closed-set tokens and metadata while excluding raw nonce and fact sentinel text, and construction errors return None from Error::source().
#[test]
fn diagnostics_are_descriptor_only_secret_free_and_construction_error_source_is_none() {
    // Arrange
    let fact_sentinel = b"RAW_FACT_SENTINEL_DO_NOT_EMIT";
    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides { sequence: Some(17) },
            )),
            settled_at_unix_millis: Some(1_700_000_012_345),
            observation: Some(build_observed_service_settlement(
                ObservedServiceSettlementConstructorParamsOverrides {
                    fact_kind: Some(ObservedSettlementFactKind::DeadlineElapsedUnfulfilled),
                    observed_at_unix_millis: Some(1_700_000_011_111),
                    observed_fact_bytes: Some(fact_sentinel.to_vec()),
                },
            )),
            ..Default::default()
        });
    let replayed_error = FirewallError::from_replayed_failure(
        build_firewall_replayed_failure_params(FirewallReplayedFailureParamsOverrides {
            disposition: Some(FirewallDisposition::SettledPostEffectFailure),
            outcome: Some(outcome.clone()),
        }),
    );
    let refusal_cases = [
        (
            FirewallRefusalDetail::ReceiptFormRefusal {
                slot: FirewallReceiptSlot::RuleSpec,
            },
            &["receipt_form_refusal", "rule_spec"][..],
        ),
        (
            FirewallRefusalDetail::UnselectedIdentifier {
                identifier: FirewallIdentifier::Macos,
            },
            &["unselected_identifier", "macos"][..],
        ),
        (
            FirewallRefusalDetail::ReplayedFailure { outcome },
            &[
                "replayed_failure",
                "v1",
                "17",
                "1700000012345",
                "deadline_elapsed_unfulfilled",
                "1700000011111",
                "29",
            ][..],
        ),
        (
            FirewallRefusalDetail::LiveLeaseConflict,
            &["live_lease_conflict"][..],
        ),
        (
            FirewallRefusalDetail::KeyPayloadMismatch,
            &["key_payload_mismatch"][..],
        ),
        (
            FirewallRefusalDetail::AlreadyClaimedSingleUseOutput,
            &["already_claimed_single_use_output"][..],
        ),
    ];
    let nonce_sentinel = b"SECRET_NONCE_SENTINEL_32_BYTES!!";
    let member_with_nonce = build_firewall_error(FirewallErrorConstructorParamsOverrides {
        disposition: Some(FirewallDisposition::PreEffectFailure),
        cause: Some(FirewallErrorCause::MemberSource(
            build_boxed_firewall_member_error(SampleFirewallMemberErrorOverrides {
                reason_code: Some(429),
                detail_label: Some("retry_after_consent".to_owned()),
            }),
        )),
        unconsumed_presence_nonce: Some(Some(build_firewall_presence_nonce(
            FirewallPresenceNonceConstructorParamsOverrides {
                nonce_bytes: Some(nonce_sentinel.to_vec()),
                ..Default::default()
            },
        ))),
    });
    let refusal_without_nonce = FirewallError::from_post_custody_refusal(
        build_firewall_post_custody_refusal_params(FirewallPostCustodyRefusalParamsOverrides {
            disposition: Some(FirewallPostCustodyDisposition::SettledPostEffectFailure),
            detail: Some(FirewallPreEffectRefusalDetail::AlreadyClaimedSingleUseOutput),
        }),
    );
    let construction_cases = [
        (
            FirewallErrorConstructionError::UnknownIdentifierName {
                domain: FirewallErrorDomain::RecoveryAction,
                unrecognized_name: "disable_firewall".to_owned(),
            },
            &["recovery_action", "disable_firewall"][..],
        ),
        (
            FirewallErrorConstructionError::UnconsumedPresenceOnPostCustodyDisposition {
                disposition: FirewallPostCustodyDisposition::AmbiguousInFlightFailure,
            },
            &["ambiguous_in_flight_failure"][..],
        ),
        (
            FirewallErrorConstructionError::UnconsumedPresenceOnReplayedFailure,
            &["replayed_failure"][..],
        ),
    ];

    // Act
    let refusal_displays: Vec<String> = refusal_cases
        .iter()
        .map(|(detail, _)| format!("{detail}"))
        .collect();
    let member_display = format!("{member_with_nonce}");
    let member_debug = format!("{member_with_nonce:?}");
    let refusal_display = format!("{refusal_without_nonce}");
    let refusal_debug = format!("{refusal_without_nonce:?}");
    let replayed_debug = format!("{replayed_error:?}");
    let replayed_display = format!("{replayed_error}");
    let construction_displays: Vec<String> = construction_cases
        .iter()
        .map(|(construction_error, _)| format!("{construction_error}"))
        .collect();
    let construction_sources_none: Vec<bool> = construction_cases
        .iter()
        .map(|(construction_error, _)| construction_error.source().is_none())
        .collect();

    // Assert
    for ((_, expected_tokens), rendered) in refusal_cases.iter().zip(refusal_displays.iter()) {
        for token in *expected_tokens {
            assert!(
                rendered.contains(token),
                "expected token {token:?} in {rendered:?}"
            );
        }
        assert!(!rendered.contains("RAW_FACT_SENTINEL_DO_NOT_EMIT"));
    }

    for rendered in [&member_display, &member_debug] {
        assert!(rendered.contains("firewall_port"));
        assert!(rendered.contains("pre_effect_failure"));
        assert!(rendered.contains("member_source"));
        assert!(rendered.contains("retry_pre_effect_with_recovered_inputs"));
        assert!(rendered.contains("retry_after_consent"));
        assert!(rendered.contains("single_use_presence_nonce_32"));
        assert!(!rendered.contains("SECRET_NONCE_SENTINEL"));
        assert!(!rendered.contains("disable firewall"));
    }

    for rendered in [&refusal_display, &refusal_debug] {
        assert!(rendered.contains("firewall_port"));
        assert!(rendered.contains("settled_post_effect_failure"));
        assert!(rendered.contains("refusal_detail"));
        assert!(rendered.contains("inspect_settled_outcome_or_compensate"));
        assert!(rendered.contains("none"));
    }

    for rendered in [&replayed_debug, &replayed_display] {
        assert!(rendered.contains("replayed_failure"));
        assert!(!rendered.contains("RAW_FACT_SENTINEL_DO_NOT_EMIT"));
    }

    for (((_, expected_tokens), rendered), &source_is_none) in construction_cases
        .iter()
        .zip(construction_displays.iter())
        .zip(construction_sources_none.iter())
    {
        for token in *expected_tokens {
            assert!(
                rendered.contains(token),
                "expected token {token:?} in {rendered:?}"
            );
        }
        assert!(source_is_none);
    }
} // diagnostics_are_descriptor_only_secret_free_and_construction_error_source_is_none
