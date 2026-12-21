//! Unit tests for secret-free `Debug`/`Display`, `Error::source`, and test-configuration constant-time `PartialEq`/`Eq` in [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseCommitErrorOverrides, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseScope, SingleUseWrapperConstructorParamsOverrides,
    SingleUseWrapperError, build_public_single_use_wrapper, build_single_use_commit_error,
    build_single_use_wrapper,
};

use crate::declaration::RedirectDeclarationError;

use super::interface::{
    RedirectDisposition, RedirectError, RedirectErrorAdmissionError, RedirectErrorCause,
    RedirectErrorConstructorParams, RedirectErrorDomain, RedirectErrorParts,
    RedirectErrorSingleUseSplit, RedirectErrorValidationError, RedirectLiveRefusalDetail,
    RedirectPostCustodyDisposition, RedirectPreEffectDisposition, RedirectReceiptSlot,
    RedirectRefusalDetail, RedirectReplayDisposition,
};
use super::mock::{
    RedirectErrorConstructorParamsOverrides, RedirectErrorPartsOverrides,
    RedirectErrorSingleUseSplitOverrides, RedirectPostCustodyMemberErrorParamsOverrides,
    RedirectPreEffectMemberErrorParamsOverrides, RedirectPreEffectRefusalDetailParamsOverrides,
    RedirectReplayedFailureParamsOverrides, RedirectSingleUseCommitErrorParamsOverrides,
    SampleRedirectMemberError, SampleRedirectMemberErrorOverrides, build_redirect_error,
    build_redirect_error_constructor_params, build_redirect_error_parts,
    build_redirect_error_single_use_split, build_redirect_post_custody_member_error_params,
    build_redirect_pre_effect_member_error_params, build_redirect_pre_effect_refusal_detail_params,
    build_redirect_replayed_failure_params, build_redirect_single_use_commit_error_params,
    build_sample_redirect_member_error,
};

/// Covers: SI-07, IC-06, XA-04, BRANCH-ERROR-DEBUG-AND-DISPLAY-SECRET-FREE
/// Contract: Debug and Display across RedirectErrorAdmissionError, RedirectLiveRefusalDetail, RedirectRefusalDetail, RedirectErrorCause, RedirectError, and RedirectErrorValidationError emit canonical names and form descriptors alone and never leak raw secret or single-use payload bytes.
/// Arrange: secret-backed and public SingleUseWrapper fixtures carrying ASCII sentinels "RAW_SECRET_TOKEN" and "RAW_PUBLIC_NONCE", plus instances of all six formatted error/detail types.
/// Act: format every value via Debug and Display.
/// Assert: outputs include canonical spellings and descriptor metadata and exclude both ASCII sentinel byte sequences.
#[test]
fn debug_and_display_render_canonical_metadata_without_raw_payload_bytes() {
    // Arrange
    let secret_sentinel = "RAW_SECRET_TOKEN";
    let public_sentinel = "RAW_PUBLIC_NONCE";
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 16,
    };
    let secret_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::AssetScoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(secret_sentinel.as_bytes().to_vec()),
            },
        ))),
    });
    let public_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };

    let admission_name = RedirectErrorAdmissionError::UnrecognizedIdentifierName {
        domain: RedirectErrorDomain::Disposition,
        unrecognized_name: "bad_disp".to_owned(),
    };
    let admission_tag = RedirectErrorAdmissionError::OutOfRangeIdentifierTag {
        domain: RedirectErrorDomain::ReceiptSlot,
        tag: 0_u8,
    };
    let live_detail = RedirectLiveRefusalDetail::ReceiptFormRefusal {
        expected_slot: RedirectReceiptSlot::InputConsentNonce,
        declaration_error: Some(RedirectDeclarationError::UnexpectedPriorSnapshotForApply),
    };
    let replayed_detail = RedirectRefusalDetail::ReplayedFailure {
        outcome: build_observed_settlement_outcome(
            ObservedSettlementOutcomeConstructorParamsOverrides::default(),
        ),
    };
    let cause_detail = RedirectErrorCause::RefusalDetail(replayed_detail.clone());
    let err_with_secret = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: None,
        unconsumed_single_use: Some(Some(secret_wrapper)),
    });
    let validation_post = RedirectErrorValidationError::PostCustodyCarriesSingleUse {
        disposition: RedirectDisposition::SettledPostEffectFailure,
        unconsumed_single_use: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(public_form),
                material: Some(SingleUseMaterial::Public(
                    public_sentinel.as_bytes().to_vec(),
                )),
            },
        ),
    };
    let validation_replay_su = RedirectErrorValidationError::ReplayedFailureCarriesSingleUse {
        unconsumed_single_use: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(public_form),
                material: Some(SingleUseMaterial::Public(
                    public_sentinel.as_bytes().to_vec(),
                )),
            },
        ),
    };
    let validation_replay_disp = RedirectErrorValidationError::InvalidReplayedFailureDisposition {
        disposition: RedirectDisposition::AmbiguousInFlightFailure,
    };

    // Act
    let rendered = [
        format!("{admission_name:?}"),
        format!("{admission_name}"),
        format!("{admission_tag:?}"),
        format!("{admission_tag}"),
        format!("{live_detail:?}"),
        format!("{live_detail}"),
        format!("{replayed_detail:?}"),
        format!("{replayed_detail}"),
        format!("{cause_detail:?}"),
        format!("{cause_detail}"),
        format!("{err_with_secret:?}"),
        format!("{err_with_secret}"),
        format!("{validation_post:?}"),
        format!("{validation_post}"),
        format!("{validation_replay_su:?}"),
        format!("{validation_replay_su}"),
        format!("{validation_replay_disp:?}"),
        format!("{validation_replay_disp}"),
    ];

    // Assert
    for output in &rendered {
        assert!(!output.contains(secret_sentinel));
        assert!(!output.contains(public_sentinel));
    }
    assert!(rendered[1].contains("disposition"));
    assert!(rendered[3].contains("receipt_slot"));
    assert!(rendered[5].contains("input_consent_nonce"));
    assert!(rendered[7].contains("replayed_failure"));
    assert!(rendered[9].contains("refusal_detail"));
    assert!(rendered[11].contains("pre_effect_failure"));
    assert!(rendered[11].contains("wrapping_key"));
    assert!(rendered[13].contains("settled_post_effect_failure"));
    assert!(rendered[15].contains("replayed_failure"));
    assert!(rendered[17].contains("ambiguous_in_flight_failure"));
} // debug_and_display_render_canonical_metadata_without_raw_payload_bytes

/// Covers: SI-07, IC-06, XA-04, BRANCH-ERROR-TRAIT-SOURCE-CHAIN
/// Contract: RedirectError::source returns Some(member) on MemberSource, Some(decl_err) on ReceiptFormRefusal with declaration_error, and None on all other refusal details (including ReplayedFailure), while RedirectErrorAdmissionError::source and RedirectErrorValidationError::source return None.
/// Arrange: MemberSource, ReceiptFormRefusal(Some), ReceiptFormRefusal(None), ReplayedFailure, LiveLeaseConflict, RedirectErrorAdmissionError, and RedirectErrorValidationError values.
/// Act: evaluate std::error::Error::source on every value.
/// Assert: MemberSource downcasts to SampleRedirectMemberError, ReceiptFormRefusal(Some) downcasts to RedirectDeclarationError, and every other value returns None.
#[test]
fn error_trait_source_matches_member_declaration_and_none_contracts() {
    // Arrange
    let member = build_sample_redirect_member_error(SampleRedirectMemberErrorOverrides::default());
    let member_err = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: Some(RedirectErrorCause::MemberSource(Box::new(member.clone()))),
        unconsumed_single_use: Some(None),
    });
    let decl_err = RedirectDeclarationError::NonIrreversibleDeclaration;
    let receipt_with_decl = RedirectError::from_pre_effect_refusal_detail(
        build_redirect_pre_effect_refusal_detail_params(
            RedirectPreEffectRefusalDetailParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                detail: Some(RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: RedirectReceiptSlot::InputScopeTarget,
                    declaration_error: Some(decl_err.clone()),
                }),
                unconsumed_single_use: Some(None),
            },
        ),
    );
    let receipt_without_decl = RedirectError::from_pre_effect_refusal_detail(
        build_redirect_pre_effect_refusal_detail_params(
            RedirectPreEffectRefusalDetailParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                detail: Some(RedirectLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: RedirectReceiptSlot::ExecutionIdempotencyScope,
                    declaration_error: None,
                }),
                unconsumed_single_use: Some(None),
            },
        ),
    );
    let replayed = RedirectError::from_replayed_failure(build_redirect_replayed_failure_params(
        RedirectReplayedFailureParamsOverrides {
            disposition: Some(RedirectReplayDisposition::SettledPostEffectFailure),
            outcome: None,
        },
    ));
    let lease_conflict = RedirectError::from_pre_effect_refusal_detail(
        build_redirect_pre_effect_refusal_detail_params(
            RedirectPreEffectRefusalDetailParamsOverrides {
                disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
                detail: Some(RedirectLiveRefusalDetail::LiveLeaseConflict),
                unconsumed_single_use: Some(None),
            },
        ),
    );
    let admission_err = RedirectErrorAdmissionError::OutOfRangeIdentifierTag {
        domain: RedirectErrorDomain::Disposition,
        tag: 99_u8,
    };
    let validation_err = RedirectErrorValidationError::InvalidReplayedFailureDisposition {
        disposition: RedirectDisposition::PreEffectFailure,
    };

    // Act
    let member_src = member_err
        .source()
        .and_then(|s| s.downcast_ref::<SampleRedirectMemberError>())
        .cloned();
    let decl_src = receipt_with_decl
        .source()
        .and_then(|s| s.downcast_ref::<RedirectDeclarationError>())
        .cloned();
    let none_sources = [
        receipt_without_decl.source().is_none(),
        replayed.source().is_none(),
        lease_conflict.source().is_none(),
        admission_err.source().is_none(),
        validation_err.source().is_none(),
    ];

    // Assert
    assert_eq!(member_src, Some(member));
    assert_eq!(decl_src, Some(decl_err));
    assert_eq!(none_sources, [true, true, true, true, true]);
} // error_trait_source_matches_member_declaration_and_none_contracts

/// Covers: SI-07, IC-06, XA-04, BRANCH-TEST-OUTER-AND-SINGLE-USE-EQUALITY
/// Contract: under test/test-support configuration, PartialEq on RedirectError, RedirectErrorValidationError, single-use params, split, and parts compares disposition, structural cause, and constant-time SingleUseWrapper bytes, while post-custody member params compare disposition structurally.
/// Arrange: matching and single-byte-differing SingleUseWrapper fixtures across RedirectError, RedirectErrorValidationError, constructor/member/commit params, split, and parts structs.
/// Act: evaluate == and != across identical and differing pairs.
/// Assert: identical pairs return true while any difference in disposition, cause, or single-use payload bytes returns false.
#[test]
fn test_configuration_equality_checks_disposition_cause_and_single_use_bytes() {
    // Arrange
    let presence_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let err_a = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: None,
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0x11_u8; 16])),
            },
        ))),
    });
    let err_b = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: None,
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0x11_u8; 16])),
            },
        ))),
    });
    let err_diff_bytes = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: None,
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0x12_u8; 16])),
            },
        ))),
    });
    let err_diff_disp = build_redirect_error(RedirectErrorConstructorParamsOverrides {
        disposition: Some(RedirectDisposition::ValueRefusal),
        cause: None,
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0x11_u8; 16])),
            },
        ))),
    });

    let params_a: RedirectErrorConstructorParams =
        build_redirect_error_constructor_params(RedirectErrorConstructorParamsOverrides {
            disposition: Some(RedirectDisposition::ValueRefusal),
            cause: None,
            unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(presence_form),
                    material: Some(SingleUseMaterial::Public(vec![0x21_u8; 16])),
                },
            ))),
        });
    let params_b =
        build_redirect_error_constructor_params(RedirectErrorConstructorParamsOverrides {
            disposition: Some(RedirectDisposition::ValueRefusal),
            cause: None,
            unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(presence_form),
                    material: Some(SingleUseMaterial::Public(vec![0x22_u8; 16])),
                },
            ))),
        });

    let pre_member_a = build_redirect_pre_effect_member_error_params(
        RedirectPreEffectMemberErrorParamsOverrides {
            disposition: Some(RedirectPreEffectDisposition::PreEffectFailure),
            member_source: Some(Box::new(build_sample_redirect_member_error(
                SampleRedirectMemberErrorOverrides {
                    code: Some(1_u16),
                    message: None,
                },
            ))),
            unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(presence_form),
                    material: Some(SingleUseMaterial::Public(vec![0x31_u8; 16])),
                },
            ))),
        },
    );
    let pre_member_b = build_redirect_pre_effect_member_error_params(
        RedirectPreEffectMemberErrorParamsOverrides {
            disposition: Some(RedirectPreEffectDisposition::PreEffectFailure),
            member_source: Some(Box::new(build_sample_redirect_member_error(
                SampleRedirectMemberErrorOverrides {
                    code: Some(2_u16),
                    message: None,
                },
            ))),
            unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(presence_form),
                    material: Some(SingleUseMaterial::Public(vec![0x31_u8; 16])),
                },
            ))),
        },
    );
    let pre_member_diff = build_redirect_pre_effect_member_error_params(
        RedirectPreEffectMemberErrorParamsOverrides {
            disposition: Some(RedirectPreEffectDisposition::PreEffectFailure),
            member_source: None,
            unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(presence_form),
                    material: Some(SingleUseMaterial::Public(vec![0x32_u8; 16])),
                },
            ))),
        },
    );

    let post_member_a = build_redirect_post_custody_member_error_params(
        RedirectPostCustodyMemberErrorParamsOverrides {
            disposition: Some(RedirectPostCustodyDisposition::SettledPostEffectFailure),
            member_source: Some(Box::new(build_sample_redirect_member_error(
                SampleRedirectMemberErrorOverrides {
                    code: Some(10_u16),
                    message: None,
                },
            ))),
        },
    );
    let post_member_b = build_redirect_post_custody_member_error_params(
        RedirectPostCustodyMemberErrorParamsOverrides {
            disposition: Some(RedirectPostCustodyDisposition::SettledPostEffectFailure),
            member_source: Some(Box::new(build_sample_redirect_member_error(
                SampleRedirectMemberErrorOverrides {
                    code: Some(20_u16),
                    message: None,
                },
            ))),
        },
    );
    let post_member_diff = build_redirect_post_custody_member_error_params(
        RedirectPostCustodyMemberErrorParamsOverrides {
            disposition: Some(RedirectPostCustodyDisposition::AmbiguousInFlightFailure),
            member_source: None,
        },
    );

    let commit_a = build_redirect_single_use_commit_error_params(
        RedirectSingleUseCommitErrorParamsOverrides {
            disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
            commit_error: Some(build_single_use_commit_error(
                SingleUseCommitErrorOverrides {
                    reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                        scope: SingleUseScope::Unscoped,
                    }),
                    unconsumed: Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(presence_form),
                            material: Some(SingleUseMaterial::Public(vec![0x41_u8; 16])),
                        },
                    )),
                },
            )),
        },
    );
    let commit_b = build_redirect_single_use_commit_error_params(
        RedirectSingleUseCommitErrorParamsOverrides {
            disposition: Some(RedirectPreEffectDisposition::ValueRefusal),
            commit_error: Some(build_single_use_commit_error(
                SingleUseCommitErrorOverrides {
                    reason: Some(SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
                        scope: SingleUseScope::Unscoped,
                    }),
                    unconsumed: Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(presence_form),
                            material: Some(SingleUseMaterial::Public(vec![0x42_u8; 16])),
                        },
                    )),
                },
            )),
        },
    );

    let split_a: RedirectErrorSingleUseSplit =
        build_redirect_error_single_use_split(RedirectErrorSingleUseSplitOverrides {
            error: None,
            unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(presence_form),
                    material: Some(SingleUseMaterial::Public(vec![0x51_u8; 16])),
                },
            ))),
        });
    let split_b = build_redirect_error_single_use_split(RedirectErrorSingleUseSplitOverrides {
        error: None,
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0x52_u8; 16])),
            },
        ))),
    });

    let parts_a: RedirectErrorParts = build_redirect_error_parts(RedirectErrorPartsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: None,
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0x61_u8; 16])),
            },
        ))),
    });
    let parts_b = build_redirect_error_parts(RedirectErrorPartsOverrides {
        disposition: Some(RedirectDisposition::PreEffectFailure),
        cause: None,
        unconsumed_single_use: Some(Some(build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0x62_u8; 16])),
            },
        ))),
    });

    let val_a = RedirectErrorValidationError::ReplayedFailureCarriesSingleUse {
        unconsumed_single_use: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0x71_u8; 16])),
            },
        ),
    };
    let val_b = RedirectErrorValidationError::ReplayedFailureCarriesSingleUse {
        unconsumed_single_use: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: Some(SingleUseMaterial::Public(vec![0x72_u8; 16])),
            },
        ),
    };

    // Act
    let results = [
        err_a == err_b,
        err_a != err_diff_bytes,
        err_a != err_diff_disp,
        params_a != params_b,
        pre_member_a == pre_member_b,
        pre_member_a != pre_member_diff,
        post_member_a == post_member_b,
        post_member_a != post_member_diff,
        commit_a != commit_b,
        split_a != split_b,
        parts_a != parts_b,
        val_a != val_b,
    ];

    // Assert
    assert_eq!(results, [true; 12]);
} // test_configuration_equality_checks_disposition_cause_and_single_use_bytes
