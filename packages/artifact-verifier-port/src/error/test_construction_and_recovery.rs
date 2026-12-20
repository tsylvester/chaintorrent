//! Unit tests for `ArtifactVerifierError::try_new` boundary validation and consuming single-use ticket move recovery in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use crate::declaration::ArtifactVerifierIdentifier;

use super::interface::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierErrorCause,
    ArtifactVerifierRefusalDetail, ArtifactVerifierRefusalDetailKind,
    ArtifactVerifierSingleUseGuardReason, PostOrInFlightArtifactVerifierDisposition,
};
use super::mock::{
    ArtifactVerifierErrorConstructionErrorOverrides,
    ArtifactVerifierErrorConstructorParamsOverrides,
    build_artifact_verifier_error_construction_error,
    build_artifact_verifier_error_constructor_params,
};

/// Covers: XA-04, S30, BRANCH-ERROR-TRY-NEW-DISPOSITION-FORBIDS-TICKET, BRANCH-EXTRACT-UNCONSUMED-TICKET-PRESENT
/// Contract: ArtifactVerifierError::try_new refuses Some(ticket) on SettledPostEffectFailure and AmbiguousInFlightFailure, returning ArtifactVerifierErrorConstructionError with PostOrInFlightDisposition reason and moving the intact ticket back on recovery.
/// Arrange: SettledPostEffectFailure and AmbiguousInFlightFailure constructor params each carrying a secret SingleUseWrapper ticket.
/// Act: call ArtifactVerifierError::try_new across both cases.
/// Assert: both calls return Err matching the expected whole ArtifactVerifierErrorConstructionError, report the expected reason and independent SingleUseFormDescriptor literal, and extract the identical ticket via into_unconsumed_single_use_ticket().
#[test]
fn try_new_refuses_ticket_on_post_or_in_flight_dispositions_and_preserves_ticket() {
    // Arrange
    let cases = [
        (
            "settled_post_effect_forbids_ticket",
            build_artifact_verifier_error_constructor_params(
                ArtifactVerifierErrorConstructorParamsOverrides {
                    disposition: Some(ArtifactVerifierDisposition::SettledPostEffectFailure),
                    cause: None,
                    unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                secret_form: SecretFormDescriptor::VerificationSecret {
                                    declared_byte_length: 16,
                                },
                            }),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        SecretFormDescriptor::VerificationSecret {
                                            declared_byte_length: 16,
                                        },
                                    ),
                                    secret_bytes: Some(vec![0x31_u8; 16]),
                                },
                            ))),
                        },
                    ))),
                },
            ),
            PostOrInFlightArtifactVerifierDisposition::SettledPostEffect,
            0x31_u8,
        ),
        (
            "ambiguous_in_flight_forbids_ticket",
            build_artifact_verifier_error_constructor_params(
                ArtifactVerifierErrorConstructorParamsOverrides {
                    disposition: Some(ArtifactVerifierDisposition::AmbiguousInFlightFailure),
                    cause: None,
                    unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                secret_form: SecretFormDescriptor::VerificationSecret {
                                    declared_byte_length: 16,
                                },
                            }),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(
                                        SecretFormDescriptor::VerificationSecret {
                                            declared_byte_length: 16,
                                        },
                                    ),
                                    secret_bytes: Some(vec![0x32_u8; 16]),
                                },
                            ))),
                        },
                    ))),
                },
            ),
            PostOrInFlightArtifactVerifierDisposition::AmbiguousInFlight,
            0x32_u8,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(name, params, expected_post, fill_byte)| {
            (
                name,
                ArtifactVerifierError::try_new(params),
                expected_post,
                fill_byte,
            )
        })
        .collect();

    // Assert
    for (name, result, expected_post, fill_byte) in results {
        let err = result
            .expect_err("post-or-in-flight disposition must refuse attached single-use ticket");
        let expected_err = build_artifact_verifier_error_construction_error(
            ArtifactVerifierErrorConstructionErrorOverrides {
                reason: Some(
                    ArtifactVerifierSingleUseGuardReason::PostOrInFlightDisposition {
                        disposition: expected_post,
                    },
                ),
                unconsumed_single_use_ticket: Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                            secret_form: SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: 16,
                            },
                        }),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                    declared_byte_length: 16,
                                }),
                                secret_bytes: Some(vec![fill_byte; 16]),
                            },
                        ))),
                    },
                )),
            },
        );
        assert_eq!(
            err, expected_err,
            "case {name} (BRANCH-ERROR-TRY-NEW-DISPOSITION-FORBIDS-TICKET)"
        );
        assert_eq!(
            err.reason(),
            ArtifactVerifierSingleUseGuardReason::PostOrInFlightDisposition {
                disposition: expected_post,
            },
            "case {name} (BRANCH-ERROR-TRY-NEW-DISPOSITION-FORBIDS-TICKET)"
        );
        assert_eq!(
            err.unconsumed_ticket_form(),
            SingleUseFormDescriptor::Unscoped {
                secret_form: SecretFormDescriptor::VerificationSecret {
                    declared_byte_length: 16,
                },
            },
            "case {name} (BRANCH-ERROR-TRY-NEW-DISPOSITION-FORBIDS-TICKET)"
        );
        let recovered = err.into_unconsumed_single_use_ticket();
        assert_eq!(
            recovered,
            build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: 16,
                    },
                }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: 16,
                        }),
                        secret_bytes: Some(vec![fill_byte; 16]),
                    },
                ))),
            }),
            "case {name} (BRANCH-EXTRACT-UNCONSUMED-TICKET-PRESENT)"
        );
    }
} // try_new_refuses_ticket_on_post_or_in_flight_dispositions_and_preserves_ticket

/// Covers: XA-04, S30, BRANCH-ERROR-TRY-NEW-REFUSAL-DETAIL-FORBIDS-TICKET, BRANCH-EXTRACT-UNCONSUMED-TICKET-PRESENT
/// Contract: ArtifactVerifierError::try_new refuses Some(ticket) under pre-effect dispositions when cause is ReplayedFailure or AlreadyClaimedSingleUseOutput and preserves the ticket inside ArtifactVerifierErrorConstructionError.
/// Arrange: pre-effect ValueRefusal and PreEffectFailure constructor params carrying ReplayedFailure and AlreadyClaimedSingleUseOutput alongside a public SingleUseWrapper ticket.
/// Act: call ArtifactVerifierError::try_new across both cases.
/// Assert: both calls return Err matching the whole expected ArtifactVerifierErrorConstructionError with NonRecoverableRefusalDetail reason, report the independent SingleUseFormDescriptor literal, and extract the identical ticket.
#[test]
fn try_new_refuses_ticket_on_non_recoverable_refusal_details_and_preserves_ticket() {
    // Arrange
    let cases = [
        (
            "replayed_failure_forbids_ticket",
            build_artifact_verifier_error_constructor_params(
                ArtifactVerifierErrorConstructorParamsOverrides {
                    disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                    cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                        ArtifactVerifierRefusalDetail::ReplayedFailure {
                            outcome: build_observed_settlement_outcome(
                                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                            ),
                        },
                    )),
                    unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                                material_kind:
                                    PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                                declared_byte_length: 16,
                            }),
                            material: Some(SingleUseMaterial::Public(vec![0x41_u8; 16])),
                        },
                    ))),
                },
            ),
            ArtifactVerifierRefusalDetailKind::ReplayedFailure,
            0x41_u8,
        ),
        (
            "already_claimed_output_forbids_ticket",
            build_artifact_verifier_error_constructor_params(
                ArtifactVerifierErrorConstructorParamsOverrides {
                    disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
                    cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                        ArtifactVerifierRefusalDetail::AlreadyClaimedSingleUseOutput,
                    )),
                    unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                                material_kind:
                                    PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                                declared_byte_length: 16,
                            }),
                            material: Some(SingleUseMaterial::Public(vec![0x42_u8; 16])),
                        },
                    ))),
                },
            ),
            ArtifactVerifierRefusalDetailKind::AlreadyClaimedOutput,
            0x42_u8,
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(name, params, expected_kind, fill_byte)| {
            (
                name,
                ArtifactVerifierError::try_new(params),
                expected_kind,
                fill_byte,
            )
        })
        .collect();

    // Assert
    for (name, result, expected_kind, fill_byte) in results {
        let err = result
            .expect_err("non-recoverable refusal detail must refuse attached single-use ticket");
        let expected_err = build_artifact_verifier_error_construction_error(
            ArtifactVerifierErrorConstructionErrorOverrides {
                reason: Some(
                    ArtifactVerifierSingleUseGuardReason::NonRecoverableRefusalDetail {
                        detail_kind: expected_kind,
                    },
                ),
                unconsumed_single_use_ticket: Some(build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                            declared_byte_length: 16,
                        }),
                        material: Some(SingleUseMaterial::Public(vec![fill_byte; 16])),
                    },
                )),
            },
        );
        assert_eq!(
            err, expected_err,
            "case {name} (BRANCH-ERROR-TRY-NEW-REFUSAL-DETAIL-FORBIDS-TICKET)"
        );
        assert_eq!(
            err.reason(),
            ArtifactVerifierSingleUseGuardReason::NonRecoverableRefusalDetail {
                detail_kind: expected_kind,
            },
            "case {name} (BRANCH-ERROR-TRY-NEW-REFUSAL-DETAIL-FORBIDS-TICKET)"
        );
        assert_eq!(
            err.unconsumed_ticket_form(),
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 16,
            },
            "case {name} (BRANCH-ERROR-TRY-NEW-REFUSAL-DETAIL-FORBIDS-TICKET)"
        );
        let recovered = err.into_unconsumed_single_use_ticket();
        assert_eq!(
            recovered,
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 16,
                }),
                material: Some(SingleUseMaterial::Public(vec![fill_byte; 16])),
            }),
            "case {name} (BRANCH-EXTRACT-UNCONSUMED-TICKET-PRESENT)"
        );
    }
} // try_new_refuses_ticket_on_non_recoverable_refusal_details_and_preserves_ticket

/// Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-ERROR-TRY-NEW-VALID
/// Contract: ArtifactVerifierError::try_new admits None tickets for every disposition/cause and admits Some(ticket) for pre-effect MemberSource and recoverable RefusalDetail causes.
/// Arrange: four valid constructor param fixtures covering None on post-effect ReplayedFailure, None on pre-effect MemberSource, Some(ticket) on ValueRefusal MemberSource, and Some(ticket) on PreEffectFailure KeyPayloadMismatch.
/// Act: construct all four errors via ArtifactVerifierError::try_new.
/// Assert: all four calls return Ok with exact disposition, verifier, refusal detail kind, and ticket presence.
#[test]
fn try_new_admits_valid_ticket_absent_and_pre_effect_recoverable_combinations() {
    // Arrange
    let post_replayed = build_artifact_verifier_error_constructor_params(
        ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::SettledPostEffectFailure),
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::ReplayedFailure {
                    outcome: build_observed_settlement_outcome(
                        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                    ),
                },
            )),
            unconsumed_single_use_ticket: Some(None),
        },
    );
    let pre_member_no_ticket = build_artifact_verifier_error_constructor_params(
        ArtifactVerifierErrorConstructorParamsOverrides::default(),
    );
    let pre_member_with_ticket = build_artifact_verifier_error_constructor_params(
        ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
            cause: None,
            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                        secret_form: SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: 16,
                        },
                    }),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                                declared_byte_length: 16,
                            }),
                            secret_bytes: Some(vec![0x51_u8; 16]),
                        },
                    ))),
                },
            ))),
        },
    );
    let pre_detail_with_ticket = build_artifact_verifier_error_constructor_params(
        ArtifactVerifierErrorConstructorParamsOverrides {
            disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
            cause: Some(ArtifactVerifierErrorCause::RefusalDetail(
                ArtifactVerifierRefusalDetail::KeyPayloadMismatch,
            )),
            unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                        declared_byte_length: 16,
                    }),
                    material: Some(SingleUseMaterial::Public(vec![0x52_u8; 16])),
                },
            ))),
        },
    );

    // Act
    let err_post_replayed = ArtifactVerifierError::try_new(post_replayed)
        .expect("None ticket on post-effect ReplayedFailure must succeed");
    let err_pre_member_none = ArtifactVerifierError::try_new(pre_member_no_ticket)
        .expect("None ticket on pre-effect MemberSource must succeed");
    let err_pre_member_some = ArtifactVerifierError::try_new(pre_member_with_ticket)
        .expect("Some ticket on ValueRefusal MemberSource must succeed");
    let err_pre_detail_some = ArtifactVerifierError::try_new(pre_detail_with_ticket)
        .expect("Some ticket on PreEffectFailure KeyPayloadMismatch must succeed");

    // Assert
    assert_eq!(
        err_post_replayed.disposition(),
        ArtifactVerifierDisposition::SettledPostEffectFailure
    );
    assert_eq!(err_post_replayed.unconsumed_single_use_ticket_form(), None);
    assert_eq!(
        err_pre_member_none.verifier(),
        Some(ArtifactVerifierIdentifier::Sigstore)
    );
    assert_eq!(
        err_pre_member_some.unconsumed_single_use_ticket(),
        Some(&build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                    secret_form: SecretFormDescriptor::VerificationSecret {
                        declared_byte_length: 16,
                    },
                }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SecretFormDescriptor::VerificationSecret {
                            declared_byte_length: 16,
                        }),
                        secret_bytes: Some(vec![0x51_u8; 16]),
                    },
                ))),
            },
        ))
    );
    assert_eq!(
        err_pre_detail_some.refusal_detail_kind(),
        Some(ArtifactVerifierRefusalDetailKind::KeyPayloadMismatch)
    );
    assert_eq!(
        err_pre_detail_some.unconsumed_single_use_ticket(),
        Some(&build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 16,
                }),
                material: Some(SingleUseMaterial::Public(vec![0x52_u8; 16])),
            },
        ))
    );
} // try_new_admits_valid_ticket_absent_and_pre_effect_recoverable_combinations
