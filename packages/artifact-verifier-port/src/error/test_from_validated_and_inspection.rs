//! Unit tests for `ArtifactVerifierError::from_validated`, non-consuming inspection, and opaque member-source downcasting in [`super`].

#![allow(clippy::expect_used)]

use std::error::Error;
use std::fmt::{Display, Formatter};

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

use crate::declaration::{ArtifactVerifierIdentifier, SignedArtifactBundleFormDescriptor};

use super::interface::{
    ArtifactVerifierDisposition, ArtifactVerifierError, ArtifactVerifierErrorCauseRef,
    ArtifactVerifierRefusalDetail, ArtifactVerifierRefusalDetailKind, ArtifactVerifierSlotForm,
    PostOrInFlightArtifactVerifierDisposition, PreEffectArtifactVerifierDisposition,
    RecoverableArtifactVerifierRefusalDetail, ValidatedArtifactVerifierErrorSpec,
};
use super::mock::{
    AlreadyClaimedOutputErrorParamsOverrides, PostOrInFlightMemberSourceErrorParamsOverrides,
    PostOrInFlightRefusalDetailErrorParamsOverrides, PreEffectMemberSourceErrorParamsOverrides,
    PreEffectRefusalDetailErrorParamsOverrides, ReplayedFailureErrorParamsOverrides,
    SampleArtifactVerifierMemberError, SampleArtifactVerifierMemberErrorOverrides,
    ValidatedArtifactVerifierErrorParamsOverrides, build_already_claimed_output_error_params,
    build_post_or_in_flight_member_source_error_params,
    build_post_or_in_flight_refusal_detail_error_params,
    build_pre_effect_member_source_error_params, build_pre_effect_refusal_detail_error_params,
    build_replayed_failure_error_params, build_sample_artifact_verifier_member_error,
    build_validated_artifact_verifier_error_params,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UnrelatedMemberError {
    code: u16,
}

impl Display for UnrelatedMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "unrelated_member_error({})", self.code)
    }
}

impl Error for UnrelatedMemberError {}

/// Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-ERROR-FROM-VALIDATED-MEMBER-SOURCE
/// Contract: ArtifactVerifierError::from_validated constructs PreEffectMemberSource and PostOrInFlightMemberSource infallibly, preserving verifier, opaque member source, and optional ticket on PreEffectMemberSource alone.
/// Arrange: ValidatedArtifactVerifierErrorParams for PreEffectMemberSource (with secret ticket) and PostOrInFlightMemberSource.
/// Act: construct both errors via ArtifactVerifierError::from_validated and downcast their member sources.
/// Assert: disposition, verifier, downcast SampleArtifactVerifierMemberError, and ticket presence match exactly.
#[test]
fn from_validated_constructs_member_source_errors_infallibly() {
    // Arrange
    let pre_params = build_validated_artifact_verifier_error_params(
        ValidatedArtifactVerifierErrorParamsOverrides {
            spec: Some(ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                build_pre_effect_member_source_error_params(
                    PreEffectMemberSourceErrorParamsOverrides {
                        disposition: Some(PreEffectArtifactVerifierDisposition::PreEffectFailure),
                        verifier: Some(ArtifactVerifierIdentifier::Authenticode),
                        source: Some(Box::new(build_sample_artifact_verifier_member_error(
                            SampleArtifactVerifierMemberErrorOverrides {
                                verifier: Some(ArtifactVerifierIdentifier::Authenticode),
                                detail_code: Some(4_101),
                            },
                        ))),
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
                                        secret_bytes: Some(vec![0x61_u8; 16]),
                                    },
                                ))),
                            },
                        ))),
                    },
                ),
            )),
        },
    );
    let post_params = build_validated_artifact_verifier_error_params(
        ValidatedArtifactVerifierErrorParamsOverrides {
            spec: Some(
                ValidatedArtifactVerifierErrorSpec::PostOrInFlightMemberSource(
                    build_post_or_in_flight_member_source_error_params(
                        PostOrInFlightMemberSourceErrorParamsOverrides {
                            disposition: Some(
                                PostOrInFlightArtifactVerifierDisposition::AmbiguousInFlight,
                            ),
                            verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                            source: Some(Box::new(build_sample_artifact_verifier_member_error(
                                SampleArtifactVerifierMemberErrorOverrides {
                                    verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                                    detail_code: Some(4_102),
                                },
                            ))),
                        },
                    ),
                ),
            ),
        },
    );

    // Act
    let pre_error = ArtifactVerifierError::from_validated(pre_params);
    let post_error = ArtifactVerifierError::from_validated(post_params);
    let pre_downcast = pre_error.downcast_member_source_ref::<SampleArtifactVerifierMemberError>();
    let post_downcast =
        post_error.downcast_member_source_ref::<SampleArtifactVerifierMemberError>();

    // Assert
    assert_eq!(
        pre_error.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_error.verifier(),
        Some(ArtifactVerifierIdentifier::Authenticode)
    );
    assert_eq!(
        pre_downcast,
        Some(&build_sample_artifact_verifier_member_error(
            SampleArtifactVerifierMemberErrorOverrides {
                verifier: Some(ArtifactVerifierIdentifier::Authenticode),
                detail_code: Some(4_101),
            },
        ))
    );
    assert_eq!(
        pre_error.unconsumed_single_use_ticket(),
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
                        secret_bytes: Some(vec![0x61_u8; 16]),
                    },
                ))),
            },
        ))
    );
    assert_eq!(
        post_error.disposition(),
        ArtifactVerifierDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        post_error.verifier(),
        Some(ArtifactVerifierIdentifier::AppleNotarization)
    );
    assert_eq!(
        post_downcast,
        Some(&build_sample_artifact_verifier_member_error(
            SampleArtifactVerifierMemberErrorOverrides {
                verifier: Some(ArtifactVerifierIdentifier::AppleNotarization),
                detail_code: Some(4_102),
            },
        ))
    );
    assert_eq!(post_error.unconsumed_single_use_ticket(), None);
} // from_validated_constructs_member_source_errors_infallibly

/// Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-ERROR-FROM-VALIDATED-REFUSAL-DETAIL
/// Contract: ArtifactVerifierError::from_validated constructs PreEffectRefusalDetail, PostOrInFlightRefusalDetail, ReplayedFailure, and AlreadyClaimedSingleUseOutput infallibly with ticket only on PreEffectRefusalDetail.
/// Arrange: ValidatedArtifactVerifierErrorParams across all four refusal-detail specs via mock builders.
/// Act: construct all four errors via ArtifactVerifierError::from_validated.
/// Assert: each error exposes exact disposition, refusal detail, and ticket presence/absence.
#[test]
fn from_validated_constructs_all_refusal_detail_specs_infallibly() {
    // Arrange
    let pre_detail = build_validated_artifact_verifier_error_params(
        ValidatedArtifactVerifierErrorParamsOverrides {
            spec: Some(ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
                build_pre_effect_refusal_detail_error_params(
                    PreEffectRefusalDetailErrorParamsOverrides {
                        disposition: Some(PreEffectArtifactVerifierDisposition::ValueRefusal),
                        detail: Some(
                            RecoverableArtifactVerifierRefusalDetail::UnselectedIdentifier {
                                identifier: ArtifactVerifierIdentifier::Sigstore,
                            },
                        ),
                        unconsumed_single_use_ticket: Some(Some(build_public_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                                    material_kind:
                                        PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                                    declared_byte_length: 16,
                                }),
                                material: Some(SingleUseMaterial::Public(vec![0x62_u8; 16])),
                            },
                        ))),
                    },
                ),
            )),
        },
    );
    let post_detail = build_validated_artifact_verifier_error_params(
        ValidatedArtifactVerifierErrorParamsOverrides {
            spec: Some(
                ValidatedArtifactVerifierErrorSpec::PostOrInFlightRefusalDetail(
                    build_post_or_in_flight_refusal_detail_error_params(
                        PostOrInFlightRefusalDetailErrorParamsOverrides {
                            disposition: Some(
                                PostOrInFlightArtifactVerifierDisposition::SettledPostEffect,
                            ),
                            detail: Some(
                                RecoverableArtifactVerifierRefusalDetail::LiveLeaseConflict,
                            ),
                        },
                    ),
                ),
            ),
        },
    );
    let replayed = build_validated_artifact_verifier_error_params(
        ValidatedArtifactVerifierErrorParamsOverrides {
            spec: Some(ValidatedArtifactVerifierErrorSpec::ReplayedFailure(
                build_replayed_failure_error_params(ReplayedFailureErrorParamsOverrides {
                    disposition: Some(ArtifactVerifierDisposition::SettledPostEffectFailure),
                    outcome: Some(build_observed_settlement_outcome(
                        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                    )),
                }),
            )),
        },
    );
    let claimed = build_validated_artifact_verifier_error_params(
        ValidatedArtifactVerifierErrorParamsOverrides {
            spec: Some(
                ValidatedArtifactVerifierErrorSpec::AlreadyClaimedSingleUseOutput(
                    build_already_claimed_output_error_params(
                        AlreadyClaimedOutputErrorParamsOverrides {
                            disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                        },
                    ),
                ),
            ),
        },
    );

    // Act
    let err_pre = ArtifactVerifierError::from_validated(pre_detail);
    let err_post = ArtifactVerifierError::from_validated(post_detail);
    let err_replayed = ArtifactVerifierError::from_validated(replayed);
    let err_claimed = ArtifactVerifierError::from_validated(claimed);

    // Assert
    assert_eq!(
        err_pre.disposition(),
        ArtifactVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        err_pre.refusal_detail(),
        Some(&ArtifactVerifierRefusalDetail::UnselectedIdentifier {
            identifier: ArtifactVerifierIdentifier::Sigstore,
        })
    );
    assert_eq!(
        err_pre.unconsumed_single_use_ticket(),
        Some(&build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 16,
                }),
                material: Some(SingleUseMaterial::Public(vec![0x62_u8; 16])),
            },
        ))
    );
    assert_eq!(
        err_post.disposition(),
        ArtifactVerifierDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        err_post.refusal_detail(),
        Some(&ArtifactVerifierRefusalDetail::LiveLeaseConflict)
    );
    assert_eq!(err_post.unconsumed_single_use_ticket(), None);
    assert_eq!(
        err_replayed.disposition(),
        ArtifactVerifierDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        err_replayed.refusal_detail(),
        Some(&ArtifactVerifierRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            ),
        })
    );
    assert_eq!(err_replayed.unconsumed_single_use_ticket(), None);
    assert_eq!(
        err_claimed.disposition(),
        ArtifactVerifierDisposition::ValueRefusal
    );
    assert_eq!(
        err_claimed.refusal_detail(),
        Some(&ArtifactVerifierRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert_eq!(err_claimed.unconsumed_single_use_ticket(), None);
} // from_validated_constructs_all_refusal_detail_specs_infallibly

/// Covers: XA-04, S30, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-DOWNCAST-HIT, BRANCH-ERROR-INSPECT-MEMBER-SOURCE-DOWNCAST-MISS
/// Contract: member-source errors expose disposition, Some(verifier), CauseRef::MemberSource, None refusal detail, Some(member_source), borrowed ticket/form, downcast hit on matching type E, and downcast miss on mismatched type or RefusalDetail.
/// Arrange: one MemberSource ArtifactVerifierError carrying SampleArtifactVerifierMemberError plus secret ticket, and one RefusalDetail ArtifactVerifierError.
/// Act: query all inspection accessors and call downcast_member_source_ref with matching and mismatched concrete error types.
/// Assert: matching downcast returns Some(&SampleArtifactVerifierMemberError), mismatched downcast and RefusalDetail downcast return None, and all accessors match independent expected values.
#[test]
fn inspection_and_downcast_handle_member_source_hit_miss_and_refusal_detail() {
    // Arrange
    let member_family_error =
        ArtifactVerifierError::from_validated(build_validated_artifact_verifier_error_params(
            ValidatedArtifactVerifierErrorParamsOverrides {
                spec: Some(ValidatedArtifactVerifierErrorSpec::PreEffectMemberSource(
                    build_pre_effect_member_source_error_params(
                        PreEffectMemberSourceErrorParamsOverrides {
                            disposition: Some(PreEffectArtifactVerifierDisposition::ValueRefusal),
                            verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                            source: Some(Box::new(build_sample_artifact_verifier_member_error(
                                SampleArtifactVerifierMemberErrorOverrides {
                                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                                    detail_code: Some(4_201),
                                },
                            ))),
                            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SingleUseFormDescriptor::Unscoped {
                                        secret_form: SecretFormDescriptor::VerificationSecret {
                                            declared_byte_length: 16,
                                        },
                                    }),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(
                                                    SecretFormDescriptor::VerificationSecret {
                                                        declared_byte_length: 16,
                                                    },
                                                ),
                                                secret_bytes: Some(vec![0x71_u8; 16]),
                                            },
                                        ),
                                    )),
                                },
                            ))),
                        },
                    ),
                )),
            },
        ));
    let refusal_family_error =
        ArtifactVerifierError::from_validated(build_validated_artifact_verifier_error_params(
            ValidatedArtifactVerifierErrorParamsOverrides {
                spec: Some(
                    ValidatedArtifactVerifierErrorSpec::AlreadyClaimedSingleUseOutput(
                        build_already_claimed_output_error_params(
                            AlreadyClaimedOutputErrorParamsOverrides {
                                disposition: Some(
                                    ArtifactVerifierDisposition::SettledPostEffectFailure,
                                ),
                            },
                        ),
                    ),
                ),
            },
        ));

    // Act
    let disposition = member_family_error.disposition();
    let verifier = member_family_error.verifier();
    let cause = member_family_error.cause();
    let refusal_detail = member_family_error.refusal_detail();
    let refusal_detail_kind = member_family_error.refusal_detail_kind();
    let has_member_source = member_family_error.member_source().is_some();
    let ticket_form = member_family_error.unconsumed_single_use_ticket_form();
    let hit = member_family_error.downcast_member_source_ref::<SampleArtifactVerifierMemberError>();
    let miss_wrong_type = member_family_error.downcast_member_source_ref::<UnrelatedMemberError>();
    let miss_refusal =
        refusal_family_error.downcast_member_source_ref::<SampleArtifactVerifierMemberError>();

    // Assert
    assert_eq!(disposition, ArtifactVerifierDisposition::ValueRefusal);
    assert_eq!(verifier, Some(ArtifactVerifierIdentifier::Sigstore));
    assert!(matches!(
        cause,
        ArtifactVerifierErrorCauseRef::MemberSource {
            verifier: ArtifactVerifierIdentifier::Sigstore,
            ..
        }
    ));
    assert_eq!(refusal_detail, None);
    assert_eq!(refusal_detail_kind, None);
    assert!(has_member_source);
    assert_eq!(
        ticket_form,
        Some(SingleUseFormDescriptor::Unscoped {
            secret_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 16,
            },
        })
    );
    assert_eq!(
        hit,
        Some(&build_sample_artifact_verifier_member_error(
            SampleArtifactVerifierMemberErrorOverrides {
                verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                detail_code: Some(4_201),
            },
        ))
    );
    assert_eq!(miss_wrong_type, None);
    assert_eq!(miss_refusal, None);
} // inspection_and_downcast_handle_member_source_hit_miss_and_refusal_detail

/// Covers: SI-04, IC-02, XA-04, XA-08, S30, BRANCH-ERROR-INSPECT-REFUSAL-DETAIL
/// Contract: RefusalDetail errors expose disposition, detail.verifier(), CauseRef::RefusalDetail, Some(detail), Some(detail.kind()), None member_source, and optional borrowed ticket/form.
/// Arrange: two RefusalDetail errors (ReceiptFormRefusal with Some verifier and Some ticket; LiveLeaseConflict with None verifier and None ticket).
/// Act: call every inspection accessor on both errors.
/// Assert: all accessors match the underlying detail, verifier, None member_source, and independent ticket and SingleUseFormDescriptor expectations.
#[test]
fn inspection_projects_refusal_detail_verifier_and_optional_ticket() {
    // Arrange
    let with_ticket = ArtifactVerifierError::from_validated(
        build_validated_artifact_verifier_error_params(
            ValidatedArtifactVerifierErrorParamsOverrides {
                spec: Some(ValidatedArtifactVerifierErrorSpec::PreEffectRefusalDetail(
                    build_pre_effect_refusal_detail_error_params(
                        PreEffectRefusalDetailErrorParamsOverrides {
                            disposition: Some(PreEffectArtifactVerifierDisposition::ValueRefusal),
                            detail: Some(
                                RecoverableArtifactVerifierRefusalDetail::ReceiptFormRefusal {
                                    verifier: Some(ArtifactVerifierIdentifier::Sigstore),
                                    slot_form: ArtifactVerifierSlotForm::SignedBundle {
                                        received_form:
                                            SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
                                    },
                                },
                            ),
                            unconsumed_single_use_ticket: Some(Some(
                                build_public_single_use_wrapper(
                                    SingleUseWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(
                                            SingleUseFormDescriptor::PublicUnscoped {
                                                material_kind:
                                                    PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                                                declared_byte_length: 16,
                                            },
                                        ),
                                        material: Some(SingleUseMaterial::Public(vec![
                                            0x72_u8;
                                            16
                                        ])),
                                    },
                                ),
                            )),
                        },
                    ),
                )),
            },
        ),
    );
    let without_ticket =
        ArtifactVerifierError::from_validated(build_validated_artifact_verifier_error_params(
            ValidatedArtifactVerifierErrorParamsOverrides {
                spec: Some(
                    ValidatedArtifactVerifierErrorSpec::PostOrInFlightRefusalDetail(
                        build_post_or_in_flight_refusal_detail_error_params(
                            PostOrInFlightRefusalDetailErrorParamsOverrides {
                                disposition: Some(
                                    PostOrInFlightArtifactVerifierDisposition::AmbiguousInFlight,
                                ),
                                detail: Some(
                                    RecoverableArtifactVerifierRefusalDetail::LiveLeaseConflict,
                                ),
                            },
                        ),
                    ),
                ),
            },
        ));

    // Act
    let with_disposition = with_ticket.disposition();
    let with_verifier = with_ticket.verifier();
    let with_cause = with_ticket.cause();
    let with_detail = with_ticket.refusal_detail();
    let with_kind = with_ticket.refusal_detail_kind();
    let with_member_source = with_ticket.member_source();
    let with_borrowed_ticket = with_ticket.unconsumed_single_use_ticket();
    let with_ticket_form = with_ticket.unconsumed_single_use_ticket_form();
    let without_disposition = without_ticket.disposition();
    let without_verifier = without_ticket.verifier();
    let without_cause = without_ticket.cause();
    let without_detail = without_ticket.refusal_detail();
    let without_kind = without_ticket.refusal_detail_kind();
    let without_member_source = without_ticket.member_source();
    let without_borrowed_ticket = without_ticket.unconsumed_single_use_ticket();
    let without_ticket_form = without_ticket.unconsumed_single_use_ticket_form();

    // Assert
    let expected_detail = ArtifactVerifierRefusalDetail::ReceiptFormRefusal {
        verifier: Some(ArtifactVerifierIdentifier::Sigstore),
        slot_form: ArtifactVerifierSlotForm::SignedBundle {
            received_form: SignedArtifactBundleFormDescriptor::SigstoreCosignBundle,
        },
    };
    assert_eq!(with_disposition, ArtifactVerifierDisposition::ValueRefusal);
    assert_eq!(with_verifier, Some(ArtifactVerifierIdentifier::Sigstore));
    assert!(matches!(
        with_cause,
        ArtifactVerifierErrorCauseRef::RefusalDetail(detail) if detail == &expected_detail
    ));
    assert_eq!(with_detail, Some(&expected_detail));
    assert_eq!(
        with_kind,
        Some(ArtifactVerifierRefusalDetailKind::ReceiptForm)
    );
    assert!(with_member_source.is_none());
    assert_eq!(
        with_borrowed_ticket,
        Some(&build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                    material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                    declared_byte_length: 16,
                }),
                material: Some(SingleUseMaterial::Public(vec![0x72_u8; 16])),
            },
        ))
    );
    assert_eq!(
        with_ticket_form,
        Some(SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: 16,
        })
    );
    assert_eq!(
        without_disposition,
        ArtifactVerifierDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(without_verifier, None);
    assert!(matches!(
        without_cause,
        ArtifactVerifierErrorCauseRef::RefusalDetail(
            ArtifactVerifierRefusalDetail::LiveLeaseConflict
        )
    ));
    assert_eq!(
        without_detail,
        Some(&ArtifactVerifierRefusalDetail::LiveLeaseConflict)
    );
    assert_eq!(
        without_kind,
        Some(ArtifactVerifierRefusalDetailKind::LiveLeaseConflict)
    );
    assert!(without_member_source.is_none());
    assert_eq!(without_borrowed_ticket, None);
    assert_eq!(without_ticket_form, None);
} // inspection_projects_refusal_detail_verifier_and_optional_ticket
