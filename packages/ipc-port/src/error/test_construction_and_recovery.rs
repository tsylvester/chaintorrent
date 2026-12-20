//! Unit tests for `IpcUnconsumedInputs`, `IpcError::try_new`, `IpcErrorConstructionError`, all five infallible constructors, inspection, opaque-source downcasting, `std::error::Error::source`, and by-move input recovery in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IpcControlPrincipalConstructorParamsOverrides, IpcControlPrincipalFormDescriptor,
    IpcDeclarationError, IpcIdentifier, IpcPresenceNonceFormDescriptor, PresenceNonceReceiptParams,
    SingleUsePresenceNonceConstructorParamsOverrides, build_ipc_control_principal_product,
    build_single_use_presence_nonce,
};

use super::{
    IpcDisposition, IpcError, IpcErrorCause, IpcErrorCauseParams, IpcErrorCauseRef,
    IpcErrorConstructionErrorParamsOverrides, IpcErrorConstructorParamsOverrides,
    IpcErrorPartsOverrides, IpcErrorValidationReason, IpcLiveRefusalDetail,
    IpcPostCustodyDisposition, IpcPreEffectDisposition, IpcRefusalDetail,
    IpcSettledFailureDisposition, IpcUnconsumedInputs, IpcUnconsumedInputsOverrides,
    PostCustodyMemberSourceErrorParamsOverrides, PostCustodyRefusalErrorParamsOverrides,
    PreEffectMemberSourceErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    ReplayedFailureErrorParamsOverrides, SampleIpcMemberError, SampleIpcMemberErrorOverrides,
    build_ipc_error_construction_error, build_ipc_error_constructor_params, build_ipc_error_parts,
    build_ipc_unconsumed_inputs, build_post_custody_member_source_ipc_error,
    build_post_custody_refusal_ipc_error, build_pre_effect_member_source_ipc_error,
    build_pre_effect_refusal_ipc_error, build_replayed_failure_ipc_error,
    build_sample_ipc_member_error,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AlternateMemberError(u32);

impl Display for AlternateMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "alternate member error {}", self.0)
    }
}

impl Error for AlternateMemberError {}

/// Covers: XA-01, XA-02, XA-04, BRANCH-UNCONSUMED-INPUTS-EMPTY, BRANCH-UNCONSUMED-INPUTS-PRESENT, BRANCH-UNCONSUMED-INPUTS-SECRET-FORM-PRESENT, BRANCH-UNCONSUMED-INPUTS-SECRET-FORM-ABSENT, BRANCH-UNCONSUMED-INPUTS-SINGLE-USE-FORM-PRESENT, BRANCH-UNCONSUMED-INPUTS-SINGLE-USE-FORM-ABSENT
/// Contract: IpcUnconsumedInputs accurately reports emptiness and projects token SecretFormDescriptor and presence-nonce SingleUseFormDescriptor without reading raw bytes or consuming wrappers.
/// Arrange: empty inputs, package-caller/peer-creds inputs without secret tokens, token-file input with a 32-byte VerificationSecret, and input with a pending SingleUsePresenceNonce.
/// Act: inspect is_empty(), control_principal_token_secret_form(), and presence_nonce_single_use_form() on each container.
/// Assert: empty returns true with None forms; non-empty returns false; only token-file yields Some(SecretFormDescriptor); only presence nonce yields Some(SingleUseFormDescriptor).
#[test]
fn unconsumed_inputs_emptiness_and_form_projections() {
    // Arrange
    let expected_secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 32,
    };
    let empty = IpcUnconsumedInputs::empty();
    let package_only = build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
        control_principal: Some(Some(build_ipc_control_principal_product(
            IpcControlPrincipalConstructorParamsOverrides {
                form_descriptor: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
                ..Default::default()
            },
        ))),
        presence_nonce: Some(None),
    });
    let peer_creds = build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
        control_principal: Some(Some(build_ipc_control_principal_product(
            IpcControlPrincipalConstructorParamsOverrides::default(),
        ))),
        presence_nonce: Some(None),
    });
    let token_file = build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
        control_principal: Some(Some(build_ipc_control_principal_product(
            IpcControlPrincipalConstructorParamsOverrides {
                form_descriptor: Some(
                    IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                        token_secret_form: expected_secret_form,
                        allows_local_presence_escalation: true,
                    },
                ),
                ..Default::default()
            },
        ))),
        presence_nonce: Some(None),
    });
    let nonce = build_single_use_presence_nonce(
        SingleUsePresenceNonceConstructorParamsOverrides::default(),
    );
    let expected_single_use_form = nonce.single_use_form_descriptor();
    let nonce_only = build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
        control_principal: Some(None),
        presence_nonce: Some(Some(nonce)),
    });

    // Act & Assert
    assert!(empty.is_empty());
    assert_eq!(empty.control_principal_token_secret_form(), None);
    assert_eq!(empty.presence_nonce_single_use_form(), None);

    assert!(!package_only.is_empty());
    assert_eq!(package_only.control_principal_token_secret_form(), None);
    assert_eq!(package_only.presence_nonce_single_use_form(), None);

    assert!(!peer_creds.is_empty());
    assert_eq!(peer_creds.control_principal_token_secret_form(), None);
    assert_eq!(peer_creds.presence_nonce_single_use_form(), None);

    assert!(!token_file.is_empty());
    assert_eq!(
        token_file.control_principal_token_secret_form(),
        Some(expected_secret_form)
    );
    assert_eq!(token_file.presence_nonce_single_use_form(), None);

    assert!(!nonce_only.is_empty());
    assert_eq!(nonce_only.control_principal_token_secret_form(), None);
    assert_eq!(
        nonce_only.presence_nonce_single_use_form(),
        Some(expected_single_use_form)
    );
    match expected_single_use_form {
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            ..
        } => {}
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind:
                PublicSingleUseMaterialKind::DeploymentId
                | PublicSingleUseMaterialKind::PayloadCipherIv
                | PublicSingleUseMaterialKind::SignedIntent
                | PublicSingleUseMaterialKind::ClaimVoucher,
            ..
        }
        | SingleUseFormDescriptor::Unscoped { .. }
        | SingleUseFormDescriptor::AssetScoped { .. }
        | SingleUseFormDescriptor::EntitlementScoped { .. } => {
            panic!("expected PublicUnscoped PresenceConfirmationNonce descriptor");
        }
    }
} // unconsumed_inputs_emptiness_and_form_projections

/// Covers: XA-01, XA-02, XA-04, BRANCH-ERROR-TRY-NEW-POST-CUSTODY-WITH-UNCONSUMED-INPUTS, BRANCH-ERROR-TRY-NEW-REPLAYED-WITH-UNCONSUMED-INPUTS, BRANCH-ERROR-TRY-NEW-REPLAYED-INVALID-DISPOSITION, BRANCH-ERROR-TRY-NEW-VALID, BRANCH-CONSTRUCTION-ERROR-RECOVERY
/// Contract: IpcError::try_new enforces post-custody and ReplayedFailure invariants in exact precedence order, returning intact unconsumed inputs inside IpcErrorConstructionError on refusal and Ok(IpcError) for every valid state.
/// Arrange: invalid post-custody with inputs (including replayed precedence), pre-effect replayed with inputs, non-replayable replayed with empty inputs, and valid pre-effect/post-custody/replayed combinations.
/// Act: invoke IpcError::try_new on each case and inspect/recover IpcErrorConstructionError via whole-error equality, reason(), unconsumed_inputs(), source(), and into_unconsumed_inputs().
/// Assert: each refusal matches the whole expected IpcErrorConstructionError with source() == None and constant-time-equal recovered unconsumed inputs, and every valid case returns Ok(IpcError) matching whole expected outer errors, downcast member source, and recovered inputs.
#[test]
fn try_new_enforces_invariants_and_recovers_unconsumed_inputs() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );

    // Act & Assert — post-custody dispositions with non-empty inputs (both live and replayed)
    for post_disp in [
        IpcDisposition::SettledPostEffectFailure,
        IpcDisposition::AmbiguousInFlightFailure,
    ] {
        let nonce = build_single_use_presence_nonce(
            SingleUsePresenceNonceConstructorParamsOverrides::default(),
        );
        let expected_reason =
            IpcErrorValidationReason::UnconsumedInputsForbiddenForPostCustodyDisposition {
                disposition: post_disp,
            };
        let expected_inputs = build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
            control_principal: Some(None),
            presence_nonce: Some(Some(build_single_use_presence_nonce(
                SingleUsePresenceNonceConstructorParamsOverrides::default(),
            ))),
        });
        let expected_err =
            build_ipc_error_construction_error(IpcErrorConstructionErrorParamsOverrides {
                reason: Some(expected_reason),
                unconsumed_inputs: Some(build_ipc_unconsumed_inputs(
                    IpcUnconsumedInputsOverrides {
                        control_principal: Some(None),
                        presence_nonce: Some(Some(build_single_use_presence_nonce(
                            SingleUsePresenceNonceConstructorParamsOverrides::default(),
                        ))),
                    },
                )),
            });
        let params = build_ipc_error_constructor_params(IpcErrorConstructorParamsOverrides {
            disposition: Some(post_disp),
            cause: Some(IpcErrorCauseParams::RefusalDetail {
                member_id: Some(IpcIdentifier::UnixSocket),
                detail: IpcRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(None),
                presence_nonce: Some(Some(nonce)),
            })),
        });
        let err = IpcError::try_new(params).expect_err("post-custody with inputs must refuse");
        assert_eq!(err, expected_err);
        assert_eq!(err.reason(), expected_reason);
        assert!(err.source().is_none());
        assert!(!err.unconsumed_inputs().is_empty());
        let recovered = err.into_unconsumed_inputs();
        assert_eq!(recovered, expected_inputs);
    }

    // Act & Assert — pre-effect ReplayedFailure with non-empty inputs
    for pre_disp in [
        IpcDisposition::ValueRefusal,
        IpcDisposition::PreEffectFailure,
    ] {
        let principal = build_ipc_control_principal_product(
            IpcControlPrincipalConstructorParamsOverrides::default(),
        );
        let expected_inputs = build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
            control_principal: Some(Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides::default(),
            ))),
            presence_nonce: Some(None),
        });
        let expected_err =
            build_ipc_error_construction_error(IpcErrorConstructionErrorParamsOverrides {
                reason: Some(IpcErrorValidationReason::UnconsumedInputsForbiddenForReplayedFailure),
                unconsumed_inputs: Some(build_ipc_unconsumed_inputs(
                    IpcUnconsumedInputsOverrides {
                        control_principal: Some(Some(build_ipc_control_principal_product(
                            IpcControlPrincipalConstructorParamsOverrides::default(),
                        ))),
                        presence_nonce: Some(None),
                    },
                )),
            });
        let params = build_ipc_error_constructor_params(IpcErrorConstructorParamsOverrides {
            disposition: Some(pre_disp),
            cause: Some(IpcErrorCauseParams::RefusalDetail {
                member_id: None,
                detail: IpcRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(principal)),
                presence_nonce: Some(None),
            })),
        });
        let err = IpcError::try_new(params).expect_err("replayed failure with inputs must refuse");
        assert_eq!(err, expected_err);
        assert_eq!(
            err.reason(),
            IpcErrorValidationReason::UnconsumedInputsForbiddenForReplayedFailure
        );
        assert!(err.source().is_none());
        let recovered = err.into_unconsumed_inputs();
        assert_eq!(recovered, expected_inputs);
    }

    // Act & Assert — non-replayable disposition with empty inputs and ReplayedFailure
    for non_replayable in [
        IpcDisposition::PreEffectFailure,
        IpcDisposition::AmbiguousInFlightFailure,
    ] {
        let expected_reason = IpcErrorValidationReason::InvalidDispositionForReplayedFailure {
            disposition: non_replayable,
        };
        let expected_err =
            build_ipc_error_construction_error(IpcErrorConstructionErrorParamsOverrides {
                reason: Some(expected_reason),
                unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
            });
        let params = build_ipc_error_constructor_params(IpcErrorConstructorParamsOverrides {
            disposition: Some(non_replayable),
            cause: Some(IpcErrorCauseParams::RefusalDetail {
                member_id: Some(IpcIdentifier::NamedPipe),
                detail: IpcRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            }),
            unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
        });
        let err =
            IpcError::try_new(params).expect_err("non-replayable disposition on replay must fail");
        assert_eq!(err, expected_err);
        assert_eq!(err.reason(), expected_reason);
        assert!(err.source().is_none());
        assert!(err.unconsumed_inputs().is_empty());
        assert_eq!(err.into_unconsumed_inputs(), IpcUnconsumedInputs::empty());
    }

    // Act & Assert — valid states via try_new
    let expected_member_err =
        build_sample_ipc_member_error(SampleIpcMemberErrorOverrides::default());
    let valid_pre_with_inputs = IpcError::try_new(build_ipc_error_constructor_params(
        IpcErrorConstructorParamsOverrides {
            disposition: Some(IpcDisposition::ValueRefusal),
            cause: Some(IpcErrorCauseParams::MemberSource {
                member_id: IpcIdentifier::UnixSocket,
                source: Box::new(expected_member_err),
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
        },
    ))
    .expect("valid pre-effect member source with unconsumed inputs must succeed");
    let expected_pre_with_inputs =
        build_pre_effect_member_source_ipc_error(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::ValueRefusal),
            member_id: Some(IpcIdentifier::UnixSocket),
            source: Some(Box::new(expected_member_err)),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
        });
    let expected_pre_inputs = build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
        control_principal: Some(Some(build_ipc_control_principal_product(
            IpcControlPrincipalConstructorParamsOverrides::default(),
        ))),
        presence_nonce: Some(Some(build_single_use_presence_nonce(
            SingleUsePresenceNonceConstructorParamsOverrides::default(),
        ))),
    });
    assert_eq!(valid_pre_with_inputs, expected_pre_with_inputs);
    assert_eq!(
        valid_pre_with_inputs.downcast_member_source::<SampleIpcMemberError>(),
        Some(&expected_member_err)
    );
    assert_eq!(
        valid_pre_with_inputs.disposition(),
        IpcDisposition::ValueRefusal
    );
    assert!(valid_pre_with_inputs.has_unconsumed_inputs());
    assert_eq!(
        valid_pre_with_inputs.into_unconsumed_inputs(),
        expected_pre_inputs
    );

    let valid_replayed = IpcError::try_new(build_ipc_error_constructor_params(
        IpcErrorConstructorParamsOverrides {
            disposition: Some(IpcDisposition::SettledPostEffectFailure),
            cause: Some(IpcErrorCauseParams::RefusalDetail {
                member_id: Some(IpcIdentifier::NamedPipe),
                detail: IpcRefusalDetail::ReplayedFailure {
                    outcome: outcome.clone(),
                },
            }),
            unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
        },
    ))
    .expect("valid settled replayed failure with empty inputs must succeed");
    let expected_replayed = build_replayed_failure_ipc_error(ReplayedFailureErrorParamsOverrides {
        disposition: Some(IpcSettledFailureDisposition::SettledPostEffect),
        member_id: Some(Some(IpcIdentifier::NamedPipe)),
        outcome: Some(outcome),
    });
    assert_eq!(valid_replayed, expected_replayed);
    assert_eq!(
        valid_replayed.disposition(),
        IpcDisposition::SettledPostEffectFailure
    );
    assert!(!valid_replayed.has_unconsumed_inputs());
    assert_eq!(
        valid_replayed.into_unconsumed_inputs(),
        IpcUnconsumedInputs::empty()
    );

    // Construction error builder recovery
    let built_err =
        build_ipc_error_construction_error(IpcErrorConstructionErrorParamsOverrides::default());
    assert!(!built_err.unconsumed_inputs().is_empty());
    assert!(!built_err.into_unconsumed_inputs().is_empty());
} // try_new_enforces_invariants_and_recovers_unconsumed_inputs

/// Covers: XA-01, XA-02, XA-04, XA-09, BRANCH-FROM-PRE-EFFECT-MEMBER-SOURCE, BRANCH-FROM-POST-CUSTODY-MEMBER-SOURCE, BRANCH-FROM-PRE-EFFECT-REFUSAL, BRANCH-FROM-POST-CUSTODY-REFUSAL, BRANCH-FROM-REPLAYED-FAILURE, BRANCH-INSPECT-MEMBER-SOURCE-CAUSE, BRANCH-INSPECT-REFUSAL-DETAIL-CAUSE, BRANCH-DOWNCAST-MEMBER-SOURCE-MATCH, BRANCH-DOWNCAST-MEMBER-SOURCE-MISMATCH-OR-REFUSAL, BRANCH-STD-ERROR-SOURCE-MEMBER, BRANCH-STD-ERROR-SOURCE-DECLARATION, BRANCH-STD-ERROR-SOURCE-NONE, BRANCH-EXTRACT-UNCONSUMED-INPUTS
/// Contract: all five infallible IpcError constructors populate exact dispositions, causes, member IDs, Error::source chains, opaque-source downcasts, and by-move input recovery without dropping single-use custody.
/// Arrange: build one IpcError via each of the five infallible constructors plus a BoundaryDeclaration refusal and a non-declaration refusal.
/// Act: inspect disposition, member_id, cause, member_source, refusal_detail, downcast_member_source, Error::source, unconsumed_inputs, has_unconsumed_inputs, into_unconsumed_inputs, and into_parts.
/// Assert: every accessor, downcast, Error::source chain, and recovered single-use nonce decodes intact via decode_receipt.
#[test]
fn infallible_constructors_inspection_downcasting_and_extraction() {
    // Arrange
    let sample_err = build_sample_ipc_member_error(SampleIpcMemberErrorOverrides {
        member_id: Some(IpcIdentifier::NamedPipe),
        detail_code: Some(9_001),
    });
    let nonce = build_single_use_presence_nonce(
        SingleUsePresenceNonceConstructorParamsOverrides::default(),
    );
    let nonce_form: IpcPresenceNonceFormDescriptor = nonce.form_descriptor();
    let pre_member =
        build_pre_effect_member_source_ipc_error(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::PreEffectFailure),
            member_id: Some(IpcIdentifier::NamedPipe),
            source: Some(Box::new(sample_err)),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(nonce)),
            })),
        });
    let post_member =
        build_post_custody_member_source_ipc_error(PostCustodyMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPostCustodyDisposition::AmbiguousInFlight),
            member_id: Some(IpcIdentifier::UnixSocket),
            source: Some(Box::new(AlternateMemberError(77))),
        });
    let pre_decl_refusal =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::ValueRefusal),
            member_id: Some(None),
            refusal_detail: Some(IpcLiveRefusalDetail::BoundaryDeclaration(
                IpcDeclarationError::EmptyFrame,
            )),
            unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
        });
    let post_refusal =
        build_post_custody_refusal_ipc_error(PostCustodyRefusalErrorParamsOverrides {
            disposition: Some(IpcPostCustodyDisposition::SettledPostEffect),
            member_id: Some(Some(IpcIdentifier::UnixSocket)),
            refusal_detail: Some(IpcLiveRefusalDetail::AlreadyClaimedSingleUseOutput),
        });
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replayed = build_replayed_failure_ipc_error(ReplayedFailureErrorParamsOverrides {
        disposition: Some(IpcSettledFailureDisposition::ValueRefusal),
        member_id: Some(Some(IpcIdentifier::NamedPipe)),
        outcome: Some(outcome.clone()),
    });

    // Act & Assert — pre-effect member source inspection, downcast, Error::source, and into_unconsumed_inputs
    assert_eq!(pre_member.disposition(), IpcDisposition::PreEffectFailure);
    assert_eq!(pre_member.member_id(), Some(IpcIdentifier::NamedPipe));
    match pre_member.cause() {
        IpcErrorCauseRef::MemberSource {
            member_id: IpcIdentifier::NamedPipe,
            ..
        } => {}
        IpcErrorCauseRef::MemberSource {
            member_id: IpcIdentifier::UnixSocket,
            ..
        }
        | IpcErrorCauseRef::RefusalDetail(_) => {
            panic!("expected MemberSource for NamedPipe");
        }
    }
    assert!(pre_member.member_source().is_some());
    assert!(pre_member.refusal_detail().is_none());
    assert_eq!(
        pre_member.downcast_member_source::<SampleIpcMemberError>(),
        Some(&sample_err)
    );
    assert_eq!(
        pre_member.downcast_member_source::<AlternateMemberError>(),
        None
    );
    assert!(pre_member.source().is_some());
    assert!(pre_member.has_unconsumed_inputs());
    assert!(!pre_member.unconsumed_inputs().is_empty());
    let recovered = pre_member.into_unconsumed_inputs();
    let recovered_nonce = recovered
        .presence_nonce
        .expect("single-use presence nonce must survive move recovery");
    let decoded_view = recovered_nonce
        .decode_receipt(PresenceNonceReceiptParams {
            accepted_form: nonce_form,
        })
        .expect("recovered presence nonce must still decode intact");
    assert_eq!(
        decoded_view.allowed_surface,
        match nonce_form {
            IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                allowed_surface, ..
            } => allowed_surface,
        }
    );

    // Act & Assert — post-custody member source and into_parts
    assert_eq!(
        post_member.disposition(),
        IpcDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(post_member.member_id(), Some(IpcIdentifier::UnixSocket));
    assert_eq!(
        post_member.downcast_member_source::<AlternateMemberError>(),
        Some(&AlternateMemberError(77))
    );
    assert!(!post_member.has_unconsumed_inputs());
    let parts = post_member.into_parts();
    assert_eq!(
        parts,
        build_ipc_error_parts(IpcErrorPartsOverrides {
            disposition: Some(IpcDisposition::AmbiguousInFlightFailure),
            member_id: Some(Some(IpcIdentifier::UnixSocket)),
            cause: Some(IpcErrorCause::MemberSource {
                member_id: IpcIdentifier::UnixSocket,
                source: Box::new(build_sample_ipc_member_error(
                    SampleIpcMemberErrorOverrides::default()
                )),
            }),
            unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
        })
    );

    // Act & Assert — BoundaryDeclaration refusal Error::source vs downcast_member_source
    assert_eq!(pre_decl_refusal.disposition(), IpcDisposition::ValueRefusal);
    assert_eq!(pre_decl_refusal.member_id(), None);
    match pre_decl_refusal.cause() {
        IpcErrorCauseRef::RefusalDetail(detail) => {
            assert_eq!(
                detail,
                &IpcRefusalDetail::BoundaryDeclaration(IpcDeclarationError::EmptyFrame)
            );
        }
        IpcErrorCauseRef::MemberSource { .. } => {
            panic!("expected RefusalDetail(BoundaryDeclaration(EmptyFrame))");
        }
    }
    assert!(pre_decl_refusal.member_source().is_none());
    assert_eq!(
        pre_decl_refusal.downcast_member_source::<IpcDeclarationError>(),
        None
    );
    let decl_source = pre_decl_refusal
        .source()
        .expect("BoundaryDeclaration must expose IpcDeclarationError as std::error::Error::source");
    assert_eq!(
        decl_source.downcast_ref::<IpcDeclarationError>(),
        Some(&IpcDeclarationError::EmptyFrame)
    );

    // Act & Assert — non-declaration refusal and replayed failure
    assert_eq!(
        post_refusal.disposition(),
        IpcDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        post_refusal.refusal_detail(),
        Some(&IpcRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert!(post_refusal.source().is_none());
    assert!(!post_refusal.has_unconsumed_inputs());

    assert_eq!(replayed.disposition(), IpcDisposition::ValueRefusal);
    assert_eq!(replayed.member_id(), Some(IpcIdentifier::NamedPipe));
    assert_eq!(
        replayed.refusal_detail(),
        Some(&IpcRefusalDetail::ReplayedFailure { outcome })
    );
    assert!(replayed.source().is_none());
    assert!(!replayed.has_unconsumed_inputs());
} // infallible_constructors_inspection_downcasting_and_extraction
