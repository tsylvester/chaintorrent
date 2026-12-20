//! Unit tests for secret-safe `Display` and `Debug` formatting and test-configuration outer `PartialEq`/`Eq` in [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalViewOverrides, IpcDeclarationError,
    IpcFrameDirection, IpcIdentifier, IpcOperationIdentifier, IpcPresenceConfirmationSurface,
    IpcPrincipalAuthMechanism, IpcSlotIdentifier, PresenceNonceViewOverrides,
    SingleUsePresenceNonceConstructorParamsOverrides, build_ipc_control_principal_product,
    build_ipc_control_principal_view, build_presence_nonce_view, build_single_use_presence_nonce,
};

use super::{
    IpcDisposition, IpcErrorAdmissionError, IpcErrorCause,
    IpcErrorConstructionErrorParamsOverrides, IpcErrorDomain, IpcErrorPartsOverrides,
    IpcFailedCapability, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcRecoveryAction,
    IpcUnconsumedInputs, IpcUnconsumedInputsOverrides, PreEffectMemberSourceErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, SampleIpcMemberErrorOverrides,
    build_ipc_error_construction_error, build_ipc_error_parts, build_ipc_unconsumed_inputs,
    build_pre_effect_member_source_ipc_error, build_pre_effect_refusal_ipc_error,
    build_sample_ipc_member_error,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DifferentOpaqueMemberError(u16);

impl Display for DifferentOpaqueMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "different opaque member error {}", self.0)
    }
}

impl Error for DifferentOpaqueMemberError {}

/// Covers: XA-01, XA-02, XA-04, XA-09, BRANCH-UNCONSUMED-INPUTS-METADATA-ONLY-FORMAT, BRANCH-ERROR-DISPLAY-AND-DEBUG-SECRET-SAFE
/// Contract: Display and Debug on IpcUnconsumedInputs, IpcError, IpcRefusalDetail, IpcLiveRefusalDetail, IpcErrorConstructionError, and IpcErrorAdmissionError render canonical identifiers and form descriptors while never exposing raw secret token bytes, single-use nonce bytes, or insecure bypass text.
/// Arrange: build a token-file control principal carrying sentinel ASCII secret bytes and a SingleUsePresenceNonce carrying sentinel ASCII nonce bytes, attach them to IpcUnconsumedInputs, IpcError, and IpcErrorConstructionError, plus sample admission and live/widened refusal errors.
/// Act: format Display and Debug strings across every value.
/// Assert: sentinel secret and nonce strings never appear in any output, canonical XA-04 disposition/capability/recovery spellings and form descriptors appear, and no insecure bypass guidance appears.
#[test]
fn diagnostics_are_secret_free_and_render_xa04_guidance() {
    // Arrange
    let secret_sentinel = "SECRET_TOKEN_CANARY_32_BYTES!!!!";
    let nonce_sentinel = "PRESENCE_NONCE_CANARY_32_BYTES!!";
    assert_eq!(secret_sentinel.len(), 32);
    assert_eq!(nonce_sentinel.len(), 32);

    let token_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 32,
    };
    let secret_token = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(token_form),
        secret_bytes: Some(secret_sentinel.as_bytes().to_vec()),
    });
    let control_principal =
        build_ipc_control_principal_product(IpcControlPrincipalConstructorParamsOverrides {
            form_descriptor: Some(
                IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                    principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                    token_secret_form: token_form,
                    allows_local_presence_escalation: true,
                },
            ),
            view: Some(build_ipc_control_principal_view(
                IpcControlPrincipalViewOverrides {
                    auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                    authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
                    auth_token: Some(Some(secret_token)),
                    ..Default::default()
                },
            )),
        });
    let presence_nonce =
        build_single_use_presence_nonce(SingleUsePresenceNonceConstructorParamsOverrides {
            view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                nonce_bytes: Some(nonce_sentinel.as_bytes().to_vec()),
                ..Default::default()
            })),
            ..Default::default()
        });
    let inputs = build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
        control_principal: Some(Some(control_principal)),
        presence_nonce: Some(Some(presence_nonce)),
    });
    let inputs_display = format!("{inputs}");
    let inputs_debug = format!("{inputs:?}");

    let refusal_error = build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
        disposition: Some(IpcPreEffectDisposition::ValueRefusal),
        member_id: Some(Some(IpcIdentifier::UnixSocket)),
        refusal_detail: Some(IpcLiveRefusalDetail::PresenceConfirmationRejected {
            operation: IpcOperationIdentifier::AdminUninstall,
            surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        }),
        unconsumed_inputs: Some(inputs),
    });
    let member_error =
        build_pre_effect_member_source_ipc_error(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::PreEffectFailure),
            member_id: Some(IpcIdentifier::NamedPipe),
            source: Some(Box::new(build_sample_ipc_member_error(
                SampleIpcMemberErrorOverrides {
                    member_id: Some(IpcIdentifier::NamedPipe),
                    detail_code: Some(7_707),
                },
            ))),
            unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
        });
    let construction_err =
        build_ipc_error_construction_error(IpcErrorConstructionErrorParamsOverrides::default());
    let name_admission_err = IpcErrorAdmissionError::IdentifierName {
        domain: IpcErrorDomain::RecoveryAction,
    };
    let wire_admission_err = IpcErrorAdmissionError::WireCode {
        domain: IpcErrorDomain::Disposition,
        wire_code: 99,
    };
    let live_refusal = IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
        direction: IpcFrameDirection::Inbound,
        actual_bytes: 2_048,
        max_bound_bytes: 1_024,
    };
    let widened_refusal = live_refusal.clone().into_refusal_detail();

    // Act
    let error_display = format!("{refusal_error}");
    let error_debug = format!("{refusal_error:?}");
    let member_display = format!("{member_error}");
    let member_debug = format!("{member_error:?}");
    let construction_display = format!("{construction_err}");
    let construction_debug = format!("{construction_err:?}");
    let name_err_display = format!("{name_admission_err}");
    let wire_err_display = format!("{wire_admission_err}");
    let live_display = format!("{live_refusal}");
    let widened_display = format!("{widened_refusal}");

    // Assert
    for rendered in [
        &inputs_display,
        &inputs_debug,
        &error_display,
        &error_debug,
        &member_display,
        &member_debug,
        &construction_display,
        &construction_debug,
        &name_err_display,
        &wire_err_display,
        &live_display,
        &widened_display,
    ] {
        assert!(!rendered.contains(secret_sentinel));
        assert!(!rendered.contains(nonce_sentinel));
        assert!(!rendered.to_ascii_lowercase().contains("bypass"));
        assert!(!rendered.to_ascii_lowercase().contains("disable auth"));
    }

    assert!(inputs_display.contains("control_principal_token_file"));
    assert!(inputs_display.contains("daemon_issued_pending_nonce"));
    assert!(inputs_debug.contains("ControlPrincipalTokenFile"));
    assert!(inputs_debug.contains("DaemonIssuedPendingNonce"));

    assert!(error_display.contains(IpcDisposition::ValueRefusal.name()));
    assert!(error_display.contains(IpcIdentifier::UnixSocket.name()));
    assert!(error_display.contains(IpcFailedCapability::InteractivePresenceConfirmation.name()));
    assert!(error_display.contains(IpcRecoveryAction::ConfirmOnDaemonOwnedPresenceSurface.name()));
    assert!(error_display.contains("same_user_process_escalation"));
    assert!(error_debug.contains("IpcError"));
    assert!(member_display.contains("member_source(member_id=named_pipe)"));
    assert!(member_display.contains(IpcFailedCapability::LocalIpcAdapterExecution.name()));
    assert!(member_display.contains(IpcRecoveryAction::VerifyLocalDaemonEndpointAndRetry.name()));
    assert!(member_debug.contains("MemberSource"));
    assert!(name_err_display.contains(IpcErrorDomain::RecoveryAction.name()));
    assert!(wire_err_display.contains("99"));
    assert!(wire_err_display.contains(IpcErrorDomain::Disposition.name()));
    assert_eq!(live_display, widened_display);
    assert!(name_admission_err.source().is_none());
} // diagnostics_are_secret_free_and_render_xa04_guidance

/// Covers: XA-01, XA-04, BRANCH-OUTER-EQUALITY-MEMBER-SOURCE, BRANCH-OUTER-EQUALITY-REFUSAL-DETAIL
/// Contract: under test configuration, outer PartialEq on IpcError and IpcErrorParts ignores opaque member-source payloads when disposition, member_id, cause arm, and unconsumed_inputs match, compares full IpcRefusalDetail equality on RefusalDetail arms, and rejects arm, field, or unconsumed-input mismatches.
/// Arrange: pairs of MemberSource IpcError/IpcErrorParts with distinct concrete opaque errors and disposition/member_id/input variations, plus RefusalDetail IpcError/IpcErrorParts pairs with matching and mismatching fields and constant-time unconsumed inputs.
/// Act: evaluate == and != across matching and mismatching pairs.
/// Assert: MemberSource errors with different opaque payloads compare equal when non-opaque fields match and unequal when disposition, member_id, arm, or inputs differ; RefusalDetail pairs match iff all fields and constant-time inputs match.
#[test]
fn outer_equality_handles_member_source_and_refusal_detail_arms() {
    // Arrange
    let member_a =
        build_pre_effect_member_source_ipc_error(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::PreEffectFailure),
            member_id: Some(IpcIdentifier::UnixSocket),
            source: Some(Box::new(build_sample_ipc_member_error(
                SampleIpcMemberErrorOverrides {
                    member_id: Some(IpcIdentifier::UnixSocket),
                    detail_code: Some(101),
                },
            ))),
            unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
        });
    let member_b =
        build_pre_effect_member_source_ipc_error(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::PreEffectFailure),
            member_id: Some(IpcIdentifier::UnixSocket),
            source: Some(Box::new(DifferentOpaqueMemberError(202))),
            unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
        });
    let member_diff_disp =
        build_pre_effect_member_source_ipc_error(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::ValueRefusal),
            member_id: Some(IpcIdentifier::UnixSocket),
            source: Some(Box::new(DifferentOpaqueMemberError(202))),
            unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
        });
    let member_diff_id =
        build_pre_effect_member_source_ipc_error(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::PreEffectFailure),
            member_id: Some(IpcIdentifier::NamedPipe),
            source: Some(Box::new(DifferentOpaqueMemberError(202))),
            unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
        });
    let member_diff_inputs =
        build_pre_effect_member_source_ipc_error(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::PreEffectFailure),
            member_id: Some(IpcIdentifier::UnixSocket),
            source: Some(Box::new(DifferentOpaqueMemberError(202))),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(None),
            })),
        });

    let refusal_a = build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
        disposition: Some(IpcPreEffectDisposition::ValueRefusal),
        member_id: Some(Some(IpcIdentifier::UnixSocket)),
        refusal_detail: Some(IpcLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: IpcSlotIdentifier::InboundFrame,
        }),
        unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
    });
    let refusal_b = build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
        disposition: Some(IpcPreEffectDisposition::ValueRefusal),
        member_id: Some(Some(IpcIdentifier::UnixSocket)),
        refusal_detail: Some(IpcLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: IpcSlotIdentifier::InboundFrame,
        }),
        unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
    });
    let refusal_diff_detail =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::ValueRefusal),
            member_id: Some(Some(IpcIdentifier::UnixSocket)),
            refusal_detail: Some(IpcLiveRefusalDetail::BoundaryDeclaration(
                IpcDeclarationError::EmptyFrame,
            )),
            unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
        });
    let refusal_with_inputs_a =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::ValueRefusal),
            member_id: Some(Some(IpcIdentifier::UnixSocket)),
            refusal_detail: Some(IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::InboundFrame,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides {
                        view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                            nonce_bytes: Some(vec![0x11_u8; 32]),
                            ..Default::default()
                        })),
                        ..Default::default()
                    },
                ))),
            })),
        });
    let refusal_with_inputs_b =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::ValueRefusal),
            member_id: Some(Some(IpcIdentifier::UnixSocket)),
            refusal_detail: Some(IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::InboundFrame,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides {
                        view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                            nonce_bytes: Some(vec![0x11_u8; 32]),
                            ..Default::default()
                        })),
                        ..Default::default()
                    },
                ))),
            })),
        });
    let refusal_with_diff_nonce =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::ValueRefusal),
            member_id: Some(Some(IpcIdentifier::UnixSocket)),
            refusal_detail: Some(IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::InboundFrame,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides {
                        view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                            nonce_bytes: Some(vec![0x22_u8; 32]),
                            ..Default::default()
                        })),
                        ..Default::default()
                    },
                ))),
            })),
        });
    let refusal_same_disp_as_member =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::PreEffectFailure),
            member_id: Some(Some(IpcIdentifier::UnixSocket)),
            refusal_detail: Some(IpcLiveRefusalDetail::LiveLeaseConflict),
            unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
        });

    let parts_member_a = build_ipc_error_parts(IpcErrorPartsOverrides {
        disposition: Some(IpcDisposition::PreEffectFailure),
        member_id: Some(Some(IpcIdentifier::UnixSocket)),
        cause: Some(IpcErrorCause::MemberSource {
            member_id: IpcIdentifier::UnixSocket,
            source: Box::new(build_sample_ipc_member_error(
                SampleIpcMemberErrorOverrides::default(),
            )),
        }),
        unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
    });
    let parts_member_b = build_ipc_error_parts(IpcErrorPartsOverrides {
        disposition: Some(IpcDisposition::PreEffectFailure),
        member_id: Some(Some(IpcIdentifier::UnixSocket)),
        cause: Some(IpcErrorCause::MemberSource {
            member_id: IpcIdentifier::UnixSocket,
            source: Box::new(DifferentOpaqueMemberError(303)),
        }),
        unconsumed_inputs: Some(IpcUnconsumedInputs::empty()),
    });
    let parts_refusal = build_ipc_error_parts(IpcErrorPartsOverrides::default());

    // Act & Assert
    assert_eq!(member_a, member_b);
    assert_ne!(member_a, member_diff_disp);
    assert_ne!(member_a, member_diff_id);
    assert_ne!(member_a, member_diff_inputs);
    assert_ne!(member_a, refusal_same_disp_as_member);

    assert_eq!(refusal_a, refusal_b);
    assert_ne!(refusal_a, refusal_diff_detail);
    assert_ne!(refusal_a, member_a);
    assert_eq!(refusal_with_inputs_a, refusal_with_inputs_b);
    assert_ne!(refusal_with_inputs_a, refusal_with_diff_nonce);
    assert_ne!(refusal_with_inputs_a, refusal_a);

    assert_eq!(parts_member_a, parts_member_b);
    assert_ne!(parts_member_a, parts_refusal);
} // outer_equality_handles_member_source_and_refusal_detail_arms
