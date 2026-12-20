//! Unit tests for closed-set ordering, identifier spellings/wire codes/admissions, disposition narrowing, and refusal-detail narrowing in [`super`].

use std::collections::BTreeSet;
use std::fmt::Debug;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalViewOverrides, PrincipalIdConstructorParamsOverrides,
    PrincipalIdFormDescriptor, PrincipalIdView, ProtocolBytes64PrincipalViewOverrides,
    build_evm_bytes20_principal_view, build_principal_id, build_protocol_bytes64_principal_view,
};

use crate::declaration::{
    IpcCallerAuthorityTier, IpcDeclarationError, IpcFrameDirection, IpcIdentifier,
    IpcOperationIdentifier, IpcPresenceConfirmationSurface, IpcPrincipalAuthMechanism,
    IpcSlotIdentifier,
};

use super::{
    IpcDisposition, IpcDispositionNarrowing, IpcError, IpcErrorAdmissionError,
    IpcErrorConstructionError, IpcErrorDomain, IpcFailedCapability, IpcLiveRefusalDetail,
    IpcPostCustodyDisposition, IpcPreEffectDisposition, IpcRecoveryAction, IpcRefusalDetail,
    IpcRefusalDetailNarrowing, IpcReplayedDispositionNarrowing, IpcSettledFailureDisposition,
    IpcUnconsumedInputs, SampleIpcMemberError,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_closed_set_contract<T>(
    domain: IpcErrorDomain,
    all: &[T],
    expected_names: &[&'static str],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, IpcErrorAdmissionError>,
    from_wire: fn(u8) -> Result<T, IpcErrorAdmissionError>,
) where
    T: Copy
        + Debug
        + Ord
        + TryFrom<&'static str, Error = IpcErrorAdmissionError>
        + TryFrom<u8, Error = IpcErrorAdmissionError>,
{
    assert_eq!(all.len(), expected_names.len());
    for (idx, (&variant, &expected_name)) in all.iter().zip(expected_names.iter()).enumerate() {
        let expected_wire = u8::try_from(idx.saturating_add(1)).expect("closed set fits in u8");
        assert_eq!(name_fn(variant), expected_name);
        assert_eq!(wire_fn(variant), expected_wire);
        assert_eq!(from_name(expected_name), Ok(variant));
        assert_eq!(T::try_from(expected_name), Ok(variant));
        assert_eq!(from_wire(expected_wire), Ok(variant));
        assert_eq!(T::try_from(expected_wire), Ok(variant));
    }

    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_fn(pair[0]) < wire_fn(pair[1]));
    }
    let collected: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(collected.as_slice(), all);

    let invalid_names = ["", "UNKNOWN", " value_refusal", "value_refusal ", "Domain"];
    for bad_name in invalid_names {
        let expected = Err(IpcErrorAdmissionError::IdentifierName { domain });
        assert_eq!(from_name(bad_name), expected);
        assert_eq!(T::try_from(bad_name), expected);
    }

    let overflow_code =
        u8::try_from(all.len().saturating_add(1)).expect("closed set len + 1 fits in u8");
    for bad_code in [0_u8, overflow_code, u8::MAX] {
        let expected = Err(IpcErrorAdmissionError::WireCode {
            domain,
            wire_code: bad_code,
        });
        assert_eq!(from_wire(bad_code), expected);
        assert_eq!(T::try_from(bad_code), expected);
    }
}

/// Covers: XA-01, XA-02, XA-04, XA-09, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-NAME-VALID, BRANCH-IDENTIFIER-ADMIT-NAME-UNKNOWN, BRANCH-IDENTIFIER-ADMIT-WIRE-CODE-VALID, BRANCH-IDENTIFIER-ADMIT-WIRE-CODE-UNKNOWN
/// Contract: all seven closed-set error identifiers enforce strictly ascending Ord/ALL/wire_code order, exact canonical spellings, round-trip name and wire admissions, and fail-closed refusals for invalid names and zero/out-of-range wire codes.
/// Arrange: canonical expected spelling tables for all seven closed-set identifiers plus narrowing sum order sequences.
/// Act: invoke assert_closed_set_contract on all seven identifiers, verify BTreeSet ordering of both narrowing sums, and verify Send + Sync + 'static bounds.
/// Assert: every spelling, wire code, admission Ok/Err, ordering check, and thread-safety bound holds without exception.
#[test]
fn closed_set_identifiers_and_narrowing_sums_honor_order_and_admissions() {
    // Arrange
    let domain_names = [
        "domain",
        "disposition",
        "pre_effect_disposition",
        "post_custody_disposition",
        "settled_failure_disposition",
        "failed_capability",
        "recovery_action",
    ];
    let disposition_names = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];
    let pre_effect_names = ["value_refusal", "pre_effect_failure"];
    let post_custody_names = ["settled_post_effect", "ambiguous_in_flight"];
    let settled_names = ["value_refusal", "settled_post_effect"];
    let capability_names = [
        "frame_boundary_validation",
        "adapter_member_selection",
        "control_principal_authentication",
        "caller_authority_isolation",
        "interactive_presence_confirmation",
        "idempotency_and_single_use_custody",
        "local_ipc_adapter_execution",
    ];
    let recovery_names = [
        "send_valid_bounded_ipc_frame",
        "select_configured_platform_ipc_adapter",
        "authenticate_as_installing_control_principal",
        "invoke_permitted_operation_for_caller_tier",
        "confirm_on_daemon_owned_presence_surface",
        "reconcile_or_issue_fresh_idempotency_key",
        "verify_local_daemon_endpoint_and_retry",
    ];
    let narrowing_seq = [
        IpcDispositionNarrowing::PreEffect(IpcPreEffectDisposition::ValueRefusal),
        IpcDispositionNarrowing::PreEffect(IpcPreEffectDisposition::PreEffectFailure),
        IpcDispositionNarrowing::PostCustody(IpcPostCustodyDisposition::SettledPostEffect),
        IpcDispositionNarrowing::PostCustody(IpcPostCustodyDisposition::AmbiguousInFlight),
    ];
    let replayed_narrowing_seq = [
        IpcReplayedDispositionNarrowing::SettledFailure(IpcSettledFailureDisposition::ValueRefusal),
        IpcReplayedDispositionNarrowing::SettledFailure(
            IpcSettledFailureDisposition::SettledPostEffect,
        ),
        IpcReplayedDispositionNarrowing::NonReplayable(IpcDisposition::ValueRefusal),
        IpcReplayedDispositionNarrowing::NonReplayable(IpcDisposition::PreEffectFailure),
        IpcReplayedDispositionNarrowing::NonReplayable(IpcDisposition::SettledPostEffectFailure),
        IpcReplayedDispositionNarrowing::NonReplayable(IpcDisposition::AmbiguousInFlightFailure),
    ];

    // Act & Assert
    assert_send_sync_static::<IpcError>();
    assert_send_sync_static::<IpcErrorConstructionError>();
    assert_send_sync_static::<IpcErrorAdmissionError>();
    assert_send_sync_static::<IpcUnconsumedInputs>();
    assert_send_sync_static::<SampleIpcMemberError>();

    assert_closed_set_contract(
        IpcErrorDomain::Domain,
        &IpcErrorDomain::ALL,
        &domain_names,
        IpcErrorDomain::name,
        IpcErrorDomain::wire_code,
        IpcErrorDomain::try_from_name,
        IpcErrorDomain::try_from_wire_code,
    );
    assert_closed_set_contract(
        IpcErrorDomain::Disposition,
        &IpcDisposition::ALL,
        &disposition_names,
        IpcDisposition::name,
        IpcDisposition::wire_code,
        IpcDisposition::try_from_name,
        IpcDisposition::try_from_wire_code,
    );
    assert_closed_set_contract(
        IpcErrorDomain::PreEffectDisposition,
        &IpcPreEffectDisposition::ALL,
        &pre_effect_names,
        IpcPreEffectDisposition::name,
        IpcPreEffectDisposition::wire_code,
        IpcPreEffectDisposition::try_from_name,
        IpcPreEffectDisposition::try_from_wire_code,
    );
    assert_closed_set_contract(
        IpcErrorDomain::PostCustodyDisposition,
        &IpcPostCustodyDisposition::ALL,
        &post_custody_names,
        IpcPostCustodyDisposition::name,
        IpcPostCustodyDisposition::wire_code,
        IpcPostCustodyDisposition::try_from_name,
        IpcPostCustodyDisposition::try_from_wire_code,
    );
    assert_closed_set_contract(
        IpcErrorDomain::SettledFailureDisposition,
        &IpcSettledFailureDisposition::ALL,
        &settled_names,
        IpcSettledFailureDisposition::name,
        IpcSettledFailureDisposition::wire_code,
        IpcSettledFailureDisposition::try_from_name,
        IpcSettledFailureDisposition::try_from_wire_code,
    );
    assert_closed_set_contract(
        IpcErrorDomain::FailedCapability,
        &IpcFailedCapability::ALL,
        &capability_names,
        IpcFailedCapability::name,
        IpcFailedCapability::wire_code,
        IpcFailedCapability::try_from_name,
        IpcFailedCapability::try_from_wire_code,
    );
    assert_closed_set_contract(
        IpcErrorDomain::RecoveryAction,
        &IpcRecoveryAction::ALL,
        &recovery_names,
        IpcRecoveryAction::name,
        IpcRecoveryAction::wire_code,
        IpcRecoveryAction::try_from_name,
        IpcRecoveryAction::try_from_wire_code,
    );

    let sorted_narrowing: Vec<_> = narrowing_seq
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(sorted_narrowing.as_slice(), &narrowing_seq);

    let sorted_replayed: Vec<_> = replayed_narrowing_seq
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(sorted_replayed.as_slice(), &replayed_narrowing_seq);
} // closed_set_identifiers_and_narrowing_sums_honor_order_and_admissions

/// Covers: XA-01, XA-02, XA-04, BRANCH-DISPOSITION-ADMITS-RECOVERY-PRE-EFFECT, BRANCH-DISPOSITION-REFUSES-RECOVERY-POST-CUSTODY, BRANCH-DISPOSITION-SUBSET-WIDEN, BRANCH-DISPOSITION-NARROW-PRE-EFFECT, BRANCH-DISPOSITION-NARROW-POST-CUSTODY, BRANCH-DISPOSITION-REPLAYED-NARROW-SETTLED, BRANCH-DISPOSITION-REPLAYED-NARROW-NON-REPLAYABLE
/// Contract: IpcDisposition partitions pre-effect vs post-custody recovery eligibility, narrows losslessly into both narrowing sums, and every narrowed subset widens back to its exact IpcDisposition.
/// Arrange: all four IpcDisposition variants alongside expected recovery flags, live narrowing results, and replayed narrowing results.
/// Act: evaluate admits_input_recovery, into_narrowing, into_replayed_narrowing, and into_disposition across every variant.
/// Assert: pre-effect dispositions admit recovery and narrow to PreEffect; post-custody dispositions refuse recovery and narrow to PostCustody; settled failures narrow to SettledFailure while PreEffectFailure/AmbiguousInFlightFailure narrow to NonReplayable; all subset widenings round-trip exactly.
#[test]
fn disposition_recovery_and_narrowing_round_trip() {
    // Arrange
    let cases = [
        (
            IpcDisposition::ValueRefusal,
            true,
            IpcDispositionNarrowing::PreEffect(IpcPreEffectDisposition::ValueRefusal),
            IpcReplayedDispositionNarrowing::SettledFailure(
                IpcSettledFailureDisposition::ValueRefusal,
            ),
        ),
        (
            IpcDisposition::PreEffectFailure,
            true,
            IpcDispositionNarrowing::PreEffect(IpcPreEffectDisposition::PreEffectFailure),
            IpcReplayedDispositionNarrowing::NonReplayable(IpcDisposition::PreEffectFailure),
        ),
        (
            IpcDisposition::SettledPostEffectFailure,
            false,
            IpcDispositionNarrowing::PostCustody(IpcPostCustodyDisposition::SettledPostEffect),
            IpcReplayedDispositionNarrowing::SettledFailure(
                IpcSettledFailureDisposition::SettledPostEffect,
            ),
        ),
        (
            IpcDisposition::AmbiguousInFlightFailure,
            false,
            IpcDispositionNarrowing::PostCustody(IpcPostCustodyDisposition::AmbiguousInFlight),
            IpcReplayedDispositionNarrowing::NonReplayable(
                IpcDisposition::AmbiguousInFlightFailure,
            ),
        ),
    ];

    // Act & Assert
    for (disposition, expected_admits, expected_narrowing, expected_replayed) in cases {
        assert_eq!(disposition.admits_input_recovery(), expected_admits);
        let narrowed = disposition.into_narrowing();
        assert_eq!(narrowed, expected_narrowing);
        let widened = match narrowed {
            IpcDispositionNarrowing::PreEffect(pre) => pre.into_disposition(),
            IpcDispositionNarrowing::PostCustody(post) => post.into_disposition(),
        };
        assert_eq!(widened, disposition);

        let replayed = disposition.into_replayed_narrowing();
        assert_eq!(replayed, expected_replayed);
        let replayed_widened = match replayed {
            IpcReplayedDispositionNarrowing::SettledFailure(settled) => settled.into_disposition(),
            IpcReplayedDispositionNarrowing::NonReplayable(other) => other,
        };
        assert_eq!(replayed_widened, disposition);
    }
} // disposition_recovery_and_narrowing_round_trip

/// Covers: XA-01, XA-02, XA-04, XA-09, BRANCH-LIVE-REFUSAL-WIDEN, BRANCH-REFUSAL-DETAIL-NARROW-LIVE, BRANCH-REFUSAL-DETAIL-NARROW-REPLAYED
/// Contract: every IpcLiveRefusalDetail variant widens into its exact IpcRefusalDetail counterpart and narrows back via into_narrowing(), while IpcRefusalDetail::ReplayedFailure extracts its ObservedSettlementOutcome intact.
/// Arrange: all twenty IpcLiveRefusalDetail variants plus a built ObservedSettlementOutcome wrapped in IpcRefusalDetail::ReplayedFailure.
/// Act: widen every live refusal via into_refusal_detail() and narrow both live and replayed IpcRefusalDetail values via into_narrowing().
/// Assert: every live variant round-trips through Live(live) and ReplayedFailure yields ReplayedFailure(outcome) equal to the original outcome.
#[test]
fn refusal_detail_widening_and_narrowing_cover_all_variants() {
    // Arrange
    let evm_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides::default()),
        )),
    });
    let pq_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
        view: Some(PrincipalIdView::ProtocolBytes64(
            build_protocol_bytes64_principal_view(ProtocolBytes64PrincipalViewOverrides::default()),
        )),
    });
    let live_variants = [
        IpcLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: IpcSlotIdentifier::InboundFrame,
        },
        IpcLiveRefusalDetail::UnselectedIdentifier {
            identifier: IpcIdentifier::NamedPipe,
        },
        IpcLiveRefusalDetail::LiveLeaseConflict,
        IpcLiveRefusalDetail::KeyPayloadMismatch,
        IpcLiveRefusalDetail::AlreadyClaimedSingleUseOutput,
        IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
            direction: IpcFrameDirection::Inbound,
            actual_bytes: 2_048,
            max_bound_bytes: 1_024,
        },
        IpcLiveRefusalDetail::InboundQueueSaturated {
            max_queue_depth: 64,
        },
        IpcLiveRefusalDetail::DeadlineExceeded {
            deadline_millis: 5_000,
        },
        IpcLiveRefusalDetail::OperationNotPermitted {
            operation: IpcOperationIdentifier::StatusHealth,
        },
        IpcLiveRefusalDetail::InsufficientCallerAuthority {
            operation: IpcOperationIdentifier::IdentityCreate,
            required_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
            actual_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        },
        IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
            mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
        },
        IpcLiveRefusalDetail::ControlTokenFormMismatch {
            expected_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 32,
            },
            actual_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: 64,
            },
        },
        IpcLiveRefusalDetail::PrincipalIdentityMismatch {
            expected_principal: evm_principal,
            actual_principal: pq_principal,
        },
        IpcLiveRefusalDetail::PrincipalFormMismatch {
            expected_form: PrincipalIdFormDescriptor::EvmBytes20,
            actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        },
        IpcLiveRefusalDetail::PresenceNonceFormMismatch {
            expected_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 120,
            },
            actual_form: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 152,
            },
        },
        IpcLiveRefusalDetail::PresenceConfirmationRequired {
            operation: IpcOperationIdentifier::IdentityCreate,
        },
        IpcLiveRefusalDetail::PresenceConfirmationRejected {
            operation: IpcOperationIdentifier::IdentityCreate,
            surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
        },
        IpcLiveRefusalDetail::PresenceConfirmationExpired {
            operation: IpcOperationIdentifier::IdentityCreate,
            expires_at_unix_millis: 1_700_000_010_000,
            observed_at_unix_millis: 1_700_000_020_000,
        },
        IpcLiveRefusalDetail::PresenceBindingMismatch {
            operation: IpcOperationIdentifier::IdentityCreate,
        },
        IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::EmptyFrame),
    ];
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );

    // Act & Assert
    for live in live_variants {
        let widened = live.clone().into_refusal_detail();
        let narrowed = widened.into_narrowing();
        assert_eq!(narrowed, IpcRefusalDetailNarrowing::Live(live));
    }

    let replayed = IpcRefusalDetail::ReplayedFailure {
        outcome: outcome.clone(),
    };
    let narrowed_replayed = replayed.into_narrowing();
    assert_eq!(
        narrowed_replayed,
        IpcRefusalDetailNarrowing::ReplayedFailure(outcome)
    );
} // refusal_detail_widening_and_narrowing_cover_all_variants
