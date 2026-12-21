//! Unit tests proving canonical ordering, spellings, boundary admission, unknown-identifier errors, disposition narrowing, and recoverable-inputs classification in [`super`].

use std::collections::BTreeSet;
use std::error::Error;

use crate::declaration::{
    PairingRecoverableSingleUseInputs, build_commit_reveal_root_wrap_recovery,
    build_hedged_coins_recovery, build_qr_root_wrap_recovery, build_reader_unwrap_recovery,
};

use super::{
    PairingDispositionNarrowing, PairingErrorDomain, PairingFailedCapability,
    PairingPostCustodyDisposition, PairingPreEffectDisposition, PairingRecoverableInputsKind,
    PairingRecoveryAction, PairingRefusalKind, PairingStageDisposition,
    PairingUnknownIdentifierError, PairingUnknownIdentifierErrorParamsOverrides,
    build_pairing_unknown_identifier_error, build_pairing_unknown_identifier_error_params,
};

fn assert_strictly_ascending_and_btreeset_round_trip<T: Copy + Ord + std::fmt::Debug>(
    case_name: &str,
    branch_tag: &str,
    all: &[T],
) {
    assert!(!all.is_empty(), "{case_name} ({branch_tag}) non-empty ALL");
    assert!(
        all.windows(2).all(|pair| pair[0] < pair[1]),
        "{case_name} ({branch_tag}) strictly ascending Ord"
    );
    let set: BTreeSet<T> = all.iter().rev().copied().collect();
    let collected: Vec<T> = set.into_iter().collect();
    assert_eq!(
        collected.as_slice(),
        all,
        "{case_name} ({branch_tag}) BTreeSet round-trip"
    );
}

fn assert_spelling_and_admission<T>(
    case_name: &str,
    all: &[T],
    expected_names: &[&str],
    unrecognized_name: &'static str,
    expected_err: &PairingUnknownIdentifierError,
    name_fn: fn(T) -> &'static str,
    admit_fn: fn(&str) -> Result<T, PairingUnknownIdentifierError>,
) where
    T: Copy + Eq + std::fmt::Debug + TryFrom<&'static str, Error = PairingUnknownIdentifierError>,
{
    let spelling_branch = "BRANCH-IDENTIFIER-SPELLING";
    let admit_branch = "BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME";
    let refuse_branch = "BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME";
    let observed_names: Vec<&str> = all.iter().copied().map(name_fn).collect();
    assert_eq!(
        observed_names.as_slice(),
        expected_names,
        "{case_name} ({spelling_branch}) canonical spellings"
    );
    let distinct_names: BTreeSet<&str> = observed_names.iter().copied().collect();
    assert_eq!(
        distinct_names.len(),
        all.len(),
        "{case_name} ({spelling_branch}) distinct spellings"
    );

    for &variant in all {
        let spelling = name_fn(variant);
        assert_eq!(
            admit_fn(spelling),
            Ok(variant),
            "{case_name}:{spelling} ({admit_branch}) try_from_name"
        );
        assert_eq!(
            T::try_from(spelling),
            Ok(variant),
            "{case_name}:{spelling} ({admit_branch}) TryFrom<&str>"
        );
    }

    assert_eq!(
        admit_fn(unrecognized_name),
        Err(expected_err.clone()),
        "{case_name} ({refuse_branch}) try_from_name unknown refusal"
    );
    assert_eq!(
        T::try_from(unrecognized_name),
        Err(expected_err.clone()),
        "{case_name} ({refuse_branch}) TryFrom<&str> unknown refusal"
    );
}

/// Covers: IW-05, XA-02, XA-04, X33, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL on all eight closed-set identifiers is strictly ascending under derived Ord, BTreeSet iteration reproduces ALL identically, PairingDispositionNarrowing orders PreEffect ahead of PostCustody, and widened pre-effect dispositions precede widened post-custody dispositions monotonically.
/// Arrange: ALL slices for all eight closed-set identifiers plus all four PairingDispositionNarrowing arms in reversed order.
/// Act: compare adjacent pairs, collect reversed slices into BTreeSet, and compare widened PairingPreEffectDisposition and PairingPostCustodyDisposition values.
/// Assert: every closed set's ALL is non-empty, strictly ascending, and equals its BTreeSet iteration, PairingDispositionNarrowing sorts in PreEffect-then-PostCustody order, and widened dispositions preserve monotonic ordering.
#[test]
fn closed_set_identifiers_and_disposition_narrowing_preserve_canonical_ord() {
    // Arrange
    let narrowing_expected = [
        PairingDispositionNarrowing::PreEffect(PairingPreEffectDisposition::ValueRefusal),
        PairingDispositionNarrowing::PreEffect(PairingPreEffectDisposition::PreEffectFailure),
        PairingDispositionNarrowing::PostCustody(PairingPostCustodyDisposition::SettledPostEffect),
        PairingDispositionNarrowing::PostCustody(PairingPostCustodyDisposition::AmbiguousInFlight),
    ];

    // Act
    let widened_pre_precedes_post = PairingPreEffectDisposition::ALL.iter().all(|pre| {
        PairingPostCustodyDisposition::ALL
            .iter()
            .all(|post| pre.into_disposition() < post.into_disposition())
    });

    // Assert
    let branch = "BRANCH-CLOSED-SET-ORDER";
    assert_strictly_ascending_and_btreeset_round_trip("domain", branch, &PairingErrorDomain::ALL);
    assert_strictly_ascending_and_btreeset_round_trip(
        "disposition",
        branch,
        &PairingStageDisposition::ALL,
    );
    assert_strictly_ascending_and_btreeset_round_trip(
        "pre_effect_disposition",
        branch,
        &PairingPreEffectDisposition::ALL,
    );
    assert_strictly_ascending_and_btreeset_round_trip(
        "post_custody_disposition",
        branch,
        &PairingPostCustodyDisposition::ALL,
    );
    assert_strictly_ascending_and_btreeset_round_trip(
        "refusal_kind",
        branch,
        &PairingRefusalKind::ALL,
    );
    assert_strictly_ascending_and_btreeset_round_trip(
        "failed_capability",
        branch,
        &PairingFailedCapability::ALL,
    );
    assert_strictly_ascending_and_btreeset_round_trip(
        "recovery_action",
        branch,
        &PairingRecoveryAction::ALL,
    );
    assert_strictly_ascending_and_btreeset_round_trip(
        "recoverable_inputs_kind",
        branch,
        &PairingRecoverableInputsKind::ALL,
    );
    assert_strictly_ascending_and_btreeset_round_trip(
        "disposition_narrowing",
        branch,
        &narrowing_expected,
    );
    assert!(
        widened_pre_precedes_post,
        "widened_pre_precedes_post ({branch})"
    );
} // closed_set_identifiers_and_disposition_narrowing_preserve_canonical_ord

/// Covers: IW-05, XA-02, XA-04, X33, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: Every closed-set identifier maps each variant to its distinct canonical lowercase snake-case spelling, admits known names via try_from_name and TryFrom<&str>, and refuses unknown names with PairingUnknownIdentifierError carrying the target PairingErrorDomain.
/// Arrange: canonical expected spelling tables and built PairingUnknownIdentifierError expectations for all eight closed-set identifier types.
/// Act: invoke name(), try_from_name(), and TryFrom<&str> on every known spelling and an unrecognized token across all eight types.
/// Assert: all spellings are distinct and match expected canonical values, all known names round-trip to Ok(variant) via try_from_name and TryFrom<&str>, and unknown names fail closed with whole-error equality on PairingUnknownIdentifierError.
#[test]
fn closed_set_identifiers_spellings_and_boundary_admission_round_trip_and_fail_closed() {
    // Arrange
    let domain_names = [
        "domain",
        "disposition",
        "pre_effect_disposition",
        "post_custody_disposition",
        "refusal_kind",
        "failed_capability",
        "recovery_action",
        "recoverable_inputs_kind",
    ];
    let disposition_names = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];
    let pre_names = ["value_refusal", "pre_effect_failure"];
    let post_names = ["settled_post_effect_failure", "ambiguous_in_flight_failure"];
    let refusal_names = [
        "receipt_form_refusal",
        "unselected_identifier",
        "replayed_failure",
        "live_lease_conflict",
        "key_payload_mismatch",
        "already_claimed_single_use_output",
        "commit_reveal_binding_mismatch",
        "sas_transcript_mismatch",
        "interactive_presence_confirmation_missing",
        "root_custody_confinement_violation",
        "forbidden_synced_secret_key_form",
        "single_use_commit_mode_violation",
        "unconfirmed_device_admission_tier",
        "principal_binding_disagreement",
        "device_identity_binding_invalid",
        "session_nonce_replay_or_floor",
        "credential_scope_secret_incompatible",
        "pairwise_key_or_cipher_authentication_failed",
        "unhedged_or_mismatched_wrap_coins",
        "chain_or_session_kdf_incompatible",
    ];
    let capability_names = [
        "stage_member_selection",
        "receipt_slot_form_validation",
        "idempotency_custody_guard",
        "commit_then_reveal_binding",
        "sas_transcript_verification",
        "daemon_local_presence_confirmation",
        "root_holder_seed_custody_confinement",
        "device_admission_finality_check",
        "principal_and_device_anchor_binding",
        "explicit_session_nonce_replay_guard",
        "hedged_pairwise_kem_and_secret_wrap",
        "suite_and_recipient_bundle_compatibility",
    ];
    let action_names = [
        "register_pairing_member_at_composition_root",
        "replan_with_compatible_pairing_forms",
        "abort_and_start_fresh_pairing_session",
        "confirm_interactive_presence_on_daemon_surface",
        "confine_sync_bundle_to_recipient_envelope_secrets",
        "await_confirmed_device_admission_finality",
        "advance_explicit_session_nonce_with_hedged_randomness",
        "inspect_idempotency_outcome_or_await_lease_expiry",
    ];
    let recoverable_kind_names = [
        "none_supplied",
        "hedged_coins",
        "qr_root_wrap",
        "commit_reveal_root_wrap",
        "reader_unwrap",
    ];

    let unrecognized_name = "unknown_pairing_error_identifier";
    let [
        expected_domain_err,
        expected_disposition_err,
        expected_pre_err,
        expected_post_err,
        expected_refusal_err,
        expected_capability_err,
        expected_action_err,
        expected_recoverable_kind_err,
    ] = PairingErrorDomain::ALL.map(|domain| {
        build_pairing_unknown_identifier_error(PairingUnknownIdentifierErrorParamsOverrides {
            domain: Some(domain),
            ..Default::default()
        })
    });

    // Act
    let domain_spellings = PairingErrorDomain::ALL.map(PairingErrorDomain::name);

    // Assert
    assert_eq!(
        domain_spellings, domain_names,
        "domain (BRANCH-IDENTIFIER-SPELLING) domain spellings"
    );
    assert_spelling_and_admission(
        "domain",
        &PairingErrorDomain::ALL,
        &domain_names,
        unrecognized_name,
        &expected_domain_err,
        PairingErrorDomain::name,
        PairingErrorDomain::try_from_name,
    );
    assert_spelling_and_admission(
        "disposition",
        &PairingStageDisposition::ALL,
        &disposition_names,
        unrecognized_name,
        &expected_disposition_err,
        PairingStageDisposition::name,
        PairingStageDisposition::try_from_name,
    );
    assert_spelling_and_admission(
        "pre_effect_disposition",
        &PairingPreEffectDisposition::ALL,
        &pre_names,
        unrecognized_name,
        &expected_pre_err,
        PairingPreEffectDisposition::name,
        PairingPreEffectDisposition::try_from_name,
    );
    assert_spelling_and_admission(
        "post_custody_disposition",
        &PairingPostCustodyDisposition::ALL,
        &post_names,
        unrecognized_name,
        &expected_post_err,
        PairingPostCustodyDisposition::name,
        PairingPostCustodyDisposition::try_from_name,
    );
    assert_spelling_and_admission(
        "refusal_kind",
        &PairingRefusalKind::ALL,
        &refusal_names,
        unrecognized_name,
        &expected_refusal_err,
        PairingRefusalKind::name,
        PairingRefusalKind::try_from_name,
    );
    assert_spelling_and_admission(
        "failed_capability",
        &PairingFailedCapability::ALL,
        &capability_names,
        unrecognized_name,
        &expected_capability_err,
        PairingFailedCapability::name,
        PairingFailedCapability::try_from_name,
    );
    assert_spelling_and_admission(
        "recovery_action",
        &PairingRecoveryAction::ALL,
        &action_names,
        unrecognized_name,
        &expected_action_err,
        PairingRecoveryAction::name,
        PairingRecoveryAction::try_from_name,
    );
    assert_spelling_and_admission(
        "recoverable_inputs_kind",
        &PairingRecoverableInputsKind::ALL,
        &recoverable_kind_names,
        unrecognized_name,
        &expected_recoverable_kind_err,
        PairingRecoverableInputsKind::name,
        PairingRecoverableInputsKind::try_from_name,
    );
} // closed_set_identifiers_spellings_and_boundary_admission_round_trip_and_fail_closed

/// Covers: XA-04, BRANCH-UNKNOWN-IDENTIFIER-ERROR-CONSTRUCT-AND-INSPECT, BRANCH-UNKNOWN-IDENTIFIER-ERROR-DISPLAY-AND-SOURCE
/// Contract: PairingUnknownIdentifierError::new stores domain and unrecognized_name in private fields, exposes them through typed accessors, renders secret-free Display text citing both domain.name() and unrecognized_name, and reports Error::source() == None.
/// Arrange: PairingUnknownIdentifierErrorParams built for PairingErrorDomain::RecoveryAction and "bypass_sas_check".
/// Act: construct via PairingUnknownIdentifierError::new and inspect domain(), unrecognized_name(), Display formatting, and Error::source().
/// Assert: domain equals RecoveryAction, unrecognized_name equals "bypass_sas_check", Display contains both "recovery_action" and "bypass_sas_check", and source() returns None.
#[test]
fn unknown_identifier_error_constructs_inspects_formats_and_reports_no_source() {
    // Arrange
    let params = build_pairing_unknown_identifier_error_params(
        PairingUnknownIdentifierErrorParamsOverrides {
            domain: Some(PairingErrorDomain::RecoveryAction),
            unrecognized_name: Some("bypass_sas_check".to_owned()),
        },
    );

    // Act
    let error = PairingUnknownIdentifierError::new(params);
    let domain = error.domain();
    let unrecognized_name = error.unrecognized_name();
    let display_text = format!("{error}");
    let source = error.source();

    // Assert
    assert_eq!(domain, PairingErrorDomain::RecoveryAction);
    assert_eq!(unrecognized_name, "bypass_sas_check");
    assert!(display_text.contains(PairingErrorDomain::RecoveryAction.name()));
    assert!(display_text.contains("bypass_sas_check"));
    assert!(source.is_none());
} // unknown_identifier_error_constructs_inspects_formats_and_reports_no_source

/// Covers: IW-05, XA-04, BRANCH-DISPOSITION-PRE-EFFECT-ADMITS-RECOVERY, BRANCH-DISPOSITION-POST-CUSTODY-FORBIDS-RECOVERY, BRANCH-DISPOSITION-NARROW-PRE-EFFECT-AND-WIDEN, BRANCH-DISPOSITION-NARROW-POST-CUSTODY-AND-WIDEN
/// Contract: Pre-effect dispositions admit single-use recovery and narrow to PairingDispositionNarrowing::PreEffect widening back identically, while post-custody dispositions forbid single-use recovery and narrow to PairingDispositionNarrowing::PostCustody widening back identically.
/// Arrange: all four PairingStageDisposition variants paired with their expected recovery flags and narrowed variants.
/// Act: invoke admits_recoverable_single_use_inputs(), into_narrowing(), and into_disposition() across all four variants.
/// Assert: ValueRefusal and PreEffectFailure return true and round-trip through PreEffect; SettledPostEffectFailure and AmbiguousInFlightFailure return false and round-trip through PostCustody.
#[test]
fn disposition_recovery_eligibility_narrowing_and_widening_partition_cleanly() {
    // Arrange
    let cases = [
        (
            "value_refusal_pre_effect",
            "BRANCH-DISPOSITION-PRE-EFFECT-ADMITS-RECOVERY",
            "BRANCH-DISPOSITION-NARROW-PRE-EFFECT-AND-WIDEN",
            PairingStageDisposition::ValueRefusal,
            true,
            PairingDispositionNarrowing::PreEffect(PairingPreEffectDisposition::ValueRefusal),
        ),
        (
            "pre_effect_failure",
            "BRANCH-DISPOSITION-PRE-EFFECT-ADMITS-RECOVERY",
            "BRANCH-DISPOSITION-NARROW-PRE-EFFECT-AND-WIDEN",
            PairingStageDisposition::PreEffectFailure,
            true,
            PairingDispositionNarrowing::PreEffect(PairingPreEffectDisposition::PreEffectFailure),
        ),
        (
            "settled_post_effect_failure",
            "BRANCH-DISPOSITION-POST-CUSTODY-FORBIDS-RECOVERY",
            "BRANCH-DISPOSITION-NARROW-POST-CUSTODY-AND-WIDEN",
            PairingStageDisposition::SettledPostEffectFailure,
            false,
            PairingDispositionNarrowing::PostCustody(
                PairingPostCustodyDisposition::SettledPostEffect,
            ),
        ),
        (
            "ambiguous_in_flight_failure",
            "BRANCH-DISPOSITION-POST-CUSTODY-FORBIDS-RECOVERY",
            "BRANCH-DISPOSITION-NARROW-POST-CUSTODY-AND-WIDEN",
            PairingStageDisposition::AmbiguousInFlightFailure,
            false,
            PairingDispositionNarrowing::PostCustody(
                PairingPostCustodyDisposition::AmbiguousInFlight,
            ),
        ),
    ];

    for (
        case_name,
        recovery_branch,
        narrow_branch,
        disposition,
        expected_admits,
        expected_narrow,
    ) in cases
    {
        // Act
        let admits = disposition.admits_recoverable_single_use_inputs();
        let narrowed = disposition.into_narrowing();
        let widened = match narrowed {
            PairingDispositionNarrowing::PreEffect(pre) => pre.into_disposition(),
            PairingDispositionNarrowing::PostCustody(post) => post.into_disposition(),
        };

        // Assert
        assert_eq!(
            admits, expected_admits,
            "{case_name} ({recovery_branch}) recovery eligibility"
        );
        assert_eq!(
            narrowed, expected_narrow,
            "{case_name} ({narrow_branch}) narrowing"
        );
        assert_eq!(
            widened, disposition,
            "{case_name} ({narrow_branch}) widening"
        );
    }
} // disposition_recovery_eligibility_narrowing_and_widening_partition_cleanly

/// Covers: IW-05, XA-02, X33, BRANCH-RECOVERABLE-KIND-NONE-SUPPLIED, BRANCH-RECOVERABLE-KIND-POPULATED-ARMS
/// Contract: PairingRecoverableInputsKind::from_recoverable_inputs classifies all five PairingRecoverableSingleUseInputs arms non-consumingly, with is_some() false on NoneSupplied and true on the four populated arms.
/// Arrange: all five PairingRecoverableSingleUseInputs variants built from declaration builders.
/// Act: classify each variant via from_recoverable_inputs(&inputs) and query is_some().
/// Assert: NoneSupplied yields (NoneSupplied, false) and the four populated arms yield their exact PairingRecoverableInputsKind variants with is_some() == true.
#[test]
fn recoverable_inputs_kind_classifies_empty_and_populated_arms_non_consumingly() {
    // Arrange
    let cases = [
        (
            "none_supplied",
            "BRANCH-RECOVERABLE-KIND-NONE-SUPPLIED",
            PairingRecoverableSingleUseInputs::NoneSupplied,
            PairingRecoverableInputsKind::NoneSupplied,
            false,
        ),
        (
            "hedged_coins",
            "BRANCH-RECOVERABLE-KIND-POPULATED-ARMS",
            PairingRecoverableSingleUseInputs::HedgedCoins(build_hedged_coins_recovery(
                Default::default(),
            )),
            PairingRecoverableInputsKind::HedgedCoins,
            true,
        ),
        (
            "qr_root_wrap",
            "BRANCH-RECOVERABLE-KIND-POPULATED-ARMS",
            PairingRecoverableSingleUseInputs::QrRootWrap(build_qr_root_wrap_recovery(
                Default::default(),
            )),
            PairingRecoverableInputsKind::QrRootWrap,
            true,
        ),
        (
            "commit_reveal_root_wrap",
            "BRANCH-RECOVERABLE-KIND-POPULATED-ARMS",
            PairingRecoverableSingleUseInputs::CommitRevealRootWrap(
                build_commit_reveal_root_wrap_recovery(Default::default()),
            ),
            PairingRecoverableInputsKind::CommitRevealRootWrap,
            true,
        ),
        (
            "reader_unwrap",
            "BRANCH-RECOVERABLE-KIND-POPULATED-ARMS",
            PairingRecoverableSingleUseInputs::ReaderUnwrap(build_reader_unwrap_recovery(
                Default::default(),
            )),
            PairingRecoverableInputsKind::ReaderUnwrap,
            true,
        ),
    ];

    for (case_name, branch_tag, inputs, expected_kind, expected_is_some) in cases {
        // Act
        let kind = PairingRecoverableInputsKind::from_recoverable_inputs(&inputs);
        let is_some = kind.is_some();

        // Assert
        assert_eq!(kind, expected_kind, "{case_name} ({branch_tag}) kind");
        assert_eq!(
            is_some, expected_is_some,
            "{case_name} ({branch_tag}) is_some"
        );
    }
} // recoverable_inputs_kind_classifies_empty_and_populated_arms_non_consumingly
