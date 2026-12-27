//! Unit tests covering closed-set canonical `Ord`, `ALL`, `name`, `wire_code`, secret-free `Debug`, and `test-support` builders in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use chain_port::ledger_views::build_settlement_reference;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::error::RestoreFsmState;
use crate::recovery_bundle::RecoveryUnlockSecret;
use crate::settings::IdentityStageSettings;

use super::{
    LocalContinuitySummaryOverrides, PreBindingGateParamsOverrides,
    RESTORE_OVERFLOW_CHUNK_KEY_LABEL_PREFIX, RestoreCrashResumeOutputOverrides,
    RestoreEntryGateParamsOverrides, RestoreFsmOutputOverrides, RestoreFsmParamsOverrides,
    RestoreFsmPayloadOverrides, RestoreOverflowBackfillStatus, RestoreProfilePresence,
    RestoreQuorumBindingOutcome, RestoreSignerAuditDisposition, build_active_signer_audit_report,
    build_local_continuity_summary, build_pre_binding_gate_params,
    build_restore_crash_resume_output, build_restore_entry_gate_params, build_restore_fsm_output,
    build_restore_fsm_params, build_restore_fsm_payload,
};

/// Covers: `IW-05`, `BRANCH-CLOSED-SET-ORDER`
/// Contract: every closed restore-FSM identifier enum ranks `ALL` in strictly ascending derived `Ord` and nonzero `wire_code` order with distinct lowercase snake-case `name()` spellings.
/// Arrange: reversed `ALL` slices for `RestoreProfilePresence`, `RestoreQuorumBindingOutcome`, `RestoreOverflowBackfillStatus`, and `RestoreSignerAuditDisposition`.
/// Act: insert each reversed set into a `BTreeSet` and collect `wire_code()` and `name()` values.
/// Assert: `BTreeSet` iteration matches `ALL` verbatim, wire codes are strictly ascending and nonzero, and spellings are distinct.
#[test]
fn closed_set_identifiers_order_wire_codes_and_names_match_all() {
    // Arrange
    let presence_rev: Vec<_> = RestoreProfilePresence::ALL.into_iter().rev().collect();
    let quorum_rev: Vec<_> = RestoreQuorumBindingOutcome::ALL.into_iter().rev().collect();
    let overflow_rev: Vec<_> = RestoreOverflowBackfillStatus::ALL
        .into_iter()
        .rev()
        .collect();
    let audit_rev: Vec<_> = RestoreSignerAuditDisposition::ALL
        .into_iter()
        .rev()
        .collect();

    // Act
    let presence_ord: Vec<_> = presence_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let quorum_ord: Vec<_> = quorum_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let overflow_ord: Vec<_> = overflow_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let audit_ord: Vec<_> = audit_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let presence_codes: Vec<u8> = presence_ord.iter().map(|v| v.wire_code()).collect();
    let quorum_codes: Vec<u8> = quorum_ord.iter().map(|v| v.wire_code()).collect();
    let overflow_codes: Vec<u8> = overflow_ord.iter().map(|v| v.wire_code()).collect();
    let audit_codes: Vec<u8> = audit_ord.iter().map(|v| v.wire_code()).collect();

    let presence_names: BTreeSet<&str> = presence_ord.iter().map(|v| v.name()).collect();
    let quorum_names: BTreeSet<&str> = quorum_ord.iter().map(|v| v.name()).collect();
    let overflow_names: BTreeSet<&str> = overflow_ord.iter().map(|v| v.name()).collect();
    let audit_names: BTreeSet<&str> = audit_ord.iter().map(|v| v.name()).collect();

    // Assert
    assert_eq!(
        presence_ord.as_slice(),
        RestoreProfilePresence::ALL.as_slice()
    );
    assert_eq!(
        quorum_ord.as_slice(),
        RestoreQuorumBindingOutcome::ALL.as_slice()
    );
    assert_eq!(
        overflow_ord.as_slice(),
        RestoreOverflowBackfillStatus::ALL.as_slice()
    );
    assert_eq!(
        audit_ord.as_slice(),
        RestoreSignerAuditDisposition::ALL.as_slice()
    );
    assert_eq!(presence_codes, vec![1_u8, 2_u8, 3_u8]);
    assert_eq!(quorum_codes, vec![1_u8, 2_u8, 3_u8]);
    assert_eq!(overflow_codes, vec![1_u8, 2_u8, 3_u8]);
    assert_eq!(audit_codes, vec![1_u8, 2_u8]);
    assert_eq!(presence_names.len(), RestoreProfilePresence::ALL.len());
    assert_eq!(quorum_names.len(), RestoreQuorumBindingOutcome::ALL.len());
    assert_eq!(
        overflow_names.len(),
        RestoreOverflowBackfillStatus::ALL.len()
    );
    assert_eq!(audit_names.len(), RestoreSignerAuditDisposition::ALL.len());
    assert_eq!(
        RESTORE_OVERFLOW_CHUNK_KEY_LABEL_PREFIX,
        "restore_overflow_chunk_"
    );
} // closed_set_identifiers_order_wire_codes_and_names_match_all

/// Covers: `CR-07`, `IW-05`
/// Contract: `RestoreFsmPayload` and `RestoreCrashResumeOutput` format form-descriptor-only `Debug` output with zero raw secret bytes leaked, and `test-support` builders produce valid fixtures.
/// Arrange: a `RestoreFsmPayload` carrying a sentinel ASCII passphrase inside `RecoveryUnlockSecret::Passphrase`, plus default `RestoreCrashResumeOutput` and `RestoreFsmOutput` fixtures.
/// Act: format `Debug` on the payload and outputs, and inspect builder defaults.
/// Assert: `Debug` output omits the sentinel secret bytes and builder defaults match expected states and descriptors.
#[test]
fn debug_formatting_omits_secrets_and_builders_emit_valid_fixtures() {
    // Arrange
    let sentinel = b"SUPER_SECRET_RESTORE_PASSPHRASE_DO_NOT_LEAK_991";
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: sentinel.len(),
        }),
        secret_bytes: Some(sentinel.to_vec()),
    });
    let payload = build_restore_fsm_payload(RestoreFsmPayloadOverrides {
        unlock_secret: Some(RecoveryUnlockSecret::Passphrase(secret)),
        ..RestoreFsmPayloadOverrides::default()
    });
    let settings = IdentityStageSettings::defaults();
    let params = build_restore_fsm_params(&settings, RestoreFsmParamsOverrides::default());
    let output = build_restore_fsm_output(RestoreFsmOutputOverrides::default());
    let resume_output =
        build_restore_crash_resume_output(RestoreCrashResumeOutputOverrides::default());
    let entry_params = build_restore_entry_gate_params(RestoreEntryGateParamsOverrides::default());
    let summary = build_local_continuity_summary(LocalContinuitySummaryOverrides::default());
    let audit = build_active_signer_audit_report(Default::default());
    let settlement_ref = build_settlement_reference(Default::default());
    let pre_bind =
        build_pre_binding_gate_params(&settlement_ref, PreBindingGateParamsOverrides::default());

    // Act
    let payload_debug = format!("{payload:?}");
    let resume_debug = format!("{resume_output:?}");

    // Assert
    assert!(payload_debug.contains("RestoreFsmPayload"));
    assert!(!payload_debug.contains("SUPER_SECRET_RESTORE_PASSPHRASE"));
    assert!(resume_debug.contains("RestoreCrashResumeOutput"));
    assert_eq!(
        params.profile_presence,
        RestoreProfilePresence::FreshUnpopulated
    );
    assert_eq!(output.final_state, RestoreFsmState::ActiveSignerAudit);
    assert_eq!(
        entry_params.profile_presence,
        RestoreProfilePresence::FreshUnpopulated
    );
    assert_eq!(
        summary.principal_id_form,
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert!(audit.compromise_disclosure_required);
    assert!(pre_bind.high_friction_confirmed);
} // debug_formatting_omits_secrets_and_builders_emit_valid_fixtures
