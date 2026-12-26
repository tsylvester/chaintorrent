//! Unit tests for `WalletAcceptanceRefusalKind` ordering, spellings, wire codes, and default acceptance mock conformance.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;

use crate::declaration::{
    WalletInputFormsOverrides, WalletOperationKind, WalletOutputFormsOverrides,
    build_wallet_input_forms, build_wallet_output_forms,
};

use super::accept_wallet_forms;
use super::interface::{
    AcceptWalletFormsDeps, AcceptWalletFormsFn, WalletAcceptanceRefusalKind,
    WalletCompositionRefusal,
};
use super::mock::{
    AcceptWalletFormsDepsOverrides, AcceptWalletFormsParamsOverrides,
    AcceptWalletFormsPayloadOverrides, build_accept_wallet_forms_deps,
    build_accept_wallet_forms_params, build_accept_wallet_forms_payload, mock_accept_wallet_forms,
};

/// Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: WalletAcceptanceRefusalKind::ALL and BTreeSet iteration match in strictly ascending Ord and wire_code order (1..=14), and AcceptWalletFormsDeps/Params/Payload order deterministically by declared fields.
/// Arrange: WalletAcceptanceRefusalKind::ALL plus pairs of AcceptWalletFormsDeps, AcceptWalletFormsParams, and AcceptWalletFormsPayload differing by single fields.
/// Act: compare adjacent ALL pairs, collect into BTreeSet, and compare struct instances via Ord::cmp.
/// Assert: ALL matches BTreeSet order with strictly ascending wire_code values 1..=14, and struct comparisons match declared field ordering.
#[test]
fn refusal_kind_and_acceptance_inputs_preserve_canonical_ordering() {
    // Arrange
    let all = WalletAcceptanceRefusalKind::ALL;
    let deps_a = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let deps_b = build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let params_stage = build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
        execution_scope: Some(IdempotencyScopeKind::StageExecution),
        ..AcceptWalletFormsParamsOverrides::default()
    });
    let params_inner = build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides {
        execution_scope: Some(IdempotencyScopeKind::InnerFamilyCall),
        ..AcceptWalletFormsParamsOverrides::default()
    });
    let payload_inspect = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
        input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
            operation: Some(WalletOperationKind::InspectActiveSession),
            ..WalletInputFormsOverrides::default()
        })),
    });
    let payload_sign = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides {
        input_forms: Some(build_wallet_input_forms(WalletInputFormsOverrides {
            operation: Some(WalletOperationKind::SignExplicitNonceIntent),
            ..WalletInputFormsOverrides::default()
        })),
    });

    // Act
    let ordered_set: BTreeSet<WalletAcceptanceRefusalKind> = all.into_iter().collect();
    let ordered_vec: Vec<WalletAcceptanceRefusalKind> = ordered_set.into_iter().collect();

    // Assert
    assert_eq!(all.len(), 14);
    assert_eq!(ordered_vec, all.to_vec());
    for (idx, variant) in all.into_iter().enumerate() {
        assert_eq!(Ok(variant.wire_code()), u8::try_from(idx.saturating_add(1)));
    }
    for pair in all.windows(2) {
        if let [left, right] = pair {
            assert!(left < right);
            assert!(left.wire_code() < right.wire_code());
        }
    }
    assert_eq!(deps_a.cmp(&deps_b), std::cmp::Ordering::Equal);
    assert!(params_stage < params_inner);
    assert!(payload_inspect < payload_sign);
} // refusal_kind_and_acceptance_inputs_preserve_canonical_ordering

/// Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-REFUSAL-KIND-SPELLING-AND-WIRE-CODE, BRANCH-REFUSAL-KIND-ADMIT-KNOWN-NAME, BRANCH-REFUSAL-KIND-ADMIT-KNOWN-WIRE-CODE
/// Contract: every WalletAcceptanceRefusalKind maps to a distinct lowercase snake-case spelling and nonzero wire code 1..=14 and round-trips through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Arrange: canonical table of all 14 (variant, expected_name, expected_code) triples.
/// Act: evaluate name(), wire_code(), try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across all 14 entries.
/// Assert: every spelling and wire code matches its canonical entry, all names and codes are distinct, and every admission returns Ok(variant).
#[test]
fn refusal_kind_spellings_and_wire_codes_round_trip() {
    // Arrange
    let expected: [(WalletAcceptanceRefusalKind, &str, u8); 14] = [
        (
            WalletAcceptanceRefusalKind::UnknownIdentifier,
            "unknown_identifier",
            1_u8,
        ),
        (
            WalletAcceptanceRefusalKind::ExecutionScope,
            "execution_scope",
            2_u8,
        ),
        (
            WalletAcceptanceRefusalKind::MemberNamespace,
            "member_namespace",
            3_u8,
        ),
        (WalletAcceptanceRefusalKind::Operation, "operation", 4_u8),
        (
            WalletAcceptanceRefusalKind::AccessScope,
            "access_scope",
            5_u8,
        ),
        (WalletAcceptanceRefusalKind::CallBounds, "call_bounds", 6_u8),
        (
            WalletAcceptanceRefusalKind::SessionSlot,
            "session_slot",
            7_u8,
        ),
        (
            WalletAcceptanceRefusalKind::SigningRequestSlot,
            "signing_request_slot",
            8_u8,
        ),
        (
            WalletAcceptanceRefusalKind::SigningScheme,
            "signing_scheme",
            9_u8,
        ),
        (
            WalletAcceptanceRefusalKind::SignerCommitmentSlot,
            "signer_commitment_slot",
            10_u8,
        ),
        (
            WalletAcceptanceRefusalKind::PqAnchorSlot,
            "pq_anchor_slot",
            11_u8,
        ),
        (
            WalletAcceptanceRefusalKind::PresenceTicketSlot,
            "presence_ticket_slot",
            12_u8,
        ),
        (
            WalletAcceptanceRefusalKind::SecretIsolation,
            "secret_isolation",
            13_u8,
        ),
        (
            WalletAcceptanceRefusalKind::DeclarationContract,
            "declaration_contract",
            14_u8,
        ),
    ];

    // Act
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();

    // Assert
    assert_eq!(WalletAcceptanceRefusalKind::ALL.len(), expected.len());
    for ((variant, name, code), all_entry) in
        expected.into_iter().zip(WalletAcceptanceRefusalKind::ALL)
    {
        assert_eq!(variant, all_entry);
        assert_eq!(variant.name(), name);
        assert_eq!(variant.wire_code(), code);
        assert!(seen_names.insert(name));
        assert!(seen_codes.insert(code));
        assert_eq!(
            WalletAcceptanceRefusalKind::try_from_name(name),
            Ok(variant)
        );
        assert_eq!(WalletAcceptanceRefusalKind::try_from(name), Ok(variant));
        assert_eq!(
            WalletAcceptanceRefusalKind::try_from_wire_code(code),
            Ok(variant)
        );
        assert_eq!(WalletAcceptanceRefusalKind::try_from(code), Ok(variant));
    }
} // refusal_kind_spellings_and_wire_codes_round_trip

/// Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-REFUSAL-KIND-REFUSE-UNKNOWN-NAME, BRANCH-REFUSAL-KIND-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: try_from_name and TryFrom<&str> refuse empty, uppercase, whitespace-padded, and unknown spellings; try_from_wire_code and TryFrom<u8> refuse reserved 0_u8 and codes > 14_u8.
/// Arrange: invalid name samples and invalid wire-code samples (0_u8, 15_u8, 255_u8).
/// Act: invoke try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> across every invalid sample.
/// Assert: each invalid name returns UnknownRefusalKindName preserving the exact text and each invalid wire code returns UnknownRefusalKindWireCode.
#[test]
fn refusal_kind_refuses_unknown_names_and_wire_codes() {
    // Arrange
    let bad_names = [
        "",
        "ExecutionScope",
        " operation",
        "operation ",
        "unknown_kind",
    ];
    let bad_codes = [0_u8, 15_u8, 128_u8, u8::MAX];

    // Act
    let name_results: Vec<_> = bad_names
        .iter()
        .map(|&bad_name| {
            (
                bad_name,
                WalletAcceptanceRefusalKind::try_from_name(bad_name),
                WalletAcceptanceRefusalKind::try_from(bad_name),
            )
        })
        .collect();
    let code_results: Vec<_> = bad_codes
        .iter()
        .map(|&bad_code| {
            (
                bad_code,
                WalletAcceptanceRefusalKind::try_from_wire_code(bad_code),
                WalletAcceptanceRefusalKind::try_from(bad_code),
            )
        })
        .collect();

    // Assert
    for (bad_name, via_fn, via_trait) in name_results {
        let expected_err = Err(WalletCompositionRefusal::UnknownRefusalKindName {
            unrecognized_name: bad_name.to_owned(),
        });
        assert_eq!(via_fn, expected_err);
        assert_eq!(via_trait, expected_err);
    }
    for (bad_code, via_fn, via_trait) in code_results {
        let expected_err = Err(WalletCompositionRefusal::UnknownRefusalKindWireCode {
            wire_code: bad_code,
        });
        assert_eq!(via_fn, expected_err);
        assert_eq!(via_trait, expected_err);
    }
} // refusal_kind_refuses_unknown_names_and_wire_codes

/// Covers: IC-05@v3, IW-07@v3, BS32@v3, BRANCH-ACCEPT-SIGN-EXPLICIT-NONCE-INTENT@v3
/// Contract: default acceptance builders compose a mutually admitted configuration for accept_wallet_forms, mock_accept_wallet_forms conforms to AcceptWalletFormsFn, and WalletCompositionRefusal is Send + Sync + 'static and compact (< 128 bytes).
/// Arrange: default builders from mock.rs and function pointers typed as AcceptWalletFormsFn.
/// Act: invoke both accept_wallet_forms and mock_accept_wallet_forms via AcceptWalletFormsFn and check WalletCompositionRefusal trait bounds and byte size.
/// Assert: both return Ok(build_wallet_output_forms(Default::default())) matching plan_params.expected_output_forms(), and WalletCompositionRefusal size is strictly below 128 bytes.
#[test]
fn default_builders_and_mock_function_conform_to_acceptance_signature() {
    // Arrange
    fn assert_thread_safe_error<T: std::error::Error + Send + Sync + 'static>() {}
    let real_fn: AcceptWalletFormsFn = accept_wallet_forms;
    let mock_fn: AcceptWalletFormsFn = mock_accept_wallet_forms;
    let deps: AcceptWalletFormsDeps =
        build_accept_wallet_forms_deps(AcceptWalletFormsDepsOverrides);
    let params = build_accept_wallet_forms_params(AcceptWalletFormsParamsOverrides::default());
    let payload = build_accept_wallet_forms_payload(AcceptWalletFormsPayloadOverrides::default());
    let expected_output = build_wallet_output_forms(WalletOutputFormsOverrides::default());

    // Act
    assert_thread_safe_error::<WalletCompositionRefusal>();
    let real_result = real_fn(&deps, params.clone(), payload);
    let mock_result = mock_fn(&deps, params.clone(), payload);

    // Assert
    assert_eq!(real_result, Ok(expected_output));
    assert_eq!(real_result, Ok(params.plan_params.expected_output_forms()));
    assert_eq!(mock_result, Ok(expected_output));
    assert!(std::mem::size_of::<WalletCompositionRefusal>() < 128);
} // default_builders_and_mock_function_conform_to_acceptance_signature
