#![allow(clippy::expect_used)]

use chain::{
    ADMIT_CHAIN_SELECTION_DEPS, AdmitChainSelectionParams, DECLARED_CHAIN_MEMBERS,
    admit_chain_selection,
};
use encoding::ENCODING_CONCRETES;
use pairing::{PAIRING_CONCRETES, TARGET_GROUP_ENCODING_IDENTIFIERS};
use serde_json::json;

use super::admit_selections;
use super::interface::AdmitSelectionsErrorReturn;
use super::mock::{
    build_admit_selections_deps, build_admit_selections_params, build_admit_selections_payload,
};

/// Contract: Random source → `Err(AdmitSelectionsErrorReturn::RandomSource { text })`.
/// Arrange: the default payload with `random_source` `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_an_unknown_random_source() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.random_source = "unknown".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::RandomSource {
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_random_source
}

/// Contract: Hash-to-scalar → `Err(AdmitSelectionsErrorReturn::HashToScalar { text })`.
/// Arrange: the default payload with `hash_to_scalar` `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_an_unknown_hash_to_scalar() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.hash_to_scalar = "unknown".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::HashToScalar {
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_hash_to_scalar
}

/// Contract: Chain → `Err(AdmitSelectionsErrorReturn::Chain { text })`.
/// Arrange: the default payload with `chain` `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_an_unknown_chain() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.chain = "unknown".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::Chain {
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_chain
}

/// Contract: Chain forms → `Err(AdmitSelectionsErrorReturn::ChainForms { text })`.
/// Arrange: the default payload with `chain_forms` `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_an_unknown_chain_forms() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.chain_forms = "unknown".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::ChainForms {
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_chain_forms
}

/// Contract: Chain-forms identifier → `Err(AdmitSelectionsErrorReturn::ChainFormsIdentifier { text })`.
/// Arrange: the default payload with `chain_forms_identifier` `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_an_unknown_chain_forms_identifier() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.chain_forms_identifier = "unknown".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::ChainFormsIdentifier {
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_chain_forms_identifier
}

/// Contract: Verifier → `Err(AdmitSelectionsErrorReturn::Verifier { text })`.
/// Arrange: the default payload with `verifier` `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_an_unknown_verifier() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.verifier = "unknown".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::Verifier {
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_verifier
}

/// Contract: Identity scope → `Err(AdmitSelectionsErrorReturn::IdentityScope { text })`.
/// Arrange: the default payload with `identity_scope` `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_an_unknown_identity_scope() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.identity_scope = "unknown".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::IdentityScope {
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_identity_scope
}

/// Contract: Envelope algebra → `Err(AdmitSelectionsErrorReturn::EnvelopeAlgebra { text })`.
/// Arrange: the default payload with `envelope_algebra` `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_an_unknown_envelope_algebra() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.envelope_algebra = "unknown".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::EnvelopeAlgebra {
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_envelope_algebra
}

/// Contract: KEM → `Err(AdmitSelectionsErrorReturn::Kem { text })`.
/// Arrange: the default payload with `kem` `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_an_unknown_kem() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.kem = "unknown".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::Kem {
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_kem
}

/// Contract: Key agreement → `Err(AdmitSelectionsErrorReturn::KeyAgreement { text })`.
/// Arrange: the default payload with `key_agreement` `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_an_unknown_key_agreement() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.key_agreement = "unknown".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::KeyAgreement {
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_key_agreement
}

/// Contract: Delivery proof → `Err(AdmitSelectionsErrorReturn::DeliveryProof { text })`.
/// Arrange: the default payload with `delivery_proof` `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_an_unknown_delivery_proof() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.delivery_proof = "unknown".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::DeliveryProof {
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_delivery_proof
}

/// Contract: Delivery statement version → `Err(AdmitSelectionsErrorReturn::DeliveryStatementVersion { text })`.
/// Arrange: the default payload with `delivery_statement_version` `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_an_unknown_delivery_statement_version() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.delivery_statement_version = "unknown".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::DeliveryStatementVersion {
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_delivery_statement_version
}

/// Contract: Chain → Base's own document refusal returns `Err(ChainSelection(error))` unchanged.
/// Arrange: the default payload with Base's document holding unknown key `network` beside non-text `endpoint = 7`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete carried refusal.
#[test]
fn admit_selections_carries_the_members_selection_refusal_whole() {
    // Arrange
    let document = json!({
        "network": "value",
        "endpoint": 7
    });
    let expected_error = admit_chain_selection(
        &ADMIT_CHAIN_SELECTION_DEPS,
        AdmitChainSelectionParams {
            identifier: DECLARED_CHAIN_MEMBERS[0],
        },
        document.clone(),
    )
    .expect_err("the document is refused");
    let mut payload = build_admit_selections_payload(Default::default());
    payload
        .chain
        .members
        .insert(DECLARED_CHAIN_MEMBERS[0].name().to_string(), document);
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::ChainSelection(expected_error))
    );
    // admit_selections_carries_the_members_selection_refusal_whole
}

/// Contract: the naming rule → spelling equality is whole and case-sensitive.
/// Arrange: the default payload with `random_source` `"OPERATING_SYSTEM"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete refusal.
#[test]
fn admit_selections_refuses_a_name_that_differs_only_in_case() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.random_source = "OPERATING_SYSTEM".to_string();
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::RandomSource {
            text: "OPERATING_SYSTEM".to_string()
        })
    );
    // admit_selections_refuses_a_name_that_differs_only_in_case
}

/// Contract: Ordering → the first unknown text in the stated order returns.
/// Arrange: one payload with `chain`, `verifier`, and `delivery_proof` unknown, and another with `chain_forms` and `chain_forms_identifier` unknown.
/// Act:     `admit_selections`, once per payload.
/// Assert:  the first refusals are Chain and ChainForms.
#[test]
fn admit_selections_returns_the_first_refusal_in_the_stated_order() {
    // Arrange
    let mut first = build_admit_selections_payload(Default::default());
    first.selections.chain = "unknown".to_string();
    first.selections.verifier = "unknown".to_string();
    first.selections.delivery_proof = "unknown".to_string();
    let mut second = build_admit_selections_payload(Default::default());
    second.selections.chain_forms = "unknown".to_string();
    second.selections.chain_forms_identifier = "unknown".to_string();
    // Act
    let first_result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        first,
    );
    let second_result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        second,
    );
    // Assert
    assert_eq!(
        first_result,
        Err(AdmitSelectionsErrorReturn::Chain {
            text: "unknown".to_string()
        })
    );
    assert_eq!(
        second_result,
        Err(AdmitSelectionsErrorReturn::ChainForms {
            text: "unknown".to_string()
        })
    );
    // admit_selections_returns_the_first_refusal_in_the_stated_order
}

/// Contract: Pairing concretes → `Err(PairingConcretes { index, text })`.
/// Arrange: a list of an admitted text then `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete indexed refusal.
#[test]
fn admit_selections_refuses_an_unknown_pairing_concretes_text_with_its_index() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.pairing_concretes = Some(vec![
        PAIRING_CONCRETES[0].name().to_string(),
        "unknown".to_string(),
    ]);
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::PairingConcretes {
            index: 1,
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_pairing_concretes_text_with_its_index
}

/// Contract: Target-group encodings → `Err(TargetGroupEncodings { index, text })`.
/// Arrange: a list of an admitted text then `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete indexed refusal.
#[test]
fn admit_selections_refuses_an_unknown_target_group_encodings_text_with_its_index() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.target_group_encodings = Some(vec![
        TARGET_GROUP_ENCODING_IDENTIFIERS[0].name().to_string(),
        "unknown".to_string(),
    ]);
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::TargetGroupEncodings {
            index: 1,
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_target_group_encodings_text_with_its_index
}

/// Contract: Encodings → `Err(Encodings { index, text })`.
/// Arrange: a list of an admitted text then `"unknown"`.
/// Act:     `admit_selections`, once.
/// Assert:  the result equals the complete indexed refusal.
#[test]
fn admit_selections_refuses_an_unknown_encodings_text_with_its_index() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.encodings = Some(vec![
        ENCODING_CONCRETES[0].name().to_string(),
        "unknown".to_string(),
    ]);
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(
        result,
        Err(AdmitSelectionsErrorReturn::Encodings {
            index: 1,
            text: "unknown".to_string()
        })
    );
    // admit_selections_refuses_an_unknown_encodings_text_with_its_index
}
