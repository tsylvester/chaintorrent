#![allow(clippy::expect_used)]

use chain::{
    ChainSelection, ChainSelectionOverrides, DECLARED_CHAIN_MEMBERS, build_chain_selection,
};
use chain_forms::{CHAIN_FORMS_CONCRETES, CHAIN_FORMS_IDENTIFIERS};
use encoding::ENCODING_CONCRETES;
use envelope::{ENVELOPE_ALGEBRAS, KEY_AGREEMENT_CONCRETES};
use hash_to_scalar::HASH_TO_SCALAR_CONCRETES;
use kem::{IDENTITY_SCOPES, KEM_CONCRETES};
use pairing::{PAIRING_CONCRETES, TARGET_GROUP_ENCODING_IDENTIFIERS};
use proof::{DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_IDENTIFIERS};
use random::RANDOM_SOURCE_KINDS;
use serde_json::json;

use super::admit_selections;
use super::interface::{AdmittedChain, AdmittedEncoding, AdmittedVerifier};
use super::mock::{
    AdmittedSelectionsOverrides, build_admit_selections_deps, build_admit_selections_params,
    build_admit_selections_payload, build_admitted_selections,
};
use crate::verifier::provides::{
    VERIFIER_CONCRETES, VerifierConcreteOverrides, build_verifier_concrete,
};

/// Contract: Success → a payload whose every text names the first member of
///   its declared set admits to the selections built from those members.
/// Arrange: `build_admit_selections_payload(Default::default())`.
/// Act:     `admit_selections`, once.
/// Assert:  the result is `Ok` and its `admitted` equals
///   `build_admitted_selections(Default::default())`.
#[test]
fn admit_selections_admits_the_default_payload() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    let expected = build_admitted_selections(Default::default());
    // Act
    let result = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    );
    // Assert
    assert_eq!(result.expect("the admission succeeds").admitted, expected);
    // admit_selections_admits_the_default_payload
}

/// Contract: Random source, Chain, and Verifier → each text names its declared
///   member and the admitted value is that member's selection, the chain and
///   verifier the values their families' selection admissions return.
/// Arrange: the default payload.
/// Act:     `admit_selections`, once.
/// Assert:  `admitted.random_source` equals `RANDOM_SOURCE_KINDS[0]`,
///   `admitted.chain` equals the first member's admitted chain, and
///   `admitted.verifier` equals the first member's admitted verifier.
#[test]
fn admit_selections_admits_the_random_source_the_chain_and_the_verifier_the_texts_name() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    let expected_chain = AdmittedChain {
        selection: build_chain_selection(
            DECLARED_CHAIN_MEMBERS[0],
            ChainSelectionOverrides::default(),
        ),
        identifier: DECLARED_CHAIN_MEMBERS[0],
    };
    let expected_verifier = AdmittedVerifier {
        concrete: build_verifier_concrete(
            VERIFIER_CONCRETES[0],
            VerifierConcreteOverrides::default(),
        ),
        identifier: VERIFIER_CONCRETES[0],
    };
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.random_source, RANDOM_SOURCE_KINDS[0]);
    assert_eq!(admitted.chain, expected_chain);
    assert_eq!(admitted.verifier, expected_verifier);
    // admit_selections_admits_the_random_source_the_chain_and_the_verifier_the_texts_name
}

/// Contract: Encodings, Hash-to-scalar, Chain forms, and Chain-forms
///   identifier → the real selection admissions return each member and the
///   independently admitted forms identifier.
/// Arrange: the default payload with canonical `name()` spellings.
/// Act:     `admit_selections`, once.
/// Assert:  the first members are admitted and no deleted duplicate identifier
///   field is read.
#[test]
fn admit_selections_admits_the_chain_forms_identifier_and_the_encoding_members() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.encodings[0].concrete, ENCODING_CONCRETES[0]);
    assert_eq!(
        admitted.hash_to_scalar.concrete,
        HASH_TO_SCALAR_CONCRETES[0]
    );
    assert_eq!(admitted.chain_forms.concrete, CHAIN_FORMS_CONCRETES[0]);
    assert_eq!(admitted.chain_forms.identifier, CHAIN_FORMS_IDENTIFIERS[0]);
    // admit_selections_admits_the_chain_forms_identifier_and_the_encoding_members
}

/// Contract: Identity scope and KEM → the independently admitted scope and the
///   real KEM selection admission produce `AdmittedKem { concrete, scope }`.
/// Arrange: the default payload with canonical `name()` spellings.
/// Act:     `admit_selections`, once.
/// Assert:  the first concrete and scope are admitted with no scope filtering
///   or duplicate identifier field.
#[test]
fn admit_selections_admits_the_kem_with_the_scope_the_text_names() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.kem.concrete, KEM_CONCRETES[0]);
    assert_eq!(admitted.kem.scope, IDENTITY_SCOPES[0]);
    // admit_selections_admits_the_kem_with_the_scope_the_text_names
}

/// Contract: Envelope algebra and Key agreement → the independently admitted
///   algebra and the real key-agreement selection admission produce
///   `AdmittedKeyAgreement { concrete, algebra }`.
/// Arrange: the default payload with canonical `name()` spellings.
/// Act:     `admit_selections`, once.
/// Assert:  the first concrete and algebra are admitted with no algebra
///   filtering or duplicate identifier field.
#[test]
fn admit_selections_admits_the_key_agreement_with_the_algebra_the_text_names() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.key_agreement.concrete, KEY_AGREEMENT_CONCRETES[0]);
    assert_eq!(admitted.key_agreement.algebra, ENVELOPE_ALGEBRAS[0]);
    // admit_selections_admits_the_key_agreement_with_the_algebra_the_text_names
}

/// Contract: Delivery proof and statement version → the real proof selection
///   admission and the independently admitted typed statement version produce
///   `AdmittedDeliveryProof { concrete, algebra, statement_version }`.
/// Arrange: the default payload with `delivery_statement_version` set to the
///   first member's canonical `name()` in its `SelectionsTable`.
/// Act:     `admit_selections`, once.
/// Assert:  the first concrete, algebra, and statement version are admitted.
#[test]
fn admit_selections_admits_the_delivery_proof_with_the_admitted_algebra_and_the_documents_version()
{
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.delivery_statement_version =
        DELIVERY_STATEMENT_VERSION_IDENTIFIERS[0].name().to_string();
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(
        admitted.delivery_proof.concrete,
        DELIVERY_PROOF_CONCRETES[0]
    );
    assert_eq!(admitted.delivery_proof.algebra, ENVELOPE_ALGEBRAS[0]);
    assert_eq!(
        admitted.delivery_proof.statement_version,
        DELIVERY_STATEMENT_VERSION_IDENTIFIERS[0]
    );
    // admit_selections_admits_the_delivery_proof_with_the_admitted_algebra_and_the_documents_version
}

/// Contract: Chain → the `serde_json::Value` beneath the selected Base
///   member's `name()` key is the document `admit_chain_selection` receives,
///   an absent key read as an empty object.
/// Arrange: the default payload with `chain.members` holding Base's document
///   with endpoint `http://localhost:8545`, chain identifier `84532`, every
///   entitlement-contract byte `0xaa`, batch page limit `128`, the other
///   settings at their declared defaults and no concrete settings type named.
/// Act:     `admit_selections`, once.
/// Assert:  the result is `Ok` and `admitted.chain` carries the real
///   admission's `ChainSelection` with those settings and defaults.
#[test]
fn admit_selections_hands_the_chain_member_its_own_table() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.chain.members.insert(
        DECLARED_CHAIN_MEMBERS[0].name().to_string(),
        json!({
            "endpoint": "http://localhost:8545",
            "chain_identifier": "84532",
            "entitlement_contract": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "batch_page_limit": "128"
        }),
    );
    let mut expected_chain_identifier = [0u8; 32];
    expected_chain_identifier[29] = 0x01;
    expected_chain_identifier[30] = 0x4a;
    expected_chain_identifier[31] = 0x34;
    let expected_anchor_state_registry: [u8; 20] = [
        0x90, 0x9f, 0x6c, 0xf4, 0x7e, 0xd1, 0x2f, 0x01, 0x0a, 0x79, 0x65, 0x27, 0xf5, 0x62, 0xbf,
        0xc2, 0x6c, 0x7f, 0x4e, 0x72,
    ];
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.chain.identifier, DECLARED_CHAIN_MEMBERS[0]);
    let settings = match &admitted.chain.selection {
        ChainSelection::Base { settings } => Some(settings),
        _ => None,
    }
    .expect("the selection is Base");
    assert_eq!(settings.endpoint.text, "http://localhost:8545");
    assert_eq!(
        settings.settlement_endpoint.text,
        "https://ethereum-rpc.publicnode.com"
    );
    assert_eq!(settings.chain_identifier, expected_chain_identifier);
    assert_eq!(settings.registry, [0xdd; 20]);
    assert_eq!(settings.entitlement_contract, [0xaa; 20]);
    assert_eq!(
        settings.anchor_state_registry,
        expected_anchor_state_registry
    );
    assert_eq!(settings.batch_page_limit, 128);
    // admit_selections_hands_the_chain_member_its_own_table
}

/// Contract: the three lists → a list present and empty admits to an empty
///   list.
/// Arrange: the default payload with `pairing_concretes`,
///   `target_group_encodings`, and `encodings` each present and empty.
/// Act:     `admit_selections`, once.
/// Assert:  the three admitted lists are empty and every other admitted value
///   equals the default's.
#[test]
fn admit_selections_admits_empty_lists_as_empty() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.pairing_concretes = Some(Vec::new());
    payload.selections.target_group_encodings = Some(Vec::new());
    payload.selections.encodings = Some(Vec::new());
    let expected = build_admitted_selections(AdmittedSelectionsOverrides {
        pairing_concretes: Some(Vec::new()),
        target_group_encodings: Some(Vec::new()),
        encodings: Some(Vec::new()),
        ..Default::default()
    });
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert!(admitted.pairing_concretes.is_empty());
    assert!(admitted.target_group_encodings.is_empty());
    assert!(admitted.encodings.is_empty());
    assert_eq!(admitted, expected);
    // admit_selections_admits_empty_lists_as_empty
}

/// Contract: Pairing concretes → an absent list admits `PAIRING_CONCRETES`
///   whole in declared order.
/// Arrange: the default payload, no `pairing_concretes` list present.
/// Act:     `admit_selections`, once.
/// Assert:  `admitted.pairing_concretes` equals `PAIRING_CONCRETES`.
#[test]
fn admit_selections_admits_an_absent_pairing_concretes_list_as_the_declared_set() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.pairing_concretes.as_slice(), PAIRING_CONCRETES);
    // admit_selections_admits_an_absent_pairing_concretes_list_as_the_declared_set
}

/// Contract: Target-group encodings → an absent list admits
///   `TARGET_GROUP_ENCODING_IDENTIFIERS` whole in declared order.
/// Arrange: the default payload, no `target_group_encodings` list present.
/// Act:     `admit_selections`, once.
/// Assert:  `admitted.target_group_encodings` equals
///   `TARGET_GROUP_ENCODING_IDENTIFIERS`.
#[test]
fn admit_selections_admits_an_absent_target_group_encodings_list_as_the_declared_set() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(
        admitted.target_group_encodings.as_slice(),
        TARGET_GROUP_ENCODING_IDENTIFIERS
    );
    // admit_selections_admits_an_absent_target_group_encodings_list_as_the_declared_set
}

/// Contract: Encodings → an absent list admits `ENCODING_CONCRETES` whole in
///   declared order through the real selection admission.
/// Arrange: the default payload, no `encodings` list present.
/// Act:     `admit_selections`, once.
/// Assert:  `admitted.encodings` equals `ENCODING_CONCRETES` mapped member by
///   member to `AdmittedEncoding { concrete: member }`.
#[test]
fn admit_selections_admits_an_absent_encodings_list_as_the_declared_set() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    let expected: Vec<AdmittedEncoding> = ENCODING_CONCRETES
        .iter()
        .map(|concrete| AdmittedEncoding {
            concrete: *concrete,
        })
        .collect();
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.encodings, expected);
    // admit_selections_admits_an_absent_encodings_list_as_the_declared_set
}

/// Contract: Pairing concretes → each text admitted in the list's order.
/// Arrange: a `pairing_concretes` list of the last member's text then the
///   first member's text of `PAIRING_CONCRETES`.
/// Act:     `admit_selections`, once.
/// Assert:  `admitted.pairing_concretes` equals those two members in that
///   order.
#[test]
fn admit_selections_admits_each_pairing_concretes_entry_in_order() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    let last = PAIRING_CONCRETES.len() - 1;
    payload.selections.pairing_concretes = Some(vec![
        PAIRING_CONCRETES[last].name().to_string(),
        PAIRING_CONCRETES[0].name().to_string(),
    ]);
    let expected = vec![PAIRING_CONCRETES[last], PAIRING_CONCRETES[0]];
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.pairing_concretes, expected);
    // admit_selections_admits_each_pairing_concretes_entry_in_order
}

/// Contract: Target-group encodings → each text admitted in the list's order.
/// Arrange: a `target_group_encodings` list of the last member's text then the
///   first member's text of `TARGET_GROUP_ENCODING_IDENTIFIERS`.
/// Act:     `admit_selections`, once.
/// Assert:  `admitted.target_group_encodings` equals those two members in that
///   order.
#[test]
fn admit_selections_admits_each_target_group_encodings_entry_in_order() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    let last = TARGET_GROUP_ENCODING_IDENTIFIERS.len() - 1;
    payload.selections.target_group_encodings = Some(vec![
        TARGET_GROUP_ENCODING_IDENTIFIERS[last].name().to_string(),
        TARGET_GROUP_ENCODING_IDENTIFIERS[0].name().to_string(),
    ]);
    let expected = vec![
        TARGET_GROUP_ENCODING_IDENTIFIERS[last],
        TARGET_GROUP_ENCODING_IDENTIFIERS[0],
    ];
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.target_group_encodings, expected);
    // admit_selections_admits_each_target_group_encodings_entry_in_order
}

/// Contract: Encodings → each canonical `concrete.name()` spelling is admitted
///   through the real selection admission in the list's order.
/// Arrange: an `encodings` list of the `concrete.name()` text of the last then
///   the first member of `ENCODING_CONCRETES`.
/// Act:     `admit_selections`, once.
/// Assert:  `admitted.encodings` equals those two members mapped to
///   `AdmittedEncoding { concrete: member }` in that order, with no duplicate
///   identifier field.
#[test]
fn admit_selections_admits_each_encodings_entry_in_order() {
    // Arrange
    let mut payload = build_admit_selections_payload(Default::default());
    let last = ENCODING_CONCRETES.len() - 1;
    payload.selections.encodings = Some(vec![
        ENCODING_CONCRETES[last].name().to_string(),
        ENCODING_CONCRETES[0].name().to_string(),
    ]);
    let expected = vec![
        AdmittedEncoding {
            concrete: ENCODING_CONCRETES[last],
        },
        AdmittedEncoding {
            concrete: ENCODING_CONCRETES[0],
        },
    ];
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the admission succeeds")
    .admitted;
    // Assert
    assert_eq!(admitted.encodings, expected);
    // admit_selections_admits_each_encodings_entry_in_order
}
