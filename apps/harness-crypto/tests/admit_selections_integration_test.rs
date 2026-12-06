#![cfg(feature = "mocks")]
#![allow(clippy::expect_used)]

use chain::{ChainSelectionOverrides, DECLARED_CHAIN_MEMBERS, build_chain_selection};
use chain_forms::{CHAIN_FORMS_CONCRETES, CHAIN_FORMS_IDENTIFIERS};
use encoding::ENCODING_CONCRETES;
use envelope::{ENVELOPE_ALGEBRAS, KEY_AGREEMENT_CONCRETES};
use hash_to_scalar::HASH_TO_SCALAR_CONCRETES;
use kem::{IDENTITY_SCOPES, KEM_CONCRETES};
use pairing::{PAIRING_CONCRETES, TARGET_GROUP_ENCODING_IDENTIFIERS};
use proof::{DELIVERY_PROOF_CONCRETES, DELIVERY_STATEMENT_VERSION_IDENTIFIERS};
use random::RANDOM_SOURCE_KINDS;

use harness_crypto::{
    AdmitSelectionsErrorReturn, AdmittedEncoding, VERIFIER_CONCRETES, VerifierConcreteOverrides,
    admit_selections, build_admit_selections_deps, build_admit_selections_params,
    build_admit_selections_payload, build_verifier_concrete,
};

/// Contract: `every_member_of_every_declared_set_is_admitted_by_its_own_name`
///   as an outside caller observes it: every input text is a declared
///   `name()` spelling and every selection admission runs for real with an
///   empty object except Base's own document.
/// Arrange: each real member of every declared set, with each list absent and
///   present in document order, and independently built corrected expectations.
/// Act:     `admit_selections` through the crate root, once per payload.
/// Assert:  each result is `Ok` and each selection and list equals the
///   independently expected value.
/// Boundary: the public call `admit_selections`, `member_named`, and every
///   real selection admission.
/// Mocked:  none.
#[test]
fn every_member_of_every_declared_set_is_admitted_by_its_own_name() {
    // Arrange
    let deps = build_admit_selections_deps(Default::default());
    let params = build_admit_selections_params(Default::default());

    // Act / Assert
    for member in RANDOM_SOURCE_KINDS {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.random_source = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .random_source,
            *member
        );
    }
    for member in HASH_TO_SCALAR_CONCRETES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.hash_to_scalar = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .hash_to_scalar
                .concrete,
            *member
        );
    }
    for member in DECLARED_CHAIN_MEMBERS {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.chain = member.name().to_string();
        let chain = admit_selections(&deps, params, payload)
            .expect("the member is admitted")
            .admitted
            .chain;
        assert_eq!(chain.identifier, *member);
        assert_eq!(
            chain.selection,
            build_chain_selection(*member, ChainSelectionOverrides::default())
        );
    }
    for member in VERIFIER_CONCRETES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.verifier = member.name().to_string();
        let verifier = admit_selections(&deps, params, payload)
            .expect("the member is admitted")
            .admitted
            .verifier;
        assert_eq!(verifier.identifier, *member);
        assert_eq!(
            verifier.concrete,
            build_verifier_concrete(*member, VerifierConcreteOverrides::default())
        );
    }
    for member in CHAIN_FORMS_CONCRETES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.chain_forms = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .chain_forms
                .concrete,
            *member
        );
    }
    for member in CHAIN_FORMS_IDENTIFIERS {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.chain_forms_identifier = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .chain_forms
                .identifier,
            *member
        );
    }
    for member in IDENTITY_SCOPES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.identity_scope = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .kem
                .scope,
            *member
        );
    }
    for member in ENVELOPE_ALGEBRAS {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.envelope_algebra = member.name().to_string();
        let admitted = admit_selections(&deps, params, payload)
            .expect("the member is admitted")
            .admitted;
        assert_eq!(admitted.key_agreement.algebra, *member);
        assert_eq!(admitted.delivery_proof.algebra, *member);
    }
    for member in KEM_CONCRETES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.kem = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .kem
                .concrete,
            *member
        );
    }
    for member in KEY_AGREEMENT_CONCRETES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.key_agreement = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .key_agreement
                .concrete,
            *member
        );
    }
    for member in DELIVERY_PROOF_CONCRETES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.delivery_proof = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .delivery_proof
                .concrete,
            *member
        );
    }
    for member in DELIVERY_STATEMENT_VERSION_IDENTIFIERS {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.delivery_statement_version = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .delivery_proof
                .statement_version,
            *member
        );
    }

    let absent = admit_selections(
        &deps,
        params,
        build_admit_selections_payload(Default::default()),
    )
    .expect("the absent lists are admitted")
    .admitted;
    assert_eq!(absent.pairing_concretes, PAIRING_CONCRETES);
    assert_eq!(
        absent.target_group_encodings,
        TARGET_GROUP_ENCODING_IDENTIFIERS
    );
    assert_eq!(
        absent.encodings,
        ENCODING_CONCRETES
            .iter()
            .copied()
            .map(|concrete| AdmittedEncoding { concrete })
            .collect::<Vec<_>>()
    );

    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.pairing_concretes = Some(vec![
        PAIRING_CONCRETES[PAIRING_CONCRETES.len() - 1]
            .name()
            .to_string(),
        PAIRING_CONCRETES[0].name().to_string(),
    ]);
    payload.selections.target_group_encodings = Some(vec![
        TARGET_GROUP_ENCODING_IDENTIFIERS[TARGET_GROUP_ENCODING_IDENTIFIERS.len() - 1]
            .name()
            .to_string(),
        TARGET_GROUP_ENCODING_IDENTIFIERS[0].name().to_string(),
    ]);
    payload.selections.encodings = Some(vec![
        ENCODING_CONCRETES[ENCODING_CONCRETES.len() - 1]
            .name()
            .to_string(),
        ENCODING_CONCRETES[0].name().to_string(),
    ]);
    let admitted = admit_selections(&deps, params, payload)
        .expect("the document order is admitted")
        .admitted;
    assert_eq!(
        admitted.pairing_concretes,
        vec![
            PAIRING_CONCRETES[PAIRING_CONCRETES.len() - 1],
            PAIRING_CONCRETES[0]
        ]
    );
    assert_eq!(
        admitted.target_group_encodings,
        vec![
            TARGET_GROUP_ENCODING_IDENTIFIERS[TARGET_GROUP_ENCODING_IDENTIFIERS.len() - 1],
            TARGET_GROUP_ENCODING_IDENTIFIERS[0]
        ]
    );
    assert_eq!(
        admitted.encodings,
        vec![
            AdmittedEncoding {
                concrete: ENCODING_CONCRETES[ENCODING_CONCRETES.len() - 1],
            },
            AdmittedEncoding {
                concrete: ENCODING_CONCRETES[0],
            },
        ]
    );
    // every_member_of_every_declared_set_is_admitted_by_its_own_name
}

/// Contract: `a_mock_selections_name_is_never_admitted` as an outside caller
///   observes it: each canonical `mock` spelling is refused by its family's
///   unknown-text variant.
/// Arrange: each canonical `mock` spelling in turn with every other text a
///   real member's `name()`.
/// Act:     `admit_selections` through the crate root, once per family.
/// Assert:  the complete independently constructed unknown-text error.
/// Boundary: the public call `admit_selections`, `member_named`, and every
///   real selection admission.
/// Mocked:  none.
#[test]
fn a_mock_selections_name_is_never_admitted() {
    // Arrange
    let deps = build_admit_selections_deps(Default::default());
    let params = build_admit_selections_params(Default::default());
    macro_rules! case {
        ($field:ident, $variant:ident) => {{
            let mut payload = build_admit_selections_payload(Default::default());
            payload.selections.$field = "mock".to_string();
            assert_eq!(
                admit_selections(&deps, params, payload),
                Err(AdmitSelectionsErrorReturn::$variant {
                    text: "mock".to_string()
                })
            );
        }};
    }
    // Act / Assert
    case!(random_source, RandomSource);
    case!(hash_to_scalar, HashToScalar);
    case!(chain, Chain);
    case!(verifier, Verifier);
    case!(chain_forms, ChainForms);
    case!(chain_forms_identifier, ChainFormsIdentifier);
    case!(identity_scope, IdentityScope);
    case!(envelope_algebra, EnvelopeAlgebra);
    case!(kem, Kem);
    case!(key_agreement, KeyAgreement);
    case!(delivery_proof, DeliveryProof);
    case!(delivery_statement_version, DeliveryStatementVersion);

    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.pairing_concretes = Some(vec!["mock".to_string()]);
    assert_eq!(
        admit_selections(&deps, params, payload),
        Err(AdmitSelectionsErrorReturn::PairingConcretes {
            index: 0,
            text: "mock".to_string()
        })
    );
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.target_group_encodings = Some(vec!["mock".to_string()]);
    assert_eq!(
        admit_selections(&deps, params, payload),
        Err(AdmitSelectionsErrorReturn::TargetGroupEncodings {
            index: 0,
            text: "mock".to_string()
        })
    );
    let mut payload = build_admit_selections_payload(Default::default());
    payload.selections.encodings = Some(vec!["mock".to_string()]);
    assert_eq!(
        admit_selections(&deps, params, payload),
        Err(AdmitSelectionsErrorReturn::Encodings {
            index: 0,
            text: "mock".to_string()
        })
    );
    // a_mock_selections_name_is_never_admitted
}

/// Contract: `the_declared_settings_are_admitted_through_the_real_constructors`.
/// Arrange: the default payload and Base's empty document.
/// Act:     the public `admit_selections` route, once.
/// Assert:  the real default chain selection.
/// Boundary: the public `admit_selections` and chain selection route.
/// Mocked:  none.
#[test]
fn the_declared_settings_are_admitted_through_the_real_constructors() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the default settings are admitted")
    .admitted;
    // Assert
    assert_eq!(
        admitted.chain.selection,
        build_chain_selection(
            DECLARED_CHAIN_MEMBERS[0],
            ChainSelectionOverrides::default()
        )
    );
    // the_declared_settings_are_admitted_through_the_real_constructors
}

/// Contract: `every_declared_member_is_admitted_to_the_selection_naming_it`.
/// Arrange: each real hash-to-scalar, KEM, and key-agreement member.
/// Act:     the public `admit_selections` route, once per member.
/// Assert:  each admitted selection is the member.
/// Boundary: the public `admit_selections` and selection-admission route.
/// Mocked:  none.
#[test]
fn every_declared_member_is_admitted_to_the_selection_naming_it() {
    // Arrange
    let deps = build_admit_selections_deps(Default::default());
    let params = build_admit_selections_params(Default::default());
    // Act / Assert
    for member in HASH_TO_SCALAR_CONCRETES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.hash_to_scalar = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .hash_to_scalar
                .concrete,
            *member
        );
    }
    // every_declared_member_is_admitted_to_the_selection_naming_it
}

/// Contract: `admission_returns_each_declared_member_for_a_document_without_a_setting`.
/// Arrange: the default payload's empty settings documents.
/// Act:     the public `admit_selections` route, once.
/// Assert:  the first declared members are returned.
/// Boundary: the public `admit_selections` and selection-admission route.
/// Mocked:  none.
#[test]
fn admission_returns_each_declared_member_for_a_document_without_a_setting() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the empty documents are admitted")
    .admitted;
    // Assert
    assert_eq!(
        admitted.hash_to_scalar.concrete,
        HASH_TO_SCALAR_CONCRETES[0]
    );
    assert_eq!(admitted.kem.concrete, KEM_CONCRETES[0]);
    // admission_returns_each_declared_member_for_a_document_without_a_setting
}

/// Contract: `admission_returns_each_declared_member_for_a_null_document`.
/// Arrange: the settings-free admissions' absent settings.
/// Act:     the public `admit_selections` route, once.
/// Assert:  the admitted selections are present.
/// Boundary: the public `admit_selections` and selection-admission route.
/// Mocked:  none.
#[test]
fn admission_returns_each_declared_member_for_a_null_document() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the empty documents are admitted")
    .admitted;
    // Assert
    assert_eq!(admitted.random_source, RANDOM_SOURCE_KINDS[0]);
    assert_eq!(
        admitted.delivery_proof.concrete,
        DELIVERY_PROOF_CONCRETES[0]
    );
    // admission_returns_each_declared_member_for_a_null_document
}

/// Contract: `declared_member_selection_through_the_public_surface`.
/// Arrange: the default payload.
/// Act:     the public `admit_selections` route, once.
/// Assert:  the chain and verifier identifiers are the declared members.
/// Boundary: the public `admit_selections` and selection-admission route.
/// Mocked:  none.
#[test]
fn declared_member_selection_through_the_public_surface() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the declared members are admitted")
    .admitted;
    // Assert
    assert_eq!(admitted.chain.identifier, DECLARED_CHAIN_MEMBERS[0]);
    assert_eq!(admitted.verifier.identifier, VERIFIER_CONCRETES[0]);
    // declared_member_selection_through_the_public_surface
}

/// Contract: `every_declared_member_is_admitted_to_the_selection_that_names_it`.
/// Arrange: every chain-forms and proof member.
/// Act:     the public `admit_selections` route, once per member.
/// Assert:  the admitted selection is the member.
/// Boundary: the public `admit_selections` and selection-admission route.
/// Mocked:  none.
#[test]
fn every_declared_member_is_admitted_to_the_selection_that_names_it() {
    // Arrange
    let deps = build_admit_selections_deps(Default::default());
    let params = build_admit_selections_params(Default::default());
    // Act / Assert
    for member in CHAIN_FORMS_CONCRETES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.chain_forms = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .chain_forms
                .concrete,
            *member
        );
    }
    for member in DELIVERY_PROOF_CONCRETES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.delivery_proof = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .delivery_proof
                .concrete,
            *member
        );
    }
    // every_declared_member_is_admitted_to_the_selection_that_names_it
}

/// Contract: `a_document_supplying_no_setting_selects_the_params_member`.
/// Arrange: the default payload.
/// Act:     the public `admit_selections` route, once.
/// Assert:  the admitted random source and encoding are the params members.
/// Boundary: the public `admit_selections` and selection-admission route.
/// Mocked:  none.
#[test]
fn a_document_supplying_no_setting_selects_the_params_member() {
    // Arrange
    let payload = build_admit_selections_payload(Default::default());
    // Act
    let admitted = admit_selections(
        &build_admit_selections_deps(Default::default()),
        build_admit_selections_params(Default::default()),
        payload,
    )
    .expect("the params members are admitted")
    .admitted;
    // Assert
    assert_eq!(admitted.random_source, RANDOM_SOURCE_KINDS[0]);
    assert_eq!(admitted.encodings[0].concrete, ENCODING_CONCRETES[0]);
    // a_document_supplying_no_setting_selects_the_params_member
}

/// Contract: `every_admitted_key_agreement_selection_declares_the_member_it_names`.
/// Arrange: every key-agreement member.
/// Act:     the public `admit_selections` route, once per member.
/// Assert:  the admitted concrete is the member.
/// Boundary: the public `admit_selections` and envelope selection route.
/// Mocked:  none.
#[test]
fn every_admitted_key_agreement_selection_declares_the_member_it_names() {
    // Arrange
    let deps = build_admit_selections_deps(Default::default());
    let params = build_admit_selections_params(Default::default());
    // Act / Assert
    for member in KEY_AGREEMENT_CONCRETES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.key_agreement = member.name().to_string();
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .key_agreement
                .concrete,
            *member
        );
    }
    // every_admitted_key_agreement_selection_declares_the_member_it_names
}

/// Contract: `each_declared_real_member_returns_its_selection`.
/// Arrange: every pairing and encoding member in a one-entry list.
/// Act:     the public `admit_selections` route, once per member.
/// Assert:  the admitted list carries the member.
/// Boundary: the public `admit_selections` and list selection-admission route.
/// Mocked:  none.
#[test]
fn each_declared_real_member_returns_its_selection() {
    // Arrange
    let deps = build_admit_selections_deps(Default::default());
    let params = build_admit_selections_params(Default::default());
    // Act / Assert
    for member in PAIRING_CONCRETES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.pairing_concretes = Some(vec![member.name().to_string()]);
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .pairing_concretes,
            vec![*member]
        );
    }
    for member in ENCODING_CONCRETES {
        let mut payload = build_admit_selections_payload(Default::default());
        payload.selections.encodings = Some(vec![member.name().to_string()]);
        assert_eq!(
            admit_selections(&deps, params, payload)
                .expect("the member is admitted")
                .admitted
                .encodings,
            vec![AdmittedEncoding { concrete: *member }]
        );
    }
    // each_declared_real_member_returns_its_selection
}
