//! Unit tests for closed domain, encoding-version, member-selection, word-layout, statement-kind, and operation-kind identifiers (`CR-09`, `LC-13`, `LC04`, `BS32`, `BS33`, `X33`).

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ClaimVoucherFormDescriptor, IntentActionKind, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::{
    ChainFormsDeclarationError, ChainFormsDomain, ChainFormsEncodingVersion, ChainFormsIdentifier,
    ChainFormsOperationKind, ChainIdentityFormDescriptor, ChainIntentTranscriptFormDescriptor,
    ChainWordLayout, EVM_TRANSCRIPT_DIGEST_BYTES, EVM_WORD_BYTES, PQ_QRVM_WORD_BYTES,
    PQ_TRANSCRIPT_DIGEST_BYTES, StatementTranscriptKind,
};

/// Covers: BS33, BRANCH-DOMAIN-IDENTIFIER-SPELLING-AND-WIRE-CODE
/// Contract: every closed domain, encoding-version, member, word-layout, transcript-kind, and operation identifier maps to a distinct lowercase snake-case spelling and nonzero wire code 1..=N.
/// Arrange: ALL slices of ChainFormsDomain, ChainFormsEncodingVersion, ChainFormsIdentifier, ChainWordLayout, StatementTranscriptKind, and ChainFormsOperationKind.
/// Act: project name() and wire_code() over every member of each closed identifier set.
/// Assert: spellings and nonzero wire codes match their declared canonical tables with zero duplicates and zero 0_u8 codes.
#[test]
fn closed_identifiers_project_distinct_canonical_spellings_and_nonzero_wire_codes() {
    // Arrange
    let domains = ChainFormsDomain::ALL;
    let versions = ChainFormsEncodingVersion::ALL;
    let members = ChainFormsIdentifier::ALL;
    let layouts = ChainWordLayout::ALL;
    let kinds = StatementTranscriptKind::ALL;
    let operations = ChainFormsOperationKind::ALL;

    // Act
    let domain_pairs = domains.map(|d| (d.name(), d.wire_code()));
    let version_pairs = versions.map(|v| (v.name(), v.wire_code()));
    let member_pairs = members.map(|m| (m.name(), m.wire_code()));
    let layout_pairs = layouts.map(|l| (l.name(), l.wire_code()));
    let kind_pairs = kinds.map(|k| (k.name(), k.wire_code()));
    let op_pairs = operations.map(|o| (o.name(), o.wire_code()));

    // Assert
    assert_eq!(
        domain_pairs,
        [
            ("domain", 1_u8),
            ("encoding_version", 2_u8),
            ("chain_forms_identifier", 3_u8),
            ("chain_word_layout", 4_u8),
            ("chain_identity_form", 5_u8),
            ("statement_transcript_kind", 6_u8),
            ("chain_delivery_transcript_form", 7_u8),
            ("chain_pop_transcript_form", 8_u8),
            ("chain_statement_transcript_form", 9_u8),
            ("chain_intent_transcript_form", 10_u8),
            ("chain_forms_operation_kind", 11_u8),
        ]
    );
    assert_eq!(version_pairs, [("v1", 1_u8)]);
    assert_eq!(member_pairs, [("evm", 1_u8), ("pq", 2_u8)]);
    assert_eq!(
        layout_pairs,
        [("evm_words_256", 1_u8), ("pq_words_512", 2_u8)]
    );
    assert_eq!(
        kind_pairs,
        [
            ("delivery_settlement", 1_u8),
            ("recipient_pop_registration", 2_u8),
        ]
    );
    assert_eq!(
        op_pairs,
        [
            ("derive_principal", 1_u8),
            ("encode_statement_transcript", 2_u8),
            ("encode_unsigned_intent_transcript", 3_u8),
            ("assemble_signed_intent", 4_u8),
            ("extract_signed_intent_transcript", 5_u8),
        ]
    );
} // closed_identifiers_project_distinct_canonical_spellings_and_nonzero_wire_codes

/// Covers: BS33, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE
/// Contract: try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8> admit every declared spelling and nonzero wire code across all six closed identifier enums.
/// Arrange: ALL slices of ChainFormsDomain, ChainFormsEncodingVersion, ChainFormsIdentifier, ChainWordLayout, StatementTranscriptKind, and ChainFormsOperationKind.
/// Act: admit each variant's name() and wire_code() through try_from_name, TryFrom<&str>, try_from_wire_code, and TryFrom<u8>.
/// Assert: every call returns Ok(variant).
#[test]
fn closed_identifiers_admit_every_declared_spelling_and_wire_code() {
    // Arrange
    let domains = ChainFormsDomain::ALL;
    let versions = ChainFormsEncodingVersion::ALL;
    let members = ChainFormsIdentifier::ALL;
    let layouts = ChainWordLayout::ALL;
    let kinds = StatementTranscriptKind::ALL;
    let ops = ChainFormsOperationKind::ALL;

    // Act
    let domain_admitted = domains.map(|item| ChainFormsDomain::try_from_name(item.name()));
    let member_admitted = members.map(|item| ChainFormsIdentifier::try_from_name(item.name()));

    // Assert
    assert_eq!(domain_admitted, domains.map(Ok));
    assert_eq!(member_admitted, members.map(Ok));
    for item in domains {
        assert_eq!(ChainFormsDomain::try_from_name(item.name()), Ok(item));
        assert_eq!(ChainFormsDomain::try_from(item.name()), Ok(item));
        assert_eq!(
            ChainFormsDomain::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(ChainFormsDomain::try_from(item.wire_code()), Ok(item));
    }
    for item in versions {
        assert_eq!(
            ChainFormsEncodingVersion::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(ChainFormsEncodingVersion::try_from(item.name()), Ok(item));
        assert_eq!(
            ChainFormsEncodingVersion::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            ChainFormsEncodingVersion::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for item in members {
        assert_eq!(ChainFormsIdentifier::try_from_name(item.name()), Ok(item));
        assert_eq!(ChainFormsIdentifier::try_from(item.name()), Ok(item));
        assert_eq!(
            ChainFormsIdentifier::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(ChainFormsIdentifier::try_from(item.wire_code()), Ok(item));
    }
    for item in layouts {
        assert_eq!(ChainWordLayout::try_from_name(item.name()), Ok(item));
        assert_eq!(ChainWordLayout::try_from(item.name()), Ok(item));
        assert_eq!(
            ChainWordLayout::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(ChainWordLayout::try_from(item.wire_code()), Ok(item));
    }
    for item in kinds {
        assert_eq!(
            StatementTranscriptKind::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(StatementTranscriptKind::try_from(item.name()), Ok(item));
        assert_eq!(
            StatementTranscriptKind::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            StatementTranscriptKind::try_from(item.wire_code()),
            Ok(item)
        );
    }
    for item in ops {
        assert_eq!(
            ChainFormsOperationKind::try_from_name(item.name()),
            Ok(item)
        );
        assert_eq!(ChainFormsOperationKind::try_from(item.name()), Ok(item));
        assert_eq!(
            ChainFormsOperationKind::try_from_wire_code(item.wire_code()),
            Ok(item)
        );
        assert_eq!(
            ChainFormsOperationKind::try_from(item.wire_code()),
            Ok(item)
        );
    }
} // closed_identifiers_admit_every_declared_spelling_and_wire_code

/// Covers: BS33, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: closed identifier intake refuses empty, uppercase, whitespace-padded, or unrecognized spellings and reserved 0_u8 or out-of-range wire codes with UnknownIdentifierName or UnknownWireCode.
/// Arrange: invalid boundary strings and invalid u8 wire codes across all six closed identifier enums.
/// Act: invoke try_from_name and try_from_wire_code on each invalid input.
/// Assert: each call fails closed with the exact ChainFormsDeclarationError naming the target ChainFormsDomain.
#[test]
fn closed_identifiers_refuse_unknown_spellings_and_reserved_or_out_of_range_wire_codes() {
    // Arrange
    let bad_names = ["", "EVM", " evm", "pq ", "unknown_member"];

    // Act
    let bad_member_results = bad_names.map(ChainFormsIdentifier::try_from_name);

    // Assert
    for (idx, bad) in bad_names.iter().copied().enumerate() {
        assert_eq!(
            bad_member_results[idx],
            Err(ChainFormsDeclarationError::UnknownIdentifierName {
                domain: ChainFormsDomain::MemberIdentifier,
                unrecognized_name: bad.to_owned(),
            })
        );
    }
    assert_eq!(
        ChainFormsIdentifier::try_from_wire_code(0_u8),
        Err(ChainFormsDeclarationError::UnknownWireCode {
            domain: ChainFormsDomain::MemberIdentifier,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        ChainFormsIdentifier::try_from_wire_code(3_u8),
        Err(ChainFormsDeclarationError::UnknownWireCode {
            domain: ChainFormsDomain::MemberIdentifier,
            wire_code: 3_u8,
        })
    );
    assert_eq!(
        ChainFormsDomain::try_from_name("unknown_domain"),
        Err(ChainFormsDeclarationError::UnknownIdentifierName {
            domain: ChainFormsDomain::Domain,
            unrecognized_name: "unknown_domain".to_owned(),
        })
    );
    assert_eq!(
        ChainFormsDomain::try_from_wire_code(0_u8),
        Err(ChainFormsDeclarationError::UnknownWireCode {
            domain: ChainFormsDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        ChainFormsDomain::try_from_wire_code(12_u8),
        Err(ChainFormsDeclarationError::UnknownWireCode {
            domain: ChainFormsDomain::Domain,
            wire_code: 12_u8,
        })
    );
    assert_eq!(
        ChainFormsEncodingVersion::try_from_name("v2"),
        Err(ChainFormsDeclarationError::UnknownIdentifierName {
            domain: ChainFormsDomain::EncodingVersion,
            unrecognized_name: "v2".to_owned(),
        })
    );
    assert_eq!(
        ChainFormsEncodingVersion::try_from_wire_code(0_u8),
        Err(ChainFormsDeclarationError::UnknownWireCode {
            domain: ChainFormsDomain::EncodingVersion,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        ChainWordLayout::try_from_name("words_128"),
        Err(ChainFormsDeclarationError::UnknownIdentifierName {
            domain: ChainFormsDomain::WordLayout,
            unrecognized_name: "words_128".to_owned(),
        })
    );
    assert_eq!(
        ChainWordLayout::try_from_wire_code(0_u8),
        Err(ChainFormsDeclarationError::UnknownWireCode {
            domain: ChainFormsDomain::WordLayout,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        ChainWordLayout::try_from_wire_code(3_u8),
        Err(ChainFormsDeclarationError::UnknownWireCode {
            domain: ChainFormsDomain::WordLayout,
            wire_code: 3_u8,
        })
    );
    assert_eq!(
        StatementTranscriptKind::try_from_name("pairwise_pop"),
        Err(ChainFormsDeclarationError::UnknownIdentifierName {
            domain: ChainFormsDomain::StatementTranscriptKind,
            unrecognized_name: "pairwise_pop".to_owned(),
        })
    );
    assert_eq!(
        StatementTranscriptKind::try_from_wire_code(0_u8),
        Err(ChainFormsDeclarationError::UnknownWireCode {
            domain: ChainFormsDomain::StatementTranscriptKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        ChainFormsOperationKind::try_from_name("submit_transaction"),
        Err(ChainFormsDeclarationError::UnknownIdentifierName {
            domain: ChainFormsDomain::OperationKind,
            unrecognized_name: "submit_transaction".to_owned(),
        })
    );
    assert_eq!(
        ChainFormsOperationKind::try_from_wire_code(0_u8),
        Err(ChainFormsDeclarationError::UnknownWireCode {
            domain: ChainFormsDomain::OperationKind,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        ChainFormsOperationKind::try_from_wire_code(6_u8),
        Err(ChainFormsDeclarationError::UnknownWireCode {
            domain: ChainFormsDomain::OperationKind,
            wire_code: 6_u8,
        })
    );
} // closed_identifiers_refuse_unknown_spellings_and_reserved_or_out_of_range_wire_codes

/// Covers: LC04, BS32, BS33, BRANCH-MEMBER-IDENTIFIER-SUITE-AND-FORM-PROJECTIONS
/// Contract: ChainFormsIdentifier::Evm and ChainFormsIdentifier::Pq map bijectively to SuiteChainFormsIdentifier and project exact word layout, identity, principal, entitlement, CAIP-2 namespace, intent, and voucher forms.
/// Arrange: ChainFormsIdentifier::Evm and ChainFormsIdentifier::Pq.
/// Act: evaluate to_suite_chain_forms, from_suite_chain_forms, word_layout, identity_form, principal_form, entitlement_form, caip2_namespace, signed_intent_form, intent_transcript_form, and claim_voucher_form.
/// Assert: Evm and Pq round-trip bijectively and project all declared Base (20B/32B, eip155) versus Chain_PQ (64B/64B, chainpq) forms.
#[test]
fn member_identifier_projects_bijective_suite_and_chain_forms() {
    // Arrange
    let evm = ChainFormsIdentifier::Evm;
    let pq = ChainFormsIdentifier::Pq;

    // Act
    let evm_suite = evm.to_suite_chain_forms();
    let pq_suite = pq.to_suite_chain_forms();

    // Assert
    assert_eq!(evm_suite, SuiteChainFormsIdentifier::Evm);
    assert_eq!(
        ChainFormsIdentifier::from_suite_chain_forms(SuiteChainFormsIdentifier::Evm),
        evm
    );
    assert_eq!(evm.word_layout(), ChainWordLayout::EvmWords256);
    assert_eq!(evm.identity_form(), ChainIdentityFormDescriptor::EvmBytes20);
    assert_eq!(evm.principal_form(), PrincipalIdFormDescriptor::EvmBytes20);
    assert_eq!(
        evm.entitlement_form(),
        EntitlementIdFormDescriptor::EvmUint256
    );
    assert_eq!(evm.caip2_namespace(), Caip2ChainNamespace::Eip155);
    assert_eq!(
        evm.signed_intent_form(),
        SignedIntentFormDescriptor::EvmEip712
    );
    assert_eq!(
        evm.intent_transcript_form(),
        ChainIntentTranscriptFormDescriptor::EvmEip712
    );
    assert_eq!(
        evm.claim_voucher_form(),
        ClaimVoucherFormDescriptor::BaseDualSigned
    );

    assert_eq!(pq_suite, SuiteChainFormsIdentifier::ChainPq);
    assert_eq!(
        ChainFormsIdentifier::from_suite_chain_forms(SuiteChainFormsIdentifier::ChainPq),
        pq
    );
    assert_eq!(pq.word_layout(), ChainWordLayout::PqWords512);
    assert_eq!(
        pq.identity_form(),
        ChainIdentityFormDescriptor::PqBytes64Native
    );
    assert_eq!(
        pq.principal_form(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        pq.entitlement_form(),
        EntitlementIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(pq.caip2_namespace(), Caip2ChainNamespace::ChainPq);
    assert_eq!(
        pq.signed_intent_form(),
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(
        pq.intent_transcript_form(),
        ChainIntentTranscriptFormDescriptor::PqMlDsa87
    );
    assert_eq!(
        pq.claim_voucher_form(),
        ClaimVoucherFormDescriptor::PqPureMlDsa87
    );
} // member_identifier_projects_bijective_suite_and_chain_forms

/// Covers: CR-09, LC-13, BS32, X33, BRANCH-MEMBER-IDENTIFIER-CAPABILITY-AND-STATEMENT-ADMISSION, BRANCH-MEMBER-IDENTIFIER-SIGNER-SCHEME-ROTATION-OR-PQ-GUARD, BRANCH-MEMBER-IDENTIFIER-SIGNER-SCHEME-EVM-DEVICE-REGISTRY
/// Contract: ChainFormsIdentifier admits all capability choices and statement forms on Evm, refuses standalone classical pairing on Pq, enforces MlDsa87-only authority on Pq and RotatePqKeyCommitment, and admits all 8 device-registry schemes on non-rotation Evm intents.
/// Arrange: all 5 AlgebraicCapabilityChoice variants, all 3 CompatibilityStatementFormDescriptor variants, all 8 SignatureSchemeId variants, and RotatePqKeyCommitment versus operational Lock actions.
/// Act: evaluate admits_capability_choice, admits_compatibility_statement_form, and admits_intent_signer_scheme on Evm and Pq.
/// Assert: Evm admits all capabilities/statements and all 8 schemes on non-rotation actions while Pq and RotatePqKeyCommitment admit MlDsa87 alone and Pq refuses Bls12_381, Bn254, and ClassicalPairingLaunch.
#[test]
fn member_identifier_enforces_capability_statement_and_signer_authority_predicates() {
    // Arrange
    let evm = ChainFormsIdentifier::Evm;
    let pq = ChainFormsIdentifier::Pq;

    // Act
    let pq_admits_bls = pq.admits_capability_choice(AlgebraicCapabilityChoice::Bls12_381);
    let pq_admits_bn = pq.admits_capability_choice(AlgebraicCapabilityChoice::Bn254);

    // Assert
    for choice in AlgebraicCapabilityChoice::ALL {
        assert!(evm.admits_capability_choice(choice));
    }
    assert!(pq.admits_capability_choice(AlgebraicCapabilityChoice::ModuleLweCat5));
    assert!(pq.admits_capability_choice(AlgebraicCapabilityChoice::ModuleLweCat3));
    assert!(pq.admits_capability_choice(AlgebraicCapabilityChoice::DualModuleLweBls12_381));
    assert!(!pq_admits_bls);
    assert!(!pq_admits_bn);

    for stmt in CompatibilityStatementFormDescriptor::ALL {
        assert!(evm.admits_compatibility_statement_form(stmt));
    }
    assert!(pq.admits_compatibility_statement_form(
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice
    ));
    assert!(pq.admits_compatibility_statement_form(
        CompatibilityStatementFormDescriptor::HybridDualCombiner
    ));
    assert!(!pq.admits_compatibility_statement_form(
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
    ));

    for scheme in SignatureSchemeId::ALL {
        let expected_pq_or_rot = scheme == SignatureSchemeId::MlDsa87;
        assert_eq!(
            evm.admits_intent_signer_scheme(scheme, IntentActionKind::RotatePqKeyCommitment),
            expected_pq_or_rot
        );
        for action in IntentActionKind::ALL {
            assert_eq!(
                pq.admits_intent_signer_scheme(scheme, action),
                expected_pq_or_rot
            );
            if action != IntentActionKind::RotatePqKeyCommitment {
                assert!(evm.admits_intent_signer_scheme(scheme, action));
            }
        }
    }
} // member_identifier_enforces_capability_statement_and_signer_authority_predicates

/// Covers: BS33, BRANCH-WORD-LAYOUT-WIDTH-PROJECTIONS, BRANCH-WORD-LAYOUT-ALIGNMENT-CHECK
/// Contract: ChainWordLayout projects 32-byte EvmWords256 versus 64-byte PqWords512 word and digest widths and admits strictly positive exact word multiples via checked_rem.
/// Arrange: ChainWordLayout::EvmWords256 and ChainWordLayout::PqWords512 across 0, 31, 32, 63, 64, 96, and 128 byte lengths.
/// Act: evaluate word_bytes, transcript_digest_bytes, chain_forms_identifier, and is_word_aligned.
/// Assert: widths match 32 versus 64 bytes, 0 and unaligned lengths return false, 32 and 96 pass EvmWords256 only, and 64 and 128 pass both layouts.
#[test]
fn word_layout_projects_widths_and_enforces_positive_checked_rem_alignment() {
    // Arrange
    let evm_words = ChainWordLayout::EvmWords256;
    let pq_words = ChainWordLayout::PqWords512;

    // Act
    let evm_word_bytes = evm_words.word_bytes();
    let pq_word_bytes = pq_words.word_bytes();

    // Assert
    assert_eq!(evm_word_bytes, EVM_WORD_BYTES);
    assert_eq!(
        evm_words.transcript_digest_bytes(),
        EVM_TRANSCRIPT_DIGEST_BYTES
    );
    assert_eq!(
        evm_words.chain_forms_identifier(),
        ChainFormsIdentifier::Evm
    );
    assert_eq!(pq_word_bytes, PQ_QRVM_WORD_BYTES);
    assert_eq!(
        pq_words.transcript_digest_bytes(),
        PQ_TRANSCRIPT_DIGEST_BYTES
    );
    assert_eq!(pq_words.chain_forms_identifier(), ChainFormsIdentifier::Pq);

    assert!(!evm_words.is_word_aligned(0));
    assert!(!evm_words.is_word_aligned(31));
    assert!(evm_words.is_word_aligned(32));
    assert!(evm_words.is_word_aligned(64));
    assert!(evm_words.is_word_aligned(96));

    assert!(!pq_words.is_word_aligned(0));
    assert!(!pq_words.is_word_aligned(32));
    assert!(!pq_words.is_word_aligned(63));
    assert!(pq_words.is_word_aligned(64));
    assert!(!pq_words.is_word_aligned(96));
    assert!(pq_words.is_word_aligned(128));
} // word_layout_projects_widths_and_enforces_positive_checked_rem_alignment
