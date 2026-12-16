//! Unit tests proving canonical derived `Ord` and `wire_code` ordering (`BRANCH-CLOSED-SET-ORDER`) across all closed sets and static declaration tables in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;
use protocol_products::delivery_statements::DeliveryPurpose;
use protocol_products::deployment_identity::{
    ContentTermsFormDescriptor, DeploymentIdFormDescriptor, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor,
};

use super::{
    ChainAssembleIntentInputFormsOverrides, ChainDeliveryTranscriptFormDescriptor,
    ChainExtractIntentInputFormsOverrides, ChainFormsCrashRepetition,
    ChainFormsDeclarationConformanceCheck, ChainFormsDomain, ChainFormsEffectPosture,
    ChainFormsEncodingVersion, ChainFormsIdentifier, ChainFormsInnerSelections,
    ChainFormsOperationInputForms, ChainFormsOperationKind, ChainFormsOperationOutputForms,
    ChainIdentityFormDescriptor, ChainIdentityInputForms, ChainIntentSignerCommitmentForm,
    ChainIntentTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor,
    ChainStatementInputForms, ChainStatementTranscriptFormDescriptor,
    ChainUnsignedIntentInputFormsOverrides, ChainWordLayout, ContentTermsFormExpectation,
    DeliveryStatementInputFormsOverrides, DeploymentAllocationSlotExpectation,
    EVM_CHAIN_FORMS_DECLARATION, EvmIdentityInputFormsOverrides, HashCardFormExpectation,
    PQ_CHAIN_FORMS_DECLARATION, PaymentAssetFormExpectation, PqIdentityInputFormsOverrides,
    RecipientPopInputFormsOverrides, StatementTranscriptKind,
    build_chain_assemble_intent_input_forms, build_chain_extract_intent_input_forms,
    build_chain_unsigned_intent_input_forms, build_delivery_statement_input_forms,
    build_evm_identity_input_forms, build_pq_identity_input_forms, build_recipient_pop_input_forms,
};

fn assert_all_strictly_ascending_with_codes<T: Copy + Ord + std::fmt::Debug>(
    all: &[T],
    code_fn: fn(T) -> u8,
) {
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(code_fn(pair[0]) < code_fn(pair[1]));
    }
    let collected: BTreeSet<T> = all.iter().rev().copied().collect();
    let ordered: Vec<T> = collected.into_iter().collect();
    assert_eq!(ordered.as_slice(), all);
}

fn assert_slice_strictly_ascending<T: Ord + std::fmt::Debug>(slice: &[T]) {
    for pair in slice.windows(2) {
        assert!(pair[0] < pair[1]);
    }
}

/// Covers: BS33, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed-set identifier, form descriptor, optional expectation, slot bundle, static declaration metadata enum, and static declaration slice table is strictly ascending under derived Ord and wire_code.
/// Arrange: ALL slices of all 15 closed ALL-bearing enums, parameterized closed-set enums across distinct variants and differing fields, and all &'static [...] tables on EVM_CHAIN_FORMS_DECLARATION and PQ_CHAIN_FORMS_DECLARATION.
/// Act: compare adjacent pairs via Ord and wire_code, collect reversed ALL slices into BTreeSet, and check variant-then-field ordering on parameterized enums.
/// Assert: every ALL slice and static declaration table is strictly ascending with zero duplicates, BTreeSet reproduces ALL, and parameterized closed sets order by variant then field.
#[test]
fn all_closed_sets_and_static_declaration_tables_obey_canonical_ord_and_wire_code_order() {
    // Arrange
    let id_evm = ChainIdentityInputForms::EvmBytes20(build_evm_identity_input_forms(
        EvmIdentityInputFormsOverrides::default(),
    ));
    let id_evm_launch = ChainIdentityInputForms::EvmBytes20(build_evm_identity_input_forms(
        EvmIdentityInputFormsOverrides {
            handshake_commitment_form: Some(
                HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
            ),
            ..EvmIdentityInputFormsOverrides::default()
        },
    ));
    let id_pq = ChainIdentityInputForms::PqBytes64Native(build_pq_identity_input_forms(
        PqIdentityInputFormsOverrides::default(),
    ));
    let stmt_del = ChainStatementInputForms::DeliveryStatement(
        build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides::default()),
    );
    let stmt_del_resale = ChainStatementInputForms::DeliveryStatement(
        build_delivery_statement_input_forms(DeliveryStatementInputFormsOverrides {
            purpose: Some(DeliveryPurpose::Resale),
            ..DeliveryStatementInputFormsOverrides::default()
        }),
    );
    let stmt_pop = ChainStatementInputForms::RecipientPopRegistration(
        build_recipient_pop_input_forms(RecipientPopInputFormsOverrides::default()),
    );
    let extract_evm =
        build_chain_extract_intent_input_forms(ChainExtractIntentInputFormsOverrides::default());
    let extract_pq_words =
        build_chain_extract_intent_input_forms(ChainExtractIntentInputFormsOverrides {
            word_layout: Some(ChainWordLayout::PqWords512),
            ..ChainExtractIntentInputFormsOverrides::default()
        });
    let op_inputs = [
        ChainFormsOperationInputForms::DerivePrincipal(id_evm),
        ChainFormsOperationInputForms::EncodeStatementTranscript(stmt_del),
        ChainFormsOperationInputForms::EncodeUnsignedIntentTranscript(
            build_chain_unsigned_intent_input_forms(
                ChainUnsignedIntentInputFormsOverrides::default(),
            ),
        ),
        ChainFormsOperationInputForms::AssembleSignedIntent(
            build_chain_assemble_intent_input_forms(
                ChainAssembleIntentInputFormsOverrides::default(),
            ),
        ),
        ChainFormsOperationInputForms::ExtractSignedIntentTranscript(extract_evm),
    ];
    let derived_evm = ChainFormsOperationOutputForms::DerivedPrincipal {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        word_layout: ChainWordLayout::EvmWords256,
    };
    let derived_pq_principal = ChainFormsOperationOutputForms::DerivedPrincipal {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        word_layout: ChainWordLayout::EvmWords256,
    };
    let derived_pq_both = ChainFormsOperationOutputForms::DerivedPrincipal {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        word_layout: ChainWordLayout::PqWords512,
    };
    let op_outputs = [
        derived_evm,
        ChainFormsOperationOutputForms::StatementTranscript(
            ChainStatementTranscriptFormDescriptor::ALL[0],
        ),
        ChainFormsOperationOutputForms::UnsignedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::EvmEip712,
        ),
        ChainFormsOperationOutputForms::AssembledSignedIntent(
            SignedIntentFormDescriptor::EvmEip712,
        ),
        ChainFormsOperationOutputForms::ExtractedIntentTranscript(
            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
        ),
    ];
    let declarations = [EVM_CHAIN_FORMS_DECLARATION, PQ_CHAIN_FORMS_DECLARATION];

    // Act
    let reversed_members: BTreeSet<ChainFormsIdentifier> =
        ChainFormsIdentifier::ALL.iter().rev().copied().collect();
    let ordered_members: Vec<ChainFormsIdentifier> = reversed_members.into_iter().collect();

    // Assert
    assert_eq!(ordered_members.as_slice(), &ChainFormsIdentifier::ALL);
    assert_all_strictly_ascending_with_codes(&ChainFormsDomain::ALL, ChainFormsDomain::wire_code);
    assert_all_strictly_ascending_with_codes(
        &ChainFormsEncodingVersion::ALL,
        ChainFormsEncodingVersion::wire_code,
    );
    assert_all_strictly_ascending_with_codes(
        &ChainFormsIdentifier::ALL,
        ChainFormsIdentifier::wire_code,
    );
    assert_all_strictly_ascending_with_codes(&ChainWordLayout::ALL, ChainWordLayout::wire_code);
    assert_all_strictly_ascending_with_codes(
        &StatementTranscriptKind::ALL,
        StatementTranscriptKind::wire_code,
    );
    assert_all_strictly_ascending_with_codes(
        &ChainFormsOperationKind::ALL,
        ChainFormsOperationKind::wire_code,
    );
    assert_all_strictly_ascending_with_codes(
        &ChainIdentityFormDescriptor::ALL,
        ChainIdentityFormDescriptor::wire_code,
    );
    assert_all_strictly_ascending_with_codes(
        &ChainDeliveryTranscriptFormDescriptor::ALL,
        ChainDeliveryTranscriptFormDescriptor::wire_code,
    );
    assert_all_strictly_ascending_with_codes(
        &ChainPopTranscriptFormDescriptor::ALL,
        ChainPopTranscriptFormDescriptor::wire_code,
    );
    assert_all_strictly_ascending_with_codes(
        &ChainStatementTranscriptFormDescriptor::ALL,
        ChainStatementTranscriptFormDescriptor::wire_code,
    );
    assert_all_strictly_ascending_with_codes(
        &ChainIntentTranscriptFormDescriptor::ALL,
        ChainIntentTranscriptFormDescriptor::wire_code,
    );
    assert_all_strictly_ascending_with_codes(
        &ChainFormsEffectPosture::ALL,
        ChainFormsEffectPosture::wire_code,
    );
    assert_all_strictly_ascending_with_codes(
        &ChainFormsCrashRepetition::ALL,
        ChainFormsCrashRepetition::wire_code,
    );
    assert_all_strictly_ascending_with_codes(
        &ChainFormsInnerSelections::ALL,
        ChainFormsInnerSelections::wire_code,
    );
    assert_all_strictly_ascending_with_codes(
        &ChainFormsDeclarationConformanceCheck::ALL,
        ChainFormsDeclarationConformanceCheck::wire_code,
    );

    assert!(
        HashCardFormExpectation::Unconstrained
            < HashCardFormExpectation::Required(
                DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
            )
    );
    assert!(
        HashCardFormExpectation::Required(
            DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic
        ) < HashCardFormExpectation::Required(
            DeploymentHashCardFormDescriptor::ExplicitPublisherConfidential
        )
    );
    assert!(
        ContentTermsFormExpectation::Unconstrained
            < ContentTermsFormExpectation::Required(ContentTermsFormDescriptor::RightsHolder)
    );
    assert!(
        ContentTermsFormExpectation::Required(ContentTermsFormDescriptor::RightsHolder)
            < ContentTermsFormExpectation::Required(ContentTermsFormDescriptor::ProjectPackage)
    );
    assert!(
        PaymentAssetFormExpectation::Unconstrained
            < PaymentAssetFormExpectation::Required(PaymentAssetIdFormDescriptor::Digest)
    );
    assert!(
        PaymentAssetFormExpectation::Required(PaymentAssetIdFormDescriptor::Digest)
            < PaymentAssetFormExpectation::Required(PaymentAssetIdFormDescriptor::Caip19Native)
    );
    assert!(
        DeploymentAllocationSlotExpectation::Absent
            < DeploymentAllocationSlotExpectation::SingleUseAllocation(
                DeploymentIdFormDescriptor::CanonicalBytes64
            )
    );
    assert!(
        ChainIntentSignerCommitmentForm::Handshake(
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
        ) < ChainIntentSignerCommitmentForm::PqAnchor(
            PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
        )
    );
    assert!(
        ChainIntentSignerCommitmentForm::Handshake(
            HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake
        ) < ChainIntentSignerCommitmentForm::Handshake(
            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner
        )
    );

    assert!(id_evm < id_evm_launch);
    assert!(id_evm_launch < id_pq);
    assert_eq!(
        id_evm.identity_form(),
        ChainIdentityFormDescriptor::EvmBytes20
    );
    assert_eq!(id_pq.word_layout(), ChainWordLayout::PqWords512);

    assert!(stmt_del < stmt_del_resale);
    assert!(stmt_del_resale < stmt_pop);

    assert_slice_strictly_ascending(&op_inputs);
    assert!(
        ChainFormsOperationInputForms::ExtractSignedIntentTranscript(extract_evm)
            < ChainFormsOperationInputForms::ExtractSignedIntentTranscript(extract_pq_words)
    );

    assert_slice_strictly_ascending(&op_outputs);
    assert!(derived_evm < derived_pq_principal);
    assert!(derived_pq_principal < derived_pq_both);

    for decl in declarations {
        assert_slice_strictly_ascending(decl.rotation_authority_schemes);
        assert_slice_strictly_ascending(decl.accepted_operations);
        assert_slice_strictly_ascending(decl.accepted_capability_choices);
        assert_slice_strictly_ascending(decl.accepted_compatibility_statement_forms);
        assert_slice_strictly_ascending(decl.accepted_handshake_commitment_forms);
        assert_slice_strictly_ascending(decl.accepted_pq_anchor_forms);
        assert_slice_strictly_ascending(decl.accepted_did_anchor_forms);
        assert_slice_strictly_ascending(decl.accepted_asset_root_schemes);
        assert_slice_strictly_ascending(decl.accepted_delivery_statement_forms);
        assert_slice_strictly_ascending(decl.accepted_delivery_transcript_forms);
        assert_slice_strictly_ascending(decl.accepted_pop_statement_forms);
        assert_slice_strictly_ascending(decl.accepted_pop_transcript_forms);
        assert_slice_strictly_ascending(decl.accepted_intent_signer_schemes);
        assert_slice_strictly_ascending(decl.accepted_intent_transcript_forms);
        assert_slice_strictly_ascending(decl.accepted_signed_intent_forms);
        assert_slice_strictly_ascending(decl.accepted_claim_voucher_forms);
    }
} // all_closed_sets_and_static_declaration_tables_obey_canonical_ord_and_wire_code_order
