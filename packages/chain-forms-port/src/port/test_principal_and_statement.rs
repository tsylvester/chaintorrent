//! Unit tests for [`super`] `ChainFormsOperationParams` canonical `Ord` total ordering and principal-derivation and statement-transcript boundary builders across `Base` `evm` and `Chain_PQ` `pq`.

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, CompatibilityStatementReceiptParams,
};
use protocol_products::credential_forms::CredentialForm;
use protocol_products::delivery_statements::{
    DeliveryStatementFormDescriptor, DeliveryStatementReceiptParams, VerifierForm,
};
use protocol_products::deployment_identity::{PrincipalIdFormDescriptor, PrincipalIdReceiptParams};
use protocol_products::envelope_and_pop_forms::{
    PopStatementFormDescriptor, PopStatementProductReceiptParams,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, SignedIntentFormDescriptor,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, DidDocumentAnchorReceiptParams,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams,
};

use crate::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainIdentityFormDescriptor,
    ChainIntentTranscriptFormDescriptor, ChainPopTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, ChainStatementTranscriptReceiptParams, ChainWordLayout,
};

use super::{
    AssembleSignedIntentParamsOverrides, ChainFormsOperationParams,
    DeliveryStatementTranscriptInputOverrides, DeliveryStatementTranscriptSummaryOverrides,
    DerivePrincipalOutputOverrides, DerivePrincipalParamsOverrides,
    EncodeStatementTranscriptOutputOverrides, EncodeStatementTranscriptParamsOverrides,
    EncodeUnsignedIntentTranscriptParamsOverrides, EvmPrincipalBindingInputOverrides,
    ExtractSignedIntentTranscriptParamsOverrides, PqPrincipalBindingInputOverrides,
    RecipientPopTranscriptInputOverrides, RecipientPopTranscriptSummaryOverrides,
    StatementTranscriptBindingSummary, build_assemble_signed_intent_params,
    build_delivery_statement_transcript_input, build_delivery_statement_transcript_summary,
    build_derive_principal_output, build_derive_principal_params,
    build_encode_statement_transcript_output, build_encode_statement_transcript_params,
    build_encode_unsigned_intent_transcript_params, build_evm_principal_binding_input,
    build_extract_signed_intent_transcript_params, build_pq_principal_binding_input,
    build_recipient_pop_transcript_input, build_recipient_pop_transcript_summary,
};

/// Covers: CR-09@v2, BS33@v2
/// Contract: ChainFormsOperationParams and all five per-operation *Params structs derive a total canonical Ord ranking operations in ChainFormsOperationKind order and Evm 256-bit parameters ahead of Pq 512-bit parameters while deduplicating identical entries in BTreeSet.
/// Arrange: Pq and Evm parameter instances across all five operations plus duplicate Evm instances inserted into BTreeSet<ChainFormsOperationParams> in reverse order.
/// Act: collect the BTreeSet<ChainFormsOperationParams> into an ordered Vec.
/// Assert: duplicates collapse from 12 insertions to 10 distinct entries ordered strictly by (operation arm, Evm before Pq).
#[test]
fn derive_principal_params_and_statement_params_total_order_ranks_evm_before_pq() {
    // Arrange
    let derive_evm = ChainFormsOperationParams::DerivePrincipal(build_derive_principal_params(
        DerivePrincipalParamsOverrides::default(),
    ));
    let derive_pq = ChainFormsOperationParams::DerivePrincipal(build_derive_principal_params(
        DerivePrincipalParamsOverrides {
            expected_identity_form: Some(ChainIdentityFormDescriptor::PqBytes64Native),
            ..DerivePrincipalParamsOverrides::default()
        },
    ));
    let stmt_evm = ChainFormsOperationParams::EncodeStatementTranscript(
        build_encode_statement_transcript_params(
            EncodeStatementTranscriptParamsOverrides::default(),
        ),
    );
    let stmt_pq = ChainFormsOperationParams::EncodeStatementTranscript(
        build_encode_statement_transcript_params(EncodeStatementTranscriptParamsOverrides {
            expected_transcript_form: Some(ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::PqUnchainedLnp22,
            )),
            ..EncodeStatementTranscriptParamsOverrides::default()
        }),
    );
    let unsigned_evm = ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
        build_encode_unsigned_intent_transcript_params(
            EncodeUnsignedIntentTranscriptParamsOverrides::default(),
        ),
    );
    let unsigned_pq = ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
        build_encode_unsigned_intent_transcript_params(
            EncodeUnsignedIntentTranscriptParamsOverrides {
                expected_intent_transcript_form: Some(
                    ChainIntentTranscriptFormDescriptor::PqMlDsa87,
                ),
                ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
            },
        ),
    );
    let assemble_evm = ChainFormsOperationParams::AssembleSignedIntent(
        build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides::default()),
    );
    let assemble_pq = ChainFormsOperationParams::AssembleSignedIntent(
        build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
            expected_signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            ..AssembleSignedIntentParamsOverrides::default()
        }),
    );
    let extract_evm = ChainFormsOperationParams::ExtractSignedIntentTranscript(
        build_extract_signed_intent_transcript_params(
            ExtractSignedIntentTranscriptParamsOverrides::default(),
        ),
    );
    let extract_pq = ChainFormsOperationParams::ExtractSignedIntentTranscript(
        build_extract_signed_intent_transcript_params(
            ExtractSignedIntentTranscriptParamsOverrides {
                accepted_signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                ..ExtractSignedIntentTranscriptParamsOverrides::default()
            },
        ),
    );
    let reversed_with_duplicates = [
        extract_pq,
        extract_evm,
        assemble_pq,
        assemble_evm,
        unsigned_pq,
        unsigned_evm,
        stmt_pq,
        stmt_evm,
        stmt_evm,
        derive_pq,
        derive_evm,
        derive_evm,
    ];

    // Act
    let ordered: Vec<ChainFormsOperationParams> = reversed_with_duplicates
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        ordered,
        vec![
            derive_evm,
            derive_pq,
            stmt_evm,
            stmt_pq,
            unsigned_evm,
            unsigned_pq,
            assemble_evm,
            assemble_pq,
            extract_evm,
            extract_pq,
        ]
    );
} // derive_principal_params_and_statement_params_total_order_ranks_evm_before_pq

/// Covers: CR-09@v2, BS33@v2
/// Contract: principal-derivation and statement-transcript builders compose receipt-decodable Evm 20B/32B-word and Chain_PQ 64B/64B-word boundary products (including RecipientPopTranscriptInput::registry_contract defaulting by caip2_chain_id namespace and InitialMlDsa87Anchor registrant_pq_key_commitment) and aligned DeliverySettlement and RecipientPopRegistration summaries.
/// Arrange: built default Evm and overridden Chain_PQ principal-binding inputs, outputs, delivery-statement and Evm/Chain_PQ recipient-PoP transcript inputs, summaries, and statement-transcript outputs.
/// Act: decode every built boundary product through its real receipt decoder under its independent expected form descriptor and inspect projected principal widths, word layouts, and summary fields.
/// Assert: every built product passes receipt conformance under PurePostQuantumLattice, ClassicalPairingLaunch, PostQuantumOrHybridHandshake (non-zero commitment), InitialMlDsa87Anchor, OnChainJcsDigest, EvmBytes20, ProtocolBytes64, ChainedSchnorrBls12_381AssetMint, SchnorrBls12_381Pop, Delivery(EvmChainedSchnorr), and RecipientPop(PqMlweT1ShortKey); Evm vs Chain_PQ RecipientPopTranscriptInput defaults align registry_contract width to EvmBytes20 vs ProtocolBytes64; Evm vs Chain_PQ outputs carry EvmWords256 vs PqWords512; and summaries carry BonehBoyenBls12_381Asset / SchnorrG2Direct, SchnorrBls12_381Pop, and RecipientPopRegistration.
#[test]
fn principal_and_statement_builders_compose_receipt_decodable_evm_and_pq_boundaries() {
    // Arrange
    let evm_binding =
        build_evm_principal_binding_input(EvmPrincipalBindingInputOverrides::default());
    let pq_binding = build_pq_principal_binding_input(PqPrincipalBindingInputOverrides::default());
    let evm_derived = build_derive_principal_output(DerivePrincipalOutputOverrides::default());
    let pq_derived = build_derive_principal_output(DerivePrincipalOutputOverrides {
        identity_form: Some(ChainIdentityFormDescriptor::PqBytes64Native),
        ..DerivePrincipalOutputOverrides::default()
    });
    let delivery_input = build_delivery_statement_transcript_input(
        DeliveryStatementTranscriptInputOverrides::default(),
    );
    let pop_input =
        build_recipient_pop_transcript_input(RecipientPopTranscriptInputOverrides::default());
    let pq_pop_input = build_recipient_pop_transcript_input(RecipientPopTranscriptInputOverrides {
        caip2_chain_id: Some(build_caip2_chain_id(
            Caip2ChainIdConstructorParamsOverrides {
                namespace: Some(Caip2ChainNamespace::ChainPq),
                chain_id: Some(512_001),
            },
        )),
        ..RecipientPopTranscriptInputOverrides::default()
    });
    let delivery_summary = build_delivery_statement_transcript_summary(
        DeliveryStatementTranscriptSummaryOverrides::default(),
    );
    let pop_summary =
        build_recipient_pop_transcript_summary(RecipientPopTranscriptSummaryOverrides::default());
    let evm_stmt_out = build_encode_statement_transcript_output(
        EncodeStatementTranscriptOutputOverrides::default(),
    );
    let pq_pop_form = ChainStatementTranscriptFormDescriptor::RecipientPop(
        ChainPopTranscriptFormDescriptor::PqMlweT1ShortKey,
    );
    let pq_stmt_out =
        build_encode_statement_transcript_output(EncodeStatementTranscriptOutputOverrides {
            transcript_form: Some(pq_pop_form),
            ..EncodeStatementTranscriptOutputOverrides::default()
        });

    // Act
    let evm_compat = evm_binding
        .compatibility_statement
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
        })
        .expect("Evm principal compatibility statement decodes as PurePostQuantumLattice");
    let delivery_compat = delivery_input
        .compatibility_statement
        .decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
        })
        .expect("Evm delivery compatibility statement decodes as ClassicalPairingLaunch");
    let evm_hs = evm_binding
        .handshake_key_commitment
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
        })
        .expect("Evm handshake commitment decodes");
    let pq_anchor = pq_binding
        .pq_key_commitment
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
        .expect("Pq anchor commitment decodes");
    let pq_did = pq_binding
        .did_document_anchor
        .decode_receipt(DidDocumentAnchorReceiptParams {
            accepted_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
        })
        .expect("Pq DID anchor decodes");
    let evm_principal_view = evm_derived
        .derived_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
        .expect("Evm derived principal decodes as EvmBytes20");
    let pq_principal_view = pq_derived
        .derived_principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
        .expect("Pq derived principal decodes as ProtocolBytes64");
    let delivery_stmt_view = delivery_input
        .delivery_statement
        .decode_receipt(DeliveryStatementReceiptParams {
            accepted_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        })
        .expect("built delivery statement decodes");
    let pop_registry_view = pop_input
        .registry_contract
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
        })
        .expect("built Evm recipient PoP registry_contract decodes as EvmBytes20");
    let pq_pop_registry_view = pq_pop_input
        .registry_contract
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        })
        .expect("built ChainPq recipient PoP registry_contract decodes as ProtocolBytes64");
    let pop_pq_anchor_view = pop_input
        .registrant_pq_key_commitment
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
        .expect("built recipient PoP registrant_pq_key_commitment decodes as InitialMlDsa87Anchor");
    let pop_stmt_view = pop_input
        .pop_statement
        .decode_receipt(PopStatementProductReceiptParams {
            accepted_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
        })
        .expect("built recipient PoP statement decodes");
    let evm_transcript_view = evm_stmt_out
        .transcript
        .decode_receipt(ChainStatementTranscriptReceiptParams {
            accepted_form: ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr,
            ),
        })
        .expect("built Evm statement transcript decodes");
    let pq_transcript_view = pq_stmt_out
        .transcript
        .decode_receipt(ChainStatementTranscriptReceiptParams {
            accepted_form: pq_pop_form,
        })
        .expect("built Pq PoP statement transcript decodes");

    // Assert
    assert_eq!(evm_derived.word_layout, ChainWordLayout::EvmWords256);
    assert_eq!(pq_derived.word_layout, ChainWordLayout::PqWords512);
    assert_eq!(
        evm_compat.form_descriptor(),
        CompatibilityStatementFormDescriptor::PurePostQuantumLattice
    );
    assert_eq!(
        delivery_compat.form_descriptor(),
        CompatibilityStatementFormDescriptor::ClassicalPairingLaunch
    );
    assert_ne!(evm_hs.commitment, [0_u8; 64]);
    assert!(matches!(
        pq_anchor,
        protocol_products::key_commitment::PqKeyCommitmentView::InitialAnchor(_)
    ));
    assert!(matches!(
        pq_did,
        protocol_products::key_commitment::DidDocumentAnchorView::OnChainJcsDigest(_)
    ));
    assert_eq!(
        evm_principal_view.form_descriptor(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        pq_principal_view.form_descriptor(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(
        delivery_stmt_view.form_descriptor(),
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint
    );
    assert_eq!(
        pop_registry_view.form_descriptor(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        pq_pop_registry_view.form_descriptor(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert!(matches!(
        pop_pq_anchor_view,
        protocol_products::key_commitment::PqKeyCommitmentView::InitialAnchor(_)
    ));
    assert_eq!(
        pop_stmt_view.form_descriptor(),
        PopStatementFormDescriptor::SchnorrBls12_381Pop
    );
    assert_eq!(
        delivery_summary.credential_form,
        CredentialForm::BonehBoyenBls12_381Asset
    );
    assert_eq!(
        delivery_summary.verifier_form,
        VerifierForm::SchnorrG2Direct
    );
    assert_eq!(
        pop_summary.pop_form,
        PopStatementFormDescriptor::SchnorrBls12_381Pop
    );
    assert_eq!(
        evm_transcript_view.form_descriptor(),
        ChainStatementTranscriptFormDescriptor::Delivery(
            ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr
        )
    );
    assert_eq!(pq_transcript_view.form_descriptor(), pq_pop_form);
    assert_eq!(pq_stmt_out.word_layout, ChainWordLayout::PqWords512);
    assert!(matches!(
        pq_stmt_out.summary,
        StatementTranscriptBindingSummary::RecipientPopRegistration(_)
    ));
} // principal_and_statement_builders_compose_receipt_decodable_evm_and_pq_boundaries
