//! Unit tests for [`super::EvmChainFormsErrorDetail`] kind/slot projections, intact upstream error sources, and secret-free `Display` rendering (`CR-09`, `LC-13`, `BS33`, `X33`).

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseWrapperError};
use chain_forms_port::acceptance::{ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal};
use chain_forms_port::declaration::{
    ChainFormsDeclarationError, ChainFormsIdentifier, EVM_WORD_BYTES,
};
use chain_forms_port::error::ChainFormsInputSlot;

use crate::declaration::{
    EvmChainFormsDeclarationError, EvmDeliveryTranscriptFamily, EvmIntentSignerAuthorityClass,
    EvmPopTranscriptFamily,
};

use super::{
    EvmCanonicalFramingDefect, EvmChainFormsErrorDetail, EvmChainFormsErrorKind, EvmCodecStage,
    EvmIntentFieldDefect,
};

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-DETAIL-KIND-AND-SLOT-PROJECTION
/// Contract: all thirteen EvmChainFormsErrorDetail variants project exact EvmChainFormsErrorKind (mapping both DeliveryTranscript and PopTranscript to StatementTranscriptViolation), Option<ChainFormsInputSlot>, and Option<ChainFormsAcceptanceSlot>.
/// Arrange: all thirteen canonical EvmChainFormsErrorDetail variants.
/// Act: query kind(), input_slot(), and acceptance_slot() on every variant.
/// Assert: all thirteen (kind, input_slot, acceptance_slot) triples match the exact specification.
#[test]
fn error_detail_projects_kind_input_slot_and_acceptance_slot_across_all_variants() {
    // Arrange
    let details = [
        EvmChainFormsErrorDetail::Declaration(
            EvmChainFormsDeclarationError::NonEvmMemberRequested {
                actual: ChainFormsIdentifier::Pq,
            },
        ),
        EvmChainFormsErrorDetail::PortDeclaration(
            ChainFormsDeclarationError::InconsistentPlanParams {
                identifier: ChainFormsIdentifier::Evm,
            },
        ),
        EvmChainFormsErrorDetail::ReceiptAcceptance {
            slot: ChainFormsAcceptanceSlot::DeploymentHashCard,
            source: ChainFormsCompositionRefusal::PlanExpectationViolated {
                slot: ChainFormsAcceptanceSlot::DeploymentHashCard,
            },
        },
        EvmChainFormsErrorDetail::SingleUseCustody {
            slot: ChainFormsInputSlot::DeploymentAllocation,
            source: SingleUseWrapperError::PayloadKindMismatch {
                expected_kind: SingleUsePayloadKind::Public,
                actual_kind: SingleUsePayloadKind::Secret,
            },
        },
        EvmChainFormsErrorDetail::SecretDigest {
            slot: ChainFormsInputSlot::HandshakeKeyCommitment,
            source: SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
        },
        EvmChainFormsErrorDetail::WordAlignment {
            slot: ChainFormsInputSlot::StatementTranscript,
            defect: EvmCanonicalFramingDefect::UnalignedWordBoundary,
            actual_byte_length: 33,
            word_bytes: EVM_WORD_BYTES,
        },
        EvmChainFormsErrorDetail::WireLengthOutOfBounds {
            slot: ChainFormsInputSlot::IntentCallPayload,
            actual_byte_length: 12,
            min_byte_length: 64,
            max_byte_length: 524_288,
        },
        EvmChainFormsErrorDetail::PrincipalDerivation {
            slot: ChainFormsInputSlot::ActingIdentity,
            expected_byte_length: 20,
            actual_byte_length: 64,
        },
        EvmChainFormsErrorDetail::DeliveryTranscript {
            family: EvmDeliveryTranscriptFamily::AlternativeDConjunctive,
            slot: ChainFormsInputSlot::DeliveryStatement,
            defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
        },
        EvmChainFormsErrorDetail::PopTranscript {
            family: EvmPopTranscriptFamily::MlweT1ShortKey,
            slot: ChainFormsInputSlot::PopStatement,
            defect: EvmCanonicalFramingDefect::TrailingBytesPresent,
        },
        EvmChainFormsErrorDetail::Eip712Intent {
            slot: ChainFormsInputSlot::IntentNonce,
            defect: EvmIntentFieldDefect::ZeroOrInvalidIntentNonce,
        },
        EvmChainFormsErrorDetail::SignerAuthority {
            authority_class: EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor,
            slot: ChainFormsInputSlot::SignerKeyCommitment,
            defect: EvmIntentFieldDefect::UnauthorizedRotationSigner,
        },
        EvmChainFormsErrorDetail::PrivateCodec {
            stage: EvmCodecStage::Eip712StructDigest,
            slot: ChainFormsInputSlot::UnsignedIntentTranscript,
            defect: EvmCanonicalFramingDefect::MalformedDynamicOffset,
        },
    ];

    // Act
    let projections: Vec<(
        EvmChainFormsErrorKind,
        Option<ChainFormsInputSlot>,
        Option<ChainFormsAcceptanceSlot>,
    )> = details
        .iter()
        .map(|detail| (detail.kind(), detail.input_slot(), detail.acceptance_slot()))
        .collect();

    // Assert
    assert_eq!(
        projections,
        vec![
            (EvmChainFormsErrorKind::DeclarationRefusal, None, None),
            (EvmChainFormsErrorKind::PortDeclarationFailure, None, None),
            (
                EvmChainFormsErrorKind::ReceiptAcceptanceRefusal,
                None,
                Some(ChainFormsAcceptanceSlot::DeploymentHashCard),
            ),
            (
                EvmChainFormsErrorKind::SingleUseCustodyFailure,
                Some(ChainFormsInputSlot::DeploymentAllocation),
                None,
            ),
            (
                EvmChainFormsErrorKind::SecretDigestFailure,
                Some(ChainFormsInputSlot::HandshakeKeyCommitment),
                None,
            ),
            (
                EvmChainFormsErrorKind::WordAlignmentViolation,
                Some(ChainFormsInputSlot::StatementTranscript),
                None,
            ),
            (
                EvmChainFormsErrorKind::WireLengthViolation,
                Some(ChainFormsInputSlot::IntentCallPayload),
                None,
            ),
            (
                EvmChainFormsErrorKind::PrincipalDerivationViolation,
                Some(ChainFormsInputSlot::ActingIdentity),
                None,
            ),
            (
                EvmChainFormsErrorKind::StatementTranscriptViolation,
                Some(ChainFormsInputSlot::DeliveryStatement),
                None,
            ),
            (
                EvmChainFormsErrorKind::StatementTranscriptViolation,
                Some(ChainFormsInputSlot::PopStatement),
                None,
            ),
            (
                EvmChainFormsErrorKind::Eip712IntentViolation,
                Some(ChainFormsInputSlot::IntentNonce),
                None,
            ),
            (
                EvmChainFormsErrorKind::SignerAuthorityViolation,
                Some(ChainFormsInputSlot::SignerKeyCommitment),
                None,
            ),
            (
                EvmChainFormsErrorKind::PrivateCodecRefusal,
                Some(ChainFormsInputSlot::UnsignedIntentTranscript),
                None,
            ),
        ],
    );
} // error_detail_projects_kind_input_slot_and_acceptance_slot_across_all_variants

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-DETAIL-UPSTREAM-SOURCE-PRESENT
/// Contract: EvmChainFormsErrorDetail::upstream_source surfaces all five upstream error types intact for exact reference downcasting.
/// Arrange: all five upstream-wrapping EvmChainFormsErrorDetail variants with distinct expected upstream errors.
/// Act: call upstream_source() and downcast_ref::<T>() on each of the five variants.
/// Assert: every downcast recovers Some(&expected_upstream_error) with whole-error equality.
#[test]
fn error_detail_upstream_source_surfaces_all_five_upstream_errors_intact() {
    // Arrange
    let expected_declaration = EvmChainFormsDeclarationError::NonEvmMemberRequested {
        actual: ChainFormsIdentifier::Pq,
    };
    let expected_port_declaration = ChainFormsDeclarationError::InconsistentPlanParams {
        identifier: ChainFormsIdentifier::Evm,
    };
    let expected_acceptance = ChainFormsCompositionRefusal::PlanExpectationViolated {
        slot: ChainFormsAcceptanceSlot::DeploymentHashCard,
    };
    let expected_single_use = SingleUseWrapperError::PayloadKindMismatch {
        expected_kind: SingleUsePayloadKind::Public,
        actual_kind: SingleUsePayloadKind::Secret,
    };
    let expected_secret = SecretWrapperError::MemoryOnlySecretPersistenceRefused {
        material_kind: SecretMaterialKind::DecryptedCredential,
    };
    let declaration_detail = EvmChainFormsErrorDetail::Declaration(expected_declaration.clone());
    let port_detail = EvmChainFormsErrorDetail::PortDeclaration(expected_port_declaration.clone());
    let acceptance_detail = EvmChainFormsErrorDetail::ReceiptAcceptance {
        slot: ChainFormsAcceptanceSlot::DeploymentHashCard,
        source: expected_acceptance.clone(),
    };
    let single_use_detail = EvmChainFormsErrorDetail::SingleUseCustody {
        slot: ChainFormsInputSlot::DeploymentAllocation,
        source: expected_single_use,
    };
    let secret_detail = EvmChainFormsErrorDetail::SecretDigest {
        slot: ChainFormsInputSlot::HandshakeKeyCommitment,
        source: expected_secret,
    };

    // Act
    let recovered_declaration = declaration_detail
        .upstream_source()
        .and_then(|source| source.downcast_ref::<EvmChainFormsDeclarationError>());
    let recovered_port = port_detail
        .upstream_source()
        .and_then(|source| source.downcast_ref::<ChainFormsDeclarationError>());
    let recovered_acceptance = acceptance_detail
        .upstream_source()
        .and_then(|source| source.downcast_ref::<ChainFormsCompositionRefusal>());
    let recovered_single_use = single_use_detail
        .upstream_source()
        .and_then(|source| source.downcast_ref::<SingleUseWrapperError>());
    let recovered_secret = secret_detail
        .upstream_source()
        .and_then(|source| source.downcast_ref::<SecretWrapperError>());

    // Assert
    assert_eq!(recovered_declaration, Some(&expected_declaration));
    assert_eq!(recovered_port, Some(&expected_port_declaration));
    assert_eq!(recovered_acceptance, Some(&expected_acceptance));
    assert_eq!(recovered_single_use, Some(&expected_single_use));
    assert_eq!(recovered_secret, Some(&expected_secret));
} // error_detail_upstream_source_surfaces_all_five_upstream_errors_intact

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-DETAIL-UPSTREAM-SOURCE-NONE
/// Contract: EvmChainFormsErrorDetail::upstream_source returns None on all eight member-local EVM refusal variants.
/// Arrange: all eight member-local EvmChainFormsErrorDetail variants.
/// Act: evaluate upstream_source().is_none() across all eight variants.
/// Assert: every member-local variant returns None.
#[test]
fn error_detail_upstream_source_is_none_for_all_eight_member_local_variants() {
    // Arrange
    let member_local = [
        EvmChainFormsErrorDetail::WordAlignment {
            slot: ChainFormsInputSlot::StatementTranscript,
            defect: EvmCanonicalFramingDefect::UnalignedWordBoundary,
            actual_byte_length: 33,
            word_bytes: EVM_WORD_BYTES,
        },
        EvmChainFormsErrorDetail::WireLengthOutOfBounds {
            slot: ChainFormsInputSlot::IntentCallPayload,
            actual_byte_length: 12,
            min_byte_length: 64,
            max_byte_length: 524_288,
        },
        EvmChainFormsErrorDetail::PrincipalDerivation {
            slot: ChainFormsInputSlot::ActingIdentity,
            expected_byte_length: 20,
            actual_byte_length: 64,
        },
        EvmChainFormsErrorDetail::DeliveryTranscript {
            family: EvmDeliveryTranscriptFamily::AlternativeDConjunctive,
            slot: ChainFormsInputSlot::DeliveryStatement,
            defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
        },
        EvmChainFormsErrorDetail::PopTranscript {
            family: EvmPopTranscriptFamily::MlweT1ShortKey,
            slot: ChainFormsInputSlot::PopStatement,
            defect: EvmCanonicalFramingDefect::TrailingBytesPresent,
        },
        EvmChainFormsErrorDetail::Eip712Intent {
            slot: ChainFormsInputSlot::IntentNonce,
            defect: EvmIntentFieldDefect::ZeroOrInvalidIntentNonce,
        },
        EvmChainFormsErrorDetail::SignerAuthority {
            authority_class: EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor,
            slot: ChainFormsInputSlot::SignerKeyCommitment,
            defect: EvmIntentFieldDefect::UnauthorizedRotationSigner,
        },
        EvmChainFormsErrorDetail::PrivateCodec {
            stage: EvmCodecStage::Eip712StructDigest,
            slot: ChainFormsInputSlot::UnsignedIntentTranscript,
            defect: EvmCanonicalFramingDefect::MalformedDynamicOffset,
        },
    ];

    // Act
    let sources_are_none: Vec<bool> = member_local
        .iter()
        .map(|detail| detail.upstream_source().is_none())
        .collect();

    // Assert
    assert_eq!(sources_are_none, vec![true; 8]);
} // error_detail_upstream_source_is_none_for_all_eight_member_local_variants

/// Covers: CR-09@v2, LC-13, BS33, X33, BRANCH-DETAIL-SECRET-FREE-DISPLAY
/// Contract: Display across all thirteen EvmChainFormsErrorDetail variants renders secret-free diagnostic text carrying canonical closed enum name() spellings, scalar bounds, and upstream Display text.
/// Arrange: all thirteen EvmChainFormsErrorDetail variants.
/// Act: format every variant via Display::fmt (to_string).
/// Assert: each rendered string contains its kind().name(), closed slot/defect/family/stage/authority spellings, scalar byte bounds, or upstream Display text.
#[test]
fn error_detail_display_formats_secret_free_canonical_spellings_across_all_variants() {
    // Arrange
    let details = [
        EvmChainFormsErrorDetail::Declaration(
            EvmChainFormsDeclarationError::NonEvmMemberRequested {
                actual: ChainFormsIdentifier::Pq,
            },
        ),
        EvmChainFormsErrorDetail::PortDeclaration(
            ChainFormsDeclarationError::InconsistentPlanParams {
                identifier: ChainFormsIdentifier::Evm,
            },
        ),
        EvmChainFormsErrorDetail::ReceiptAcceptance {
            slot: ChainFormsAcceptanceSlot::DeploymentHashCard,
            source: ChainFormsCompositionRefusal::PlanExpectationViolated {
                slot: ChainFormsAcceptanceSlot::DeploymentHashCard,
            },
        },
        EvmChainFormsErrorDetail::SingleUseCustody {
            slot: ChainFormsInputSlot::DeploymentAllocation,
            source: SingleUseWrapperError::PayloadKindMismatch {
                expected_kind: SingleUsePayloadKind::Public,
                actual_kind: SingleUsePayloadKind::Secret,
            },
        },
        EvmChainFormsErrorDetail::SecretDigest {
            slot: ChainFormsInputSlot::HandshakeKeyCommitment,
            source: SecretWrapperError::MemoryOnlySecretPersistenceRefused {
                material_kind: SecretMaterialKind::DecryptedCredential,
            },
        },
        EvmChainFormsErrorDetail::WordAlignment {
            slot: ChainFormsInputSlot::StatementTranscript,
            defect: EvmCanonicalFramingDefect::UnalignedWordBoundary,
            actual_byte_length: 33,
            word_bytes: EVM_WORD_BYTES,
        },
        EvmChainFormsErrorDetail::WireLengthOutOfBounds {
            slot: ChainFormsInputSlot::IntentCallPayload,
            actual_byte_length: 12,
            min_byte_length: 64,
            max_byte_length: 524_288,
        },
        EvmChainFormsErrorDetail::PrincipalDerivation {
            slot: ChainFormsInputSlot::ActingIdentity,
            expected_byte_length: 20,
            actual_byte_length: 64,
        },
        EvmChainFormsErrorDetail::DeliveryTranscript {
            family: EvmDeliveryTranscriptFamily::AlternativeDConjunctive,
            slot: ChainFormsInputSlot::DeliveryStatement,
            defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
        },
        EvmChainFormsErrorDetail::PopTranscript {
            family: EvmPopTranscriptFamily::MlweT1ShortKey,
            slot: ChainFormsInputSlot::PopStatement,
            defect: EvmCanonicalFramingDefect::TrailingBytesPresent,
        },
        EvmChainFormsErrorDetail::Eip712Intent {
            slot: ChainFormsInputSlot::IntentNonce,
            defect: EvmIntentFieldDefect::ZeroOrInvalidIntentNonce,
        },
        EvmChainFormsErrorDetail::SignerAuthority {
            authority_class: EvmIntentSignerAuthorityClass::PostQuantumRotationAnchor,
            slot: ChainFormsInputSlot::SignerKeyCommitment,
            defect: EvmIntentFieldDefect::UnauthorizedRotationSigner,
        },
        EvmChainFormsErrorDetail::PrivateCodec {
            stage: EvmCodecStage::Eip712StructDigest,
            slot: ChainFormsInputSlot::UnsignedIntentTranscript,
            defect: EvmCanonicalFramingDefect::MalformedDynamicOffset,
        },
    ];

    // Act
    let rendered: Vec<String> = details.iter().map(ToString::to_string).collect();

    // Assert
    assert!(rendered[0].contains("declaration_refusal"));
    assert!(rendered[0].contains("member_mismatch"));
    assert!(rendered[1].contains("port_declaration_failure"));
    assert!(rendered[1].contains("evm"));
    assert!(rendered[2].contains("receipt_acceptance_refusal"));
    assert!(rendered[2].contains("deployment_hash_card"));
    assert!(rendered[3].contains("single_use_custody_failure"));
    assert!(rendered[3].contains("deployment_allocation"));
    assert!(rendered[4].contains("secret_digest_failure"));
    assert!(rendered[4].contains("handshake_key_commitment"));
    assert!(rendered[4].contains("decrypted_credential"));
    assert!(rendered[5].contains("word_alignment_violation"));
    assert!(rendered[5].contains("statement_transcript"));
    assert!(rendered[5].contains("unaligned_word_boundary"));
    assert!(rendered[5].contains("33"));
    assert!(rendered[5].contains("32"));
    assert!(rendered[6].contains("wire_length_violation"));
    assert!(rendered[6].contains("intent_call_payload"));
    assert!(rendered[6].contains("12"));
    assert!(rendered[6].contains("64"));
    assert!(rendered[6].contains("524288"));
    assert!(rendered[7].contains("principal_derivation_violation"));
    assert!(rendered[7].contains("acting_identity"));
    assert!(rendered[7].contains("20"));
    assert!(rendered[7].contains("64"));
    assert!(rendered[8].contains("statement_transcript_violation"));
    assert!(rendered[8].contains("alternative_d_conjunctive"));
    assert!(rendered[8].contains("delivery_statement"));
    assert!(rendered[8].contains("non_canonical_padding"));
    assert!(rendered[9].contains("statement_transcript_violation"));
    assert!(rendered[9].contains("mlwe_t1_short_key"));
    assert!(rendered[9].contains("pop_statement"));
    assert!(rendered[9].contains("trailing_bytes_present"));
    assert!(rendered[10].contains("eip712_intent_violation"));
    assert!(rendered[10].contains("intent_nonce"));
    assert!(rendered[10].contains("zero_or_invalid_intent_nonce"));
    assert!(rendered[11].contains("signer_authority_violation"));
    assert!(rendered[11].contains("post_quantum_rotation_anchor"));
    assert!(rendered[11].contains("signer_key_commitment"));
    assert!(rendered[11].contains("unauthorized_rotation_signer"));
    assert!(rendered[12].contains("private_codec_refusal"));
    assert!(rendered[12].contains("eip712_struct_digest"));
    assert!(rendered[12].contains("unsigned_intent_transcript"));
    assert!(rendered[12].contains("malformed_dynamic_offset"));
} // error_detail_display_formats_secret_free_canonical_spellings_across_all_variants
