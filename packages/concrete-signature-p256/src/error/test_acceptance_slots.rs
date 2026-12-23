//! Exhaustive unit tests covering all `24` `SignatureCompositionRefusal` slot classifications on
//! `Sign` and `Verify` reasons and `None` on non-acceptance reasons (`CR-03`, `LC08`).

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::key_commitment::{HandshakeKeyCommitmentFormDescriptor, SignatureSchemeId};
use signature_port::acceptance::{
    SignatureCompositionRefusal, SignatureProtocolFormBinding, SignatureSigningCustodyForm,
};
use signature_port::declaration::{
    DigitalSignatureFormDescriptor, SignatureCollaboratorSet, SignatureContextPolicy,
    SignatureDeclarationError, SignatureIdentifier, SignatureInputSlot, SignatureKeyUsageIsolation,
    SignatureLayerRole, SignatureMessageFormDescriptor, SignatureOperationKind,
    SignatureSignInputSlot, SignatureVerifyInputSlot, SigningKeyFormDescriptor,
    VerifyingKeyFormDescriptor,
};

use crate::error::{
    P256ErrorReason, P256SignDeclarationStage, P256SignErrorReason, P256VerifyDeclarationStage,
    P256VerifyErrorReason,
};

fn sign_signing_key_slot_refusals() -> [(&'static str, SignatureCompositionRefusal); 18] {
    [
        (
            "CollaboratorSetMismatch",
            SignatureCompositionRefusal::CollaboratorSetMismatch {
                member_identifier: SignatureIdentifier::P256,
                scheme_id: SignatureSchemeId::EcdsaP256,
                expected_set: SignatureCollaboratorSet::None,
                actual_set: SignatureCollaboratorSet::RandomSource,
            },
        ),
        (
            "OperationMismatch",
            SignatureCompositionRefusal::OperationMismatch {
                planned_operation: SignatureOperationKind::Sign,
                actual_operation: SignatureOperationKind::Verify,
            },
        ),
        (
            "SigningKeySchemeOrIsolationMismatch",
            SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch {
                expected_scheme: SignatureSchemeId::EcdsaP256,
                actual_scheme: SignatureSchemeId::Ed25519,
                expected_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                actual_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            },
        ),
        (
            "SigningKeyMaterialKindMismatch",
            SignatureCompositionRefusal::SigningKeyMaterialKindMismatch {
                layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
                expected_kind: SecretMaterialKind::IdentitySigningKey,
                actual_kind: SecretMaterialKind::PostQuantumAnchorKey,
            },
        ),
        (
            "UnacceptedSigningKeyForm",
            SignatureCompositionRefusal::UnacceptedSigningKeyForm {
                member_identifier: SignatureIdentifier::P256,
                form_descriptor: SigningKeyFormDescriptor::Ed25519IdentitySeed,
            },
        ),
        (
            "MemoryOnlySigningCustodyForbidden",
            SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden {
                custody_class: SecretCustodyClass::MemoryOnly,
            },
        ),
        (
            "InvalidSingleUseSigningScope",
            SignatureCompositionRefusal::InvalidSingleUseSigningScope {
                actual_scope: SingleUseScope::AssetScope,
            },
        ),
        (
            "InvalidSingleUseSigningPayloadKind",
            SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind {
                actual_kind: SingleUsePayloadKind::Public,
            },
        ),
        (
            "SigningCustodyDescriptorMismatch",
            SignatureCompositionRefusal::SigningCustodyDescriptorMismatch {
                signing_key_form: SigningKeyFormDescriptor::EcdsaP256IdentityScalar,
                actual_custody_form: SignatureSigningCustodyForm::for_persistent_key(
                    SigningKeyFormDescriptor::Ed25519IdentitySeed,
                ),
            },
        ),
        (
            "UnacceptedVerifyingKeyForm",
            SignatureCompositionRefusal::UnacceptedVerifyingKeyForm {
                member_identifier: SignatureIdentifier::P256,
                expected_scheme: SignatureSchemeId::EcdsaP256,
                form_descriptor: VerifyingKeyFormDescriptor::Ed25519,
            },
        ),
        (
            "UnacceptedDigitalSignatureForm",
            SignatureCompositionRefusal::UnacceptedDigitalSignatureForm {
                member_identifier: SignatureIdentifier::P256,
                expected_scheme: SignatureSchemeId::EcdsaP256,
                expected_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                form_descriptor: DigitalSignatureFormDescriptor::Ed25519,
            },
        ),
        (
            "ZeroProvenanceCommitment",
            SignatureCompositionRefusal::ZeroProvenanceCommitment,
        ),
        (
            "TooManyProvenanceCommitments",
            SignatureCompositionRefusal::TooManyProvenanceCommitments {
                actual_count: 65,
                max_count: 64,
            },
        ),
        (
            "ProvenanceSignerCommitmentMismatch",
            SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch {
                operation: SignatureOperationKind::Sign,
            },
        ),
        (
            "MissingCompositeComponentProvenance",
            SignatureCompositionRefusal::MissingCompositeComponentProvenance {
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            },
        ),
        (
            "UnexpectedCompositeComponentProvenance",
            SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance {
                scheme_id: SignatureSchemeId::EcdsaP256,
            },
        ),
        (
            "DuplicateCompositeComponentProvenance",
            SignatureCompositionRefusal::DuplicateCompositeComponentProvenance {
                scheme_id: SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512,
            },
        ),
        (
            "CompositeComponentKeyReuseForbidden",
            SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden {
                scheme_id: SignatureSchemeId::EcdsaP256,
                isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            },
        ),
    ]
}

fn message_slot_refusals() -> [(&'static str, SignatureCompositionRefusal); 6] {
    [
        (
            "PqRotationAndMigrationAuthorityDenied",
            SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied {
                member_identifier: SignatureIdentifier::P256,
                scheme_id: SignatureSchemeId::EcdsaP256,
                layer_role: SignatureLayerRole::PqAnchorRotationAndMigration,
            },
        ),
        (
            "SchemeDisallowedForLayer",
            SignatureCompositionRefusal::SchemeDisallowedForLayer {
                member_identifier: SignatureIdentifier::P256,
                scheme_id: SignatureSchemeId::EcdsaP256,
                layer_role: SignatureLayerRole::HandshakeAndContent,
            },
        ),
        (
            "ContextPolicyDisallowedForLayerAndScheme",
            SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme {
                scheme_id: SignatureSchemeId::EcdsaP256,
                layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
                context_policy: SignatureContextPolicy::EmptyExternalStandard,
            },
        ),
        (
            "MessageLayerOrContextMismatch",
            SignatureCompositionRefusal::MessageLayerOrContextMismatch {
                planned_layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
                message_layer_role: SignatureLayerRole::ClaimVoucherAttestation,
                planned_context_policy: SignatureContextPolicy::RequiredNonEmpty,
                message_context_policy: SignatureContextPolicy::RequiredNonEmpty,
                planned_replay_mode: None,
                message_replay_mode: None,
            },
        ),
        (
            "UnacceptedMessageForm",
            SignatureCompositionRefusal::UnacceptedMessageForm {
                member_identifier: SignatureIdentifier::P256,
                form_descriptor: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            },
        ),
        (
            "IncompatibleProtocolFormBinding",
            SignatureCompositionRefusal::IncompatibleProtocolFormBinding {
                layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
                scheme_id: SignatureSchemeId::EcdsaP256,
                binding: SignatureProtocolFormBinding::HandshakeCommitment(
                    HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                ),
            },
        ),
    ]
}

/// Covers: CR-03, LC08, BRANCH-ACCEPTANCE-REFUSAL-SIGN-SIGNING-KEY-SLOT, BRANCH-ACCEPTANCE-REFUSAL-SIGN-MESSAGE-SLOT
/// Contract: P256SignErrorReason::receipt_refusal_slot and P256ErrorReason::receipt_refusal_slot partition all 24 SignatureCompositionRefusal variants into 18 SigningKey refusals and 6 MessageTranscript refusals.
/// Arrange: 18 SigningKey-slot refusals and 6 MessageTranscript-slot refusals spanning all 24 SignatureCompositionRefusal variants.
/// Act: invoke receipt_refusal_slot on P256SignErrorReason::SignatureAcceptance and P256ErrorReason::Sign for every variant.
/// Assert: every key/collaborator/provenance refusal maps to Some(SignatureSignInputSlot::SigningKey) and Some(SignatureInputSlot::SigningKey), and every layer/context/message/protocol refusal maps to Some(SignatureSignInputSlot::MessageTranscript) and Some(SignatureInputSlot::MessageTranscript).
#[test]
fn sign_acceptance_refusal_slot_partitions_all_twenty_four_refusals() {
    // Arrange
    let key_cases = sign_signing_key_slot_refusals();
    let msg_cases = message_slot_refusals();

    // Act
    let key_outcomes: Vec<(
        &str,
        Option<SignatureSignInputSlot>,
        Option<SignatureInputSlot>,
    )> = key_cases
        .into_iter()
        .map(|(label, refusal)| {
            let sign_reason = P256SignErrorReason::SignatureAcceptance(refusal);
            let wrapped = P256ErrorReason::Sign(sign_reason.clone());
            (
                label,
                sign_reason.receipt_refusal_slot(),
                wrapped.receipt_refusal_slot(),
            )
        })
        .collect();
    let msg_outcomes: Vec<(
        &str,
        Option<SignatureSignInputSlot>,
        Option<SignatureInputSlot>,
    )> = msg_cases
        .into_iter()
        .map(|(label, refusal)| {
            let sign_reason = P256SignErrorReason::SignatureAcceptance(refusal);
            let wrapped = P256ErrorReason::Sign(sign_reason.clone());
            (
                label,
                sign_reason.receipt_refusal_slot(),
                wrapped.receipt_refusal_slot(),
            )
        })
        .collect();

    // Assert
    for (label, sign_slot, wrapped_slot) in key_outcomes {
        assert_eq!(
            sign_slot,
            Some(SignatureSignInputSlot::SigningKey),
            "sign key slot failed for {label}",
        );
        assert_eq!(
            wrapped_slot,
            Some(SignatureInputSlot::SigningKey),
            "wrapped sign key slot failed for {label}",
        );
    }
    for (label, sign_slot, wrapped_slot) in msg_outcomes {
        assert_eq!(
            sign_slot,
            Some(SignatureSignInputSlot::MessageTranscript),
            "sign message slot failed for {label}",
        );
        assert_eq!(
            wrapped_slot,
            Some(SignatureInputSlot::MessageTranscript),
            "wrapped sign message slot failed for {label}",
        );
    }
} // sign_acceptance_refusal_slot_partitions_all_twenty_four_refusals

/// Covers: CR-03, LC08, BRANCH-ACCEPTANCE-REFUSAL-VERIFY-VERIFYING-KEY-SLOT, BRANCH-ACCEPTANCE-REFUSAL-VERIFY-SIGNATURE-SLOT, BRANCH-ACCEPTANCE-REFUSAL-VERIFY-MESSAGE-SLOT
/// Contract: P256VerifyErrorReason::receipt_refusal_slot and P256ErrorReason::receipt_refusal_slot partition all 24 SignatureCompositionRefusal variants into 17 VerifyingKey refusals, 1 DigitalSignature refusal (UnacceptedDigitalSignatureForm), and 6 MessageTranscript refusals.
/// Arrange: all 24 SignatureCompositionRefusal variants grouped by expected Verify slot.
/// Act: invoke receipt_refusal_slot on P256VerifyErrorReason::SignatureAcceptance and P256ErrorReason::Verify for every variant.
/// Assert: UnacceptedDigitalSignatureForm maps to DigitalSignature, the other 17 key/collaborator/provenance refusals map to VerifyingKey, and the 6 layer/context/message/protocol refusals map to MessageTranscript.
#[test]
fn verify_acceptance_refusal_slot_partitions_all_twenty_four_refusals() {
    // Arrange
    let key_and_sig_cases = sign_signing_key_slot_refusals();
    let msg_cases = message_slot_refusals();

    // Act
    let key_and_sig_outcomes: Vec<(
        &str,
        bool,
        Option<SignatureVerifyInputSlot>,
        Option<SignatureInputSlot>,
    )> = key_and_sig_cases
        .into_iter()
        .map(|(label, refusal)| {
            let is_sig_form = matches!(
                refusal,
                SignatureCompositionRefusal::UnacceptedDigitalSignatureForm { .. }
            );
            let verify_reason = P256VerifyErrorReason::SignatureAcceptance(refusal);
            let wrapped = P256ErrorReason::Verify(verify_reason.clone());
            (
                label,
                is_sig_form,
                verify_reason.receipt_refusal_slot(),
                wrapped.receipt_refusal_slot(),
            )
        })
        .collect();
    let msg_outcomes: Vec<(
        &str,
        Option<SignatureVerifyInputSlot>,
        Option<SignatureInputSlot>,
    )> = msg_cases
        .into_iter()
        .map(|(label, refusal)| {
            let verify_reason = P256VerifyErrorReason::SignatureAcceptance(refusal);
            let wrapped = P256ErrorReason::Verify(verify_reason.clone());
            (
                label,
                verify_reason.receipt_refusal_slot(),
                wrapped.receipt_refusal_slot(),
            )
        })
        .collect();

    // Assert
    let mut verifying_key_count = 0usize;
    let mut signature_slot_count = 0usize;
    for (label, is_sig_form, verify_slot, wrapped_slot) in key_and_sig_outcomes {
        if is_sig_form {
            signature_slot_count = signature_slot_count.saturating_add(1);
            assert_eq!(
                verify_slot,
                Some(SignatureVerifyInputSlot::DigitalSignature),
                "verify signature slot failed for {label}",
            );
            assert_eq!(
                wrapped_slot,
                Some(SignatureInputSlot::DigitalSignature),
                "wrapped verify signature slot failed for {label}",
            );
        } else {
            verifying_key_count = verifying_key_count.saturating_add(1);
            assert_eq!(
                verify_slot,
                Some(SignatureVerifyInputSlot::VerifyingKey),
                "verify key slot failed for {label}",
            );
            assert_eq!(
                wrapped_slot,
                Some(SignatureInputSlot::VerifyingKey),
                "wrapped verify key slot failed for {label}",
            );
        }
    }
    assert_eq!(verifying_key_count, 17);
    assert_eq!(signature_slot_count, 1);

    for (label, verify_slot, wrapped_slot) in msg_outcomes {
        assert_eq!(
            verify_slot,
            Some(SignatureVerifyInputSlot::MessageTranscript),
            "verify message slot failed for {label}",
        );
        assert_eq!(
            wrapped_slot,
            Some(SignatureInputSlot::MessageTranscript),
            "wrapped verify message slot failed for {label}",
        );
    }
} // verify_acceptance_refusal_slot_partitions_all_twenty_four_refusals

/// Covers: CR-03, LC08, BRANCH-NON-ACCEPTANCE-REASON-NO-RECEIPT-SLOT
/// Contract: every non-SignatureAcceptance variant of P256SignErrorReason, P256VerifyErrorReason, and P256ErrorReason returns None from receipt_refusal_slot().
/// Arrange: all 6 non-acceptance Sign variants and all 9 non-acceptance Verify variants.
/// Act: query receipt_refusal_slot() on each operation-scoped reason and its wrapped P256ErrorReason.
/// Assert: every non-acceptance reason returns None on both operation-scoped and unified P256ErrorReason.
#[test]
fn non_acceptance_reasons_report_no_receipt_refusal_slot() {
    // Arrange
    let sign_reasons = [
        P256SignErrorReason::SignatureDeclaration {
            stage: P256SignDeclarationStage::SingleUseMaterialCommit,
            source: SignatureDeclarationError::EmptyProductEncoding,
        },
        P256SignErrorReason::DomainContextOutsideStageBounds {
            min_bytes: 1,
            max_bytes: 32,
            actual_bytes: 64,
        },
        P256SignErrorReason::ExcludedKeyCommitment,
        P256SignErrorReason::InvalidSigningKeyScalar,
        P256SignErrorReason::SigningKeyCommitmentMismatch,
        P256SignErrorReason::SigningFailed,
    ];
    let verify_reasons = [
        P256VerifyErrorReason::SignatureDeclaration {
            stage: P256VerifyDeclarationStage::VerificationOutputEncode,
            source: SignatureDeclarationError::NonCanonicalProductEncoding,
        },
        P256VerifyErrorReason::DomainContextOutsideStageBounds {
            min_bytes: 0,
            max_bytes: 0,
            actual_bytes: 4,
        },
        P256VerifyErrorReason::ExcludedKeyCommitment,
        P256VerifyErrorReason::InvalidVerifyingKeyEncoding,
        P256VerifyErrorReason::VerifyingKeyCommitmentMismatch,
        P256VerifyErrorReason::SignerKeyCommitmentMismatch,
        P256VerifyErrorReason::SignatureLayerOrContextMismatch {
            expected_layer_role: SignatureLayerRole::UpstreamIngestAttestation,
            actual_layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
            expected_context_policy: SignatureContextPolicy::EmptyExternalStandard,
            actual_context_policy: SignatureContextPolicy::RequiredNonEmpty,
        },
        P256VerifyErrorReason::InvalidSignatureEncoding,
        P256VerifyErrorReason::VerificationFailed,
    ];

    // Act
    let sign_slots: Vec<(Option<SignatureSignInputSlot>, Option<SignatureInputSlot>)> =
        sign_reasons
            .into_iter()
            .map(|reason| {
                (
                    reason.receipt_refusal_slot(),
                    P256ErrorReason::Sign(reason).receipt_refusal_slot(),
                )
            })
            .collect();
    let verify_slots: Vec<(Option<SignatureVerifyInputSlot>, Option<SignatureInputSlot>)> =
        verify_reasons
            .into_iter()
            .map(|reason| {
                (
                    reason.receipt_refusal_slot(),
                    P256ErrorReason::Verify(reason).receipt_refusal_slot(),
                )
            })
            .collect();

    // Assert
    for (sign_slot, wrapped_slot) in sign_slots {
        assert_eq!(sign_slot, None);
        assert_eq!(wrapped_slot, None);
    }
    for (verify_slot, wrapped_slot) in verify_slots {
        assert_eq!(verify_slot, None);
        assert_eq!(wrapped_slot, None);
    }
} // non_acceptance_reasons_report_no_receipt_refusal_slot
