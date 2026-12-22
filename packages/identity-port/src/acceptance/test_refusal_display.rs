//! Unit tests for `IdentityCompositionRefusal` `Display`, `std::error::Error::source`, and thread-safe value traits in [`super`].

use std::error::Error;
use std::fmt::{Debug, Display};

use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, SuiteChainFormsIdentifier, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    DidAnchorRecordFormDescriptor, EscrowIdentityCommitmentFormDescriptor, IdentityOperationKind,
    IdentitySlotRelation, PublisherAuthorityBindingFormDescriptor,
};

use super::IdentityCompositionRefusal;

fn assert_refusal_traits<
    T: Clone + Copy + Debug + Display + Error + PartialEq + Eq + Send + Sync + 'static,
>() {
}

/// Covers: IC-05, IW-01, IW-03, PC-01, PC-02, S42, BRANCH-REFUSAL-DISPLAY-AND-SOURCE
/// Contract: every one of the 23 IdentityCompositionRefusal variants renders a secret-free Display message using closed identifier name() spellings (never Debug variant names) and returns None from std::error::Error::source while satisfying Send + Sync + 'static + Copy + Eq.
/// Arrange: explicit array of all 23 IdentityCompositionRefusal variants paired with their expected closed identifier name() substrings and forbidden PascalCase Debug spellings.
/// Act: format each variant with Display and inspect Error::source().
/// Assert: IdentityCompositionRefusal satisfies Clone + Copy + Debug + Display + Error + PartialEq + Eq + Send + Sync + 'static; every Display string is non-empty, contains every expected canonical name() / bool token, and contains no PascalCase Debug identifier token; and every variant returns source() == None.
#[test]
fn refusal_display_uses_closed_names_and_source_is_none_for_all_23_variants() {
    // Arrange
    let cases: [(&str, IdentityCompositionRefusal, &[&str], &[&str]); 23] = [
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::OperationSlotMismatch {
                plan_operation: IdentityOperationKind::BindPublisherAuthority,
                input_operation: IdentityOperationKind::VerifyDidAnchor,
            },
            &[
                IdentityOperationKind::BindPublisherAuthority.name(),
                IdentityOperationKind::VerifyDidAnchor.name(),
            ],
            &["BindPublisherAuthority", "VerifyDidAnchor"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::AuthorityPostureMismatch {
                declaration_posture: DeploymentAuthorityPosture::ExplicitPublisher,
                plan_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            },
            &[
                DeploymentAuthorityPosture::ExplicitPublisher.name(),
                DeploymentAuthorityPosture::FirstFinderEscrow.name(),
            ],
            &["ExplicitPublisher", "FirstFinderEscrow"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::UnsupportedOperation {
                operation: IdentityOperationKind::ConstructDidAnchor,
            },
            &[IdentityOperationKind::ConstructDidAnchor.name()],
            &["ConstructDidAnchor"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::UnacceptedChainForms {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
            },
            &[SuiteChainFormsIdentifier::ChainPq.name()],
            &["ChainPq"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::LaunchStageHandshakeDisallowedOnChainPq,
            &[SuiteChainFormsIdentifier::ChainPq.name()],
            &["ChainPq"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::MissingRequiredSlotRelation {
                relation: IdentitySlotRelation::DistinctCapabilityLayersBound,
            },
            &[IdentitySlotRelation::DistinctCapabilityLayersBound.name()],
            &["DistinctCapabilityLayersBound"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::DistinctLayerKeysRequiredByDeclaration,
            &[IdentitySlotRelation::DistinctCapabilityLayersBound.name()],
            &["DistinctCapabilityLayersBound"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::UnacceptedPublisherBindingForm {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
            },
            &[PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher.name()],
            &["ChainPqExplicitPublisher"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::BindingFormChainMismatch {
                expected_chain: SuiteChainFormsIdentifier::ChainPq,
                binding_form: PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher,
            },
            &[
                SuiteChainFormsIdentifier::ChainPq.name(),
                PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher.name(),
            ],
            &["ChainPq", "BaseEvmExplicitPublisher"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::UnacceptedPrincipalForm {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            &[PrincipalIdFormDescriptor::EvmBytes20.name()],
            &["EvmBytes20"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::PrincipalFormChainMismatch {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                expected_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            },
            &[
                SuiteChainFormsIdentifier::ChainPq.name(),
                PrincipalIdFormDescriptor::ProtocolBytes64.name(),
                PrincipalIdFormDescriptor::EvmBytes20.name(),
            ],
            &["ChainPq", "ProtocolBytes64", "EvmBytes20"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::UnacceptedHandshakeForm {
                handshake_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
            },
            &[HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner.name()],
            &["AnySchemeSigner"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::LaunchStageHandshakeNotPermitted {
                chain_forms: SuiteChainFormsIdentifier::Evm,
                allow_launch_stage_ed25519_handshake: false,
            },
            &[SuiteChainFormsIdentifier::Evm.name(), "false"],
            &["Evm"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::UnacceptedPqAnchorForm {
                pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            },
            &[PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87.name()],
            &["RotationGuardedMlDsa87"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::UnacceptedDidAnchorForm {
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
            },
            &[DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument.name()],
            &["W3cCidMultikeyDocument"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::UnacceptedEnvelopePublicKeyForm {
                envelope_public_key_form:
                    EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            },
            &[EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral.name()],
            &["MlKem1024PairwiseEphemeral"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::UnacceptedPopStatementForm {
                pop_statement_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
            },
            &[PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding.name()],
            &["MlKem1024PairwiseDeviceBinding"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::EnvelopeAndPopAlgebraMismatch {
                envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
                pop_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
            },
            &[
                EnvelopeAlgebraIdentifier::ModuleLweCat5.name(),
                EnvelopeAlgebraIdentifier::ModuleLweCat3.name(),
            ],
            &["ModuleLweCat5", "ModuleLweCat3"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::UnacceptedReplayKeyingMode {
                replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            },
            &[ReplayKeyingModeIdentifier::VoucherIdentifier.name()],
            &["VoucherIdentifier"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::UnacceptedEscrowForm {
                escrow_form: EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement,
            },
            &[EscrowIdentityCommitmentFormDescriptor::AppendOnlyDeadRootReplacement.name()],
            &["AppendOnlyDeadRootReplacement"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::UnacceptedUpstreamAttestationPresence {
                upstream_attestation_presence: UpstreamAttestationPresence::SignedSourceStatement,
            },
            &[UpstreamAttestationPresence::SignedSourceStatement.name()],
            &["SignedSourceStatement"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::DidRecordFormChainMismatch {
                expected_chain: SuiteChainFormsIdentifier::ChainPq,
                did_record_form: DidAnchorRecordFormDescriptor::BaseEvmRfc9964Akp,
            },
            &[
                SuiteChainFormsIdentifier::ChainPq.name(),
                DidAnchorRecordFormDescriptor::BaseEvmRfc9964Akp.name(),
            ],
            &["ChainPq", "BaseEvmRfc9964Akp"],
        ),
        (
            "BRANCH-REFUSAL-DISPLAY-AND-SOURCE",
            IdentityCompositionRefusal::DidRecordAnchorFormMismatch {
                did_record_form: DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp,
                actual_did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
            },
            &[
                DidAnchorRecordFormDescriptor::ChainPqRfc9964Akp.name(),
                DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument.name(),
            ],
            &["ChainPqRfc9964Akp", "W3cCidMultikeyDocument"],
        ),
    ];

    // Act
    let rendered_cases: Vec<_> = cases
        .into_iter()
        .map(
            |(branch_tag, refusal, expected_tokens, forbidden_debug_tokens)| {
                (
                    branch_tag,
                    refusal,
                    refusal.to_string(),
                    refusal.source().is_none(),
                    expected_tokens,
                    forbidden_debug_tokens,
                )
            },
        )
        .collect();

    // Assert
    assert_refusal_traits::<IdentityCompositionRefusal>();
    for (branch_tag, refusal, rendered, source_is_none, expected_tokens, forbidden_debug_tokens) in
        rendered_cases
    {
        assert!(
            !rendered.is_empty(),
            "case {refusal:?} ({branch_tag}): empty Display"
        );
        for &token in expected_tokens {
            assert!(
                rendered.contains(token),
                "case {refusal:?} ({branch_tag}): expected Display `{rendered}` to contain `{token}`"
            );
        }
        for &forbidden in forbidden_debug_tokens {
            assert!(
                !rendered.contains(forbidden),
                "case {refusal:?} ({branch_tag}): expected Display `{rendered}` not to leak Debug identifier `{forbidden}`"
            );
        }
        assert!(
            source_is_none,
            "case {refusal:?} ({branch_tag}): source() is not None"
        );
    }
} // refusal_display_uses_closed_names_and_source_is_none_for_all_23_variants
