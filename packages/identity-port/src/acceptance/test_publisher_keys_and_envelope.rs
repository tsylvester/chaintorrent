//! Unit tests for `BindPublisherAuthority` handshake, PQ-anchor, DID-anchor, envelope-key, PoP, and replay-keying refusals in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier,
};

use crate::declaration::{
    IdentityInputSlotForms, IdentityMemberDeclarationConstructorParamsOverrides,
    IdentityPlanParamsOverrides, PublisherAuthorityBindingFormDescriptor,
    build_identity_member_declaration, build_identity_plan_params,
};

use super::{
    IdentityAcceptanceDepsOverrides, IdentityAcceptanceParamsOverrides,
    IdentityAcceptancePayloadOverrides, IdentityCompositionRefusal, admit_identity_composition,
    build_identity_acceptance_deps, build_identity_acceptance_params,
    build_identity_acceptance_payload,
};

/// Covers: IC-05, IW-03, PC-01, S42, BRANCH-PUBLISHER-BINDING-KEY-COMMITMENT-OR-DID-REFUSAL
/// Contract: PublisherBinding refuses AnySchemeSigner fail-closed, refuses LaunchStageHandshake when disallowed by Chain_PQ or plan flag, and refuses unaccepted PQ-anchor or DID-anchor forms.
/// Arrange: full and restricted publisher declarations paired with AnySchemeSigner, LaunchStageHandshake on ChainPq and Evm (with flag false), excluded PQ-anchor form, and excluded DID-anchor form.
/// Act: invoke admit_identity_composition across all five refusal cases.
/// Assert: each invocation returns the exact UnacceptedHandshakeForm, LaunchStageHandshakeNotPermitted, UnacceptedPqAnchorForm, or UnacceptedDidAnchorForm error.
#[test]
fn publisher_binding_refuses_handshake_pq_anchor_and_did_anchor_violations() {
    // Arrange
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let full_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let restricted_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_pq_anchor_forms: Some(BTreeSet::from([
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            ])),
            accepted_did_anchor_forms: Some(BTreeSet::from([
                DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
            ])),
            ..Default::default()
        });

    // Act
    let err_any_scheme = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(&full_decl, IdentityAcceptanceParamsOverrides::default()),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            }),
        }),
    );
    let err_launch_on_pq = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(&full_decl, IdentityAcceptanceParamsOverrides::default()),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            }),
        }),
    );
    let err_launch_flag_false_on_evm = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &full_decl,
            IdentityAcceptanceParamsOverrides {
                plan_params: Some(build_identity_plan_params(IdentityPlanParamsOverrides {
                    chain_forms: Some(SuiteChainFormsIdentifier::Evm),
                    allow_launch_stage_ed25519_handshake: Some(false),
                    ..Default::default()
                })),
            },
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::BaseEvmExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::LaunchStageHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            }),
        }),
    );
    let err_pq_anchor = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &restricted_decl,
            IdentityAcceptanceParamsOverrides::default(),
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            }),
        }),
    );
    let err_did_anchor = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &restricted_decl,
            IdentityAcceptanceParamsOverrides::default(),
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            }),
        }),
    );

    // Assert
    assert_eq!(
        err_any_scheme,
        Err(IdentityCompositionRefusal::UnacceptedHandshakeForm {
            handshake_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
        })
    );
    assert_eq!(
        err_launch_on_pq,
        Err(
            IdentityCompositionRefusal::LaunchStageHandshakeNotPermitted {
                chain_forms: SuiteChainFormsIdentifier::ChainPq,
                allow_launch_stage_ed25519_handshake: false,
            }
        )
    );
    assert_eq!(
        err_launch_flag_false_on_evm,
        Err(
            IdentityCompositionRefusal::LaunchStageHandshakeNotPermitted {
                chain_forms: SuiteChainFormsIdentifier::Evm,
                allow_launch_stage_ed25519_handshake: false,
            }
        )
    );
    assert_eq!(
        err_pq_anchor,
        Err(IdentityCompositionRefusal::UnacceptedPqAnchorForm {
            pq_anchor_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        })
    );
    assert_eq!(
        err_did_anchor,
        Err(IdentityCompositionRefusal::UnacceptedDidAnchorForm {
            did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument,
        })
    );
} // publisher_binding_refuses_handshake_pq_anchor_and_did_anchor_violations

/// Covers: IC-05, IW-01, IW-03, S42, BRANCH-PUBLISHER-BINDING-ENVELOPE-POP-OR-REPLAY-REFUSAL
/// Contract: PublisherBinding refuses Q17g pairwise envelope and PoP forms fail-closed, refuses envelope/PoP algebra mismatches, and refuses unaccepted replay-keying modes.
/// Arrange: full and replay-restricted publisher declarations paired with Q17g pairwise envelope key, Q17g pairwise PoP statement, cross-algebra Cat5/Cat3 pair, and excluded replay mode.
/// Act: invoke admit_identity_composition across all four refusal cases.
/// Assert: each invocation returns the exact UnacceptedEnvelopePublicKeyForm, UnacceptedPopStatementForm, EnvelopeAndPopAlgebraMismatch, or UnacceptedReplayKeyingMode error.
#[test]
fn publisher_binding_refuses_envelope_pop_and_replay_keying_violations() {
    // Arrange
    let deps = build_identity_acceptance_deps(IdentityAcceptanceDepsOverrides::default());
    let full_decl = build_identity_member_declaration(
        IdentityMemberDeclarationConstructorParamsOverrides::default(),
    );
    let restricted_replay_decl =
        build_identity_member_declaration(IdentityMemberDeclarationConstructorParamsOverrides {
            accepted_replay_keying_modes: Some(BTreeSet::from([
                ReplayKeyingModeIdentifier::IntentCounter,
            ])),
            ..Default::default()
        });

    // Act
    let err_pairwise_env = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(&full_decl, IdentityAcceptanceParamsOverrides::default()),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form:
                    EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            }),
        }),
    );
    let err_pairwise_pop = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(&full_decl, IdentityAcceptanceParamsOverrides::default()),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            }),
        }),
    );
    let err_algebra_mismatch = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(&full_decl, IdentityAcceptanceParamsOverrides::default()),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            }),
        }),
    );
    let err_replay = admit_identity_composition(
        &deps,
        build_identity_acceptance_params(
            &restricted_replay_decl,
            IdentityAcceptanceParamsOverrides::default(),
        ),
        build_identity_acceptance_payload(IdentityAcceptancePayloadOverrides {
            input_slot_forms: Some(IdentityInputSlotForms::PublisherBinding {
                binding_form: PublisherAuthorityBindingFormDescriptor::ChainPqExplicitPublisher,
                principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                handshake_form: HandshakeKeyCommitmentFormDescriptor::PostQuantumOrHybridHandshake,
                pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                did_anchor_form: DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile,
                envelope_public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
                pop_statement_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
                replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            }),
        }),
    );

    // Assert
    assert_eq!(
        err_pairwise_env,
        Err(
            IdentityCompositionRefusal::UnacceptedEnvelopePublicKeyForm {
                envelope_public_key_form:
                    EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            }
        )
    );
    assert_eq!(
        err_pairwise_pop,
        Err(IdentityCompositionRefusal::UnacceptedPopStatementForm {
            pop_statement_form: PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
        })
    );
    assert_eq!(
        err_algebra_mismatch,
        Err(IdentityCompositionRefusal::EnvelopeAndPopAlgebraMismatch {
            envelope_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            pop_algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
        })
    );
    assert_eq!(
        err_replay,
        Err(IdentityCompositionRefusal::UnacceptedReplayKeyingMode {
            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
        })
    );
} // publisher_binding_refuses_envelope_pop_and_replay_keying_violations
