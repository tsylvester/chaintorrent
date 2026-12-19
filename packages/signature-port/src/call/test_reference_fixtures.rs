//! Reference declarations, keypair fixtures, error/fault definitions, and deterministic tag helpers for [`super::test_reference_port`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::sync::Arc;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use crate::acceptance::SignatureCompositionRefusal;
use crate::declaration::{
    CompositeMlDsa65P384SigningKeyForm, CompositeMlDsa87P384SigningKeyForm,
    CompositeP384AcceptedMessageForm, EcdsaNistAcceptedMessageForm, Ed25519AcceptedMessageForm,
    MlDsa65AcceptedMessageForm, MlDsa65SigningKeyForm, MlDsa87AcceptedMessageForm,
    MlDsa87SigningKeyForm, Secp256k1AcceptedMessageForm, SignatureIdentifier,
    SignatureMemberDeclaration, SignatureMemberDeclarationFromSchemeParams, SignatureMessageView,
    SignatureReplayBinding, SignatureSchemeDeclarationForms, SignatureSignInputSlot,
    SignatureVerifyInputSlot, SigningKeyFormDescriptor,
};
use crate::port::ISignaturePort;

use super::mock_contract::build_keypair_fixture_for_form;
use super::test_reference_port::ReferenceSignaturePort;
use super::{
    SignatureCallDeps, SignatureCallDepsOverrides, SignatureContractKeypairFixture,
    build_signature_call_deps,
};

/// Typed concrete-member error carried inside [`crate::error::SignatureError`] opaque `MemberSource` for downcasting assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ReferenceMemberError {
    ReceiptDecodeFailed(String),
    DomainContextOutOfDeclaredBounds {
        min_bytes: usize,
        max_bytes: usize,
        actual_bytes: usize,
    },
    DisallowedComponentCommitmentReuse,
    CrossSlotKeyCommitmentMismatch,
    CryptographicSignatureMismatch,
    SimulatedHedgedEntropyFailure,
}

impl Display for ReferenceMemberError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReceiptDecodeFailed(msg) => write!(f, "receipt decode failed: {msg}"),
            Self::DomainContextOutOfDeclaredBounds {
                min_bytes,
                max_bytes,
                actual_bytes,
            } => write!(
                f,
                "domain context length {actual_bytes} outside declared bounds {min_bytes}..={max_bytes}"
            ),
            Self::DisallowedComponentCommitmentReuse => {
                write!(f, "S40 disallowed component commitment collision")
            }
            Self::CrossSlotKeyCommitmentMismatch => {
                write!(
                    f,
                    "verifying key commitment disagrees with signature signer commitment"
                )
            }
            Self::CryptographicSignatureMismatch => {
                write!(f, "cryptographic signature verification failed")
            }
            Self::SimulatedHedgedEntropyFailure => {
                write!(f, "simulated inner entropy-port pre-effect failure")
            }
        }
    }
}

impl Error for ReferenceMemberError {}

/// Closed fault injection mode for testing producer and consumer contract-runner violation detection and shrinking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum ReferenceFaultMode {
    None,
    FailSignWhenMessageAtLeastBytes(usize),
    FailVerifyWhenMessageAtLeastBytes(usize),
    EmitWrongSchemeSignatureOutput,
    EmitCorruptSignatureWireBytes,
    AcceptOutsideContextBounds,
    AcceptMalformedInputsWithDefaultOutput,
    ReturnPreEffectOnMalformedInsteadOfValueRefusal,
    DropSingleUseMaterialOnSignRefusal,
    SimulateHedgedEntropyPreEffectFailure,
}

pub(super) fn declaration_for_identifier(
    identifier: SignatureIdentifier,
) -> SignatureMemberDeclaration {
    let scheme_forms = match identifier {
        SignatureIdentifier::MlDsa87 => SignatureSchemeDeclarationForms::MlDsa87 {
            primary_signing_key_form: MlDsa87SigningKeyForm::IdentitySeed,
            additional_signing_key_forms: BTreeSet::from(MlDsa87SigningKeyForm::ALL),
            primary_message_form: MlDsa87AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
            additional_message_forms: BTreeSet::from(MlDsa87AcceptedMessageForm::ALL),
        },
        SignatureIdentifier::MlDsa65 => SignatureSchemeDeclarationForms::MlDsa65 {
            primary_signing_key_form: MlDsa65SigningKeyForm::Seed,
            additional_signing_key_forms: BTreeSet::from(MlDsa65SigningKeyForm::ALL),
            primary_message_form: MlDsa65AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
            additional_message_forms: BTreeSet::from(MlDsa65AcceptedMessageForm::ALL),
        },
        SignatureIdentifier::CompositeMlDsa87P384 => {
            SignatureSchemeDeclarationForms::CompositeMlDsa87EcdsaP384Sha512 {
                primary_signing_key_form: CompositeMlDsa87P384SigningKeyForm::Seed,
                additional_signing_key_forms: BTreeSet::from(
                    CompositeMlDsa87P384SigningKeyForm::ALL,
                ),
                primary_message_form:
                    CompositeP384AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
                additional_message_forms: BTreeSet::from(CompositeP384AcceptedMessageForm::ALL),
            }
        }
        SignatureIdentifier::CompositeMlDsa65P384 => {
            SignatureSchemeDeclarationForms::CompositeMlDsa65EcdsaP384Sha512 {
                primary_signing_key_form: CompositeMlDsa65P384SigningKeyForm::Seed,
                additional_signing_key_forms: BTreeSet::from(
                    CompositeMlDsa65P384SigningKeyForm::ALL,
                ),
                primary_message_form:
                    CompositeP384AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
                additional_message_forms: BTreeSet::from(CompositeP384AcceptedMessageForm::ALL),
            }
        }
        SignatureIdentifier::Ed25519 => SignatureSchemeDeclarationForms::Ed25519 {
            primary_message_form: Ed25519AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
            additional_message_forms: BTreeSet::from(Ed25519AcceptedMessageForm::ALL),
        },
        SignatureIdentifier::Secp256k1 => SignatureSchemeDeclarationForms::Secp256k1 {
            primary_message_form: Secp256k1AcceptedMessageForm::BaseChainExplicitContextIntent,
            additional_message_forms: BTreeSet::from(Secp256k1AcceptedMessageForm::ALL),
        },
        SignatureIdentifier::P256 => SignatureSchemeDeclarationForms::EcdsaP256 {
            primary_message_form: EcdsaNistAcceptedMessageForm::UpstreamIngestNonEmptyContext,
            additional_message_forms: BTreeSet::from(EcdsaNistAcceptedMessageForm::ALL),
        },
        SignatureIdentifier::P384 => SignatureSchemeDeclarationForms::EcdsaP384 {
            primary_message_form: EcdsaNistAcceptedMessageForm::UpstreamIngestNonEmptyContext,
            additional_message_forms: BTreeSet::from(EcdsaNistAcceptedMessageForm::ALL),
        },
    };
    SignatureMemberDeclaration::new(SignatureMemberDeclarationFromSchemeParams {
        member_identifier: identifier,
        scheme_forms,
    })
}

pub(super) fn keypair_fixtures_for_declaration(
    declaration: &SignatureMemberDeclaration,
) -> BTreeMap<SigningKeyFormDescriptor, SignatureContractKeypairFixture> {
    declaration
        .accepted_signing_key_forms()
        .iter()
        .copied()
        .map(|form| (form, build_keypair_fixture_for_form(form)))
        .collect()
}

pub(super) fn build_all_members_call_deps() -> SignatureCallDeps {
    let members = SignatureIdentifier::ALL
        .into_iter()
        .map(|id| {
            let port: Arc<dyn ISignaturePort> = Arc::new(ReferenceSignaturePort {
                declaration: declaration_for_identifier(id),
                fault_mode: ReferenceFaultMode::None,
            });
            (id, port)
        })
        .collect();
    build_signature_call_deps(SignatureCallDepsOverrides {
        members: Some(members),
    })
}

pub(super) fn compute_deterministic_signature_bytes(
    commitment: &[u8; BYTES64_IDENTIFIER_BYTES],
    msg_view: &SignatureMessageView,
    target_len: usize,
) -> Vec<u8> {
    let mut seed: u8 = 0x5D;
    for &b in commitment {
        seed = seed.wrapping_mul(31).wrapping_add(b);
    }
    seed = seed.wrapping_add(msg_view.layer_role.wire_code());
    seed = seed.wrapping_add(msg_view.context_policy.wire_code());
    for &b in &msg_view.domain_context {
        seed = seed.wrapping_mul(17).wrapping_add(b);
    }
    let replay_tag = match msg_view.replay_binding {
        SignatureReplayBinding::LayerScopedNoCounter => 1_u64,
        SignatureReplayBinding::ExplicitIntentCounter(n) => n.counter().wrapping_add(2),
        SignatureReplayBinding::ExplicitVoucherIdentifier(n) => n.nonce().wrapping_add(3),
        SignatureReplayBinding::ExplicitRotationCounter(c) => c.wrapping_add(4),
    };
    for &b in &replay_tag.to_le_bytes() {
        seed = seed.wrapping_mul(13).wrapping_add(b);
    }
    for &b in &msg_view.message_bytes {
        seed = seed.wrapping_mul(29).wrapping_add(b);
    }
    let mut out = Vec::with_capacity(target_len);
    for idx in 0..target_len {
        let step = u8::try_from(idx & 0xFF_usize).unwrap_or(1_u8);
        let val = seed.wrapping_add(step.wrapping_mul(37)).max(1_u8);
        out.push(val);
    }
    out
}

pub(super) fn map_sign_refusal_slot(
    refusal: &SignatureCompositionRefusal,
) -> SignatureSignInputSlot {
    match refusal {
        SignatureCompositionRefusal::MessageLayerOrContextMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedMessageForm { .. } => {
            SignatureSignInputSlot::MessageTranscript
        }
        SignatureCompositionRefusal::CollaboratorSetMismatch { .. }
        | SignatureCompositionRefusal::OperationMismatch { .. }
        | SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied { .. }
        | SignatureCompositionRefusal::SchemeDisallowedForLayer { .. }
        | SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme { .. }
        | SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch { .. }
        | SignatureCompositionRefusal::SigningKeyMaterialKindMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedSigningKeyForm { .. }
        | SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden { .. }
        | SignatureCompositionRefusal::InvalidSingleUseSigningScope { .. }
        | SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind { .. }
        | SignatureCompositionRefusal::SigningCustodyDescriptorMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedVerifyingKeyForm { .. }
        | SignatureCompositionRefusal::UnacceptedDigitalSignatureForm { .. }
        | SignatureCompositionRefusal::IncompatibleProtocolFormBinding { .. }
        | SignatureCompositionRefusal::ZeroProvenanceCommitment
        | SignatureCompositionRefusal::TooManyProvenanceCommitments { .. }
        | SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch { .. }
        | SignatureCompositionRefusal::MissingCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::DuplicateCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden { .. } => {
            SignatureSignInputSlot::SigningKey
        }
    }
}

pub(super) fn map_verify_refusal_slot(
    refusal: &SignatureCompositionRefusal,
) -> SignatureVerifyInputSlot {
    match refusal {
        SignatureCompositionRefusal::UnacceptedDigitalSignatureForm { .. } => {
            SignatureVerifyInputSlot::DigitalSignature
        }
        SignatureCompositionRefusal::MessageLayerOrContextMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedMessageForm { .. } => {
            SignatureVerifyInputSlot::MessageTranscript
        }
        SignatureCompositionRefusal::CollaboratorSetMismatch { .. }
        | SignatureCompositionRefusal::OperationMismatch { .. }
        | SignatureCompositionRefusal::PqRotationAndMigrationAuthorityDenied { .. }
        | SignatureCompositionRefusal::SchemeDisallowedForLayer { .. }
        | SignatureCompositionRefusal::ContextPolicyDisallowedForLayerAndScheme { .. }
        | SignatureCompositionRefusal::SigningKeySchemeOrIsolationMismatch { .. }
        | SignatureCompositionRefusal::SigningKeyMaterialKindMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedSigningKeyForm { .. }
        | SignatureCompositionRefusal::MemoryOnlySigningCustodyForbidden { .. }
        | SignatureCompositionRefusal::InvalidSingleUseSigningScope { .. }
        | SignatureCompositionRefusal::InvalidSingleUseSigningPayloadKind { .. }
        | SignatureCompositionRefusal::SigningCustodyDescriptorMismatch { .. }
        | SignatureCompositionRefusal::UnacceptedVerifyingKeyForm { .. }
        | SignatureCompositionRefusal::IncompatibleProtocolFormBinding { .. }
        | SignatureCompositionRefusal::ZeroProvenanceCommitment
        | SignatureCompositionRefusal::TooManyProvenanceCommitments { .. }
        | SignatureCompositionRefusal::ProvenanceSignerCommitmentMismatch { .. }
        | SignatureCompositionRefusal::MissingCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::UnexpectedCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::DuplicateCompositeComponentProvenance { .. }
        | SignatureCompositionRefusal::CompositeComponentKeyReuseForbidden { .. } => {
            SignatureVerifyInputSlot::VerifyingKey
        }
    }
}
