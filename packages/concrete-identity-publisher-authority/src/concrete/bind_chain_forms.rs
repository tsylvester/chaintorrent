//! `call_chain_forms` recipient-PoP verification helper for [`super::bind_chain_checks`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use chain_forms_port::call::{ChainFormsCallParams, ChainFormsCallPayload, call_chain_forms};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsPlanConstructorParams,
    ChainFormsPlanParams, ChainPopTranscriptFormDescriptor, ChainStatementInputForms,
    ChainStatementTranscriptFormDescriptor, ContentTermsFormExpectation, HashCardFormExpectation,
    PaymentAssetFormExpectation, RecipientPopInputForms,
};
use chain_forms_port::error::ChainFormsDisposition;
use chain_forms_port::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams, ChainFormsOutput,
    EncodeStatementTranscriptInput, EncodeStatementTranscriptParams, RecipientPopTranscriptInput,
    StatementTranscriptBindingSummary,
};
use chain_port::declaration::ChainMemberDeclaration;
use identity_port::declaration::{
    IdentityCapabilityLayer, IdentityDeclarationError, IdentityOperationKind,
    PublisherAuthorityBindingRequest,
};
use identity_port::error::{IdentityError, IdentityRecoverableDisposition, IdentityRecoveryAction};
use protocol_products::compatibility_suite::{
    CompatibilityStatementCommonContext, CompatibilityStatementConstructorParams,
    CompatibilityStatementFormDescriptor, CompatibilityStatementProduct,
    CompatibilityStatementView, PairingCollaboratorBindingView, PairingCompatibilityStatementView,
    PurePostQuantumCompatibilityStatementView, ReleaseCompatibilitySetFormDescriptor,
    SuiteCanonicalCodecIdentifier, SuiteChainFormsIdentifier, SuiteEnvelopeConstructionIdentifier,
    SuiteHashToScalarIdentifier, SuiteKdfIdentifier, SuiteKemConstructionIdentifier,
    SuitePayloadCipherIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{DeliveryStatementVersion, VerifierForm};
use protocol_products::deployment_identity::{CompatibilitySuiteId, PrincipalIdFormDescriptor};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::key_commitment::{
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentView, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::error::{AuthorityBindingRejectionReason, PublisherAuthorityIdentityCause};

use super::did_checks::{derive_child_stage_key, member_identity_error};
use super::interface::PublisherAuthorityIdentityConcrete;
use super::pq_and_envelope::{DecodedEnvelopePk, VerifiedPqAnchor};

#[derive(Clone, Copy)]
pub(super) struct AuthorityErrContext {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) chain_forms: SuiteChainFormsIdentifier,
    pub(super) principal_form: PrincipalIdFormDescriptor,
    pub(super) pk_form: EnvelopePublicKeyFormDescriptor,
    pub(super) pop_form: PopStatementFormDescriptor,
}

pub(super) fn authority_err(
    ctx: AuthorityErrContext,
    layer: IdentityCapabilityLayer,
    disposition: IdentityRecoverableDisposition,
    recovery_action: IdentityRecoveryAction,
    reason: AuthorityBindingRejectionReason,
) -> IdentityError {
    member_identity_error(
        IdentityOperationKind::BindPublisherAuthority,
        layer,
        recovery_action,
        Some(ctx.idempotency_key),
        disposition,
        PublisherAuthorityIdentityCause::AuthorityBinding {
            reason,
            chain_forms: ctx.chain_forms,
            principal_form: ctx.principal_form,
            envelope_public_key_form: Some(ctx.pk_form),
            pop_statement_form: Some(ctx.pop_form),
        },
    )
}

fn build_compatibility_statement_for_pop(
    chain_forms: SuiteChainFormsIdentifier,
    suite_id: CompatibilitySuiteId,
    pk_form: EnvelopePublicKeyFormDescriptor,
) -> Option<CompatibilityStatementProduct> {
    let envelope_algebra = pk_form.envelope_algebra();
    let (form_descriptor, view) = match envelope_algebra {
        EnvelopeAlgebraIdentifier::ModuleLweCat5 => (
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            CompatibilityStatementView::PurePostQuantumLattice(
                PurePostQuantumCompatibilityStatementView {
                    common: CompatibilityStatementCommonContext {
                        suite_id,
                        kem_construction: SuiteKemConstructionIdentifier::C12Mp,
                        credential_form: CredentialForm::C12MpCat5Asset,
                        identity_scope: IdentityScope::Asset,
                        capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
                        envelope_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                        envelope_algebra,
                        proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                        statement_version: DeliveryStatementVersion::UnchainedLnp22,
                        verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                        payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
                        kdf: SuiteKdfIdentifier::Kmac256,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                        canonical_codec: SuiteCanonicalCodecIdentifier::EvmAbi,
                        chain_forms,
                    },
                },
            ),
        ),
        EnvelopeAlgebraIdentifier::ModuleLweCat3 => (
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            CompatibilityStatementView::PurePostQuantumLattice(
                PurePostQuantumCompatibilityStatementView {
                    common: CompatibilityStatementCommonContext {
                        suite_id,
                        kem_construction: SuiteKemConstructionIdentifier::C12Mp,
                        credential_form: CredentialForm::C12MpCat3Asset,
                        identity_scope: IdentityScope::Asset,
                        capability_choice: AlgebraicCapabilityChoice::ModuleLweCat3,
                        envelope_construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
                        envelope_algebra,
                        proof_construction: SuiteProofConstructionIdentifier::Lnp22Ve,
                        statement_version: DeliveryStatementVersion::UnchainedLnp22,
                        verifier_form: VerifierForm::Lnp22VeCat3RegimeB,
                        payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
                        kdf: SuiteKdfIdentifier::Kmac256,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                        canonical_codec: SuiteCanonicalCodecIdentifier::EvmAbi,
                        chain_forms,
                    },
                },
            ),
        ),
        EnvelopeAlgebraIdentifier::ElGamalBls12_381 => (
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            CompatibilityStatementView::ClassicalPairingLaunch(PairingCompatibilityStatementView {
                common: CompatibilityStatementCommonContext {
                    suite_id,
                    kem_construction: SuiteKemConstructionIdentifier::Bb1DepthOne,
                    credential_form: CredentialForm::BonehBoyenBls12_381Asset,
                    identity_scope: IdentityScope::Asset,
                    capability_choice: AlgebraicCapabilityChoice::Bls12_381,
                    envelope_construction: SuiteEnvelopeConstructionIdentifier::PairingElGamal,
                    envelope_algebra,
                    proof_construction: SuiteProofConstructionIdentifier::SchnorrFs,
                    statement_version: DeliveryStatementVersion::ChainedSchnorr,
                    verifier_form: VerifierForm::SchnorrG2Direct,
                    payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
                    kdf: SuiteKdfIdentifier::Blake3Keyed,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    canonical_codec: SuiteCanonicalCodecIdentifier::EvmAbi,
                    chain_forms,
                },
                pairing_collaborators: PairingCollaboratorBindingView {
                    hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                    target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                },
            }),
        ),
        EnvelopeAlgebraIdentifier::ElGamalBn254 => (
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            CompatibilityStatementView::ClassicalPairingLaunch(PairingCompatibilityStatementView {
                common: CompatibilityStatementCommonContext {
                    suite_id,
                    kem_construction: SuiteKemConstructionIdentifier::Bb1DepthOne,
                    credential_form: CredentialForm::BonehBoyenBn254Asset,
                    identity_scope: IdentityScope::Asset,
                    capability_choice: AlgebraicCapabilityChoice::Bn254,
                    envelope_construction: SuiteEnvelopeConstructionIdentifier::PairingElGamal,
                    envelope_algebra,
                    proof_construction: SuiteProofConstructionIdentifier::SchnorrFs,
                    statement_version: DeliveryStatementVersion::ChainedSchnorr,
                    verifier_form: VerifierForm::SchnorrBn254G2FirstMessage,
                    payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
                    kdf: SuiteKdfIdentifier::Blake3Keyed,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    canonical_codec: SuiteCanonicalCodecIdentifier::EvmAbi,
                    chain_forms,
                },
                pairing_collaborators: PairingCollaboratorBindingView {
                    hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                    target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
                },
            }),
        ),
        EnvelopeAlgebraIdentifier::DualModuleLweBls12_381 => (
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
            CompatibilityStatementView::HybridDualCombiner(PairingCompatibilityStatementView {
                common: CompatibilityStatementCommonContext {
                    suite_id,
                    kem_construction: SuiteKemConstructionIdentifier::AlternativeDDualC12MpBb1,
                    credential_form: CredentialForm::AlternativeDDualEntitlement,
                    identity_scope: IdentityScope::Entitlement,
                    capability_choice: AlgebraicCapabilityChoice::DualModuleLweBls12_381,
                    envelope_construction:
                        SuiteEnvelopeConstructionIdentifier::AlternativeDDualMlweElGamal,
                    envelope_algebra,
                    proof_construction:
                        SuiteProofConstructionIdentifier::AlternativeDDualLnp22Schnorr,
                    statement_version: DeliveryStatementVersion::AlternativeDConjunctive,
                    verifier_form: VerifierForm::AlternativeDConjunctiveRegimeB,
                    payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
                    kdf: SuiteKdfIdentifier::Kmac256,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    canonical_codec: SuiteCanonicalCodecIdentifier::EvmAbi,
                    chain_forms,
                },
                pairing_collaborators: PairingCollaboratorBindingView {
                    hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                    target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
                },
            }),
        ),
        EnvelopeAlgebraIdentifier::MlKem1024Pairwise
        | EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise => return None,
    };
    CompatibilityStatementProduct::try_new(CompatibilityStatementConstructorParams {
        form_descriptor,
        view,
    })
    .ok()
}

pub(super) fn verify_recipient_pop_via_chain_forms(
    concrete: &PublisherAuthorityIdentityConcrete,
    endpoint_decl: &ChainMemberDeclaration,
    chain_forms: SuiteChainFormsIdentifier,
    idempotency_key: StageIdempotencyKey,
    request: &PublisherAuthorityBindingRequest,
    decoded_pk: &DecodedEnvelopePk,
    verified_pq: &VerifiedPqAnchor,
) -> Result<(), IdentityError> {
    let op = IdentityOperationKind::BindPublisherAuthority;
    let principal_form = request.principal_id.form_descriptor();
    let pk_form = request.envelope_public_key.form_descriptor();
    let pop_form = request.pop_statement.form_descriptor();
    let err_ctx = AuthorityErrContext {
        idempotency_key,
        chain_forms,
        principal_form,
        pk_form,
        pop_form,
    };
    let chain_forms_id = ChainFormsIdentifier::from_suite_chain_forms(chain_forms);
    let caip2_chain_id = endpoint_decl
        .service_capabilities()
        .caip2_chain_id()
        .clone();
    let registry_contract = endpoint_decl
        .service_capabilities()
        .registry_contract()
        .clone();

    let pop_transcript_form = ChainPopTranscriptFormDescriptor::resolve(chain_forms_id, pop_form)
        .map_err(|_| {
        authority_err(
            err_ctx,
            IdentityCapabilityLayer::RecipientEnvelopeKey,
            IdentityRecoverableDisposition::ValueRefusal,
            IdentityRecoveryAction::ProveExplicitPublisherAuthority,
            AuthorityBindingRejectionReason::RecipientPopRejected,
        )
    })?;

    let compat_statement = build_compatibility_statement_for_pop(
        chain_forms,
        decoded_pk.suite_id.clone(),
        decoded_pk.form_descriptor,
    )
    .ok_or_else(|| {
        authority_err(
            err_ctx,
            IdentityCapabilityLayer::RecipientEnvelopeKey,
            IdentityRecoverableDisposition::ValueRefusal,
            IdentityRecoveryAction::ProveExplicitPublisherAuthority,
            AuthorityBindingRejectionReason::RecipientPopRejected,
        )
    })?;

    let registrant_initial_pq = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id: SignatureSchemeId::MlDsa87,
            commitment: verified_pq.active_commitment,
        }),
    })
    .map_err(|key_err| {
        member_identity_error(
            op,
            IdentityCapabilityLayer::PostQuantumAnchor,
            IdentityRecoveryAction::ProveExplicitPublisherAuthority,
            Some(idempotency_key),
            IdentityRecoverableDisposition::ValueRefusal,
            PublisherAuthorityIdentityCause::Receipt(IdentityDeclarationError::KeyCommitment(
                key_err,
            )),
        )
    })?;

    let release_compat_form = match chain_forms_id {
        ChainFormsIdentifier::Evm => ReleaseCompatibilitySetFormDescriptor::DualStage,
        ChainFormsIdentifier::Pq => ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
    };
    let forms_plan = ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
        identifier: chain_forms_id,
        release_compatibility_form: release_compat_form,
        expected_settlement_tier_floor: concrete.params.minimum_chain_settlement_tier,
        expected_hash_card_form: HashCardFormExpectation::Unconstrained,
        expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
        expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
    });
    let forms_out = call_chain_forms(
        &concrete.deps.chain_forms_call_deps,
        ChainFormsCallParams {
            identifier: chain_forms_id,
            operation_params: ChainFormsOperationParams::EncodeStatementTranscript(
                EncodeStatementTranscriptParams {
                    plan_params: forms_plan,
                    input_forms: ChainStatementInputForms::RecipientPopRegistration(
                        RecipientPopInputForms {
                            word_layout: chain_forms_id.word_layout(),
                            compatibility_statement_form: compat_statement.form_descriptor(),
                            principal_form,
                            pq_anchor_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                            pop_form,
                        },
                    ),
                    expected_compatibility_form: compat_statement.form_descriptor(),
                    expected_transcript_form: ChainStatementTranscriptFormDescriptor::RecipientPop(
                        pop_transcript_form,
                    ),
                },
            ),
        },
        ChainFormsCallPayload {
            idempotency_key: derive_child_stage_key(
                idempotency_key,
                b"concrete-identity-publisher-authority.chain-forms-pop.v1",
            ),
            envelope: ChainFormsInvocationEnvelope::Fresh(
                ChainFormsInput::EncodeStatementTranscript(
                    EncodeStatementTranscriptInput::RecipientPopRegistration(
                        RecipientPopTranscriptInput {
                            caip2_chain_id,
                            compatibility_statement: compat_statement,
                            registry_contract,
                            registrant_pq_key_commitment: registrant_initial_pq,
                            pop_statement: request.pop_statement.clone(),
                        },
                    ),
                ),
            ),
        },
    )
    .map_err(|forms_err| {
        let disposition = match forms_err.disposition() {
            ChainFormsDisposition::ValueRefusal => IdentityRecoverableDisposition::ValueRefusal,
            ChainFormsDisposition::PreEffectFailure
            | ChainFormsDisposition::SettledPostEffectFailure
            | ChainFormsDisposition::AmbiguousInFlightFailure => {
                IdentityRecoverableDisposition::PreEffectFailure
            }
        };
        member_identity_error(
            op,
            IdentityCapabilityLayer::RecipientEnvelopeKey,
            IdentityRecoveryAction::ProveExplicitPublisherAuthority,
            Some(idempotency_key),
            disposition,
            PublisherAuthorityIdentityCause::ChainForms {
                operation: ChainFormsOperationKind::EncodeStatementTranscript,
                source: Box::new(forms_err),
            },
        )
    })?;

    match forms_out {
        ChainFormsOutput::EncodeStatementTranscript(stmt_out) => match stmt_out.summary {
            StatementTranscriptBindingSummary::RecipientPopRegistration(summary) => {
                if summary.registrant_principal != request.principal_id
                    || summary.public_key_form != pk_form
                    || summary.pop_form != pop_form
                {
                    return Err(authority_err(
                        err_ctx,
                        IdentityCapabilityLayer::RecipientEnvelopeKey,
                        IdentityRecoverableDisposition::ValueRefusal,
                        IdentityRecoveryAction::ProveExplicitPublisherAuthority,
                        AuthorityBindingRejectionReason::RecipientPopRejected,
                    ));
                }
                Ok(())
            }
            StatementTranscriptBindingSummary::DeliverySettlement(_) => Err(authority_err(
                err_ctx,
                IdentityCapabilityLayer::RecipientEnvelopeKey,
                IdentityRecoverableDisposition::ValueRefusal,
                IdentityRecoveryAction::ProveExplicitPublisherAuthority,
                AuthorityBindingRejectionReason::RecipientPopRejected,
            )),
        },
        ChainFormsOutput::DerivePrincipal(_)
        | ChainFormsOutput::EncodeUnsignedIntentTranscript(_)
        | ChainFormsOutput::AssembleSignedIntent(_)
        | ChainFormsOutput::ExtractSignedIntentTranscript(_) => Err(authority_err(
            err_ctx,
            IdentityCapabilityLayer::RecipientEnvelopeKey,
            IdentityRecoverableDisposition::PreEffectFailure,
            IdentityRecoveryAction::InspectMemberDiagnostic,
            AuthorityBindingRejectionReason::RecipientPopRejected,
        )),
    }
}
