//! Canonical [`VerifiedDeliveryBinding`] statement-view projection and [`DeliveryProofOperationOutput`] descriptor and output-form matching implementations for [`super`].

use protocol_products::credential_forms::{CredentialForm, IdentityScope};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementCommonContext, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, DeliveryStatementView, VerifierForm,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, EnvelopePublicKeyProduct};

use crate::declaration::{DeliveryProofOperationKind, DeliveryProofOutputForm};

use super::interface::{
    DeliveryProofOperationOutput, ProveMintOutput, ProveTransferOutput, VerifiedDeliveryBinding,
    VerifyDeliveryOutput,
};

struct StatementBindingParts {
    statement_version: DeliveryStatementVersion,
    verifier_form: VerifierForm,
    credential_form: CredentialForm,
    identity_scope: IdentityScope,
    common: DeliveryStatementCommonContext,
    recipient_envelope_public_key: EnvelopePublicKeyProduct,
    new_envelope: EnvelopeProduct,
    author_envelope_public_key: Option<EnvelopePublicKeyProduct>,
    previous_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    previous_envelope: Option<EnvelopeProduct>,
    shared_t3_context_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
}

fn assemble_verified_binding(parts: StatementBindingParts) -> VerifiedDeliveryBinding {
    let DeliveryStatementCommonContext {
        purpose,
        suite_id,
        chain_id,
        entitlement_contract,
        asset_root,
        parameter_set_digest,
        source_entitlement,
        target_entitlement,
        old_interval,
        new_interval,
        author_principal,
        recipient_principal,
        recipient_pq_key_commitment,
        expiry_unix_seconds,
    } = parts.common;
    VerifiedDeliveryBinding {
        purpose,
        statement_version: parts.statement_version,
        verifier_form: parts.verifier_form,
        credential_form: parts.credential_form,
        identity_scope: parts.identity_scope,
        suite_id,
        chain_id,
        entitlement_contract,
        asset_root,
        parameter_set_digest,
        source_entitlement,
        target_entitlement,
        old_interval,
        new_interval,
        author_principal,
        recipient_principal,
        recipient_pq_key_commitment,
        expiry_unix_seconds,
        recipient_envelope_public_key: parts.recipient_envelope_public_key,
        new_envelope: parts.new_envelope,
        author_envelope_public_key: parts.author_envelope_public_key,
        previous_envelope_digest: parts.previous_envelope_digest,
        previous_envelope: parts.previous_envelope,
        shared_t3_context_digest: parts.shared_t3_context_digest,
    }
}

impl VerifiedDeliveryBinding {
    /// Unpacks any of the `16` [`DeliveryStatementView`] variants into one canonical [`VerifiedDeliveryBinding`] (`CD-01`, `CD-02`, `CR-09`).
    #[must_use]
    pub fn from_statement_view(view: DeliveryStatementView) -> Self {
        let statement_version = view.statement_version();
        let verifier_form = view.verifier_form();
        let credential_form = view.credential_form();
        let identity_scope = view.identity_scope();
        match view {
            DeliveryStatementView::ChainedSchnorrBls12_381AssetMint(mint)
            | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementMint(mint)
            | DeliveryStatementView::ChainedSchnorrBn254AssetMint(mint)
            | DeliveryStatementView::ChainedSchnorrBn254EntitlementMint(mint) => {
                assemble_verified_binding(StatementBindingParts {
                    statement_version,
                    verifier_form,
                    credential_form,
                    identity_scope,
                    common: mint.common,
                    recipient_envelope_public_key: mint.recipient_envelope_public_key,
                    new_envelope: mint.new_envelope,
                    author_envelope_public_key: None,
                    previous_envelope_digest: None,
                    previous_envelope: None,
                    shared_t3_context_digest: None,
                })
            }
            DeliveryStatementView::UnchainedLnp22Cat5RegimeBAsset(unchained)
            | DeliveryStatementView::UnchainedLnp22Cat5RegimeAAsset(unchained)
            | DeliveryStatementView::UnchainedLnp22Cat3RegimeBAsset(unchained)
            | DeliveryStatementView::UnchainedLnp22Cat3RegimeAAsset(unchained) => {
                assemble_verified_binding(StatementBindingParts {
                    statement_version,
                    verifier_form,
                    credential_form,
                    identity_scope,
                    common: unchained.common,
                    recipient_envelope_public_key: unchained.recipient_envelope_public_key,
                    new_envelope: unchained.new_envelope,
                    author_envelope_public_key: None,
                    previous_envelope_digest: None,
                    previous_envelope: None,
                    shared_t3_context_digest: None,
                })
            }
            DeliveryStatementView::ChainedSchnorrBls12_381AssetTransfer(transfer)
            | DeliveryStatementView::ChainedSchnorrBls12_381EntitlementTransfer(transfer)
            | DeliveryStatementView::ChainedSchnorrBn254AssetTransfer(transfer)
            | DeliveryStatementView::ChainedSchnorrBn254EntitlementTransfer(transfer) => {
                assemble_verified_binding(StatementBindingParts {
                    statement_version,
                    verifier_form,
                    credential_form,
                    identity_scope,
                    common: transfer.common,
                    recipient_envelope_public_key: transfer.recipient_envelope_public_key,
                    new_envelope: transfer.new_envelope,
                    author_envelope_public_key: Some(transfer.author_envelope_public_key),
                    previous_envelope_digest: Some(transfer.previous_envelope_digest),
                    previous_envelope: Some(transfer.previous_envelope),
                    shared_t3_context_digest: None,
                })
            }
            DeliveryStatementView::AlternativeDConjunctiveRegimeBMint(conj_mint)
            | DeliveryStatementView::AlternativeDConjunctiveRegimeAMint(conj_mint) => {
                assemble_verified_binding(StatementBindingParts {
                    statement_version,
                    verifier_form,
                    credential_form,
                    identity_scope,
                    common: conj_mint.common,
                    recipient_envelope_public_key: conj_mint.recipient_envelope_public_key,
                    new_envelope: conj_mint.new_envelope,
                    author_envelope_public_key: None,
                    previous_envelope_digest: None,
                    previous_envelope: None,
                    shared_t3_context_digest: Some(conj_mint.shared_t3_context_digest),
                })
            }
            DeliveryStatementView::AlternativeDConjunctiveRegimeBTransfer(conj_transfer)
            | DeliveryStatementView::AlternativeDConjunctiveRegimeATransfer(conj_transfer) => {
                assemble_verified_binding(StatementBindingParts {
                    statement_version,
                    verifier_form,
                    credential_form,
                    identity_scope,
                    common: conj_transfer.common,
                    recipient_envelope_public_key: conj_transfer.recipient_envelope_public_key,
                    new_envelope: conj_transfer.new_envelope,
                    author_envelope_public_key: Some(conj_transfer.author_envelope_public_key),
                    previous_envelope_digest: Some(conj_transfer.previous_envelope_digest),
                    previous_envelope: Some(conj_transfer.previous_envelope),
                    shared_t3_context_digest: Some(conj_transfer.shared_t3_context_digest),
                })
            }
        }
    }
}

const fn statement_form_ordinal(form: DeliveryStatementFormDescriptor) -> u8 {
    match form {
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint => 1,
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetTransfer => 2,
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementMint => 3,
        DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381EntitlementTransfer => 4,
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetMint => 5,
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254AssetTransfer => 6,
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementMint => 7,
        DeliveryStatementFormDescriptor::ChainedSchnorrBn254EntitlementTransfer => 8,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset => 9,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeAAsset => 10,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBMint => 11,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => 12,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeAMint => 13,
        DeliveryStatementFormDescriptor::AlternativeDConjunctiveRegimeATransfer => 14,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeBAsset => 15,
        DeliveryStatementFormDescriptor::UnchainedLnp22Cat3RegimeAAsset => 16,
    }
}

const fn proof_form_ordinal(form: DeliveryProofFormDescriptor) -> u8 {
    match form {
        DeliveryProofFormDescriptor::SchnorrG2DirectMint => 1,
        DeliveryProofFormDescriptor::SchnorrG2DirectTransfer => 2,
        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageMint => 3,
        DeliveryProofFormDescriptor::SchnorrBn254G2FirstMessageTransfer => 4,
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB => 5,
        DeliveryProofFormDescriptor::Lnp22VeCat5RegimeA => 6,
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBMint => 7,
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeBTransfer => 8,
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeAMint => 9,
        DeliveryProofFormDescriptor::AlternativeDConjunctiveRegimeATransfer => 10,
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeB => 11,
        DeliveryProofFormDescriptor::Lnp22VeCat3RegimeA => 12,
    }
}

const fn credential_form_ordinal(form: CredentialForm) -> u8 {
    match form {
        CredentialForm::C12MpCat5Asset => 1,
        CredentialForm::C12MpCat3Asset => 2,
        CredentialForm::BonehBoyenBls12_381Asset => 3,
        CredentialForm::BonehBoyenBls12_381Entitlement => 4,
        CredentialForm::BonehBoyenBn254Asset => 5,
        CredentialForm::BonehBoyenBn254Entitlement => 6,
        CredentialForm::AlternativeDDualEntitlement => 7,
    }
}

impl ProveMintOutput {
    /// Projects the emitted [`DeliveryProofFormDescriptor`] without reading canonical proof bytes.
    #[must_use]
    pub fn proof_form(&self) -> DeliveryProofFormDescriptor {
        self.proof.form_descriptor()
    }

    /// Checks whether `expected` selects [`DeliveryProofOutputForm::EmittedDeliveryProof`] with matching `(proof_form, statement_form, credential_form)`.
    #[must_use]
    pub fn matches_output_form(&self, expected: DeliveryProofOutputForm) -> bool {
        match expected {
            DeliveryProofOutputForm::EmittedDeliveryProof {
                proof_form,
                statement_form,
                credential_form,
                chain_forms: _,
            } => {
                self.proof_form() == proof_form
                    && self.statement_form == statement_form
                    && self.credential_form == credential_form
            }
            DeliveryProofOutputForm::VerifiedDelivery { .. } => false,
        }
    }
}

impl ProveTransferOutput {
    /// Projects the emitted [`DeliveryProofFormDescriptor`] without reading canonical proof bytes.
    #[must_use]
    pub fn proof_form(&self) -> DeliveryProofFormDescriptor {
        self.proof.form_descriptor()
    }

    /// Checks whether `expected` selects [`DeliveryProofOutputForm::EmittedDeliveryProof`] with matching `(proof_form, statement_form, credential_form)`.
    #[must_use]
    pub fn matches_output_form(&self, expected: DeliveryProofOutputForm) -> bool {
        match expected {
            DeliveryProofOutputForm::EmittedDeliveryProof {
                proof_form,
                statement_form,
                credential_form,
                chain_forms: _,
            } => {
                self.proof_form() == proof_form
                    && self.statement_form == statement_form
                    && self.credential_form == credential_form
            }
            DeliveryProofOutputForm::VerifiedDelivery { .. } => false,
        }
    }
}

impl VerifyDeliveryOutput {
    /// Projects the verified [`CredentialForm`] from `self.binding`.
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.binding.credential_form
    }

    /// Checks whether `expected` selects [`DeliveryProofOutputForm::VerifiedDelivery`] with matching `(statement_form, proof_form, credential_form)`.
    #[must_use]
    pub const fn matches_output_form(&self, expected: DeliveryProofOutputForm) -> bool {
        match expected {
            DeliveryProofOutputForm::EmittedDeliveryProof { .. } => false,
            DeliveryProofOutputForm::VerifiedDelivery {
                statement_form,
                proof_form,
                credential_form,
                chain_forms: _,
            } => {
                statement_form_ordinal(self.statement_form)
                    == statement_form_ordinal(statement_form)
                    && proof_form_ordinal(self.proof_form) == proof_form_ordinal(proof_form)
                    && credential_form_ordinal(self.credential_form())
                        == credential_form_ordinal(credential_form)
            }
        }
    }
}

impl DeliveryProofOperationOutput {
    /// Projects the [`DeliveryProofOperationKind`] that produced this output variant.
    #[must_use]
    pub const fn operation_kind(&self) -> DeliveryProofOperationKind {
        match self {
            Self::MintProof(_) => DeliveryProofOperationKind::ProveMint,
            Self::TransferProof(_) => DeliveryProofOperationKind::ProveTransfer,
            Self::VerifiedDelivery(_) => DeliveryProofOperationKind::Verify,
        }
    }

    /// Projects the bound or verified [`DeliveryStatementFormDescriptor`].
    #[must_use]
    pub const fn statement_form(&self) -> DeliveryStatementFormDescriptor {
        match self {
            Self::MintProof(output) => output.statement_form,
            Self::TransferProof(output) => output.statement_form,
            Self::VerifiedDelivery(output) => output.statement_form,
        }
    }

    /// Projects the emitted or verified [`DeliveryProofFormDescriptor`].
    #[must_use]
    pub fn proof_form(&self) -> DeliveryProofFormDescriptor {
        match self {
            Self::MintProof(output) => output.proof_form(),
            Self::TransferProof(output) => output.proof_form(),
            Self::VerifiedDelivery(output) => output.proof_form,
        }
    }

    /// Projects the bound or verified [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        match self {
            Self::MintProof(output) => output.credential_form,
            Self::TransferProof(output) => output.credential_form,
            Self::VerifiedDelivery(output) => output.credential_form(),
        }
    }

    /// Checks whether `self` matches `expected` across operation arm and `(proof_form, statement_form, credential_form)`.
    #[must_use]
    pub fn matches_output_form(&self, expected: DeliveryProofOutputForm) -> bool {
        match self {
            Self::MintProof(output) => output.matches_output_form(expected),
            Self::TransferProof(output) => output.matches_output_form(expected),
            Self::VerifiedDelivery(output) => output.matches_output_form(expected),
        }
    }
}
