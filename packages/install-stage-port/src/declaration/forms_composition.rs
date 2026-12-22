//! Validated constructor and read-only accessors for [`InstallCompositionFormDescriptor`] in [`super`].

use std::collections::BTreeSet;

use protocol_products::capsule_and_key_forms::{
    PieceGroupKeyFormDescriptor, SidecarEntryFormDescriptor,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, DeploymentHashCardFormDescriptor,
    ReleaseCompatibilitySetFormDescriptor,
};
use protocol_products::credential_forms::{
    CredentialForm, IssuanceSecretFormDescriptor, ParameterSetFormDescriptor,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdFormDescriptor, ContentTermsFormDescriptor, DeploymentIdFormDescriptor,
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, ParameterSetDigestFormDescriptor,
    PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor, TlsProfileDescriptorFormDescriptor,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, MerkleRootForm};
use protocol_products::piece_geometry::PieceGeometryForm;
use protocol_products::swarm_locators::{CandidatePeerForm, SwarmLocatorForm};

use super::interface::{
    ConfigurableEndpointRole, InstallComposedFamilyRole, InstallCompositionFormDescriptor,
    InstallCompositionFormDescriptorConstructorParams, InstallCompositionFormDescriptorReturn,
    InstallStageDeclarationError, SubsetCollaboratorFamilyRole,
};

fn validate_roles_and_release_set(
    params: &InstallCompositionFormDescriptorConstructorParams,
) -> Result<(), InstallStageDeclarationError> {
    for family in InstallComposedFamilyRole::ALL {
        if !params.required_families.contains(&family) {
            return Err(
                InstallStageDeclarationError::MissingRequiredComposedFamily {
                    missing_family: family,
                },
            );
        }
    }
    for endpoint in ConfigurableEndpointRole::ALL {
        if !params.required_endpoints.contains(&endpoint) {
            return Err(InstallStageDeclarationError::MissingRequiredEndpointRole {
                missing_endpoint: endpoint,
            });
        }
    }
    if !params
        .release_set_form
        .admits_statement_form(params.compatibility_statement_form)
    {
        return Err(
            InstallStageDeclarationError::IncompatibleReleaseCompatibilitySet {
                release_set_form: params.release_set_form,
                statement_form: params.compatibility_statement_form,
            },
        );
    }
    let expected_collaborators: BTreeSet<SubsetCollaboratorFamilyRole> = if params
        .compatibility_statement_form
        .uses_pairing_collaborators()
    {
        SubsetCollaboratorFamilyRole::ALL.into_iter().collect()
    } else {
        BTreeSet::new()
    };
    if params.required_subset_collaborators != expected_collaborators {
        return Err(InstallStageDeclarationError::SubsetCollaboratorMismatch {
            statement_form: params.compatibility_statement_form,
            required_collaborators: params.required_subset_collaborators.clone(),
        });
    }
    Ok(())
}

fn validate_credential_envelope_and_delivery(
    params: &InstallCompositionFormDescriptorConstructorParams,
) -> Result<(), InstallStageDeclarationError> {
    if CompatibilityStatementFormDescriptor::from_capability_choice(
        params.credential_form.capability_choice(),
    ) != params.compatibility_statement_form
    {
        return Err(InstallStageDeclarationError::CredentialFormStatementMismatch);
    }
    if params.parameter_set_form.credential_form() != params.credential_form
        || params.issuance_secret_form.credential_form() != params.credential_form
        || params.sidecar_entry_form.credential_form() != params.credential_form
    {
        return Err(InstallStageDeclarationError::CredentialFormDerivativeMismatch);
    }
    if !params
        .envelope_algebra
        .admits_credential_form(params.credential_form)
        || params.envelope_public_key_form.envelope_algebra() != params.envelope_algebra
        || params.envelope_secret_key_form.envelope_algebra() != params.envelope_algebra
        || params.pop_statement_form.envelope_algebra() != params.envelope_algebra
        || params.envelope_product_form.envelope_algebra() != params.envelope_algebra
        || params.envelope_product_form.credential_form() != Some(params.credential_form)
    {
        return Err(InstallStageDeclarationError::EnvelopeAlgebraCompositionMismatch);
    }
    if !params
        .verifier_form
        .admits_credential_form(params.credential_form)
        || params.delivery_statement_form.verifier_form() != params.verifier_form
        || params.delivery_statement_form.credential_form() != params.credential_form
        || params.delivery_proof_form != params.delivery_statement_form.expected_proof_form()
    {
        return Err(InstallStageDeclarationError::DeliveryVerifierCompositionMismatch);
    }
    Ok(())
}

fn validate_geometry_swarm_principal_and_hash_card(
    params: &InstallCompositionFormDescriptorConstructorParams,
) -> Result<(), InstallStageDeclarationError> {
    if params.piece_geometry_form.counter_layout() != params.piece_group_key_form.counter_layout() {
        return Err(InstallStageDeclarationError::CounterLayoutCompositionMismatch);
    }
    let merkle_scheme_matches = match params.merkle_root_form {
        MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::Sidecar { .. } => {
            params.merkle_root_form.scheme_id() == Some(params.commitment_scheme_id)
        }
        MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::ClaimSet { .. } => true,
    };
    if params.swarm_locator_form.scheme_id() != params.commitment_scheme_id
        || params.candidate_peer_form.scheme_id() != params.commitment_scheme_id
        || !merkle_scheme_matches
    {
        return Err(InstallStageDeclarationError::CommitmentSchemeCompositionMismatch);
    }
    let chain_pair_valid = match (params.principal_form, params.entitlement_id_form) {
        (PrincipalIdFormDescriptor::EvmBytes20, EntitlementIdFormDescriptor::EvmUint256) => true,
        (
            PrincipalIdFormDescriptor::ProtocolBytes64,
            EntitlementIdFormDescriptor::ProtocolBytes64,
        ) => params
            .credential_form
            .capability_choice()
            .uses_lattice_algebra(),
        (PrincipalIdFormDescriptor::EvmBytes20, EntitlementIdFormDescriptor::ProtocolBytes64)
        | (PrincipalIdFormDescriptor::ProtocolBytes64, EntitlementIdFormDescriptor::EvmUint256) => {
            false
        }
    };
    if params.signed_intent_form.principal_form() != params.principal_form
        || params.claim_voucher_form.principal_form() != params.principal_form
        || !chain_pair_valid
    {
        return Err(InstallStageDeclarationError::PrincipalFormCompositionMismatch);
    }
    if !params
        .deployment_hash_card_form
        .admits_content_terms_form(params.content_terms_form)
    {
        return Err(InstallStageDeclarationError::HashCardCompositionMismatch);
    }
    if let Some(mode) = params.merkle_root_form.disclosure_mode()
        && !params
            .deployment_hash_card_form
            .admits_disclosure_mode(mode)
    {
        return Err(InstallStageDeclarationError::HashCardCompositionMismatch);
    }
    Ok(())
}

impl InstallCompositionFormDescriptor {
    /// Validates complete composed-family coverage, endpoint coverage, release-set admission, subset-collaborator parity, and cross-product form alignment (`SI-09`, `SI-10`, `SI-12`, `IC-04`, `IC-05`).
    pub fn try_new(
        params: InstallCompositionFormDescriptorConstructorParams,
    ) -> InstallCompositionFormDescriptorReturn {
        validate_roles_and_release_set(&params)?;
        validate_credential_envelope_and_delivery(&params)?;
        validate_geometry_swarm_principal_and_hash_card(&params)?;
        Ok(Self {
            compatibility_statement_form: params.compatibility_statement_form,
            release_set_form: params.release_set_form,
            deployment_hash_card_form: params.deployment_hash_card_form,
            deployment_id_form: params.deployment_id_form,
            compatibility_suite_id_form: params.compatibility_suite_id_form,
            parameter_set_digest_form: params.parameter_set_digest_form,
            principal_form: params.principal_form,
            entitlement_id_form: params.entitlement_id_form,
            interval_index_form: params.interval_index_form,
            payment_asset_id_form: params.payment_asset_id_form,
            content_terms_form: params.content_terms_form,
            settlement_tier: params.settlement_tier,
            piece_geometry_form: params.piece_geometry_form,
            commitment_scheme_id: params.commitment_scheme_id,
            merkle_root_form: params.merkle_root_form,
            handshake_key_commitment_form: params.handshake_key_commitment_form,
            pq_key_commitment_form: params.pq_key_commitment_form,
            did_document_anchor_form: params.did_document_anchor_form,
            tls_profile_descriptor_form: params.tls_profile_descriptor_form,
            swarm_locator_form: params.swarm_locator_form,
            candidate_peer_form: params.candidate_peer_form,
            credential_form: params.credential_form,
            parameter_set_form: params.parameter_set_form,
            issuance_secret_form: params.issuance_secret_form,
            piece_group_key_form: params.piece_group_key_form,
            sidecar_entry_form: params.sidecar_entry_form,
            envelope_algebra: params.envelope_algebra,
            envelope_public_key_form: params.envelope_public_key_form,
            envelope_secret_key_form: params.envelope_secret_key_form,
            pop_statement_form: params.pop_statement_form,
            envelope_product_form: params.envelope_product_form,
            verifier_form: params.verifier_form,
            delivery_statement_form: params.delivery_statement_form,
            delivery_proof_form: params.delivery_proof_form,
            signed_intent_form: params.signed_intent_form,
            claim_voucher_form: params.claim_voucher_form,
            required_families: params.required_families,
            required_subset_collaborators: params.required_subset_collaborators,
            required_endpoints: params.required_endpoints,
        })
    }

    /// Returns the validated compatibility statement form descriptor.
    #[must_use]
    pub const fn compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor {
        self.compatibility_statement_form
    }

    /// Returns the validated release compatibility set form descriptor.
    #[must_use]
    pub const fn release_set_form(&self) -> ReleaseCompatibilitySetFormDescriptor {
        self.release_set_form
    }

    /// Returns the validated deployment hash-card form descriptor.
    #[must_use]
    pub const fn deployment_hash_card_form(&self) -> DeploymentHashCardFormDescriptor {
        self.deployment_hash_card_form
    }

    /// Returns the validated deployment identifier form descriptor.
    #[must_use]
    pub const fn deployment_id_form(&self) -> DeploymentIdFormDescriptor {
        self.deployment_id_form
    }

    /// Returns the validated compatibility suite identifier form descriptor.
    #[must_use]
    pub const fn compatibility_suite_id_form(&self) -> CompatibilitySuiteIdFormDescriptor {
        self.compatibility_suite_id_form
    }

    /// Returns the validated parameter-set digest form descriptor.
    #[must_use]
    pub const fn parameter_set_digest_form(&self) -> ParameterSetDigestFormDescriptor {
        self.parameter_set_digest_form
    }

    /// Returns the validated chain principal form descriptor.
    #[must_use]
    pub const fn principal_form(&self) -> PrincipalIdFormDescriptor {
        self.principal_form
    }

    /// Returns the validated chain entitlement identifier form descriptor.
    #[must_use]
    pub const fn entitlement_id_form(&self) -> EntitlementIdFormDescriptor {
        self.entitlement_id_form
    }

    /// Returns the validated interval index form descriptor.
    #[must_use]
    pub const fn interval_index_form(&self) -> IntervalIndexFormDescriptor {
        self.interval_index_form
    }

    /// Returns the validated payment-asset identifier form descriptor.
    #[must_use]
    pub const fn payment_asset_id_form(&self) -> PaymentAssetIdFormDescriptor {
        self.payment_asset_id_form
    }

    /// Returns the validated content-terms form descriptor.
    #[must_use]
    pub const fn content_terms_form(&self) -> ContentTermsFormDescriptor {
        self.content_terms_form
    }

    /// Returns the validated settlement finality tier identifier.
    #[must_use]
    pub const fn settlement_tier(&self) -> SettlementTierIdentifier {
        self.settlement_tier
    }

    /// Returns the validated piece-geometry form descriptor.
    #[must_use]
    pub const fn piece_geometry_form(&self) -> PieceGeometryForm {
        self.piece_geometry_form
    }

    /// Returns the validated Merkle commitment scheme identifier.
    #[must_use]
    pub const fn commitment_scheme_id(&self) -> CommitmentSchemeId {
        self.commitment_scheme_id
    }

    /// Returns the validated Merkle root form descriptor.
    #[must_use]
    pub const fn merkle_root_form(&self) -> MerkleRootForm {
        self.merkle_root_form
    }

    /// Returns the validated handshake key-commitment form descriptor.
    #[must_use]
    pub const fn handshake_key_commitment_form(&self) -> HandshakeKeyCommitmentFormDescriptor {
        self.handshake_key_commitment_form
    }

    /// Returns the validated post-quantum key-commitment form descriptor.
    #[must_use]
    pub const fn pq_key_commitment_form(&self) -> PqKeyCommitmentFormDescriptor {
        self.pq_key_commitment_form
    }

    /// Returns the validated DID document anchor form descriptor.
    #[must_use]
    pub const fn did_document_anchor_form(&self) -> DidDocumentAnchorFormDescriptor {
        self.did_document_anchor_form
    }

    /// Returns the validated TLS profile descriptor form.
    #[must_use]
    pub const fn tls_profile_descriptor_form(&self) -> TlsProfileDescriptorFormDescriptor {
        self.tls_profile_descriptor_form
    }

    /// Returns the validated swarm locator form descriptor.
    #[must_use]
    pub const fn swarm_locator_form(&self) -> SwarmLocatorForm {
        self.swarm_locator_form
    }

    /// Returns the validated candidate peer form descriptor.
    #[must_use]
    pub const fn candidate_peer_form(&self) -> CandidatePeerForm {
        self.candidate_peer_form
    }

    /// Returns the validated credential-KEM suite form.
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.credential_form
    }

    /// Returns the validated parameter-set form descriptor.
    #[must_use]
    pub const fn parameter_set_form(&self) -> ParameterSetFormDescriptor {
        self.parameter_set_form
    }

    /// Returns the validated issuance-secret form descriptor.
    #[must_use]
    pub const fn issuance_secret_form(&self) -> IssuanceSecretFormDescriptor {
        self.issuance_secret_form
    }

    /// Returns the validated piece-group key form descriptor.
    #[must_use]
    pub const fn piece_group_key_form(&self) -> PieceGroupKeyFormDescriptor {
        self.piece_group_key_form
    }

    /// Returns the validated sidecar entry form descriptor.
    #[must_use]
    pub const fn sidecar_entry_form(&self) -> SidecarEntryFormDescriptor {
        self.sidecar_entry_form
    }

    /// Returns the validated envelope algebra identifier.
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.envelope_algebra
    }

    /// Returns the validated envelope public-key form descriptor.
    #[must_use]
    pub const fn envelope_public_key_form(&self) -> EnvelopePublicKeyFormDescriptor {
        self.envelope_public_key_form
    }

    /// Returns the validated envelope secret-key form descriptor.
    #[must_use]
    pub const fn envelope_secret_key_form(&self) -> EnvelopeSecretKeyFormDescriptor {
        self.envelope_secret_key_form
    }

    /// Returns the validated proof-of-possession statement form descriptor.
    #[must_use]
    pub const fn pop_statement_form(&self) -> PopStatementFormDescriptor {
        self.pop_statement_form
    }

    /// Returns the validated envelope product form descriptor.
    #[must_use]
    pub const fn envelope_product_form(&self) -> EnvelopeProductFormDescriptor {
        self.envelope_product_form
    }

    /// Returns the validated verifiable-delivery verifier form identifier.
    #[must_use]
    pub const fn verifier_form(&self) -> VerifierForm {
        self.verifier_form
    }

    /// Returns the validated delivery-statement form descriptor.
    #[must_use]
    pub const fn delivery_statement_form(&self) -> DeliveryStatementFormDescriptor {
        self.delivery_statement_form
    }

    /// Returns the validated delivery-proof form descriptor.
    #[must_use]
    pub const fn delivery_proof_form(&self) -> DeliveryProofFormDescriptor {
        self.delivery_proof_form
    }

    /// Returns the validated signed-intent form descriptor.
    #[must_use]
    pub const fn signed_intent_form(&self) -> SignedIntentFormDescriptor {
        self.signed_intent_form
    }

    /// Returns the validated claim-voucher form descriptor.
    #[must_use]
    pub const fn claim_voucher_form(&self) -> ClaimVoucherFormDescriptor {
        self.claim_voucher_form
    }

    /// Borrows the validated required composed family set.
    #[must_use]
    pub const fn required_families(&self) -> &BTreeSet<InstallComposedFamilyRole> {
        &self.required_families
    }

    /// Borrows the validated subset-collaborator family set.
    #[must_use]
    pub const fn required_subset_collaborators(&self) -> &BTreeSet<SubsetCollaboratorFamilyRole> {
        &self.required_subset_collaborators
    }

    /// Borrows the validated required configurable endpoint set.
    #[must_use]
    pub const fn required_endpoints(&self) -> &BTreeSet<ConfigurableEndpointRole> {
        &self.required_endpoints
    }
}
