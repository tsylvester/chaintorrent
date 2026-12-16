//! Static invariant validation and getters for [`DeliveryProofMemberDeclaration`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier,
    SuiteKemConstructionIdentifier, SuiteProofConstructionIdentifier,
    SuiteTargetGroupEncodingIdentifier,
};
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, ParameterSetFormDescriptor,
    ReissueWitnessFormDescriptor, WitnessOrigin,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopeSecretKeyFormDescriptor,
    WrapCoinsFormDescriptor,
};

use super::interface::{
    DeliveryProofChainingMode, DeliveryProofCrashRepetitionPolicy, DeliveryProofFinalityPosture,
    DeliveryProofIdentifier, DeliveryProofInputSlot, DeliveryProofOperationKind,
    DeliveryProofSoundnessMode, InternalUnitReturn, Lnp22QromSoundnessProfile,
};
use super::interface_declarations::{
    DeliveryProofDeclarationError, DeliveryProofIntervalSlotForms, DeliveryProofMemberDeclaration,
    DeliveryProofMemberDeclarationParams, DeliveryProofMemberDeclarationReturn,
};
use super::soundness_and_slots::interval_slot_forms_for_purpose;

fn validate_admitted_form_sets(
    params: &DeliveryProofMemberDeclarationParams,
) -> InternalUnitReturn {
    let mismatch = DeliveryProofDeclarationError::DeclarationConstructionMismatch {
        identifier: params.identifier,
    };
    for &vf in &params.admitted_verifier_forms {
        let valid_vf = vf.capability_choice() == params.capability_choice
            && vf.envelope_algebra() == params.envelope_algebra
            && vf.statement_version() == params.statement_version
            && params.proof_construction.admits_verifier_form(vf)
            && params
                .admitted_credential_forms
                .iter()
                .any(|&cf| vf.admits_credential_form(cf));
        if !valid_vf {
            return Err(mismatch);
        }
    }
    for &cf in &params.admitted_credential_forms {
        let expected_mint = ReissueWitnessFormDescriptor::resolve(cf, WitnessOrigin::MintIssuance);
        let expected_transfer =
            ReissueWitnessFormDescriptor::resolve(cf, WitnessOrigin::TransferReissue);
        let expected_coins = WrapCoinsFormDescriptor::from_envelope_form(
            EnvelopeProductFormDescriptor::from_credential_form(cf),
        );
        let valid_cf = cf.capability_choice() == params.capability_choice
            && params.envelope_algebra.admits_credential_form(cf)
            && params.kem_construction.admits_credential_form(cf)
            && params
                .admitted_verifier_forms
                .iter()
                .any(|&vf| vf.admits_credential_form(cf))
            && params.admitted_mint_witness_forms.contains(&expected_mint)
            && params
                .admitted_transfer_witness_forms
                .contains(&expected_transfer)
            && params.admitted_wrap_coins_forms.contains(&expected_coins);
        if !valid_cf {
            return Err(mismatch);
        }
    }
    for &chain in &params.admitted_chain_forms {
        if !chain.admits_capability_choice(params.capability_choice) {
            return Err(mismatch);
        }
    }
    for &wf in &params.admitted_mint_witness_forms {
        if wf.witness_origin() != WitnessOrigin::MintIssuance
            || !params
                .admitted_credential_forms
                .contains(&wf.credential_form())
        {
            return Err(mismatch);
        }
    }
    for &wf in &params.admitted_transfer_witness_forms {
        if wf.witness_origin() != WitnessOrigin::TransferReissue
            || !params
                .admitted_credential_forms
                .contains(&wf.credential_form())
        {
            return Err(mismatch);
        }
    }
    for &wcf in &params.admitted_wrap_coins_forms {
        if wcf.envelope_algebra() != params.envelope_algebra {
            return Err(mismatch);
        }
        match wcf.credential_form() {
            Some(cf) if params.admitted_credential_forms.contains(&cf) => {}
            Some(_) | None => return Err(mismatch),
        }
    }
    for &sf in &params.admitted_statement_forms {
        let valid_sf = sf.statement_version() == params.statement_version
            && sf.capability_choice() == params.capability_choice
            && sf.envelope_algebra() == params.envelope_algebra
            && params.admitted_verifier_forms.contains(&sf.verifier_form())
            && params
                .admitted_credential_forms
                .contains(&sf.credential_form())
            && params
                .admitted_proof_forms
                .contains(&sf.expected_proof_form());
        if !valid_sf {
            return Err(mismatch);
        }
    }
    for &pf in &params.admitted_proof_forms {
        let valid_pf = pf.statement_version() == params.statement_version
            && params.admitted_verifier_forms.contains(&pf.verifier_form())
            && params
                .admitted_statement_forms
                .iter()
                .any(|&sf| sf.expected_proof_form() == pf);
        if !valid_pf {
            return Err(mismatch);
        }
    }
    for &vf in &params.admitted_verifier_forms {
        for &cf in &params.admitted_credential_forms {
            if !vf.admits_credential_form(cf) {
                continue;
            }
            for purpose in DeliveryPurpose::ALL {
                if purpose == DeliveryPurpose::Grant && !cf.admits_holder_assisted_grant() {
                    continue;
                }
                let resolved_sf = DeliveryStatementFormDescriptor::resolve(vf, cf, purpose)
                    .map_err(DeliveryProofDeclarationError::DeliveryStatements)?;
                if !params.admitted_statement_forms.contains(&resolved_sf) {
                    return Err(mismatch.clone());
                }
            }
        }
    }
    Ok(())
}

fn validate_declaration_params(
    params: &DeliveryProofMemberDeclarationParams,
) -> InternalUnitReturn {
    let identifier = params.identifier;
    if identifier.uses_lattice_prover() && params.lnp22_soundness_profile.is_none() {
        return Err(DeliveryProofDeclarationError::MissingLnp22SoundnessProfile { identifier });
    }
    if !identifier.uses_lattice_prover() && params.lnp22_soundness_profile.is_some() {
        return Err(DeliveryProofDeclarationError::UnexpectedLnp22SoundnessProfile { identifier });
    }
    if !params.envelope_algebra.is_recipient_delivery_algebra() {
        return Err(DeliveryProofDeclarationError::NonRecipientEnvelopeAlgebra {
            envelope_algebra: params.envelope_algebra,
        });
    }
    let empty_slot = if params.admitted_verifier_forms.is_empty() {
        Some(DeliveryProofInputSlot::DeliveryStatement)
    } else if params.admitted_credential_forms.is_empty() {
        Some(DeliveryProofInputSlot::ParameterSet)
    } else if params.admitted_statement_forms.is_empty() {
        Some(DeliveryProofInputSlot::DeliveryStatement)
    } else if params.admitted_proof_forms.is_empty() {
        Some(DeliveryProofInputSlot::DeliveryProof)
    } else if params.admitted_mint_witness_forms.is_empty()
        || params.admitted_transfer_witness_forms.is_empty()
    {
        Some(DeliveryProofInputSlot::SingleUseWitness)
    } else if params.admitted_wrap_coins_forms.is_empty() {
        Some(DeliveryProofInputSlot::SingleUseWrapCoins)
    } else if params.admitted_chain_forms.is_empty() {
        Some(DeliveryProofInputSlot::DeliveryStatement)
    } else {
        None
    };
    if let Some(slot) = empty_slot {
        return Err(DeliveryProofDeclarationError::EmptyAdmittedFormSet { identifier, slot });
    }
    if params.capability_choice != identifier.capability_choice() {
        return Err(
            DeliveryProofDeclarationError::DeclarationCapabilityMismatch {
                identifier,
                expected_choice: identifier.capability_choice(),
                actual_choice: params.capability_choice,
            },
        );
    }
    let scalar_constructions_match = params.envelope_algebra == identifier.envelope_algebra()
        && params.statement_version == identifier.statement_version()
        && params.kem_construction == identifier.kem_construction()
        && params.envelope_construction == identifier.envelope_construction()
        && params.proof_construction == identifier.proof_construction()
        && params.compatibility_statement_form == identifier.compatibility_statement_form()
        && params.chaining_mode == identifier.chaining_mode()
        && params.soundness_mode == identifier.soundness_mode()
        && params.author_secret_key_form_on_transfer
            == identifier.author_secret_key_form_on_transfer()
        && params
            .envelope_construction
            .admits_envelope_algebra(params.envelope_algebra);
    if !scalar_constructions_match {
        return Err(DeliveryProofDeclarationError::DeclarationConstructionMismatch { identifier });
    }
    validate_admitted_form_sets(params)?;
    if params.hash_to_scalar != identifier.hash_to_scalar()
        || params.target_group_encoding != identifier.target_group_encoding()
    {
        return Err(DeliveryProofDeclarationError::DeclarationCollaboratorMismatch { identifier });
    }
    Ok(())
}

impl DeliveryProofMemberDeclaration {
    /// Validates static member invariants and constructs [`DeliveryProofMemberDeclaration`] (`CD-01`, `CD-02`, `CR-09`, `S32`, `X31`).
    pub fn try_new(
        params: DeliveryProofMemberDeclarationParams,
    ) -> DeliveryProofMemberDeclarationReturn {
        validate_declaration_params(&params)?;
        let admitted_parameter_set_forms = params
            .admitted_credential_forms
            .iter()
            .copied()
            .map(ParameterSetFormDescriptor::from_credential_form)
            .collect();
        let admitted_principal_forms = params
            .admitted_chain_forms
            .iter()
            .copied()
            .map(SuiteChainFormsIdentifier::principal_form)
            .collect();
        let admitted_entitlement_forms = params
            .admitted_chain_forms
            .iter()
            .copied()
            .map(SuiteChainFormsIdentifier::entitlement_form)
            .collect();
        Ok(Self {
            identifier: params.identifier,
            capability_choice: params.capability_choice,
            envelope_algebra: params.envelope_algebra,
            statement_version: params.statement_version,
            kem_construction: params.kem_construction,
            envelope_construction: params.envelope_construction,
            proof_construction: params.proof_construction,
            compatibility_statement_form: params.compatibility_statement_form,
            chaining_mode: params.chaining_mode,
            soundness_mode: params.soundness_mode,
            lnp22_soundness_profile: params.lnp22_soundness_profile,
            hash_to_scalar: params.hash_to_scalar,
            target_group_encoding: params.target_group_encoding,
            admitted_verifier_forms: params.admitted_verifier_forms,
            admitted_credential_forms: params.admitted_credential_forms,
            admitted_parameter_set_forms,
            admitted_statement_forms: params.admitted_statement_forms,
            admitted_proof_forms: params.admitted_proof_forms,
            admitted_mint_witness_forms: params.admitted_mint_witness_forms,
            admitted_transfer_witness_forms: params.admitted_transfer_witness_forms,
            admitted_wrap_coins_forms: params.admitted_wrap_coins_forms,
            author_secret_key_form_on_transfer: params.author_secret_key_form_on_transfer,
            admitted_chain_forms: params.admitted_chain_forms,
            admitted_principal_forms,
            admitted_entitlement_forms,
        })
    }

    /// Returns this declaration's selectable [`DeliveryProofIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> DeliveryProofIdentifier {
        self.identifier
    }

    /// Returns this declaration's [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(&self) -> AlgebraicCapabilityChoice {
        self.capability_choice
    }

    /// Returns this declaration's recipient [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(&self) -> EnvelopeAlgebraIdentifier {
        self.envelope_algebra
    }

    /// Returns this declaration's [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(&self) -> DeliveryStatementVersion {
        self.statement_version
    }

    /// Returns this declaration's [`SuiteKemConstructionIdentifier`].
    #[must_use]
    pub const fn kem_construction(&self) -> SuiteKemConstructionIdentifier {
        self.kem_construction
    }

    /// Returns this declaration's [`SuiteEnvelopeConstructionIdentifier`].
    #[must_use]
    pub const fn envelope_construction(&self) -> SuiteEnvelopeConstructionIdentifier {
        self.envelope_construction
    }

    /// Returns this declaration's [`SuiteProofConstructionIdentifier`].
    #[must_use]
    pub const fn proof_construction(&self) -> SuiteProofConstructionIdentifier {
        self.proof_construction
    }

    /// Returns this declaration's [`CompatibilityStatementFormDescriptor`].
    #[must_use]
    pub const fn compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor {
        self.compatibility_statement_form
    }

    /// Returns this declaration's [`DeliveryProofChainingMode`].
    #[must_use]
    pub const fn chaining_mode(&self) -> DeliveryProofChainingMode {
        self.chaining_mode
    }

    /// Returns this declaration's [`DeliveryProofSoundnessMode`].
    #[must_use]
    pub const fn soundness_mode(&self) -> DeliveryProofSoundnessMode {
        self.soundness_mode
    }

    /// Returns this declaration's [`Lnp22QromSoundnessProfile`] (`Some` on lattice/hybrid members, `None` on classical).
    #[must_use]
    pub const fn lnp22_soundness_profile(&self) -> Option<Lnp22QromSoundnessProfile> {
        self.lnp22_soundness_profile
    }

    /// Returns this declaration's pairing [`SuiteHashToScalarIdentifier`] collaborator (`None` on pure-PQ lattice).
    #[must_use]
    pub const fn hash_to_scalar(&self) -> Option<SuiteHashToScalarIdentifier> {
        self.hash_to_scalar
    }

    /// Returns this declaration's pairing [`SuiteTargetGroupEncodingIdentifier`] collaborator (`None` on pure-PQ lattice).
    #[must_use]
    pub const fn target_group_encoding(&self) -> Option<SuiteTargetGroupEncodingIdentifier> {
        self.target_group_encoding
    }

    /// Borrows the ordered set of admitted [`VerifierForm`] variants.
    #[must_use]
    pub const fn admitted_verifier_forms(&self) -> &BTreeSet<VerifierForm> {
        &self.admitted_verifier_forms
    }

    /// Borrows the ordered set of admitted [`CredentialForm`] variants.
    #[must_use]
    pub const fn admitted_credential_forms(&self) -> &BTreeSet<CredentialForm> {
        &self.admitted_credential_forms
    }

    /// Borrows the ordered set of admitted [`ParameterSetFormDescriptor`] variants.
    #[must_use]
    pub const fn admitted_parameter_set_forms(&self) -> &BTreeSet<ParameterSetFormDescriptor> {
        &self.admitted_parameter_set_forms
    }

    /// Borrows the ordered set of admitted [`DeliveryStatementFormDescriptor`] variants.
    #[must_use]
    pub const fn admitted_statement_forms(&self) -> &BTreeSet<DeliveryStatementFormDescriptor> {
        &self.admitted_statement_forms
    }

    /// Borrows the ordered set of admitted [`DeliveryProofFormDescriptor`] variants.
    #[must_use]
    pub const fn admitted_proof_forms(&self) -> &BTreeSet<DeliveryProofFormDescriptor> {
        &self.admitted_proof_forms
    }

    /// Borrows the ordered set of admitted `MintIssuance` [`ReissueWitnessFormDescriptor`] variants.
    #[must_use]
    pub const fn admitted_mint_witness_forms(&self) -> &BTreeSet<ReissueWitnessFormDescriptor> {
        &self.admitted_mint_witness_forms
    }

    /// Borrows the ordered set of admitted `TransferReissue` [`ReissueWitnessFormDescriptor`] variants.
    #[must_use]
    pub const fn admitted_transfer_witness_forms(&self) -> &BTreeSet<ReissueWitnessFormDescriptor> {
        &self.admitted_transfer_witness_forms
    }

    /// Borrows the ordered set of admitted [`WrapCoinsFormDescriptor`] variants.
    #[must_use]
    pub const fn admitted_wrap_coins_forms(&self) -> &BTreeSet<WrapCoinsFormDescriptor> {
        &self.admitted_wrap_coins_forms
    }

    /// Returns the expected [`EnvelopeSecretKeyFormDescriptor`] on `ProveTransfer` (`None` on `1`-step unchained `LNP22`).
    #[must_use]
    pub const fn author_secret_key_form_on_transfer(
        &self,
    ) -> Option<EnvelopeSecretKeyFormDescriptor> {
        self.author_secret_key_form_on_transfer
    }

    /// Borrows the ordered set of admitted [`SuiteChainFormsIdentifier`] profiles.
    #[must_use]
    pub const fn admitted_chain_forms(&self) -> &BTreeSet<SuiteChainFormsIdentifier> {
        &self.admitted_chain_forms
    }

    /// Borrows the ordered set of admitted [`PrincipalIdFormDescriptor`] forms.
    #[must_use]
    pub const fn admitted_principal_forms(&self) -> &BTreeSet<PrincipalIdFormDescriptor> {
        &self.admitted_principal_forms
    }

    /// Borrows the ordered set of admitted [`EntitlementIdFormDescriptor`] forms.
    #[must_use]
    pub const fn admitted_entitlement_forms(&self) -> &BTreeSet<EntitlementIdFormDescriptor> {
        &self.admitted_entitlement_forms
    }

    /// Returns the fixed [`DeliveryProofFinalityPosture::NoIrreversibleEffect`] posture.
    #[must_use]
    pub const fn finality_posture(&self) -> DeliveryProofFinalityPosture {
        DeliveryProofFinalityPosture::NoIrreversibleEffect
    }

    /// Always returns `false`: delivery-proof operations perform zero irreversible side effects.
    #[must_use]
    pub const fn performs_irreversible_effect(&self) -> bool {
        false
    }

    /// Always returns `true`: malformed or inconsistent runtime payloads can raise post-admission value refusals.
    #[must_use]
    pub const fn can_raise_post_admission_refusal(&self) -> bool {
        true
    }

    /// Always returns `false`: no irreversible effect exists for a refusal to follow.
    #[must_use]
    pub const fn refusal_can_follow_own_effect(&self) -> bool {
        false
    }

    /// Projects [`DeliveryProofCrashRepetitionPolicy`] for `operation`.
    #[must_use]
    pub const fn crash_repetition_for_operation(
        &self,
        operation: DeliveryProofOperationKind,
    ) -> DeliveryProofCrashRepetitionPolicy {
        operation.crash_repetition_policy()
    }

    /// Reports whether `operation` requires zero-knowledge prover masking entropy.
    #[must_use]
    pub const fn requires_entropy_for_operation(
        &self,
        operation: DeliveryProofOperationKind,
    ) -> bool {
        operation.requires_entropy()
    }

    /// Checks whether `verifier_form` is contained in [`Self::admitted_verifier_forms`].
    #[must_use]
    pub fn admits_verifier_form(&self, verifier_form: VerifierForm) -> bool {
        self.admitted_verifier_forms.contains(&verifier_form)
    }

    /// Checks whether `credential_form` is contained in [`Self::admitted_credential_forms`].
    #[must_use]
    pub fn admits_credential_form(&self, credential_form: CredentialForm) -> bool {
        self.admitted_credential_forms.contains(&credential_form)
    }

    /// Checks whether `chain_forms` is contained in [`Self::admitted_chain_forms`].
    #[must_use]
    pub fn admits_chain_forms(&self, chain_forms: SuiteChainFormsIdentifier) -> bool {
        self.admitted_chain_forms.contains(&chain_forms)
    }

    /// Projects the expected `(old_interval_form, new_interval_form)` descriptors for `purpose`.
    #[must_use]
    pub const fn interval_forms_for_purpose(
        &self,
        purpose: DeliveryPurpose,
    ) -> DeliveryProofIntervalSlotForms {
        interval_slot_forms_for_purpose(purpose)
    }
}
