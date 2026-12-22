//! Invariant-guarded constructor, shared-reference getters, and side-effect lookup for [`IdentityStageMemberDeclaration`] in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::envelope_and_pop_forms::{
    EnvelopePublicKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, HandshakeKeyCommitmentFormDescriptor,
    PqKeyCommitmentFormDescriptor,
};

use super::interface::{
    IdentityCustodyCapability, IdentityDeviceRole, IdentitySigningOrigin,
    IdentityStageCrossSlotRelation, IdentityStageDeclarationError, IdentityStageDeclarationSetKind,
    IdentityStageIdentifier, IdentityStageInnerFamilySelection, IdentityStageMemberDeclaration,
    IdentityStageMemberDeclarationConstructorParams, IdentityStageMemberDeclarationTryNewReturn,
    IdentityStageOperationKind, IdentityStageSideEffectDeclaration, IdentitySubmissionMode,
};

fn require_non_empty_set<T>(
    set: &BTreeSet<T>,
    set_kind: IdentityStageDeclarationSetKind,
) -> Result<(), IdentityStageDeclarationError> {
    if set.is_empty() {
        return Err(IdentityStageDeclarationError::EmptyDeclarationSet { set_kind });
    }
    Ok(())
}

impl IdentityStageMemberDeclaration {
    /// Validates non-empty accepted sets, recipient vs pairwise envelope-algebra segregation, and exact `operation_side_effects` key coverage (`IW-03`, `IW-05`, `X33`).
    pub fn try_new(
        params: IdentityStageMemberDeclarationConstructorParams,
    ) -> IdentityStageMemberDeclarationTryNewReturn {
        require_non_empty_set(
            &params.accepted_operations,
            IdentityStageDeclarationSetKind::AcceptedOperations,
        )?;
        require_non_empty_set(
            &params.accepted_chain_forms,
            IdentityStageDeclarationSetKind::AcceptedChainForms,
        )?;
        require_non_empty_set(
            &params.accepted_intent_forms,
            IdentityStageDeclarationSetKind::AcceptedIntentForms,
        )?;
        require_non_empty_set(
            &params.accepted_handshake_forms,
            IdentityStageDeclarationSetKind::AcceptedHandshakeForms,
        )?;
        require_non_empty_set(
            &params.accepted_pq_commitment_forms,
            IdentityStageDeclarationSetKind::AcceptedPqCommitmentForms,
        )?;
        require_non_empty_set(
            &params.accepted_did_anchor_forms,
            IdentityStageDeclarationSetKind::AcceptedDidAnchorForms,
        )?;
        require_non_empty_set(
            &params.accepted_recipient_envelope_public_key_forms,
            IdentityStageDeclarationSetKind::AcceptedRecipientEnvelopePublicKeyForms,
        )?;
        require_non_empty_set(
            &params.accepted_recipient_pop_forms,
            IdentityStageDeclarationSetKind::AcceptedRecipientPopForms,
        )?;
        require_non_empty_set(
            &params.accepted_pairwise_public_key_forms,
            IdentityStageDeclarationSetKind::AcceptedPairwisePublicKeyForms,
        )?;
        require_non_empty_set(
            &params.accepted_pairwise_pop_forms,
            IdentityStageDeclarationSetKind::AcceptedPairwisePopForms,
        )?;
        require_non_empty_set(
            &params.accepted_pairwise_wrap_coins_forms,
            IdentityStageDeclarationSetKind::AcceptedPairwiseWrapCoinsForms,
        )?;
        require_non_empty_set(
            &params.accepted_signing_origins,
            IdentityStageDeclarationSetKind::AcceptedSigningOrigins,
        )?;
        require_non_empty_set(
            &params.accepted_device_roles,
            IdentityStageDeclarationSetKind::AcceptedDeviceRoles,
        )?;
        require_non_empty_set(
            &params.accepted_custody_capabilities,
            IdentityStageDeclarationSetKind::AcceptedCustodyCapabilities,
        )?;
        require_non_empty_set(
            &params.accepted_submission_modes,
            IdentityStageDeclarationSetKind::AcceptedSubmissionModes,
        )?;
        require_non_empty_set(
            &params.inner_family_selections,
            IdentityStageDeclarationSetKind::InnerFamilySelections,
        )?;
        require_non_empty_set(
            &params.required_cross_slot_relations,
            IdentityStageDeclarationSetKind::RequiredCrossSlotRelations,
        )?;

        for &pk_form in &params.accepted_recipient_envelope_public_key_forms {
            let envelope_algebra = pk_form.envelope_algebra();
            if !envelope_algebra.is_recipient_delivery_algebra() {
                return Err(
                    IdentityStageDeclarationError::NonRecipientEnvelopeFormInRecipientSet {
                        envelope_algebra,
                    },
                );
            }
        }
        for &pop_form in &params.accepted_recipient_pop_forms {
            let envelope_algebra = pop_form.envelope_algebra();
            if !envelope_algebra.is_recipient_delivery_algebra() {
                return Err(
                    IdentityStageDeclarationError::NonRecipientEnvelopeFormInRecipientSet {
                        envelope_algebra,
                    },
                );
            }
        }
        for &pk_form in &params.accepted_pairwise_public_key_forms {
            let envelope_algebra = pk_form.envelope_algebra();
            if !envelope_algebra.is_pairwise_device_pairing_algebra() {
                return Err(
                    IdentityStageDeclarationError::NonPairwiseEnvelopeFormInPairwiseSet {
                        envelope_algebra,
                    },
                );
            }
        }
        for &pop_form in &params.accepted_pairwise_pop_forms {
            let envelope_algebra = pop_form.envelope_algebra();
            if !envelope_algebra.is_pairwise_device_pairing_algebra() {
                return Err(
                    IdentityStageDeclarationError::NonPairwiseEnvelopeFormInPairwiseSet {
                        envelope_algebra,
                    },
                );
            }
        }
        for &coins_form in &params.accepted_pairwise_wrap_coins_forms {
            let envelope_algebra = coins_form.envelope_algebra();
            if !envelope_algebra.is_pairwise_device_pairing_algebra() {
                return Err(
                    IdentityStageDeclarationError::NonPairwiseEnvelopeFormInPairwiseSet {
                        envelope_algebra,
                    },
                );
            }
        }
        for &operation in &params.accepted_operations {
            if !params.operation_side_effects.contains_key(&operation) {
                return Err(
                    IdentityStageDeclarationError::OperationSideEffectKeySetMismatch { operation },
                );
            }
        }
        for &operation in params.operation_side_effects.keys() {
            if !params.accepted_operations.contains(&operation) {
                return Err(
                    IdentityStageDeclarationError::OperationSideEffectKeySetMismatch { operation },
                );
            }
        }

        Ok(Self {
            identifier: params.identifier,
            accepted_operations: params.accepted_operations,
            accepted_chain_forms: params.accepted_chain_forms,
            accepted_intent_forms: params.accepted_intent_forms,
            accepted_handshake_forms: params.accepted_handshake_forms,
            accepted_pq_commitment_forms: params.accepted_pq_commitment_forms,
            accepted_did_anchor_forms: params.accepted_did_anchor_forms,
            accepted_recipient_envelope_public_key_forms: params
                .accepted_recipient_envelope_public_key_forms,
            accepted_recipient_pop_forms: params.accepted_recipient_pop_forms,
            accepted_pairwise_public_key_forms: params.accepted_pairwise_public_key_forms,
            accepted_pairwise_pop_forms: params.accepted_pairwise_pop_forms,
            accepted_pairwise_wrap_coins_forms: params.accepted_pairwise_wrap_coins_forms,
            accepted_signing_origins: params.accepted_signing_origins,
            accepted_device_roles: params.accepted_device_roles,
            accepted_custody_capabilities: params.accepted_custody_capabilities,
            accepted_submission_modes: params.accepted_submission_modes,
            inner_family_selections: params.inner_family_selections,
            required_cross_slot_relations: params.required_cross_slot_relations,
            operation_side_effects: params.operation_side_effects,
        })
    }

    /// Returns the declared [`IdentityStageIdentifier`].
    #[must_use]
    pub const fn identifier(&self) -> IdentityStageIdentifier {
        self.identifier
    }

    /// Borrows the admitted [`IdentityStageOperationKind`] set.
    #[must_use]
    pub fn accepted_operations(&self) -> &BTreeSet<IdentityStageOperationKind> {
        &self.accepted_operations
    }

    /// Borrows the admitted [`SuiteChainFormsIdentifier`] set.
    #[must_use]
    pub fn accepted_chain_forms(&self) -> &BTreeSet<SuiteChainFormsIdentifier> {
        &self.accepted_chain_forms
    }

    /// Borrows the admitted [`SignedIntentFormDescriptor`] set.
    #[must_use]
    pub fn accepted_intent_forms(&self) -> &BTreeSet<SignedIntentFormDescriptor> {
        &self.accepted_intent_forms
    }

    /// Borrows the admitted [`HandshakeKeyCommitmentFormDescriptor`] set.
    #[must_use]
    pub fn accepted_handshake_forms(&self) -> &BTreeSet<HandshakeKeyCommitmentFormDescriptor> {
        &self.accepted_handshake_forms
    }

    /// Borrows the admitted [`PqKeyCommitmentFormDescriptor`] set.
    #[must_use]
    pub fn accepted_pq_commitment_forms(&self) -> &BTreeSet<PqKeyCommitmentFormDescriptor> {
        &self.accepted_pq_commitment_forms
    }

    /// Borrows the admitted [`DidDocumentAnchorFormDescriptor`] set.
    #[must_use]
    pub fn accepted_did_anchor_forms(&self) -> &BTreeSet<DidDocumentAnchorFormDescriptor> {
        &self.accepted_did_anchor_forms
    }

    /// Borrows the admitted recipient-delivery [`EnvelopePublicKeyFormDescriptor`] set.
    #[must_use]
    pub fn accepted_recipient_envelope_public_key_forms(
        &self,
    ) -> &BTreeSet<EnvelopePublicKeyFormDescriptor> {
        &self.accepted_recipient_envelope_public_key_forms
    }

    /// Borrows the admitted recipient-delivery [`PopStatementFormDescriptor`] set.
    #[must_use]
    pub fn accepted_recipient_pop_forms(&self) -> &BTreeSet<PopStatementFormDescriptor> {
        &self.accepted_recipient_pop_forms
    }

    /// Borrows the admitted `Q17g` pairwise [`EnvelopePublicKeyFormDescriptor`] set.
    #[must_use]
    pub fn accepted_pairwise_public_key_forms(&self) -> &BTreeSet<EnvelopePublicKeyFormDescriptor> {
        &self.accepted_pairwise_public_key_forms
    }

    /// Borrows the admitted `Q17g` pairwise [`PopStatementFormDescriptor`] set.
    #[must_use]
    pub fn accepted_pairwise_pop_forms(&self) -> &BTreeSet<PopStatementFormDescriptor> {
        &self.accepted_pairwise_pop_forms
    }

    /// Borrows the admitted `Q17g` pairwise [`WrapCoinsFormDescriptor`] set.
    #[must_use]
    pub fn accepted_pairwise_wrap_coins_forms(&self) -> &BTreeSet<WrapCoinsFormDescriptor> {
        &self.accepted_pairwise_wrap_coins_forms
    }

    /// Borrows the admitted [`IdentitySigningOrigin`] set.
    #[must_use]
    pub fn accepted_signing_origins(&self) -> &BTreeSet<IdentitySigningOrigin> {
        &self.accepted_signing_origins
    }

    /// Borrows the admitted [`IdentityDeviceRole`] set.
    #[must_use]
    pub fn accepted_device_roles(&self) -> &BTreeSet<IdentityDeviceRole> {
        &self.accepted_device_roles
    }

    /// Borrows the admitted [`IdentityCustodyCapability`] set.
    #[must_use]
    pub fn accepted_custody_capabilities(&self) -> &BTreeSet<IdentityCustodyCapability> {
        &self.accepted_custody_capabilities
    }

    /// Borrows the admitted [`IdentitySubmissionMode`] set.
    #[must_use]
    pub fn accepted_submission_modes(&self) -> &BTreeSet<IdentitySubmissionMode> {
        &self.accepted_submission_modes
    }

    /// Borrows the declared [`IdentityStageInnerFamilySelection`] set.
    #[must_use]
    pub fn inner_family_selections(&self) -> &BTreeSet<IdentityStageInnerFamilySelection> {
        &self.inner_family_selections
    }

    /// Borrows the declared [`IdentityStageCrossSlotRelation`] set.
    #[must_use]
    pub fn required_cross_slot_relations(&self) -> &BTreeSet<IdentityStageCrossSlotRelation> {
        &self.required_cross_slot_relations
    }

    /// Borrows the complete static per-operation side-effect declaration map.
    #[must_use]
    pub fn operation_side_effects(
        &self,
    ) -> &BTreeMap<IdentityStageOperationKind, IdentityStageSideEffectDeclaration> {
        &self.operation_side_effects
    }

    /// Looks up the static [`IdentityStageSideEffectDeclaration`] for `operation`, returning `None` if unadmitted.
    #[must_use]
    pub fn side_effect_declaration_for(
        &self,
        operation: IdentityStageOperationKind,
    ) -> Option<IdentityStageSideEffectDeclaration> {
        self.operation_side_effects.get(&operation).copied()
    }
}
