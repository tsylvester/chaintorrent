//! `#[cfg(any(test, feature = "test-support"))]` constant-time `PartialEq` and `Eq` implementations across all move-only input, output, envelope, payload, and settlement-observation types in [`super`].

use subtle::Choice;

use super::interface_inputs::{
    AbsentEscrowDependencyTarget, BootstrapDependencyClosureInput,
    DependencyClosureBootstrapTarget, DerivePublisherKeysInput, PublishDeploymentInput,
    PublishInvocationEnvelope, PublishStageInput, PublishStagePayload,
    SetDynamicPricingAndMintInput,
};
use super::interface_outputs::{
    DerivePublisherKeysOutput, DerivedPieceGroupKeyMaterial, PublishStageOutput,
    PublishStageSettlementObservation,
};

fn eq_choice<T: PartialEq>(left: &T, right: &T) -> Choice {
    Choice::from(u8::from(left == right))
}

fn slice_eq_choice<T: PartialEq>(left: &[T], right: &[T]) -> Choice {
    if left.len() != right.len() {
        return Choice::from(0_u8);
    }
    let mut acc = Choice::from(1_u8);
    for (lhs, rhs) in left.iter().zip(right.iter()) {
        acc &= eq_choice(lhs, rhs);
    }
    acc
}

fn option_eq_choice<T: PartialEq>(left: &Option<T>, right: &Option<T>) -> Choice {
    match (left, right) {
        (Some(lhs), Some(rhs)) => eq_choice(lhs, rhs),
        (None, None) => Choice::from(1_u8),
        (Some(_), None) | (None, Some(_)) => Choice::from(0_u8),
    }
}

impl PartialEq for DerivePublisherKeysInput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.deployment_allocation, &other.deployment_allocation)
            & eq_choice(
                &self.publisher_derivation_seed,
                &other.publisher_derivation_seed,
            )
            & eq_choice(&self.plaintext_root, &other.plaintext_root)
            & eq_choice(
                &self.compatibility_statement,
                &other.compatibility_statement,
            )
            & eq_choice(&self.piece_geometry, &other.piece_geometry)
            & slice_eq_choice(&self.target_group_indices, &other.target_group_indices)
            & option_eq_choice(
                &self.supplementary_single_use_entropy,
                &other.supplementary_single_use_entropy,
            );
        bool::from(choice)
    }
}

impl Eq for DerivePublisherKeysInput {}

impl PartialEq for PublishDeploymentInput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.chain_id, &other.chain_id)
            & eq_choice(&self.deployment_allocation, &other.deployment_allocation)
            & eq_choice(
                &self.publisher_derivation_seed,
                &other.publisher_derivation_seed,
            )
            & eq_choice(&self.authority_proof_class, &other.authority_proof_class)
            & option_eq_choice(
                &self.authority_claim_voucher,
                &other.authority_claim_voucher,
            )
            & eq_choice(&self.authority_principal, &other.authority_principal)
            & eq_choice(
                &self.authority_pq_key_commitment,
                &other.authority_pq_key_commitment,
            )
            & eq_choice(&self.authority_did_anchor, &other.authority_did_anchor)
            & eq_choice(
                &self.authority_handshake_key_commitment,
                &other.authority_handshake_key_commitment,
            )
            & eq_choice(&self.content_terms, &other.content_terms)
            & eq_choice(
                &self.compatibility_statement,
                &other.compatibility_statement,
            )
            & eq_choice(
                &self.release_compatibility_set,
                &other.release_compatibility_set,
            )
            & eq_choice(&self.piece_geometry, &other.piece_geometry)
            & eq_choice(&self.initialization_vector, &other.initialization_vector)
            & eq_choice(&self.plaintext_root, &other.plaintext_root)
            & eq_choice(&self.ciphertext_root, &other.ciphertext_root)
            & eq_choice(&self.sidecar_root, &other.sidecar_root)
            & eq_choice(&self.parameter_set, &other.parameter_set)
            & eq_choice(&self.issuance_secret, &other.issuance_secret)
            & slice_eq_choice(&self.sidecar_entries, &other.sidecar_entries)
            & slice_eq_choice(&self.encapsulated_keys, &other.encapsulated_keys)
            & slice_eq_choice(&self.piece_group_keys, &other.piece_group_keys)
            & slice_eq_choice(&self.ciphertext_locators, &other.ciphertext_locators)
            & slice_eq_choice(&self.sidecar_locators, &other.sidecar_locators)
            & eq_choice(&self.pricing, &other.pricing)
            & eq_choice(&self.signed_intent, &other.signed_intent)
            & eq_choice(&self.upstream_attestation, &other.upstream_attestation)
            & eq_choice(&self.advisory_backlink, &other.advisory_backlink)
            & slice_eq_choice(
                &self.dependency_closure_entries,
                &other.dependency_closure_entries,
            );
        bool::from(choice)
    }
}

impl Eq for PublishDeploymentInput {}

impl PartialEq for AbsentEscrowDependencyTarget {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(
            &self.dependency_plaintext_root,
            &other.dependency_plaintext_root,
        ) & eq_choice(&self.escrow_allocation, &other.escrow_allocation)
            & eq_choice(&self.piece_geometry, &other.piece_geometry)
            & eq_choice(&self.initialization_vector, &other.initialization_vector)
            & eq_choice(&self.ciphertext_root, &other.ciphertext_root)
            & eq_choice(&self.sidecar_root, &other.sidecar_root)
            & eq_choice(&self.escrow_content_terms, &other.escrow_content_terms)
            & eq_choice(&self.escrow_parameter_set, &other.escrow_parameter_set)
            & slice_eq_choice(&self.escrow_sidecar_entries, &other.escrow_sidecar_entries)
            & eq_choice(&self.upstream_attestation, &other.upstream_attestation)
            & slice_eq_choice(&self.ciphertext_locators, &other.ciphertext_locators)
            & slice_eq_choice(&self.sidecar_locators, &other.sidecar_locators)
            & eq_choice(&self.signed_intent, &other.signed_intent);
        bool::from(choice)
    }
}

impl Eq for AbsentEscrowDependencyTarget {}

impl PartialEq for DependencyClosureBootstrapTarget {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Present(lhs), Self::Present(rhs)) => lhs == rhs,
            (Self::AbsentEscrow(lhs), Self::AbsentEscrow(rhs)) => lhs == rhs,
            (Self::Present(_), Self::AbsentEscrow(_))
            | (Self::AbsentEscrow(_), Self::Present(_)) => false,
        }
    }
}

impl Eq for DependencyClosureBootstrapTarget {}

impl PartialEq for BootstrapDependencyClosureInput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.chain_id, &other.chain_id)
            & eq_choice(&self.parent_deployment_id, &other.parent_deployment_id)
            & eq_choice(
                &self.compatibility_statement,
                &other.compatibility_statement,
            )
            & eq_choice(
                &self.release_compatibility_set,
                &other.release_compatibility_set,
            )
            & slice_eq_choice(&self.dependency_targets, &other.dependency_targets);
        bool::from(choice)
    }
}

impl Eq for BootstrapDependencyClosureInput {}

impl PartialEq for SetDynamicPricingAndMintInput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.chain_id, &other.chain_id)
            & eq_choice(&self.deployment_id, &other.deployment_id)
            & eq_choice(&self.authority_principal, &other.authority_principal)
            & eq_choice(&self.recipient_principal, &other.recipient_principal)
            & eq_choice(&self.entitlement_id, &other.entitlement_id)
            & eq_choice(&self.interval_index, &other.interval_index)
            & eq_choice(
                &self.compatibility_statement,
                &other.compatibility_statement,
            )
            & eq_choice(&self.content_terms, &other.content_terms)
            & eq_choice(&self.parameter_set, &other.parameter_set)
            & eq_choice(&self.issuance_secret, &other.issuance_secret)
            & eq_choice(
                &self.recipient_envelope_public_key,
                &other.recipient_envelope_public_key,
            )
            & eq_choice(
                &self.recipient_pop_statement,
                &other.recipient_pop_statement,
            )
            & eq_choice(
                &self.recipient_pq_key_commitment,
                &other.recipient_pq_key_commitment,
            )
            & eq_choice(&self.wrap_coins, &other.wrap_coins)
            & eq_choice(&self.pricing, &other.pricing)
            & eq_choice(&self.signed_intent, &other.signed_intent);
        bool::from(choice)
    }
}

impl Eq for SetDynamicPricingAndMintInput {}

impl PartialEq for PublishStageInput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::DerivePublisherKeys(lhs), Self::DerivePublisherKeys(rhs)) => lhs == rhs,
            (Self::PublishDeployment(lhs), Self::PublishDeployment(rhs)) => lhs == rhs,
            (Self::BootstrapDependencyClosure(lhs), Self::BootstrapDependencyClosure(rhs)) => {
                lhs == rhs
            }
            (Self::SetDynamicPricingAndMint(lhs), Self::SetDynamicPricingAndMint(rhs)) => {
                lhs == rhs
            }
            (
                Self::DerivePublisherKeys(_),
                Self::PublishDeployment(_)
                | Self::BootstrapDependencyClosure(_)
                | Self::SetDynamicPricingAndMint(_),
            )
            | (
                Self::PublishDeployment(_),
                Self::DerivePublisherKeys(_)
                | Self::BootstrapDependencyClosure(_)
                | Self::SetDynamicPricingAndMint(_),
            )
            | (
                Self::BootstrapDependencyClosure(_),
                Self::DerivePublisherKeys(_)
                | Self::PublishDeployment(_)
                | Self::SetDynamicPricingAndMint(_),
            )
            | (
                Self::SetDynamicPricingAndMint(_),
                Self::DerivePublisherKeys(_)
                | Self::PublishDeployment(_)
                | Self::BootstrapDependencyClosure(_),
            ) => false,
        }
    }
}

impl Eq for PublishStageInput {}

impl PartialEq for PublishInvocationEnvelope {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Fresh(lhs), Self::Fresh(rhs)) => lhs == rhs,
            (Self::ResumeByKey, Self::ResumeByKey) => true,
            (Self::Fresh(_), Self::ResumeByKey) | (Self::ResumeByKey, Self::Fresh(_)) => false,
        }
    }
}

impl Eq for PublishInvocationEnvelope {}

impl PartialEq for PublishStagePayload {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.idempotency_key, &other.idempotency_key)
            & eq_choice(&self.fencing_token, &other.fencing_token)
            & eq_choice(&self.envelope, &other.envelope);
        bool::from(choice)
    }
}

impl Eq for PublishStagePayload {}

impl PartialEq for DerivedPieceGroupKeyMaterial {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.group_index, &other.group_index)
            & eq_choice(&self.capsule, &other.capsule)
            & eq_choice(&self.encapsulated_key, &other.encapsulated_key)
            & eq_choice(&self.piece_group_key, &other.piece_group_key)
            & eq_choice(
                &self.wrapped_piece_group_key,
                &other.wrapped_piece_group_key,
            )
            & eq_choice(&self.sidecar_entry, &other.sidecar_entry)
            & option_eq_choice(&self.wrap_coins, &other.wrap_coins);
        bool::from(choice)
    }
}

impl Eq for DerivedPieceGroupKeyMaterial {}

impl PartialEq for DerivePublisherKeysOutput {
    fn eq(&self, other: &Self) -> bool {
        let choice = eq_choice(&self.deployment_id, &other.deployment_id)
            & eq_choice(
                &self.deployment_allocation_receipt,
                &other.deployment_allocation_receipt,
            )
            & eq_choice(&self.parameter_set, &other.parameter_set)
            & eq_choice(&self.issuance_secret, &other.issuance_secret)
            & slice_eq_choice(&self.derived_group_keys, &other.derived_group_keys)
            & eq_choice(
                &self.settlement_outcome_envelope,
                &other.settlement_outcome_envelope,
            );
        bool::from(choice)
    }
}

impl Eq for DerivePublisherKeysOutput {}

impl PartialEq for PublishStageOutput {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::DerivePublisherKeys(lhs), Self::DerivePublisherKeys(rhs)) => lhs == rhs,
            (Self::PublishDeployment(lhs), Self::PublishDeployment(rhs)) => lhs == rhs,
            (Self::BootstrapDependencyClosure(lhs), Self::BootstrapDependencyClosure(rhs)) => {
                lhs == rhs
            }
            (Self::SetDynamicPricingAndMint(lhs), Self::SetDynamicPricingAndMint(rhs)) => {
                lhs == rhs
            }
            (
                Self::DerivePublisherKeys(_),
                Self::PublishDeployment(_)
                | Self::BootstrapDependencyClosure(_)
                | Self::SetDynamicPricingAndMint(_),
            )
            | (
                Self::PublishDeployment(_),
                Self::DerivePublisherKeys(_)
                | Self::BootstrapDependencyClosure(_)
                | Self::SetDynamicPricingAndMint(_),
            )
            | (
                Self::BootstrapDependencyClosure(_),
                Self::DerivePublisherKeys(_)
                | Self::PublishDeployment(_)
                | Self::SetDynamicPricingAndMint(_),
            )
            | (
                Self::SetDynamicPricingAndMint(_),
                Self::DerivePublisherKeys(_)
                | Self::PublishDeployment(_)
                | Self::BootstrapDependencyClosure(_),
            ) => false,
        }
    }
}

impl Eq for PublishStageOutput {}

impl PartialEq for PublishStageSettlementObservation {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Settled(lhs), Self::Settled(rhs)) => lhs == rhs,
            (Self::DefinitiveRefusal(lhs), Self::DefinitiveRefusal(rhs)) => lhs == rhs,
            (Self::NoEffectRecorded, Self::NoEffectRecorded)
            | (Self::IndeterminateUnqueryable, Self::IndeterminateUnqueryable) => true,
            (
                Self::Settled(_),
                Self::DefinitiveRefusal(_)
                | Self::NoEffectRecorded
                | Self::IndeterminateUnqueryable,
            )
            | (
                Self::DefinitiveRefusal(_),
                Self::Settled(_) | Self::NoEffectRecorded | Self::IndeterminateUnqueryable,
            )
            | (
                Self::NoEffectRecorded,
                Self::Settled(_) | Self::DefinitiveRefusal(_) | Self::IndeterminateUnqueryable,
            )
            | (
                Self::IndeterminateUnqueryable,
                Self::Settled(_) | Self::DefinitiveRefusal(_) | Self::NoEffectRecorded,
            ) => false,
        }
    }
}

impl Eq for PublishStageSettlementObservation {}
