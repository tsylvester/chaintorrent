//! Implementations of move-only [`PublishSuccessorInput`] and [`ReplaceCredentialInput`] for [`super`].

use std::collections::{BTreeMap, HashSet};

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::compatibility_suite::MAX_LOCATORS_PER_SWARM_OBJECT;
use protocol_products::credential_forms::{
    ParameterSetProduct, ReissueWitnessProduct, SingleUseCredentialProduct,
};
use protocol_products::delivery_statements::{
    DeliveryProofProduct, DeliveryPurpose, DeliveryStatementProduct,
};
use protocol_products::deployment_identity::{
    ContentTermsProduct, EntitlementId, IntervalIndex, IntervalIndexFormDescriptor,
    ParameterSetDigest, ParameterSetDigestFormDescriptor, SettlementTierIdentifier,
    SingleUseDeploymentId,
};
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, WrapCoinsProduct};
use protocol_products::intent_and_voucher_forms::SignedIntentProduct;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{MerkleObjectRole, MerkleRootProduct};
use protocol_products::piece_geometry::PieceGeometryProduct;
use protocol_products::swarm_locators::{SwarmLocatorProduct, SwarmLocatorScope};

use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageOperation,
    MAX_LIVE_PARAMETER_SETS_PER_ASSET, MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
    ParameterSetLifecycleAction, SidecarMutationPolicy,
};
use crate::error::{
    BoundedRecoveredPieceGroupKeys, ClaimStageError, ClaimStageUnconsumedInputs,
    PublishSuccessorUnconsumedInputs, ReplaceCredentialUnconsumedInputs,
};

use super::error_and_kind::{
    chain_forms_matches_caip2_namespace, entitlement_matches_caip2_namespace,
    validate_swarm_locators,
};
use super::inputs_escrow_sidecar::receipt_form_refusal;
use super::interface_inputs::{
    PublishSuccessorInput, PublishSuccessorInputConstructorParams, PublishSuccessorInputReturn,
    ReplaceCredentialInput, ReplaceCredentialInputConstructorParams, ReplaceCredentialInputReturn,
};
use super::interface_values::{ClaimStageEscrowHashCardSlot, ClaimStageSidecarBundle};

fn publish_successor_refusal(
    expected_slot: ClaimStageInputSlot,
    intent: SignedIntentProduct,
    deployment_id: SingleUseDeploymentId,
    piece_group_keys: BoundedRecoveredPieceGroupKeys,
) -> ClaimStageError {
    receipt_form_refusal(
        ClaimStageOperation::PublishSuccessor,
        expected_slot,
        ClaimStageUnconsumedInputs::PublishSuccessor(Box::new(PublishSuccessorUnconsumedInputs {
            intent,
            deployment_id,
            piece_group_keys,
        })),
    )
}

fn replace_credential_refusal(
    expected_slot: ClaimStageInputSlot,
    intent: SignedIntentProduct,
    credential: SingleUseCredentialProduct,
    witness: ReissueWitnessProduct,
    wrap_coins: WrapCoinsProduct,
) -> ClaimStageError {
    receipt_form_refusal(
        ClaimStageOperation::ReplaceCredential,
        expected_slot,
        ClaimStageUnconsumedInputs::ReplaceCredential(Box::new(
            ReplaceCredentialUnconsumedInputs {
                intent,
                credential,
                witness,
                wrap_coins,
            },
        )),
    )
}

impl PublishSuccessorInput {
    /// Validates chain alignment, piece-group-key counter layout, ciphertext root/locators, and `2..=32` `FullLiveSetCoverage` duplicate-free sidecar bundles, returning all moved single-use inputs intact on refusal (`PC-05`, `CD-06`, `LC-09`, `X33`).
    pub fn try_new(params: PublishSuccessorInputConstructorParams) -> PublishSuccessorInputReturn {
        let PublishSuccessorInputConstructorParams {
            intent,
            escrow_hash_card,
            deployment_id,
            piece_geometry,
            piece_group_keys,
            content_terms,
            ciphertext_root,
            ciphertext_locators,
            settlement_tier,
            sidecar_bundles,
        } = params;

        if !chain_forms_matches_caip2_namespace(
            intent.form_descriptor().caip2_namespace(),
            escrow_hash_card.chain_forms(),
        ) {
            return Err(publish_successor_refusal(
                ClaimStageInputSlot::Intent,
                intent,
                deployment_id,
                piece_group_keys,
            ));
        }

        let expected_key_form = PieceGroupKeyFormDescriptor::from_counter_layout(
            piece_geometry.form().counter_layout(),
        );
        if piece_group_keys
            .form_descriptors()
            .into_iter()
            .any(|form| form != expected_key_form)
        {
            return Err(publish_successor_refusal(
                ClaimStageInputSlot::SuccessorDeployment,
                intent,
                deployment_id,
                piece_group_keys,
            ));
        }

        if ciphertext_root.form().role() != MerkleObjectRole::Ciphertext {
            return Err(publish_successor_refusal(
                ClaimStageInputSlot::SuccessorDeployment,
                intent,
                deployment_id,
                piece_group_keys,
            ));
        }

        let Ok(ciphertext_locator_form) = validate_swarm_locators(
            &ciphertext_locators,
            SwarmLocatorScope::DeploymentCiphertext,
            MAX_LOCATORS_PER_SWARM_OBJECT,
        ) else {
            return Err(publish_successor_refusal(
                ClaimStageInputSlot::SuccessorDeployment,
                intent,
                deployment_id,
                piece_group_keys,
            ));
        };

        let bundle_count_valid = u16::try_from(sidecar_bundles.len()).is_ok_and(|count| {
            (MIN_LIVE_PARAMETER_SETS_AT_CLAIM..=MAX_LIVE_PARAMETER_SETS_PER_ASSET).contains(&count)
        });
        let Some(first_bundle) = sidecar_bundles.first() else {
            return Err(publish_successor_refusal(
                ClaimStageInputSlot::SidecarBundle,
                intent,
                deployment_id,
                piece_group_keys,
            ));
        };
        if !bundle_count_valid {
            return Err(publish_successor_refusal(
                ClaimStageInputSlot::SidecarBundle,
                intent,
                deployment_id,
                piece_group_keys,
            ));
        }
        let sidecar_bundle_form = first_bundle.input_form_descriptor();
        let mut seen_digests: HashSet<&ParameterSetDigest> =
            HashSet::with_capacity(sidecar_bundles.len());
        for bundle in &sidecar_bundles {
            if bundle.mutation_policy() != SidecarMutationPolicy::FullLiveSetCoverage
                || bundle.input_form_descriptor() != sidecar_bundle_form
                || !seen_digests.insert(bundle.parameter_set_digest())
            {
                return Err(publish_successor_refusal(
                    ClaimStageInputSlot::SidecarBundle,
                    intent,
                    deployment_id,
                    piece_group_keys,
                ));
            }
        }

        Ok(Self {
            intent,
            escrow_hash_card,
            deployment_id,
            piece_geometry,
            piece_group_keys,
            content_terms,
            ciphertext_root,
            ciphertext_locators,
            ciphertext_locator_form,
            settlement_tier,
            sidecar_bundles,
            sidecar_bundle_form,
        })
    }

    /// Borrows the move-only signed intent product.
    #[must_use]
    pub const fn intent(&self) -> &SignedIntentProduct {
        &self.intent
    }

    /// Borrows the target [`ClaimStageEscrowHashCardSlot`].
    #[must_use]
    pub const fn escrow_hash_card(&self) -> &ClaimStageEscrowHashCardSlot {
        &self.escrow_hash_card
    }

    /// Borrows the move-only [`SingleUseDeploymentId`].
    #[must_use]
    pub const fn deployment_id(&self) -> &SingleUseDeploymentId {
        &self.deployment_id
    }

    /// Borrows the successor [`PieceGeometryProduct`].
    #[must_use]
    pub const fn piece_geometry(&self) -> &PieceGeometryProduct {
        &self.piece_geometry
    }

    /// Borrows the move-only [`BoundedRecoveredPieceGroupKeys`].
    #[must_use]
    pub const fn piece_group_keys(&self) -> &BoundedRecoveredPieceGroupKeys {
        &self.piece_group_keys
    }

    /// Borrows the successor [`ContentTermsProduct`].
    #[must_use]
    pub const fn content_terms(&self) -> &ContentTermsProduct {
        &self.content_terms
    }

    /// Borrows the ciphertext [`MerkleRootProduct`].
    #[must_use]
    pub const fn ciphertext_root(&self) -> &MerkleRootProduct {
        &self.ciphertext_root
    }

    /// Borrows the validated `DeploymentCiphertext` [`SwarmLocatorProduct`] slice.
    #[must_use]
    pub fn ciphertext_locators(&self) -> &[SwarmLocatorProduct] {
        &self.ciphertext_locators
    }

    /// Returns the declared [`SettlementTierIdentifier`].
    #[must_use]
    pub const fn settlement_tier(&self) -> SettlementTierIdentifier {
        self.settlement_tier
    }

    /// Borrows the validated `FullLiveSetCoverage` [`ClaimStageSidecarBundle`] slice.
    #[must_use]
    pub fn sidecar_bundles(&self) -> &[ClaimStageSidecarBundle] {
        &self.sidecar_bundles
    }

    /// Projects exact `BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>` without decoding payloads.
    #[must_use]
    pub fn input_slot_forms(&self) -> BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor> {
        let mut forms = BTreeMap::new();
        forms.insert(
            ClaimStageInputSlot::Intent,
            ClaimStageInputFormDescriptor::Intent {
                intent_form: self.intent.form_descriptor(),
                caip2_namespace: self.intent.form_descriptor().caip2_namespace(),
                action_kind: ClaimStageOperation::PublishSuccessor.primary_intent_action(),
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
        );
        forms.insert(
            ClaimStageInputSlot::EscrowHashCard,
            self.escrow_hash_card.input_form_descriptor(),
        );
        forms.insert(ClaimStageInputSlot::SidecarBundle, self.sidecar_bundle_form);
        forms.insert(
            ClaimStageInputSlot::SuccessorDeployment,
            ClaimStageInputFormDescriptor::SuccessorDeployment {
                deployment_id_form: self.deployment_id.form_descriptor(),
                deployment_id_single_use: self.deployment_id.single_use_form_descriptor(),
                piece_geometry_form: self.piece_geometry.form(),
                piece_group_key_form: PieceGroupKeyFormDescriptor::from_counter_layout(
                    self.piece_geometry.form().counter_layout(),
                ),
                content_terms_form: self.content_terms.form_descriptor(),
                ciphertext_locator_form: self.ciphertext_locator_form,
                settlement_tier: self.settlement_tier,
            },
        );
        forms
    }

    /// Consumes `self` and moves all single-use inputs intact into [`ClaimStageUnconsumedInputs::PublishSuccessor`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs {
        ClaimStageUnconsumedInputs::PublishSuccessor(Box::new(PublishSuccessorUnconsumedInputs {
            intent: self.intent,
            deployment_id: self.deployment_id,
            piece_group_keys: self.piece_group_keys,
        }))
    }
}

impl ReplaceCredentialInput {
    /// Validates replacement chain widths, `PostGenesisPositive` interval, statement/proof/purpose/envelope/wrap-coins/witness alignment, and matching `CredentialForm`, returning all moved single-use inputs intact on refusal (`CD-06`, `X33`).
    pub fn try_new(
        params: ReplaceCredentialInputConstructorParams,
    ) -> ReplaceCredentialInputReturn {
        let ReplaceCredentialInputConstructorParams {
            intent,
            escrow_hash_card,
            claimant_parameter_set,
            delivery_statement,
            delivery_proof,
            target_envelope,
            entitlement_id,
            target_interval,
            credential,
            witness,
            wrap_coins,
        } = params;

        let namespace = intent.form_descriptor().caip2_namespace();
        if !chain_forms_matches_caip2_namespace(namespace, escrow_hash_card.chain_forms()) {
            return Err(replace_credential_refusal(
                ClaimStageInputSlot::Intent,
                intent,
                credential,
                witness,
                wrap_coins,
            ));
        }

        let statement_form = delivery_statement.form_descriptor();
        let proof_form = delivery_proof.form_descriptor();
        let envelope_form = target_envelope.form_descriptor();
        let delivery_aligned =
            entitlement_matches_caip2_namespace(namespace, entitlement_id.form_descriptor())
                && target_interval.form_descriptor()
                    == IntervalIndexFormDescriptor::PostGenesisPositive
                && statement_form.expected_proof_form() == proof_form
                && statement_form.admits_purpose(DeliveryPurpose::Replacement)
                && proof_form.admits_purpose(DeliveryPurpose::Replacement)
                && statement_form.envelope_form() == envelope_form
                && wrap_coins.form_descriptor().envelope_form() == envelope_form
                && witness.form_descriptor().witness_origin()
                    == DeliveryPurpose::Replacement.witness_origin();
        if !delivery_aligned {
            return Err(replace_credential_refusal(
                ClaimStageInputSlot::ReplacementDelivery,
                intent,
                credential,
                witness,
                wrap_coins,
            ));
        }

        let target_credential_form = statement_form.credential_form();
        if claimant_parameter_set.form_descriptor().credential_form() != target_credential_form {
            return Err(replace_credential_refusal(
                ClaimStageInputSlot::ClaimantParameterSet,
                intent,
                credential,
                witness,
                wrap_coins,
            ));
        }
        if credential.form_descriptor().credential_form() != target_credential_form
            || witness.form_descriptor().credential_form() != target_credential_form
        {
            return Err(replace_credential_refusal(
                ClaimStageInputSlot::ReplacementDelivery,
                intent,
                credential,
                witness,
                wrap_coins,
            ));
        }

        Ok(Self {
            intent,
            escrow_hash_card,
            claimant_parameter_set,
            delivery_statement,
            delivery_proof,
            target_envelope,
            entitlement_id,
            target_interval,
            credential,
            witness,
            wrap_coins,
        })
    }

    /// Borrows the move-only signed intent product.
    #[must_use]
    pub const fn intent(&self) -> &SignedIntentProduct {
        &self.intent
    }

    /// Borrows the target [`ClaimStageEscrowHashCardSlot`].
    #[must_use]
    pub const fn escrow_hash_card(&self) -> &ClaimStageEscrowHashCardSlot {
        &self.escrow_hash_card
    }

    /// Borrows the target claimant [`ParameterSetProduct`].
    #[must_use]
    pub const fn claimant_parameter_set(&self) -> &ParameterSetProduct {
        &self.claimant_parameter_set
    }

    /// Borrows the verified replacement [`DeliveryStatementProduct`].
    #[must_use]
    pub const fn delivery_statement(&self) -> &DeliveryStatementProduct {
        &self.delivery_statement
    }

    /// Borrows the verified replacement [`DeliveryProofProduct`].
    #[must_use]
    pub const fn delivery_proof(&self) -> &DeliveryProofProduct {
        &self.delivery_proof
    }

    /// Borrows the target recipient [`EnvelopeProduct`].
    #[must_use]
    pub const fn target_envelope(&self) -> &EnvelopeProduct {
        &self.target_envelope
    }

    /// Borrows the chain-aligned [`EntitlementId`].
    #[must_use]
    pub const fn entitlement_id(&self) -> &EntitlementId {
        &self.entitlement_id
    }

    /// Borrows the strictly post-genesis target [`IntervalIndex`].
    #[must_use]
    pub const fn target_interval(&self) -> &IntervalIndex {
        &self.target_interval
    }

    /// Borrows the move-only [`SingleUseCredentialProduct`].
    #[must_use]
    pub const fn credential(&self) -> &SingleUseCredentialProduct {
        &self.credential
    }

    /// Borrows the move-only [`ReissueWitnessProduct`].
    #[must_use]
    pub const fn witness(&self) -> &ReissueWitnessProduct {
        &self.witness
    }

    /// Borrows the move-only [`WrapCoinsProduct`].
    #[must_use]
    pub const fn wrap_coins(&self) -> &WrapCoinsProduct {
        &self.wrap_coins
    }

    /// Projects exact `BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>` without decoding payloads.
    #[must_use]
    pub fn input_slot_forms(&self) -> BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor> {
        let mut forms = BTreeMap::new();
        forms.insert(
            ClaimStageInputSlot::Intent,
            ClaimStageInputFormDescriptor::Intent {
                intent_form: self.intent.form_descriptor(),
                caip2_namespace: self.intent.form_descriptor().caip2_namespace(),
                action_kind: ClaimStageOperation::ReplaceCredential.primary_intent_action(),
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
        );
        forms.insert(
            ClaimStageInputSlot::EscrowHashCard,
            self.escrow_hash_card.input_form_descriptor(),
        );
        forms.insert(
            ClaimStageInputSlot::ClaimantParameterSet,
            ClaimStageInputFormDescriptor::ClaimantParameterSet {
                parameter_set_form: self.claimant_parameter_set.form_descriptor(),
                digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                lifecycle_action: ParameterSetLifecycleAction::PreserveLive,
            },
        );
        forms.insert(
            ClaimStageInputSlot::ReplacementDelivery,
            ClaimStageInputFormDescriptor::ReplacementDelivery {
                statement_form: self.delivery_statement.form_descriptor(),
                proof_form: self.delivery_proof.form_descriptor(),
                envelope_form: self.target_envelope.form_descriptor(),
                wrap_coins_form: self.wrap_coins.form_descriptor(),
                witness_form: self.witness.form_descriptor(),
                credential_form: self.credential.form_descriptor(),
                entitlement_form: self.entitlement_id.form_descriptor(),
                interval_form: self.target_interval.form_descriptor(),
                purpose: DeliveryPurpose::Replacement,
            },
        );
        forms
    }

    /// Consumes `self` and moves all single-use inputs intact into [`ClaimStageUnconsumedInputs::ReplaceCredential`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs {
        ClaimStageUnconsumedInputs::ReplaceCredential(Box::new(ReplaceCredentialUnconsumedInputs {
            intent: self.intent,
            credential: self.credential,
            witness: self.witness,
            wrap_coins: self.wrap_coins,
        }))
    }
}
