//! Implementations of move-only [`ClaimEscrowInput`], [`AddSidecarInput`], and [`RetireParameterSetInput`] for [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseScope};
use protocol_products::credential_forms::{IdentityScope, ParameterSetProduct};
use protocol_products::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimProofClassIdentifier, ClaimVoucherFormDescriptor, ClaimVoucherProduct,
    SignedIntentFormDescriptor, SignedIntentProduct,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    ClaimStageInputFormDescriptor, ClaimStageInputSlot, ClaimStageOperation,
    MAX_CLAIM_SET_RECORD_COUNT, MIN_CLAIM_SET_RECORD_COUNT, ParameterSetLifecycleAction,
    SidecarMutationPolicy,
};
use crate::error::{
    ClaimEscrowUnconsumedInputs, ClaimStageError, ClaimStagePreEffectRefusalDetail,
    ClaimStagePreEffectRefusalParams, ClaimStageSlot, ClaimStageUnconsumedInputs,
};

use super::error_and_kind::chain_forms_matches_caip2_namespace;
use super::interface_inputs::{
    AddSidecarInput, AddSidecarInputConstructorParams, AddSidecarInputReturn,
    ClaimEscrowHandoverInput, ClaimEscrowInput, ClaimEscrowInputConstructorParams,
    ClaimEscrowInputReturn, RetireParameterSetInput, RetireParameterSetInputConstructorParams,
    RetireParameterSetInputReturn,
};
use super::interface_values::{
    ClaimStageEscrowHashCardSlot, ClaimStageSidecarBundle, ClaimVerifierKeyRecord,
};

pub(super) fn receipt_form_refusal(
    operation: ClaimStageOperation,
    expected_slot: ClaimStageInputSlot,
    unconsumed_inputs: ClaimStageUnconsumedInputs,
) -> ClaimStageError {
    ClaimStageError::pre_effect_refusal(ClaimStagePreEffectRefusalParams {
        detail: ClaimStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation,
            expected_slot: ClaimStageSlot::Input(expected_slot),
        },
        unconsumed_inputs,
    })
}

fn claim_escrow_refusal(
    expected_slot: ClaimStageInputSlot,
    voucher: ClaimVoucherProduct,
    intent: SignedIntentProduct,
    handover: Option<ClaimEscrowHandoverInput>,
) -> ClaimStageError {
    receipt_form_refusal(
        ClaimStageOperation::ClaimEscrow,
        expected_slot,
        ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(ClaimEscrowUnconsumedInputs {
            voucher,
            intent,
            handover_secret: handover.map(|h| h.issuance_secret),
        })),
    )
}

impl ClaimEscrowInput {
    /// Validates `ClaimEscrow` chain alignment, `ML-DSA-87` and optional classical verifier keys, bounded uniform chain-aligned escrow hash cards, and optional paired handover while returning all moved single-use inputs unchanged on refusal (`PC-03` to `PC-07`, `CD-06`, `X33`).
    pub fn try_new(params: ClaimEscrowInputConstructorParams) -> ClaimEscrowInputReturn {
        let ClaimEscrowInputConstructorParams {
            voucher,
            proof_class,
            claim_set_root_codec,
            intent,
            claimant_parameter_set,
            claimant_pq_anchor,
            verifier_key,
            classical_verifier_key,
            escrow_hash_cards,
            handover,
        } = params;

        let voucher_form = voucher.form_descriptor();
        let intent_form = intent.form_descriptor();
        let chain_aligned = match (voucher_form, intent_form) {
            (ClaimVoucherFormDescriptor::BaseDualSigned, SignedIntentFormDescriptor::EvmEip712)
            | (
                ClaimVoucherFormDescriptor::PqPureMlDsa87,
                SignedIntentFormDescriptor::PqNativeMlDsa87,
            ) => true,
            (
                ClaimVoucherFormDescriptor::BaseDualSigned,
                SignedIntentFormDescriptor::PqNativeMlDsa87,
            )
            | (ClaimVoucherFormDescriptor::PqPureMlDsa87, SignedIntentFormDescriptor::EvmEip712) => {
                false
            }
        };
        if !chain_aligned {
            return Err(claim_escrow_refusal(
                ClaimStageInputSlot::Intent,
                voucher,
                intent,
                handover,
            ));
        }

        if verifier_key.verifier_scheme() != SignatureSchemeId::MlDsa87 {
            return Err(claim_escrow_refusal(
                ClaimStageInputSlot::VerifierKey,
                voucher,
                intent,
                handover,
            ));
        }

        let classical_valid = match (voucher_form, classical_verifier_key.as_ref()) {
            (ClaimVoucherFormDescriptor::BaseDualSigned, Some(classical)) => {
                classical.verifier_key_id() != verifier_key.verifier_key_id()
            }
            (ClaimVoucherFormDescriptor::PqPureMlDsa87, None) => true,
            (ClaimVoucherFormDescriptor::BaseDualSigned, None)
            | (ClaimVoucherFormDescriptor::PqPureMlDsa87, Some(_)) => false,
        };
        if !classical_valid {
            return Err(claim_escrow_refusal(
                ClaimStageInputSlot::VerifierKey,
                voucher,
                intent,
                handover,
            ));
        }

        let card_count_valid = u32::try_from(escrow_hash_cards.len()).is_ok_and(|count| {
            (MIN_CLAIM_SET_RECORD_COUNT..=MAX_CLAIM_SET_RECORD_COUNT).contains(&count)
        });
        let Some(first_card) = escrow_hash_cards.first() else {
            return Err(claim_escrow_refusal(
                ClaimStageInputSlot::EscrowHashCard,
                voucher,
                intent,
                handover,
            ));
        };
        if !card_count_valid {
            return Err(claim_escrow_refusal(
                ClaimStageInputSlot::EscrowHashCard,
                voucher,
                intent,
                handover,
            ));
        }
        let escrow_hash_card_form = first_card.input_form_descriptor();
        let intent_namespace = intent_form.caip2_namespace();
        for card in &escrow_hash_cards {
            if card.input_form_descriptor() != escrow_hash_card_form
                || !chain_forms_matches_caip2_namespace(intent_namespace, card.chain_forms())
            {
                return Err(claim_escrow_refusal(
                    ClaimStageInputSlot::EscrowHashCard,
                    voucher,
                    intent,
                    handover,
                ));
            }
        }

        if let Some(ref handover_input) = handover {
            if handover_input
                .issuance_secret
                .form_descriptor()
                .identity_scope()
                != IdentityScope::Asset
            {
                return Err(claim_escrow_refusal(
                    ClaimStageInputSlot::HandoverSecret,
                    voucher,
                    intent,
                    handover,
                ));
            }
            if handover_input
                .compatibility_statement
                .form_descriptor()
                .expected_proof_form()
                != handover_input.compatibility_proof.form_descriptor()
            {
                return Err(claim_escrow_refusal(
                    ClaimStageInputSlot::HandoverProof,
                    voucher,
                    intent,
                    handover,
                ));
            }
        }

        Ok(Self {
            voucher,
            proof_class,
            claim_set_root_codec,
            intent,
            claimant_parameter_set,
            claimant_pq_anchor,
            verifier_key,
            classical_verifier_key,
            escrow_hash_cards,
            escrow_hash_card_form,
            handover,
        })
    }

    /// Borrows the move-only `CT-CLAIM-VOUCHER-V1` voucher product.
    #[must_use]
    pub const fn voucher(&self) -> &ClaimVoucherProduct {
        &self.voucher
    }

    /// Returns the declared [`ClaimProofClassIdentifier`].
    #[must_use]
    pub const fn proof_class(&self) -> ClaimProofClassIdentifier {
        self.proof_class
    }

    /// Returns the declared claim-set root [`MerkleCodecKind`].
    #[must_use]
    pub const fn claim_set_root_codec(&self) -> MerkleCodecKind {
        self.claim_set_root_codec
    }

    /// Borrows the move-only signed intent product.
    #[must_use]
    pub const fn intent(&self) -> &SignedIntentProduct {
        &self.intent
    }

    /// Borrows the claimant [`ParameterSetProduct`].
    #[must_use]
    pub const fn claimant_parameter_set(&self) -> &ParameterSetProduct {
        &self.claimant_parameter_set
    }

    /// Borrows the claimant [`PqKeyCommitment`].
    #[must_use]
    pub const fn claimant_pq_anchor(&self) -> &PqKeyCommitment {
        &self.claimant_pq_anchor
    }

    /// Borrows the primary `ML-DSA-87` [`ClaimVerifierKeyRecord`].
    #[must_use]
    pub const fn verifier_key(&self) -> &ClaimVerifierKeyRecord {
        &self.verifier_key
    }

    /// Borrows the optional classical [`ClaimVerifierKeyRecord`] (present solely on `BaseDualSigned`).
    #[must_use]
    pub const fn classical_verifier_key(&self) -> Option<&ClaimVerifierKeyRecord> {
        self.classical_verifier_key.as_ref()
    }

    /// Borrows the validated escrow hash-card slots slice.
    #[must_use]
    pub fn escrow_hash_cards(&self) -> &[ClaimStageEscrowHashCardSlot] {
        &self.escrow_hash_cards
    }

    /// Borrows the optional paired [`ClaimEscrowHandoverInput`].
    #[must_use]
    pub const fn handover(&self) -> Option<&ClaimEscrowHandoverInput> {
        self.handover.as_ref()
    }

    /// Projects exact `BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor>` purely from closed descriptors without decoding payloads.
    #[must_use]
    pub fn input_slot_forms(&self) -> BTreeMap<ClaimStageInputSlot, ClaimStageInputFormDescriptor> {
        let mut forms = BTreeMap::new();
        forms.insert(
            ClaimStageInputSlot::Voucher,
            ClaimStageInputFormDescriptor::Voucher {
                voucher_form: self.voucher.form_descriptor(),
                proof_class: self.proof_class,
                replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
                claim_set_root_form: MerkleRootForm::ClaimSet {
                    codec_kind: self.claim_set_root_codec,
                },
                single_use_material_kind: PublicSingleUseMaterialKind::ClaimVoucher,
            },
        );
        forms.insert(
            ClaimStageInputSlot::Intent,
            ClaimStageInputFormDescriptor::Intent {
                intent_form: self.intent.form_descriptor(),
                caip2_namespace: self.intent.form_descriptor().caip2_namespace(),
                action_kind: ClaimStageOperation::ClaimEscrow.primary_intent_action(),
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
        );
        forms.insert(
            ClaimStageInputSlot::ClaimantParameterSet,
            ClaimStageInputFormDescriptor::ClaimantParameterSet {
                parameter_set_form: self.claimant_parameter_set.form_descriptor(),
                digest_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                lifecycle_action: ParameterSetLifecycleAction::RegisterAndMarkLive,
            },
        );
        forms.insert(
            ClaimStageInputSlot::ClaimantPqAnchor,
            ClaimStageInputFormDescriptor::ClaimantPqAnchor {
                pq_commitment_form: self.claimant_pq_anchor.form_descriptor(),
                signer_scheme: SignatureSchemeId::MlDsa87,
            },
        );
        forms.insert(
            ClaimStageInputSlot::VerifierKey,
            self.verifier_key.input_form_descriptor(),
        );
        forms.insert(
            ClaimStageInputSlot::EscrowHashCard,
            self.escrow_hash_card_form,
        );
        if let Some(handover) = &self.handover {
            forms.insert(
                ClaimStageInputSlot::HandoverSecret,
                ClaimStageInputFormDescriptor::HandoverSecret {
                    issuance_secret_form: handover.issuance_secret.form_descriptor(),
                    secret_material_kind: SecretMaterialKind::IssuanceSecret,
                    secret_custody_class: SecretCustodyClass::CustodyProtected,
                    single_use_scope: SingleUseScope::AssetScope,
                    handover_envelope_form: handover.recipient_envelope_key.form_descriptor(),
                },
            );
            forms.insert(
                ClaimStageInputSlot::HandoverProof,
                ClaimStageInputFormDescriptor::HandoverProof {
                    statement_form: handover.compatibility_statement.form_descriptor(),
                    proof_form: handover.compatibility_proof.form_descriptor(),
                    verifier_form: handover
                        .compatibility_statement
                        .form_descriptor()
                        .verifier_form(),
                },
            );
        }
        forms
    }

    /// Consumes `self` and moves all single-use inputs intact into [`ClaimStageUnconsumedInputs::ClaimEscrow`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs {
        ClaimStageUnconsumedInputs::ClaimEscrow(Box::new(ClaimEscrowUnconsumedInputs {
            voucher: self.voucher,
            intent: self.intent,
            handover_secret: self.handover.map(|h| h.issuance_secret),
        }))
    }
}

impl AddSidecarInput {
    /// Validates chain alignment and `AppendForNewlyLiveSet` mutation policy, returning moved `intent` intact on refusal (`LC-09`, `PC-05`, `CD-06`, `X33`).
    pub fn try_new(params: AddSidecarInputConstructorParams) -> AddSidecarInputReturn {
        let AddSidecarInputConstructorParams {
            intent,
            escrow_hash_card,
            sidecar_bundle,
        } = params;
        if !chain_forms_matches_caip2_namespace(
            intent.form_descriptor().caip2_namespace(),
            escrow_hash_card.chain_forms(),
        ) {
            return Err(receipt_form_refusal(
                ClaimStageOperation::AddSidecar,
                ClaimStageInputSlot::Intent,
                ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(intent)),
            ));
        }
        if sidecar_bundle.mutation_policy() != SidecarMutationPolicy::AppendForNewlyLiveSet {
            return Err(receipt_form_refusal(
                ClaimStageOperation::AddSidecar,
                ClaimStageInputSlot::SidecarBundle,
                ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(intent)),
            ));
        }
        Ok(Self {
            intent,
            escrow_hash_card,
            sidecar_bundle,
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

    /// Borrows the validated [`ClaimStageSidecarBundle`].
    #[must_use]
    pub const fn sidecar_bundle(&self) -> &ClaimStageSidecarBundle {
        &self.sidecar_bundle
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
                action_kind: ClaimStageOperation::AddSidecar.primary_intent_action(),
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
        );
        forms.insert(
            ClaimStageInputSlot::EscrowHashCard,
            self.escrow_hash_card.input_form_descriptor(),
        );
        forms.insert(
            ClaimStageInputSlot::SidecarBundle,
            self.sidecar_bundle.input_form_descriptor(),
        );
        forms
    }

    /// Consumes `self` and moves `intent` intact into [`ClaimStageUnconsumedInputs::SignedIntentOnly`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs {
        ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(self.intent))
    }
}

impl RetireParameterSetInput {
    /// Validates chain alignment between `intent` and `escrow_hash_card`, returning moved `intent` intact on refusal (`LC-09`, `CD-06`, `X33`).
    pub fn try_new(
        params: RetireParameterSetInputConstructorParams,
    ) -> RetireParameterSetInputReturn {
        let RetireParameterSetInputConstructorParams {
            intent,
            escrow_hash_card,
            retiring_parameter_set_digest,
        } = params;
        if !chain_forms_matches_caip2_namespace(
            intent.form_descriptor().caip2_namespace(),
            escrow_hash_card.chain_forms(),
        ) {
            return Err(receipt_form_refusal(
                ClaimStageOperation::RetireParameterSet,
                ClaimStageInputSlot::Intent,
                ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(intent)),
            ));
        }
        Ok(Self {
            intent,
            escrow_hash_card,
            retiring_parameter_set_digest,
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

    /// Borrows the retiring [`ParameterSetDigest`].
    #[must_use]
    pub const fn retiring_parameter_set_digest(&self) -> &ParameterSetDigest {
        &self.retiring_parameter_set_digest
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
                action_kind: ClaimStageOperation::RetireParameterSet.primary_intent_action(),
                replay_mode: ReplayKeyingModeIdentifier::IntentCounter,
                single_use_material_kind: PublicSingleUseMaterialKind::SignedIntent,
            },
        );
        forms.insert(
            ClaimStageInputSlot::EscrowHashCard,
            self.escrow_hash_card.input_form_descriptor(),
        );
        forms
    }

    /// Consumes `self` and moves `intent` intact into [`ClaimStageUnconsumedInputs::SignedIntentOnly`].
    #[must_use]
    pub fn into_unconsumed_inputs(self) -> ClaimStageUnconsumedInputs {
        ClaimStageUnconsumedInputs::SignedIntentOnly(Box::new(self.intent))
    }
}
