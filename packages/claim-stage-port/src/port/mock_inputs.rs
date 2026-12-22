//! Reusable `test-support` owned-object `<Type>Overrides` and `build_<type>` builders for move-only single-use stage inputs in [`super`].

#![allow(clippy::expect_used)]

use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, IssuanceSecretProduct,
    IssuanceSecretProductConstructorParamsOverrides, ParameterSetFormDescriptor,
    ParameterSetProduct, ParameterSetProductConstructorParamsOverrides,
    ReissueWitnessFormDescriptor, ReissueWitnessProduct,
    ReissueWitnessProductConstructorParamsOverrides, SingleUseCredentialProduct,
    SingleUseCredentialProductConstructorParamsOverrides, build_issuance_secret_product,
    build_parameter_set_product, build_reissue_witness_product,
    build_single_use_credential_product,
};
use protocol_products::delivery_statements::{
    DeliveryProofConstructorParamsOverrides, DeliveryProofFormDescriptor, DeliveryProofProduct,
    DeliveryStatementConstructorParamsOverrides, DeliveryStatementFormDescriptor,
    DeliveryStatementProduct, build_delivery_proof_product, build_delivery_statement_product,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsProduct, EntitlementId,
    EntitlementIdConstructorParamsOverrides, EntitlementIdFormDescriptor, IntervalIndex,
    IntervalIndexConstructorParamsOverrides, IntervalIndexFormDescriptor, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, ParameterSetDigestViewOverrides,
    SettlementTierIdentifier, SingleUseDeploymentId, build_content_terms_product,
    build_entitlement_id, build_interval_index, build_parameter_set_digest,
    build_parameter_set_digest_view, build_single_use_deployment_id,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeProduct, EnvelopeProductConstructorParamsOverrides, EnvelopeProductFormDescriptor,
    EnvelopePublicKeyFormDescriptor, EnvelopePublicKeyProduct,
    EnvelopePublicKeyProductConstructorParamsOverrides, WrapCoinsFormDescriptor, WrapCoinsProduct,
    WrapCoinsProductConstructorParamsOverrides, build_envelope_product,
    build_envelope_public_key_product, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimProofClassIdentifier, ClaimVoucherConstructorParamsOverrides, ClaimVoucherFormDescriptor,
    ClaimVoucherProduct, SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    SignedIntentProduct, build_claim_voucher_product, build_signed_intent_product,
};
use protocol_products::key_commitment::{PqKeyCommitment, build_pq_key_commitment};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm, MerkleRootProduct,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};
use protocol_products::piece_geometry::{
    CounterLayout, ExtentWireWidth, PieceGeometryForm, PieceGeometryProduct,
    PieceGeometryProductOverrides, build_piece_geometry_product,
};
use protocol_products::swarm_locators::{
    SwarmCodecKind, SwarmLocatorForm, SwarmLocatorProduct,
    SwarmLocatorProductConstructorParamsOverrides, build_swarm_locator_product,
};

use crate::declaration::SidecarMutationPolicy;
use crate::error::{BoundedRecoveredPieceGroupKeys, build_bounded_recovered_piece_group_keys};

use super::interface::{
    AddSidecarInput, AddSidecarInputConstructorParams, ClaimEscrowHandoverInput, ClaimEscrowInput,
    ClaimEscrowInputConstructorParams, ClaimStageEscrowHashCardSlot, ClaimStageSidecarBundle,
    ClaimVerifierKeyRecord, PublishSuccessorInput, PublishSuccessorInputConstructorParams,
    ReplaceCredentialInput, ReplaceCredentialInputConstructorParams, RetireParameterSetInput,
    RetireParameterSetInputConstructorParams,
};
use super::mock_values::{
    ClaimStageSidecarBundleConstructorParamsOverrides, build_claim_stage_escrow_hash_card_slot,
    build_claim_stage_sidecar_bundle, build_claim_verifier_key_record,
};

/// Optional field overrides for [`build_claim_escrow_handover_input`].
#[derive(Default)]
pub struct ClaimEscrowHandoverInputOverrides {
    /// Optional replacement `IdentityScope::Asset` [`IssuanceSecretProduct`].
    pub issuance_secret: Option<IssuanceSecretProduct>,
    /// Optional replacement recipient [`EnvelopePublicKeyProduct`].
    pub recipient_envelope_key: Option<EnvelopePublicKeyProduct>,
    /// Optional replacement compatibility [`DeliveryStatementProduct`].
    pub compatibility_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement compatibility [`DeliveryProofProduct`].
    pub compatibility_proof: Option<DeliveryProofProduct>,
}

/// Builds a valid move-only [`ClaimEscrowHandoverInput`] pairing `C12MpCat5Asset` issuance secret with `UnchainedLnp22Cat5RegimeBAsset` / `Lnp22VeCat5RegimeB`.
#[must_use]
pub fn build_claim_escrow_handover_input(
    overrides: ClaimEscrowHandoverInputOverrides,
) -> ClaimEscrowHandoverInput {
    ClaimEscrowHandoverInput {
        issuance_secret: overrides.issuance_secret.unwrap_or_else(|| {
            build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(IssuanceSecretFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        recipient_envelope_key: overrides.recipient_envelope_key.unwrap_or_else(|| {
            build_envelope_public_key_product(EnvelopePublicKeyProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient),
                view: None,
            })
        }),
        compatibility_statement: overrides.compatibility_statement.unwrap_or_else(|| {
            build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                ),
                view: None,
            })
        }),
        compatibility_proof: overrides.compatibility_proof.unwrap_or_else(|| {
            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
                view: None,
            })
        }),
    }
}

/// Optional field overrides for [`build_claim_escrow_input_constructor_params`] and [`build_claim_escrow_input`].
#[derive(Default)]
pub struct ClaimEscrowInputConstructorParamsOverrides {
    /// Optional replacement [`ClaimVoucherProduct`].
    pub voucher: Option<ClaimVoucherProduct>,
    /// Optional replacement [`ClaimProofClassIdentifier`].
    pub proof_class: Option<ClaimProofClassIdentifier>,
    /// Optional replacement claim-set root [`MerkleCodecKind`].
    pub claim_set_root_codec: Option<MerkleCodecKind>,
    /// Optional replacement [`SignedIntentProduct`].
    pub intent: Option<SignedIntentProduct>,
    /// Optional replacement claimant [`ParameterSetProduct`].
    pub claimant_parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement claimant [`PqKeyCommitment`].
    pub claimant_pq_anchor: Option<PqKeyCommitment>,
    /// Optional replacement `ML-DSA-87` [`ClaimVerifierKeyRecord`].
    pub verifier_key: Option<ClaimVerifierKeyRecord>,
    /// Optional replacement `Option<ClaimVerifierKeyRecord>` for `BaseDualSigned`.
    pub classical_verifier_key: Option<Option<ClaimVerifierKeyRecord>>,
    /// Optional replacement escrow hash-card slots.
    pub escrow_hash_cards: Option<Vec<ClaimStageEscrowHashCardSlot>>,
    /// Optional replacement `Option<ClaimEscrowHandoverInput>`.
    pub handover: Option<Option<ClaimEscrowHandoverInput>>,
}

/// Builds valid [`ClaimEscrowInputConstructorParams`] defaulting to `ChainPq` (`PqPureMlDsa87` + `PqNativeMlDsa87`, `handover: None`).
#[must_use]
pub fn build_claim_escrow_input_constructor_params(
    overrides: ClaimEscrowInputConstructorParamsOverrides,
) -> ClaimEscrowInputConstructorParams {
    ClaimEscrowInputConstructorParams {
        voucher: overrides.voucher.unwrap_or_else(|| {
            build_claim_voucher_product(ClaimVoucherConstructorParamsOverrides {
                form_descriptor: Some(ClaimVoucherFormDescriptor::PqPureMlDsa87),
                view: None,
            })
        }),
        proof_class: overrides
            .proof_class
            .unwrap_or(ClaimProofClassIdentifier::Provenance),
        claim_set_root_codec: overrides
            .claim_set_root_codec
            .unwrap_or(MerkleCodecKind::EvmAbi),
        intent: overrides.intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: None,
            })
        }),
        claimant_parameter_set: overrides.claimant_parameter_set.unwrap_or_else(|| {
            build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        claimant_pq_anchor: overrides
            .claimant_pq_anchor
            .unwrap_or_else(|| build_pq_key_commitment(Default::default())),
        verifier_key: overrides
            .verifier_key
            .unwrap_or_else(|| build_claim_verifier_key_record(Default::default())),
        classical_verifier_key: overrides.classical_verifier_key.unwrap_or(None),
        escrow_hash_cards: overrides
            .escrow_hash_cards
            .unwrap_or_else(|| vec![build_claim_stage_escrow_hash_card_slot(Default::default())]),
        handover: overrides.handover.unwrap_or(None),
    }
}

/// Builds a real validated move-only [`ClaimEscrowInput`] via [`ClaimEscrowInput::try_new`].
#[must_use]
pub fn build_claim_escrow_input(
    overrides: ClaimEscrowInputConstructorParamsOverrides,
) -> ClaimEscrowInput {
    ClaimEscrowInput::try_new(build_claim_escrow_input_constructor_params(overrides))
        .expect("built ClaimEscrowInputConstructorParams satisfy ClaimEscrowInput::try_new")
}

/// Optional field overrides for [`build_add_sidecar_input_constructor_params`] and [`build_add_sidecar_input`].
#[derive(Default)]
pub struct AddSidecarInputConstructorParamsOverrides {
    /// Optional replacement [`SignedIntentProduct`].
    pub intent: Option<SignedIntentProduct>,
    /// Optional replacement [`ClaimStageEscrowHashCardSlot`].
    pub escrow_hash_card: Option<ClaimStageEscrowHashCardSlot>,
    /// Optional replacement [`ClaimStageSidecarBundle`].
    pub sidecar_bundle: Option<ClaimStageSidecarBundle>,
}

/// Builds valid [`AddSidecarInputConstructorParams`] aligned on `ChainPq` with `AppendForNewlyLiveSet`.
#[must_use]
pub fn build_add_sidecar_input_constructor_params(
    overrides: AddSidecarInputConstructorParamsOverrides,
) -> AddSidecarInputConstructorParams {
    AddSidecarInputConstructorParams {
        intent: overrides.intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: None,
            })
        }),
        escrow_hash_card: overrides
            .escrow_hash_card
            .unwrap_or_else(|| build_claim_stage_escrow_hash_card_slot(Default::default())),
        sidecar_bundle: overrides
            .sidecar_bundle
            .unwrap_or_else(|| build_claim_stage_sidecar_bundle(Default::default())),
    }
}

/// Builds a real validated move-only [`AddSidecarInput`] via [`AddSidecarInput::try_new`].
#[must_use]
pub fn build_add_sidecar_input(
    overrides: AddSidecarInputConstructorParamsOverrides,
) -> AddSidecarInput {
    AddSidecarInput::try_new(build_add_sidecar_input_constructor_params(overrides))
        .expect("built AddSidecarInputConstructorParams satisfy AddSidecarInput::try_new")
}

/// Optional field overrides for [`build_publish_successor_input_constructor_params`] and [`build_publish_successor_input`].
#[derive(Default)]
pub struct PublishSuccessorInputConstructorParamsOverrides {
    /// Optional replacement [`SignedIntentProduct`].
    pub intent: Option<SignedIntentProduct>,
    /// Optional replacement [`ClaimStageEscrowHashCardSlot`].
    pub escrow_hash_card: Option<ClaimStageEscrowHashCardSlot>,
    /// Optional replacement [`SingleUseDeploymentId`].
    pub deployment_id: Option<SingleUseDeploymentId>,
    /// Optional replacement [`PieceGeometryProduct`].
    pub piece_geometry: Option<PieceGeometryProduct>,
    /// Optional replacement [`BoundedRecoveredPieceGroupKeys`].
    pub piece_group_keys: Option<BoundedRecoveredPieceGroupKeys>,
    /// Optional replacement [`ContentTermsProduct`].
    pub content_terms: Option<ContentTermsProduct>,
    /// Optional replacement ciphertext [`MerkleRootProduct`].
    pub ciphertext_root: Option<MerkleRootProduct>,
    /// Optional replacement `DeploymentCiphertext` [`SwarmLocatorProduct`] list.
    pub ciphertext_locators: Option<Vec<SwarmLocatorProduct>>,
    /// Optional replacement [`SettlementTierIdentifier`].
    pub settlement_tier: Option<SettlementTierIdentifier>,
    /// Optional replacement `FullLiveSetCoverage` [`ClaimStageSidecarBundle`] list.
    pub sidecar_bundles: Option<Vec<ClaimStageSidecarBundle>>,
}

/// Builds valid [`PublishSuccessorInputConstructorParams`] covering `2` distinct live parameter sets on `ChainPq`.
#[must_use]
pub fn build_publish_successor_input_constructor_params(
    overrides: PublishSuccessorInputConstructorParamsOverrides,
) -> PublishSuccessorInputConstructorParams {
    let first_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0x41_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..Default::default()
    });
    let second_digest = build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides {
        view: Some(build_parameter_set_digest_view(
            ParameterSetDigestViewOverrides {
                bytes: Some([0x42_u8; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..Default::default()
    });
    PublishSuccessorInputConstructorParams {
        intent: overrides.intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: None,
            })
        }),
        escrow_hash_card: overrides
            .escrow_hash_card
            .unwrap_or_else(|| build_claim_stage_escrow_hash_card_slot(Default::default())),
        deployment_id: overrides
            .deployment_id
            .unwrap_or_else(|| build_single_use_deployment_id(Default::default())),
        piece_geometry: overrides.piece_geometry.unwrap_or_else(|| {
            build_piece_geometry_product(PieceGeometryProductOverrides {
                form: Some(PieceGeometryForm::EvmAbi {
                    counter_layout: CounterLayout::SixtyFourIvSixtyFour,
                    extent_width: ExtentWireWidth::TwoFiftySix,
                }),
                view: None,
            })
        }),
        piece_group_keys: overrides
            .piece_group_keys
            .unwrap_or_else(|| build_bounded_recovered_piece_group_keys(Default::default())),
        content_terms: overrides
            .content_terms
            .unwrap_or_else(|| build_content_terms_product(Default::default())),
        ciphertext_root: overrides.ciphertext_root.unwrap_or_else(|| {
            build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
                form: Some(MerkleRootForm::Ciphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: MerkleCodecKind::EvmAbi,
                }),
                view: None,
            })
        }),
        ciphertext_locators: overrides.ciphertext_locators.unwrap_or_else(|| {
            vec![build_swarm_locator_product(
                SwarmLocatorProductConstructorParamsOverrides {
                    form: Some(SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                        codec_kind: SwarmCodecKind::EvmAbi,
                    }),
                    view: None,
                },
            )]
        }),
        settlement_tier: overrides
            .settlement_tier
            .unwrap_or(SettlementTierIdentifier::Hard),
        sidecar_bundles: overrides.sidecar_bundles.unwrap_or_else(|| {
            vec![
                build_claim_stage_sidecar_bundle(
                    ClaimStageSidecarBundleConstructorParamsOverrides {
                        parameter_set_digest: Some(first_digest),
                        mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
                        ..Default::default()
                    },
                ),
                build_claim_stage_sidecar_bundle(
                    ClaimStageSidecarBundleConstructorParamsOverrides {
                        parameter_set_digest: Some(second_digest),
                        mutation_policy: Some(SidecarMutationPolicy::FullLiveSetCoverage),
                        ..Default::default()
                    },
                ),
            ]
        }),
    }
}

/// Builds a real validated move-only [`PublishSuccessorInput`] via [`PublishSuccessorInput::try_new`].
#[must_use]
pub fn build_publish_successor_input(
    overrides: PublishSuccessorInputConstructorParamsOverrides,
) -> PublishSuccessorInput {
    PublishSuccessorInput::try_new(build_publish_successor_input_constructor_params(overrides))
        .expect(
            "built PublishSuccessorInputConstructorParams satisfy PublishSuccessorInput::try_new",
        )
}

/// Optional field overrides for [`build_replace_credential_input_constructor_params`] and [`build_replace_credential_input`].
#[derive(Default)]
pub struct ReplaceCredentialInputConstructorParamsOverrides {
    /// Optional replacement [`SignedIntentProduct`].
    pub intent: Option<SignedIntentProduct>,
    /// Optional replacement [`ClaimStageEscrowHashCardSlot`].
    pub escrow_hash_card: Option<ClaimStageEscrowHashCardSlot>,
    /// Optional replacement [`ParameterSetProduct`].
    pub claimant_parameter_set: Option<ParameterSetProduct>,
    /// Optional replacement [`DeliveryStatementProduct`].
    pub delivery_statement: Option<DeliveryStatementProduct>,
    /// Optional replacement [`DeliveryProofProduct`].
    pub delivery_proof: Option<DeliveryProofProduct>,
    /// Optional replacement [`EnvelopeProduct`].
    pub target_envelope: Option<EnvelopeProduct>,
    /// Optional replacement [`EntitlementId`].
    pub entitlement_id: Option<EntitlementId>,
    /// Optional replacement [`IntervalIndex`].
    pub target_interval: Option<IntervalIndex>,
    /// Optional replacement [`SingleUseCredentialProduct`].
    pub credential: Option<SingleUseCredentialProduct>,
    /// Optional replacement [`ReissueWitnessProduct`].
    pub witness: Option<ReissueWitnessProduct>,
    /// Optional replacement [`WrapCoinsProduct`].
    pub wrap_coins: Option<WrapCoinsProduct>,
}

/// Builds valid [`ReplaceCredentialInputConstructorParams`] aligned on `ChainPq` and `C12MpCat5Asset` with `PostGenesisPositive` interval.
#[must_use]
pub fn build_replace_credential_input_constructor_params(
    overrides: ReplaceCredentialInputConstructorParamsOverrides,
) -> ReplaceCredentialInputConstructorParams {
    ReplaceCredentialInputConstructorParams {
        intent: overrides.intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: None,
            })
        }),
        escrow_hash_card: overrides
            .escrow_hash_card
            .unwrap_or_else(|| build_claim_stage_escrow_hash_card_slot(Default::default())),
        claimant_parameter_set: overrides.claimant_parameter_set.unwrap_or_else(|| {
            build_parameter_set_product(ParameterSetProductConstructorParamsOverrides {
                form_descriptor: Some(ParameterSetFormDescriptor::C12MpCat5Asset),
                view: None,
            })
        }),
        delivery_statement: overrides.delivery_statement.unwrap_or_else(|| {
            build_delivery_statement_product(DeliveryStatementConstructorParamsOverrides {
                form_descriptor: Some(
                    DeliveryStatementFormDescriptor::UnchainedLnp22Cat5RegimeBAsset,
                ),
                view: None,
            })
        }),
        delivery_proof: overrides.delivery_proof.unwrap_or_else(|| {
            build_delivery_proof_product(DeliveryProofConstructorParamsOverrides {
                form_descriptor: Some(DeliveryProofFormDescriptor::Lnp22VeCat5RegimeB),
                view: None,
            })
        }),
        target_envelope: overrides.target_envelope.unwrap_or_else(|| {
            build_envelope_product(EnvelopeProductConstructorParamsOverrides {
                form_descriptor: Some(EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
        entitlement_id: overrides.entitlement_id.unwrap_or_else(|| {
            build_entitlement_id(EntitlementIdConstructorParamsOverrides {
                form_descriptor: Some(EntitlementIdFormDescriptor::ProtocolBytes64),
                view: None,
            })
        }),
        target_interval: overrides.target_interval.unwrap_or_else(|| {
            build_interval_index(IntervalIndexConstructorParamsOverrides {
                form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                view: None,
            })
        }),
        credential: overrides.credential.unwrap_or_else(|| {
            build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(CredentialProductFormDescriptor::C12MpCat5Asset),
                    view: None,
                },
            )
        }),
        witness: overrides.witness.unwrap_or_else(|| {
            build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
                form_descriptor: Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint),
                view: None,
            })
        }),
        wrap_coins: overrides.wrap_coins.unwrap_or_else(|| {
            build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe),
                view: None,
            })
        }),
    }
}

/// Builds a real validated move-only [`ReplaceCredentialInput`] via [`ReplaceCredentialInput::try_new`].
#[must_use]
pub fn build_replace_credential_input(
    overrides: ReplaceCredentialInputConstructorParamsOverrides,
) -> ReplaceCredentialInput {
    ReplaceCredentialInput::try_new(build_replace_credential_input_constructor_params(overrides))
        .expect(
            "built ReplaceCredentialInputConstructorParams satisfy ReplaceCredentialInput::try_new",
        )
}

/// Optional field overrides for [`build_retire_parameter_set_input_constructor_params`] and [`build_retire_parameter_set_input`].
#[derive(Default)]
pub struct RetireParameterSetInputConstructorParamsOverrides {
    /// Optional replacement [`SignedIntentProduct`].
    pub intent: Option<SignedIntentProduct>,
    /// Optional replacement [`ClaimStageEscrowHashCardSlot`].
    pub escrow_hash_card: Option<ClaimStageEscrowHashCardSlot>,
    /// Optional replacement [`ParameterSetDigest`].
    pub retiring_parameter_set_digest: Option<ParameterSetDigest>,
}

/// Builds valid [`RetireParameterSetInputConstructorParams`] aligned on `ChainPq`.
#[must_use]
pub fn build_retire_parameter_set_input_constructor_params(
    overrides: RetireParameterSetInputConstructorParamsOverrides,
) -> RetireParameterSetInputConstructorParams {
    RetireParameterSetInputConstructorParams {
        intent: overrides.intent.unwrap_or_else(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides {
                form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                view: None,
            })
        }),
        escrow_hash_card: overrides
            .escrow_hash_card
            .unwrap_or_else(|| build_claim_stage_escrow_hash_card_slot(Default::default())),
        retiring_parameter_set_digest: overrides
            .retiring_parameter_set_digest
            .unwrap_or_else(|| build_parameter_set_digest(Default::default())),
    }
}

/// Builds a real validated move-only [`RetireParameterSetInput`] via [`RetireParameterSetInput::try_new`].
#[must_use]
pub fn build_retire_parameter_set_input(
    overrides: RetireParameterSetInputConstructorParamsOverrides,
) -> RetireParameterSetInput {
    RetireParameterSetInput::try_new(build_retire_parameter_set_input_constructor_params(
        overrides,
    ))
    .expect(
        "built RetireParameterSetInputConstructorParams satisfy RetireParameterSetInput::try_new",
    )
}
