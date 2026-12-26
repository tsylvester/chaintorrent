//! Unit tests for private `extract_delivery_stage_input_forms` across all five delivery operations and all four claim-lineage modes (`CD-01`, `CD-02`, `CD-04`, `CD-05`, `CD-06`, `CD-08`).

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{SingleUsePayloadKind, SingleUseScope};
use protocol_products::deployment_identity::PaymentAssetIdFormDescriptor;
use protocol_products::key_commitment::ReplayKeyingModeIdentifier;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleRootForm,
    MerkleRootProductConstructorParamsOverrides, build_merkle_root_product,
};

use crate::acceptance::DeliveryStageInputSlotForm;
use crate::declaration::DeliveryStageInputSlot;
use crate::port::{
    AssetScopeGrantInputOverrides, ClaimLineageInput, DeliveryStageFreshInput,
    MintDeliveryInputOverrides, ResaleTransferInputOverrides, SidecarAdditionInputOverrides,
    build_archive_envelope_pickup_input, build_asset_scope_grant_input,
    build_chained_envelope_input, build_issuance_secret_handover_input, build_mint_delivery_input,
    build_parameter_set_retirement_input, build_resale_transfer_input,
    build_sidecar_addition_input, build_voluntary_replacement_input,
};

use super::extract_delivery_stage_input_forms;

/// Covers: CD-01@v3, BRANCH-EXTRACT-INPUT-FORMS-MINT
/// Contract: extract_delivery_stage_input_forms borrows MintDeliveryInput without consuming single-use wrappers and projects all required slots plus PaymentAsset solely when Some.
/// Arrange: a priced MintDeliveryInput and an unpriced MintDeliveryInput (`payment_asset: None`).
/// Act: invoke extract_delivery_stage_input_forms on both inputs.
/// Assert: priced Mint projects all 9 slots including Caip19Native PaymentAsset, IssuanceSecret with CustodyProtected, ReissueWitness and WrapCoins with MemoryOnly, and SignedIntent with IntentCounter; unpriced Mint omits PaymentAsset and leaves both inputs intact.
#[test]
fn extract_input_forms_projects_mint_priced_and_unpriced_without_consuming() {
    // Arrange
    let priced =
        DeliveryStageFreshInput::Mint(Box::new(build_mint_delivery_input(Default::default())));
    let unpriced = DeliveryStageFreshInput::Mint(Box::new(build_mint_delivery_input(
        MintDeliveryInputOverrides {
            payment_asset: Some(None),
            ..Default::default()
        },
    )));

    // Act
    let priced_forms = extract_delivery_stage_input_forms(&priced);
    let unpriced_forms = extract_delivery_stage_input_forms(&unpriced);

    // Assert
    let priced_keys: BTreeSet<DeliveryStageInputSlot> =
        priced_forms.slots.keys().copied().collect();
    assert_eq!(
        priced_keys,
        BTreeSet::from([
            DeliveryStageInputSlot::DeploymentHashCard,
            DeliveryStageInputSlot::ParameterSet,
            DeliveryStageInputSlot::IssuanceSecret,
            DeliveryStageInputSlot::ReissueWitness,
            DeliveryStageInputSlot::RecipientEnvelopeKey,
            DeliveryStageInputSlot::WrapCoins,
            DeliveryStageInputSlot::DeliveryStatement,
            DeliveryStageInputSlot::SignedIntent,
            DeliveryStageInputSlot::PaymentAsset,
        ])
    );
    assert_eq!(
        priced_forms
            .slots
            .get(&DeliveryStageInputSlot::PaymentAsset),
        Some(&DeliveryStageInputSlotForm::PaymentAsset(
            PaymentAssetIdFormDescriptor::Caip19Native
        ))
    );
    assert!(matches!(
        priced_forms
            .slots
            .get(&DeliveryStageInputSlot::IssuanceSecret),
        Some(DeliveryStageInputSlotForm::IssuanceSecret {
            single_use_scope: SingleUseScope::AssetScope,
            custody_class: SecretCustodyClass::CustodyProtected,
            material_kind: SecretMaterialKind::IssuanceSecret,
            ..
        })
    ));
    assert!(matches!(
        priced_forms
            .slots
            .get(&DeliveryStageInputSlot::SignedIntent),
        Some(DeliveryStageInputSlotForm::SignedIntent {
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Public,
            replay_keying_mode: ReplayKeyingModeIdentifier::IntentCounter,
            ..
        })
    ));
    assert!(
        !unpriced_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::PaymentAsset)
    );
    assert_eq!(unpriced_forms.slots.len(), 8);
} // extract_input_forms_projects_mint_priced_and_unpriced_without_consuming

/// Covers: CD-02@v3, BRANCH-EXTRACT-INPUT-FORMS-RESALE
/// Contract: extract_delivery_stage_input_forms projects ResaleTransferInput slots with zero IssuanceSecret, including AuthorEnvelopeKey + PreviousEnvelope solely when chained_envelope is Some and PaymentAsset solely when payment_asset is Some.
/// Arrange: an unchained priced ResaleTransferInput and a chained unpriced ResaleTransferInput.
/// Act: invoke extract_delivery_stage_input_forms on both inputs.
/// Assert: both omit IssuanceSecret and include HolderCredential (MemoryOnly, DecryptedCredential); chained input includes AuthorEnvelopeKey and PreviousEnvelope and omits PaymentAsset.
#[test]
fn extract_input_forms_projects_resale_unchained_and_chained() {
    // Arrange
    let unchained = DeliveryStageFreshInput::ResaleTransfer(Box::new(build_resale_transfer_input(
        Default::default(),
    )));
    let chained = DeliveryStageFreshInput::ResaleTransfer(Box::new(build_resale_transfer_input(
        ResaleTransferInputOverrides {
            chained_envelope: Some(Some(build_chained_envelope_input(Default::default()))),
            payment_asset: Some(None),
            ..Default::default()
        },
    )));

    // Act
    let unchained_forms = extract_delivery_stage_input_forms(&unchained);
    let chained_forms = extract_delivery_stage_input_forms(&chained);

    // Assert
    assert!(
        !unchained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::IssuanceSecret)
    );
    assert!(
        !unchained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::AuthorEnvelopeKey)
    );
    assert!(
        !unchained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::PreviousEnvelope)
    );
    assert!(
        unchained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::PaymentAsset)
    );
    assert!(matches!(
        unchained_forms
            .slots
            .get(&DeliveryStageInputSlot::HolderCredential),
        Some(DeliveryStageInputSlotForm::HolderCredential {
            custody_class: SecretCustodyClass::MemoryOnly,
            material_kind: SecretMaterialKind::DecryptedCredential,
            ..
        })
    ));
    assert!(
        !chained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::IssuanceSecret)
    );
    assert!(
        chained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::AuthorEnvelopeKey)
    );
    assert!(
        chained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::PreviousEnvelope)
    );
    assert!(
        !chained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::PaymentAsset)
    );
    assert!(
        chained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::TargetInterval)
    );
} // extract_input_forms_projects_resale_unchained_and_chained

/// Covers: CD-05@v3, CD-08@v3, BRANCH-EXTRACT-INPUT-FORMS-GRANT
/// Contract: extract_delivery_stage_input_forms projects AssetScopeGrantInput slots with zero IssuanceSecret and zero PaymentAsset, including AuthorEnvelopeKey + PreviousEnvelope solely when chained_envelope is Some.
/// Arrange: an unchained AssetScopeGrantInput and a chained AssetScopeGrantInput.
/// Act: invoke extract_delivery_stage_input_forms on both inputs.
/// Assert: both omit IssuanceSecret and PaymentAsset; unchained has 8 slots and chained adds AuthorEnvelopeKey and PreviousEnvelope (10 slots).
#[test]
fn extract_input_forms_projects_asset_scope_grant_unchained_and_chained() {
    // Arrange
    let unchained = DeliveryStageFreshInput::AssetScopeGrant(Box::new(
        build_asset_scope_grant_input(Default::default()),
    ));
    let chained = DeliveryStageFreshInput::AssetScopeGrant(Box::new(
        build_asset_scope_grant_input(AssetScopeGrantInputOverrides {
            chained_envelope: Some(Some(build_chained_envelope_input(Default::default()))),
            ..Default::default()
        }),
    ));

    // Act
    let unchained_forms = extract_delivery_stage_input_forms(&unchained);
    let chained_forms = extract_delivery_stage_input_forms(&chained);

    // Assert
    assert_eq!(unchained_forms.slots.len(), 8);
    assert!(
        !unchained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::IssuanceSecret)
    );
    assert!(
        !unchained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::PaymentAsset)
    );
    assert_eq!(chained_forms.slots.len(), 10);
    assert!(
        chained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::AuthorEnvelopeKey)
    );
    assert!(
        chained_forms
            .slots
            .contains_key(&DeliveryStageInputSlot::PreviousEnvelope)
    );
} // extract_input_forms_projects_asset_scope_grant_unchained_and_chained

/// Covers: CD-04@v3, BRANCH-EXTRACT-INPUT-FORMS-ARCHIVE
/// Contract: extract_delivery_stage_input_forms projects ArchiveEnvelopePickupInput into solely ParameterSet and TargetInterval with zero single-use slots.
/// Arrange: a default ArchiveEnvelopePickupInput.
/// Act: invoke extract_delivery_stage_input_forms.
/// Assert: returned slot keys equal `{ParameterSet, TargetInterval}`.
#[test]
fn extract_input_forms_projects_archive_pickup_slots() {
    // Arrange
    let archive = DeliveryStageFreshInput::ArchiveEnvelopePickup(Box::new(
        build_archive_envelope_pickup_input(Default::default()),
    ));

    // Act
    let forms = extract_delivery_stage_input_forms(&archive);

    // Assert
    let keys: BTreeSet<DeliveryStageInputSlot> = forms.slots.keys().copied().collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            DeliveryStageInputSlot::ParameterSet,
            DeliveryStageInputSlot::TargetInterval,
        ])
    );
} // extract_input_forms_projects_archive_pickup_slots

/// Covers: CD-06@v3, CD-08@v3, BRANCH-EXTRACT-INPUT-FORMS-CLAIM-LINEAGE
/// Contract: extract_delivery_stage_input_forms handles all four ClaimLineageInput modes exhaustively, calling MerkleRootProduct::form on SidecarMerkleRoot and projecting exact canonical slot sets without consuming single-use wrappers.
/// Arrange: SidecarAddition, IssuanceSecretHandover, VoluntaryReplacement, and ParameterSetRetirement Fresh inputs.
/// Act: invoke extract_delivery_stage_input_forms on all four modes.
/// Assert: each mode projects its exact canonical slot set, SidecarAddition carries the exact MerkleRootForm::Sidecar, and ClaimVoucher carries VoucherIdentifier replay keying.
#[test]
fn extract_input_forms_projects_all_four_claim_lineage_modes() {
    // Arrange
    let expected_sidecar_form = MerkleRootForm::Sidecar {
        scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
        codec_kind: MerkleCodecKind::FieldFrame,
    };
    let sidecar =
        DeliveryStageFreshInput::ClaimLineage(Box::new(ClaimLineageInput::SidecarAddition(
            build_sidecar_addition_input(SidecarAdditionInputOverrides {
                sidecar_merkle_root: Some(build_merkle_root_product(
                    MerkleRootProductConstructorParamsOverrides {
                        form: Some(expected_sidecar_form),
                        view: None,
                    },
                )),
                ..Default::default()
            }),
        )));
    let handover =
        DeliveryStageFreshInput::ClaimLineage(Box::new(ClaimLineageInput::IssuanceSecretHandover(
            build_issuance_secret_handover_input(Default::default()),
        )));
    let replacement =
        DeliveryStageFreshInput::ClaimLineage(Box::new(ClaimLineageInput::VoluntaryReplacement(
            build_voluntary_replacement_input(Default::default()),
        )));
    let retirement =
        DeliveryStageFreshInput::ClaimLineage(Box::new(ClaimLineageInput::ParameterSetRetirement(
            build_parameter_set_retirement_input(Default::default()),
        )));

    // Act
    let sidecar_forms = extract_delivery_stage_input_forms(&sidecar);
    let handover_forms = extract_delivery_stage_input_forms(&handover);
    let replacement_forms = extract_delivery_stage_input_forms(&replacement);
    let retirement_forms = extract_delivery_stage_input_forms(&retirement);

    // Assert
    assert_eq!(
        sidecar_forms.slots.keys().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            DeliveryStageInputSlot::DeploymentHashCard,
            DeliveryStageInputSlot::ParameterSet,
            DeliveryStageInputSlot::SignedIntent,
            DeliveryStageInputSlot::ClaimVoucher,
            DeliveryStageInputSlot::SidecarMerkleRoot,
        ])
    );
    assert_eq!(
        sidecar_forms
            .slots
            .get(&DeliveryStageInputSlot::SidecarMerkleRoot),
        Some(&DeliveryStageInputSlotForm::SidecarMerkleRoot(
            expected_sidecar_form
        ))
    );
    assert!(matches!(
        sidecar_forms
            .slots
            .get(&DeliveryStageInputSlot::ClaimVoucher),
        Some(DeliveryStageInputSlotForm::ClaimVoucher {
            single_use_scope: SingleUseScope::Unscoped,
            payload_kind: SingleUsePayloadKind::Public,
            replay_keying_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            ..
        })
    ));
    assert_eq!(
        handover_forms
            .slots
            .keys()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            DeliveryStageInputSlot::ParameterSet,
            DeliveryStageInputSlot::IssuanceSecret,
            DeliveryStageInputSlot::RecipientEnvelopeKey,
            DeliveryStageInputSlot::WrapCoins,
            DeliveryStageInputSlot::SignedIntent,
            DeliveryStageInputSlot::ClaimVoucher,
        ])
    );
    assert_eq!(
        replacement_forms
            .slots
            .keys()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            DeliveryStageInputSlot::ParameterSet,
            DeliveryStageInputSlot::IssuanceSecret,
            DeliveryStageInputSlot::ReissueWitness,
            DeliveryStageInputSlot::RecipientEnvelopeKey,
            DeliveryStageInputSlot::WrapCoins,
            DeliveryStageInputSlot::DeliveryStatement,
            DeliveryStageInputSlot::SignedIntent,
            DeliveryStageInputSlot::ClaimVoucher,
            DeliveryStageInputSlot::TargetInterval,
        ])
    );
    assert_eq!(
        retirement_forms
            .slots
            .keys()
            .copied()
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            DeliveryStageInputSlot::ParameterSet,
            DeliveryStageInputSlot::SignedIntent,
            DeliveryStageInputSlot::ClaimVoucher,
        ])
    );
} // extract_input_forms_projects_all_four_claim_lineage_modes
