//! Unit tests for `EnvelopeIdentifier` recipient bearer-delivery and `Q17g` pairwise device-pairing static projections.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteChainFormsIdentifier,
    SuiteEnvelopeConstructionIdentifier, SuiteHashToScalarIdentifier, SuiteKdfIdentifier,
};
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeAlgebraIdentifier, EnvelopeProductFormDescriptor, EnvelopePublicKeyFormDescriptor,
    EnvelopeSecretKeyFormDescriptor, PopStatementFormDescriptor, WrapCoinsFormDescriptor,
};
use protocol_products::key_commitment::DidKeyAgreementSuiteIdentifier;

use super::{
    EnvelopeChannelRole, EnvelopeCrossSlotRelation, EnvelopeIdentifier, EnvelopeInputSlot,
    EnvelopeOutputSlot, PairwiseHpkeKemId,
};

struct ExpectedRecipientProjection {
    member: EnvelopeIdentifier,
    algebra: EnvelopeAlgebraIdentifier,
    capability: AlgebraicCapabilityChoice,
    construction: SuiteEnvelopeConstructionIdentifier,
    statement_form: CompatibilityStatementFormDescriptor,
    did_suite: Option<DidKeyAgreementSuiteIdentifier>,
    public_key_form: EnvelopePublicKeyFormDescriptor,
    secret_key_form: EnvelopeSecretKeyFormDescriptor,
    pop_form: PopStatementFormDescriptor,
    credentials: &'static [CredentialForm],
    envelopes: &'static [EnvelopeProductFormDescriptor],
    wrap_coins: &'static [WrapCoinsFormDescriptor],
    commit_modes: &'static [SingleUseCommitMode],
    chain_forms: &'static [SuiteChainFormsIdentifier],
    kdfs: &'static [SuiteKdfIdentifier],
    hash_to_scalars: &'static [SuiteHashToScalarIdentifier],
}

/// Covers: CR-04, LC-08, S32, BRANCH-MEMBER-PROJECTIONS-RECIPIENT-DELIVERY
/// Contract: every recipient delivery EnvelopeIdentifier projects RecipientDelivery, CustodyProtected RecipientEnvelopeSecret custody, exact algebra/key/PoP/suite forms, accepted credential/envelope/wrap-coins/commit-mode sets, and four-operation recipient slot tables.
/// Arrange: independent ExpectedRecipientProjection table covering all seven recipient delivery EnvelopeIdentifier variants.
/// Act: query all projection methods on each recipient EnvelopeIdentifier variant.
/// Assert: every projected identifier, Option, custody class, descriptor, slice, and four-operation slot table matches the independent expected row (with DualMlweElgamalBls12_381 excluding HolderAssistedGrantEmission).
#[test]
fn recipient_delivery_members_project_algebras_forms_custody_collaborators_and_slots() {
    // Arrange
    let asset_commit_modes: &[SingleUseCommitMode] = &[
        SingleUseCommitMode::OutputEmission,
        SingleUseCommitMode::HolderAssistedGrantEmission,
    ];
    let entitlement_only_modes: &[SingleUseCommitMode] = &[SingleUseCommitMode::OutputEmission];
    let both_chains: &[SuiteChainFormsIdentifier] = &[
        SuiteChainFormsIdentifier::Evm,
        SuiteChainFormsIdentifier::ChainPq,
    ];
    let evm_only: &[SuiteChainFormsIdentifier] = &[SuiteChainFormsIdentifier::Evm];
    let kmac_only: &[SuiteKdfIdentifier] = &[SuiteKdfIdentifier::Kmac256];
    let both_kdfs: &[SuiteKdfIdentifier] =
        &[SuiteKdfIdentifier::Kmac256, SuiteKdfIdentifier::Blake3Keyed];
    let rows = [
        ExpectedRecipientProjection {
            member: EnvelopeIdentifier::MlweCat5,
            algebra: EnvelopeAlgebraIdentifier::ModuleLweCat5,
            capability: AlgebraicCapabilityChoice::ModuleLweCat5,
            construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            did_suite: Some(DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026),
            public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat5Recipient,
            secret_key_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient,
            pop_form: PopStatementFormDescriptor::MlweCat5T1ShortKeyPop,
            credentials: &[CredentialForm::C12MpCat5Asset],
            envelopes: &[EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe],
            wrap_coins: &[WrapCoinsFormDescriptor::C12MpCat5AssetMlwe],
            commit_modes: asset_commit_modes,
            chain_forms: both_chains,
            kdfs: kmac_only,
            hash_to_scalars: &[],
        },
        ExpectedRecipientProjection {
            member: EnvelopeIdentifier::MlweCat3,
            algebra: EnvelopeAlgebraIdentifier::ModuleLweCat3,
            capability: AlgebraicCapabilityChoice::ModuleLweCat3,
            construction: SuiteEnvelopeConstructionIdentifier::MlweEnvelope,
            statement_form: CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            did_suite: Some(DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026),
            public_key_form: EnvelopePublicKeyFormDescriptor::ModuleLweCat3Recipient,
            secret_key_form: EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient,
            pop_form: PopStatementFormDescriptor::MlweCat3T1ShortKeyPop,
            credentials: &[CredentialForm::C12MpCat3Asset],
            envelopes: &[EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe],
            wrap_coins: &[WrapCoinsFormDescriptor::C12MpCat3AssetMlwe],
            commit_modes: asset_commit_modes,
            chain_forms: both_chains,
            kdfs: kmac_only,
            hash_to_scalars: &[],
        },
        ExpectedRecipientProjection {
            member: EnvelopeIdentifier::DualMlweElgamalBls12_381,
            algebra: EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            capability: AlgebraicCapabilityChoice::DualModuleLweBls12_381,
            construction: SuiteEnvelopeConstructionIdentifier::AlternativeDDualMlweElGamal,
            statement_form: CompatibilityStatementFormDescriptor::HybridDualCombiner,
            did_suite: Some(DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026),
            public_key_form: EnvelopePublicKeyFormDescriptor::AlternativeDDualRecipient,
            secret_key_form: EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient,
            pop_form: PopStatementFormDescriptor::AlternativeDDualPop,
            credentials: &[CredentialForm::AlternativeDDualEntitlement],
            envelopes: &[EnvelopeProductFormDescriptor::AlternativeDDualEntitlement],
            wrap_coins: &[WrapCoinsFormDescriptor::AlternativeDDualEntitlement],
            commit_modes: entitlement_only_modes,
            chain_forms: both_chains,
            kdfs: kmac_only,
            hash_to_scalars: &[SuiteHashToScalarIdentifier::CShake256Wide],
        },
        ExpectedRecipientProjection {
            member: EnvelopeIdentifier::ElgamalBls12_381Arkworks,
            algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            capability: AlgebraicCapabilityChoice::Bls12_381,
            construction: SuiteEnvelopeConstructionIdentifier::PairingElGamal,
            statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            did_suite: None,
            public_key_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            secret_key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
            pop_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
            credentials: &[
                CredentialForm::BonehBoyenBls12_381Asset,
                CredentialForm::BonehBoyenBls12_381Entitlement,
            ],
            envelopes: &[
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            ],
            wrap_coins: &[
                WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            ],
            commit_modes: asset_commit_modes,
            chain_forms: evm_only,
            kdfs: both_kdfs,
            hash_to_scalars: &[SuiteHashToScalarIdentifier::Keccak256],
        },
        ExpectedRecipientProjection {
            member: EnvelopeIdentifier::ElgamalBls12_381Halo2curves,
            algebra: EnvelopeAlgebraIdentifier::ElGamalBls12_381,
            capability: AlgebraicCapabilityChoice::Bls12_381,
            construction: SuiteEnvelopeConstructionIdentifier::PairingElGamal,
            statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            did_suite: None,
            public_key_form: EnvelopePublicKeyFormDescriptor::ElGamalBls12_381Recipient,
            secret_key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient,
            pop_form: PopStatementFormDescriptor::SchnorrBls12_381Pop,
            credentials: &[
                CredentialForm::BonehBoyenBls12_381Asset,
                CredentialForm::BonehBoyenBls12_381Entitlement,
            ],
            envelopes: &[
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            ],
            wrap_coins: &[
                WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            ],
            commit_modes: asset_commit_modes,
            chain_forms: evm_only,
            kdfs: both_kdfs,
            hash_to_scalars: &[SuiteHashToScalarIdentifier::Keccak256],
        },
        ExpectedRecipientProjection {
            member: EnvelopeIdentifier::ElgamalBn254Arkworks,
            algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
            capability: AlgebraicCapabilityChoice::Bn254,
            construction: SuiteEnvelopeConstructionIdentifier::PairingElGamal,
            statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            did_suite: None,
            public_key_form: EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
            secret_key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
            pop_form: PopStatementFormDescriptor::SchnorrBn254Pop,
            credentials: &[
                CredentialForm::BonehBoyenBn254Asset,
                CredentialForm::BonehBoyenBn254Entitlement,
            ],
            envelopes: &[
                EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
                EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal,
            ],
            wrap_coins: &[
                WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal,
                WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal,
            ],
            commit_modes: asset_commit_modes,
            chain_forms: evm_only,
            kdfs: both_kdfs,
            hash_to_scalars: &[SuiteHashToScalarIdentifier::Keccak256],
        },
        ExpectedRecipientProjection {
            member: EnvelopeIdentifier::ElgamalBn254Halo2curves,
            algebra: EnvelopeAlgebraIdentifier::ElGamalBn254,
            capability: AlgebraicCapabilityChoice::Bn254,
            construction: SuiteEnvelopeConstructionIdentifier::PairingElGamal,
            statement_form: CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            did_suite: None,
            public_key_form: EnvelopePublicKeyFormDescriptor::ElGamalBn254Recipient,
            secret_key_form: EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient,
            pop_form: PopStatementFormDescriptor::SchnorrBn254Pop,
            credentials: &[
                CredentialForm::BonehBoyenBn254Asset,
                CredentialForm::BonehBoyenBn254Entitlement,
            ],
            envelopes: &[
                EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
                EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal,
            ],
            wrap_coins: &[
                WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal,
                WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal,
            ],
            commit_modes: asset_commit_modes,
            chain_forms: evm_only,
            kdfs: both_kdfs,
            hash_to_scalars: &[SuiteHashToScalarIdentifier::Keccak256],
        },
    ];

    for row in rows {
        // Act
        let ops = row.member.operation_declarations();

        // Assert
        assert_eq!(row.member.envelope_algebra(), row.algebra);
        assert_eq!(
            row.member.channel_role(),
            EnvelopeChannelRole::RecipientDelivery
        );
        assert_eq!(row.member.capability_choice(), Some(row.capability));
        assert_eq!(
            row.member.suite_envelope_construction(),
            Some(row.construction)
        );
        assert_eq!(
            row.member.compatibility_statement_form(),
            Some(row.statement_form)
        );
        assert_eq!(row.member.pairwise_hpke_kem_id(), None);
        assert_eq!(row.member.did_key_agreement_suite(), row.did_suite);
        assert_eq!(row.member.public_key_form(), row.public_key_form);
        assert_eq!(row.member.secret_key_form(), row.secret_key_form);
        assert_eq!(row.member.pop_statement_form(), row.pop_form);
        assert_eq!(
            row.member.secret_key_material_kind(),
            SecretMaterialKind::RecipientEnvelopeSecret
        );
        assert_eq!(
            row.member.secret_key_custody_class(),
            SecretCustodyClass::CustodyProtected
        );
        assert_eq!(row.member.accepted_credential_forms(), row.credentials);
        assert_eq!(row.member.accepted_envelope_forms(), row.envelopes);
        assert_eq!(row.member.accepted_wrap_coins_forms(), row.wrap_coins);
        assert_eq!(row.member.accepted_wrap_commit_modes(), row.commit_modes);
        assert_eq!(row.member.admitted_chain_forms(), row.chain_forms);
        assert_eq!(row.member.admitted_suite_kdfs(), row.kdfs);
        assert_eq!(row.member.admitted_hash_to_scalars(), row.hash_to_scalars);
        assert_eq!(ops.len(), 4);
        assert_eq!(
            ops[0].output_slots,
            &[
                EnvelopeOutputSlot::GeneratedPublicKey,
                EnvelopeOutputSlot::GeneratedSecretKey,
                EnvelopeOutputSlot::RegistrationPop,
            ]
        );
        assert_eq!(
            ops[2].single_use_input_slots,
            &[EnvelopeInputSlot::WrapCoins]
        );
        assert_eq!(
            ops[3].output_slots,
            &[EnvelopeOutputSlot::DecryptedCredential]
        );
    }
} // recipient_delivery_members_project_algebras_forms_custody_collaborators_and_slots

/// Covers: IW-05, BRANCH-MEMBER-PROJECTIONS-PAIRWISE-PAIRING
/// Contract: Q17g pairwise EnvelopeIdentifier members project PairwiseDevicePairing, MemoryOnly EphemeralPairingSecret dk_pair custody, Some(PairwiseHpkeKemId), zero bearer credential forms, and pairwise four-operation slot tables omitting RegistrationPop on GenerateKeys.
/// Arrange: independent expected tuples for MlKem1024 and MlKem1024P384.
/// Act: evaluate all projection methods on MlKem1024 and MlKem1024P384.
/// Assert: both project PairwiseDevicePairing, MemoryOnly EphemeralPairingSecret, None for recipient suite fields, empty accepted_credential_forms, OutputEmission-only commit modes, [Evm, ChainPq], [Kmac256], empty hash-to-scalars, and two-output GenerateKeys slot tables.
#[test]
fn pairwise_pairing_members_project_ephemeral_memory_only_custody_and_exclude_credentials() {
    // Arrange
    let cases = [
        (
            EnvelopeIdentifier::MlKem1024,
            EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            PairwiseHpkeKemId::PureMlKem1024,
            EnvelopePublicKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral,
            PopStatementFormDescriptor::MlKem1024PairwiseDeviceBinding,
            &[EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync][..],
            &[WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync][..],
        ),
        (
            EnvelopeIdentifier::MlKem1024P384,
            EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            PairwiseHpkeKemId::HybridMlKem1024P384,
            EnvelopePublicKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
            EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral,
            PopStatementFormDescriptor::MlKem1024P384PairwiseDeviceBinding,
            &[EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync][..],
            &[WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync][..],
        ),
    ];

    for (member, algebra, kem_id, pk_form, sk_form, pop_form, env_forms, coin_forms) in cases {
        // Act
        let ops = member.operation_declarations();

        // Assert
        assert_eq!(member.envelope_algebra(), algebra);
        assert_eq!(
            member.channel_role(),
            EnvelopeChannelRole::PairwiseDevicePairing
        );
        assert_eq!(member.capability_choice(), None);
        assert_eq!(member.suite_envelope_construction(), None);
        assert_eq!(member.compatibility_statement_form(), None);
        assert_eq!(member.pairwise_hpke_kem_id(), Some(kem_id));
        assert_eq!(
            member.did_key_agreement_suite(),
            Some(DidKeyAgreementSuiteIdentifier::MultikeyMlKem1024)
        );
        assert_eq!(member.public_key_form(), pk_form);
        assert_eq!(member.secret_key_form(), sk_form);
        assert_eq!(member.pop_statement_form(), pop_form);
        assert_eq!(
            member.secret_key_material_kind(),
            SecretMaterialKind::EphemeralPairingSecret
        );
        assert_eq!(
            member.secret_key_custody_class(),
            SecretCustodyClass::MemoryOnly
        );
        assert!(member.accepted_credential_forms().is_empty());
        assert_eq!(member.accepted_envelope_forms(), env_forms);
        assert_eq!(member.accepted_wrap_coins_forms(), coin_forms);
        assert_eq!(
            member.accepted_wrap_commit_modes(),
            &[SingleUseCommitMode::OutputEmission]
        );
        assert_eq!(
            member.admitted_chain_forms(),
            &[
                SuiteChainFormsIdentifier::Evm,
                SuiteChainFormsIdentifier::ChainPq,
            ]
        );
        assert_eq!(member.admitted_suite_kdfs(), &[SuiteKdfIdentifier::Kmac256]);
        assert!(member.admitted_hash_to_scalars().is_empty());
        assert_eq!(ops.len(), 4);
        assert_eq!(
            ops[0].output_slots,
            &[
                EnvelopeOutputSlot::GeneratedPublicKey,
                EnvelopeOutputSlot::GeneratedSecretKey,
            ]
        );
        assert_eq!(
            ops[0].cross_slot_relations,
            &[EnvelopeCrossSlotRelation::PairwiseAnchorsRequireInitialMlDsa87]
        );
        assert_eq!(
            ops[2].single_use_input_slots,
            &[EnvelopeInputSlot::WrapCoins]
        );
        assert_eq!(
            ops[3].output_slots,
            &[EnvelopeOutputSlot::SyncedEnvelopeSecrets]
        );
    }
} // pairwise_pairing_members_project_ephemeral_memory_only_custody_and_exclude_credentials
