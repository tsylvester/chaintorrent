//! [`EnvelopeIdentifier`] algebra/role/suite/form/custody projections, compatibility predicates, and [`EnvelopeIdentifier::declaration_params`] assembly for [`super`].

use std::collections::BTreeSet;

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

use super::interface::{
    EnvelopeChannelRole, EnvelopeCrashRepetitionPolicy, EnvelopeDeclaredEffect, EnvelopeIdentifier,
    EnvelopeMemberDeclarationConstructorParams, EnvelopeOperationSlotDeclaration,
    MAX_KEY_GENERATION_SEED_BYTES, MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    MIN_KEY_GENERATION_SEED_BYTES, MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES, PairwiseHpkeKemId,
};
use super::operation_tables::{PAIRWISE_OPERATION_DECLARATIONS, RECIPIENT_OPERATION_DECLARATIONS};

impl EnvelopeIdentifier {
    /// Projects the [`EnvelopeAlgebraIdentifier`] implemented by this concrete member.
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        match self {
            Self::MlweCat5 => EnvelopeAlgebraIdentifier::ModuleLweCat5,
            Self::MlweCat3 => EnvelopeAlgebraIdentifier::ModuleLweCat3,
            Self::MlKem1024 => EnvelopeAlgebraIdentifier::MlKem1024Pairwise,
            Self::MlKem1024P384 => EnvelopeAlgebraIdentifier::MlKem1024P384Pairwise,
            Self::DualMlweElgamalBls12_381 => EnvelopeAlgebraIdentifier::DualModuleLweBls12_381,
            Self::ElgamalBls12_381Arkworks | Self::ElgamalBls12_381Halo2curves => {
                EnvelopeAlgebraIdentifier::ElGamalBls12_381
            }
            Self::ElgamalBn254Arkworks | Self::ElgamalBn254Halo2curves => {
                EnvelopeAlgebraIdentifier::ElGamalBn254
            }
        }
    }

    /// Projects the [`EnvelopeChannelRole`] (`RecipientDelivery` vs `PairwiseDevicePairing`).
    #[must_use]
    pub const fn channel_role(self) -> EnvelopeChannelRole {
        match self {
            Self::MlweCat5
            | Self::MlweCat3
            | Self::DualMlweElgamalBls12_381
            | Self::ElgamalBls12_381Arkworks
            | Self::ElgamalBls12_381Halo2curves
            | Self::ElgamalBn254Arkworks
            | Self::ElgamalBn254Halo2curves => EnvelopeChannelRole::RecipientDelivery,
            Self::MlKem1024 | Self::MlKem1024P384 => EnvelopeChannelRole::PairwiseDevicePairing,
        }
    }

    /// Projects the recipient [`AlgebraicCapabilityChoice`], or `None` on `Q17g` pairwise members.
    #[must_use]
    pub const fn capability_choice(self) -> Option<AlgebraicCapabilityChoice> {
        self.envelope_algebra().capability_choice()
    }

    /// Projects the [`SuiteEnvelopeConstructionIdentifier`], or `None` on `Q17g` pairwise members.
    #[must_use]
    pub const fn suite_envelope_construction(self) -> Option<SuiteEnvelopeConstructionIdentifier> {
        match self {
            Self::MlweCat5 | Self::MlweCat3 => {
                Some(SuiteEnvelopeConstructionIdentifier::MlweEnvelope)
            }
            Self::DualMlweElgamalBls12_381 => {
                Some(SuiteEnvelopeConstructionIdentifier::AlternativeDDualMlweElGamal)
            }
            Self::ElgamalBls12_381Arkworks
            | Self::ElgamalBls12_381Halo2curves
            | Self::ElgamalBn254Arkworks
            | Self::ElgamalBn254Halo2curves => {
                Some(SuiteEnvelopeConstructionIdentifier::PairingElGamal)
            }
            Self::MlKem1024 | Self::MlKem1024P384 => None,
        }
    }

    /// Projects the [`CompatibilityStatementFormDescriptor`], or `None` on `Q17g` pairwise members.
    #[must_use]
    pub const fn compatibility_statement_form(
        self,
    ) -> Option<CompatibilityStatementFormDescriptor> {
        match self.capability_choice() {
            Some(choice) => {
                Some(CompatibilityStatementFormDescriptor::from_capability_choice(choice))
            }
            None => None,
        }
    }

    /// Projects the [`PairwiseHpkeKemId`] on `Q17g` pairwise members, or `None` on recipient delivery members.
    #[must_use]
    pub const fn pairwise_hpke_kem_id(self) -> Option<PairwiseHpkeKemId> {
        match self {
            Self::MlKem1024 => Some(PairwiseHpkeKemId::PureMlKem1024),
            Self::MlKem1024P384 => Some(PairwiseHpkeKemId::HybridMlKem1024P384),
            Self::MlweCat5
            | Self::MlweCat3
            | Self::DualMlweElgamalBls12_381
            | Self::ElgamalBls12_381Arkworks
            | Self::ElgamalBls12_381Halo2curves
            | Self::ElgamalBn254Arkworks
            | Self::ElgamalBn254Halo2curves => None,
        }
    }

    /// Projects the `W3C Controlled Identifiers v1.0` `keyAgreement` [`DidKeyAgreementSuiteIdentifier`], or `None` on classical `ElGamal`.
    #[must_use]
    pub const fn did_key_agreement_suite(self) -> Option<DidKeyAgreementSuiteIdentifier> {
        self.envelope_algebra().did_key_agreement_suite()
    }

    /// Projects the unique [`EnvelopePublicKeyFormDescriptor`] for this member.
    #[must_use]
    pub const fn public_key_form(self) -> EnvelopePublicKeyFormDescriptor {
        EnvelopePublicKeyFormDescriptor::from_algebra(self.envelope_algebra())
    }

    /// Projects the unique [`EnvelopeSecretKeyFormDescriptor`] for this member.
    #[must_use]
    pub const fn secret_key_form(self) -> EnvelopeSecretKeyFormDescriptor {
        EnvelopeSecretKeyFormDescriptor::from_algebra(self.envelope_algebra())
    }

    /// Projects the unique [`PopStatementFormDescriptor`] for this member.
    #[must_use]
    pub const fn pop_statement_form(self) -> PopStatementFormDescriptor {
        PopStatementFormDescriptor::from_algebra(self.envelope_algebra())
    }

    /// Projects the [`SecretMaterialKind`] required for secret keys of this member (`RecipientEnvelopeSecret` vs `EphemeralPairingSecret`).
    #[must_use]
    pub const fn secret_key_material_kind(self) -> SecretMaterialKind {
        self.envelope_algebra().secret_key_material_kind()
    }

    /// Projects the [`SecretCustodyClass`] required for secret keys of this member (`CustodyProtected` vs `MemoryOnly` per `IW-05`).
    #[must_use]
    pub const fn secret_key_custody_class(self) -> SecretCustodyClass {
        self.secret_key_material_kind().custody_class()
    }

    /// Returns the static slice of bearer [`CredentialForm`] variants admitted by this member (`&[]` on `Q17g` pairwise members).
    #[must_use]
    pub const fn accepted_credential_forms(self) -> &'static [CredentialForm] {
        match self {
            Self::MlweCat5 => &[CredentialForm::C12MpCat5Asset],
            Self::MlweCat3 => &[CredentialForm::C12MpCat3Asset],
            Self::DualMlweElgamalBls12_381 => &[CredentialForm::AlternativeDDualEntitlement],
            Self::ElgamalBls12_381Arkworks | Self::ElgamalBls12_381Halo2curves => &[
                CredentialForm::BonehBoyenBls12_381Asset,
                CredentialForm::BonehBoyenBls12_381Entitlement,
            ],
            Self::ElgamalBn254Arkworks | Self::ElgamalBn254Halo2curves => &[
                CredentialForm::BonehBoyenBn254Asset,
                CredentialForm::BonehBoyenBn254Entitlement,
            ],
            Self::MlKem1024 | Self::MlKem1024P384 => &[],
        }
    }

    /// Returns the static slice of [`EnvelopeProductFormDescriptor`] variants emitted and unwrapped by this member.
    #[must_use]
    pub const fn accepted_envelope_forms(self) -> &'static [EnvelopeProductFormDescriptor] {
        match self {
            Self::MlweCat5 => &[EnvelopeProductFormDescriptor::C12MpCat5AssetMlwe],
            Self::MlweCat3 => &[EnvelopeProductFormDescriptor::C12MpCat3AssetMlwe],
            Self::DualMlweElgamalBls12_381 => {
                &[EnvelopeProductFormDescriptor::AlternativeDDualEntitlement]
            }
            Self::ElgamalBls12_381Arkworks | Self::ElgamalBls12_381Halo2curves => &[
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                EnvelopeProductFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            ],
            Self::ElgamalBn254Arkworks | Self::ElgamalBn254Halo2curves => &[
                EnvelopeProductFormDescriptor::BonehBoyenBn254AssetElGamal,
                EnvelopeProductFormDescriptor::BonehBoyenBn254EntitlementElGamal,
            ],
            Self::MlKem1024 => &[EnvelopeProductFormDescriptor::MlKem1024PairwiseSecretSync],
            Self::MlKem1024P384 => {
                &[EnvelopeProductFormDescriptor::MlKem1024P384PairwiseSecretSync]
            }
        }
    }

    /// Returns the static slice of single-use [`WrapCoinsFormDescriptor`] variants consumed by this member.
    #[must_use]
    pub const fn accepted_wrap_coins_forms(self) -> &'static [WrapCoinsFormDescriptor] {
        match self {
            Self::MlweCat5 => &[WrapCoinsFormDescriptor::C12MpCat5AssetMlwe],
            Self::MlweCat3 => &[WrapCoinsFormDescriptor::C12MpCat3AssetMlwe],
            Self::DualMlweElgamalBls12_381 => {
                &[WrapCoinsFormDescriptor::AlternativeDDualEntitlement]
            }
            Self::ElgamalBls12_381Arkworks | Self::ElgamalBls12_381Halo2curves => &[
                WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal,
                WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal,
            ],
            Self::ElgamalBn254Arkworks | Self::ElgamalBn254Halo2curves => &[
                WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal,
                WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal,
            ],
            Self::MlKem1024 => &[WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync],
            Self::MlKem1024P384 => &[WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync],
        }
    }

    /// Returns the static slice of [`SingleUseCommitMode`] values admitted on `wrap` (`OutputEmission` alone on entitlement-only `DualMlweElgamalBls12_381` and `Q17g` pairwise members).
    #[must_use]
    pub const fn accepted_wrap_commit_modes(self) -> &'static [SingleUseCommitMode] {
        match self {
            Self::MlweCat5
            | Self::MlweCat3
            | Self::ElgamalBls12_381Arkworks
            | Self::ElgamalBls12_381Halo2curves
            | Self::ElgamalBn254Arkworks
            | Self::ElgamalBn254Halo2curves => &[
                SingleUseCommitMode::OutputEmission,
                SingleUseCommitMode::HolderAssistedGrantEmission,
            ],
            Self::DualMlweElgamalBls12_381 | Self::MlKem1024 | Self::MlKem1024P384 => {
                &[SingleUseCommitMode::OutputEmission]
            }
        }
    }

    /// Returns the static slice of [`SuiteChainFormsIdentifier`] profiles admitted by this member.
    #[must_use]
    pub const fn admitted_chain_forms(self) -> &'static [SuiteChainFormsIdentifier] {
        match self {
            Self::MlweCat5
            | Self::MlweCat3
            | Self::DualMlweElgamalBls12_381
            | Self::MlKem1024
            | Self::MlKem1024P384 => &[
                SuiteChainFormsIdentifier::Evm,
                SuiteChainFormsIdentifier::ChainPq,
            ],
            Self::ElgamalBls12_381Arkworks
            | Self::ElgamalBls12_381Halo2curves
            | Self::ElgamalBn254Arkworks
            | Self::ElgamalBn254Halo2curves => &[SuiteChainFormsIdentifier::Evm],
        }
    }

    /// Returns the static slice of [`SuiteKdfIdentifier`] collaborators admitted by this member.
    #[must_use]
    pub const fn admitted_suite_kdfs(self) -> &'static [SuiteKdfIdentifier] {
        match self {
            Self::MlweCat5
            | Self::MlweCat3
            | Self::DualMlweElgamalBls12_381
            | Self::MlKem1024
            | Self::MlKem1024P384 => &[SuiteKdfIdentifier::Kmac256],
            Self::ElgamalBls12_381Arkworks
            | Self::ElgamalBls12_381Halo2curves
            | Self::ElgamalBn254Arkworks
            | Self::ElgamalBn254Halo2curves => {
                &[SuiteKdfIdentifier::Kmac256, SuiteKdfIdentifier::Blake3Keyed]
            }
        }
    }

    /// Returns the static slice of [`SuiteHashToScalarIdentifier`] pairing collaborators admitted by this member.
    #[must_use]
    pub const fn admitted_hash_to_scalars(self) -> &'static [SuiteHashToScalarIdentifier] {
        match self {
            Self::MlweCat5 | Self::MlweCat3 | Self::MlKem1024 | Self::MlKem1024P384 => &[],
            Self::DualMlweElgamalBls12_381 => &[SuiteHashToScalarIdentifier::CShake256Wide],
            Self::ElgamalBls12_381Arkworks
            | Self::ElgamalBls12_381Halo2curves
            | Self::ElgamalBn254Arkworks
            | Self::ElgamalBn254Halo2curves => &[SuiteHashToScalarIdentifier::Keccak256],
        }
    }

    /// Returns the static four-operation slot, relation, and output-inheritance table for this member's channel role.
    #[must_use]
    pub const fn operation_declarations(self) -> &'static [EnvelopeOperationSlotDeclaration] {
        match self.channel_role() {
            EnvelopeChannelRole::RecipientDelivery => &RECIPIENT_OPERATION_DECLARATIONS,
            EnvelopeChannelRole::PairwiseDevicePairing => &PAIRWISE_OPERATION_DECLARATIONS,
        }
    }

    /// Checks whether `credential_form` is compatible with this member's envelope algebra (`CR-04`, `IW-05`, `S32`).
    #[must_use]
    pub const fn admits_credential_form(self, credential_form: CredentialForm) -> bool {
        self.envelope_algebra()
            .admits_credential_form(credential_form)
    }

    /// Checks whether `chain_forms` is admitted for this member, refusing purely classical `ElGamal` on `ChainPq` (`LC-08`, `IW-05`, `S32`).
    #[must_use]
    pub const fn admits_chain_forms(self, chain_forms: SuiteChainFormsIdentifier) -> bool {
        match self.capability_choice() {
            Some(choice) => chain_forms.admits_capability_choice(choice),
            None => match chain_forms {
                SuiteChainFormsIdentifier::Evm | SuiteChainFormsIdentifier::ChainPq => true,
            },
        }
    }

    /// Assembles canonical [`EnvelopeMemberDeclarationConstructorParams`] from this member's deterministic projections.
    #[must_use]
    pub fn declaration_params(self) -> EnvelopeMemberDeclarationConstructorParams {
        let pairwise_synced_secret_material_kind = match self.channel_role() {
            EnvelopeChannelRole::RecipientDelivery => None,
            EnvelopeChannelRole::PairwiseDevicePairing => {
                Some(SecretMaterialKind::RecipientEnvelopeSecret)
            }
        };
        let min_pairwise_plaintext_secrets_bytes = match self.channel_role() {
            EnvelopeChannelRole::RecipientDelivery => 0,
            EnvelopeChannelRole::PairwiseDevicePairing => MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
        };
        let max_pairwise_plaintext_secrets_bytes = match self.channel_role() {
            EnvelopeChannelRole::RecipientDelivery => 0,
            EnvelopeChannelRole::PairwiseDevicePairing => MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
        };
        EnvelopeMemberDeclarationConstructorParams {
            identifier: self,
            envelope_algebra: self.envelope_algebra(),
            channel_role: self.channel_role(),
            capability_choice: self.capability_choice(),
            suite_envelope_construction: self.suite_envelope_construction(),
            compatibility_statement_form: self.compatibility_statement_form(),
            pairwise_hpke_kem_id: self.pairwise_hpke_kem_id(),
            did_key_agreement_suite: self.did_key_agreement_suite(),
            public_key_form: self.public_key_form(),
            secret_key_form: self.secret_key_form(),
            secret_key_material_kind: self.secret_key_material_kind(),
            secret_key_custody_class: self.secret_key_custody_class(),
            pop_statement_form: self.pop_statement_form(),
            accepted_seed_material_kinds: BTreeSet::from([
                SecretMaterialKind::DerivedKeyMaterial,
                SecretMaterialKind::EntropyDraw,
            ]),
            min_seed_bytes: MIN_KEY_GENERATION_SEED_BYTES,
            max_seed_bytes: MAX_KEY_GENERATION_SEED_BYTES,
            accepted_credential_forms: self.accepted_credential_forms().iter().copied().collect(),
            accepted_envelope_forms: self.accepted_envelope_forms().iter().copied().collect(),
            accepted_wrap_coins_forms: self.accepted_wrap_coins_forms().iter().copied().collect(),
            accepted_wrap_commit_modes: self.accepted_wrap_commit_modes().iter().copied().collect(),
            pairwise_synced_secret_material_kind,
            min_pairwise_plaintext_secrets_bytes,
            max_pairwise_plaintext_secrets_bytes,
            admitted_chain_forms: self.admitted_chain_forms().iter().copied().collect(),
            admitted_suite_kdfs: self.admitted_suite_kdfs().iter().copied().collect(),
            admitted_hash_to_scalars: self.admitted_hash_to_scalars().iter().copied().collect(),
            operation_declarations: self.operation_declarations().to_vec(),
            declared_effect: EnvelopeDeclaredEffect::StatelessInProcess,
            crash_repetition_policy: EnvelopeCrashRepetitionPolicy::SingleUseWrapCoinsGuarded,
            can_raise_post_admission_refusal: true,
        }
    }
}
