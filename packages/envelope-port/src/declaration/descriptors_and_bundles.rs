//! Effect-posture, finality-mode, and crash-repetition identifier implementations, auxiliary output form-descriptor projections, stage bundle projections, and [`EnvelopeDeclaredEffect`] projections for [`super`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::identifiers::{admit_by_name, admit_by_wire_code, impl_closed_u8_identifier_admissions};
use super::interface::{
    EnvelopeChannelRole, EnvelopeCrashRepetitionPolicy,
    EnvelopeCrashRepetitionPolicyAdmissionReturn, EnvelopeDeclarationDomain,
    EnvelopeDeclarationError, EnvelopeDeclaredEffect, EnvelopeEffectPosture,
    EnvelopeEffectPostureAdmissionReturn, EnvelopeFinalityMode,
    EnvelopeFinalityModeAdmissionReturn, EnvelopeInputForms, EnvelopeOperation,
    EnvelopeOutputForms, EnvelopeStagePlanParams, MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
    MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES, PairwiseSyncedSecretsFormDescriptor,
    PairwiseSyncedSecretsFormDescriptorAdmissionReturn, VerifiedPopFormDescriptor,
};

impl EnvelopeEffectPosture {
    /// Complete ordered array of both closed [`EnvelopeEffectPosture`] variants.
    pub const ALL: [Self; 2] = [Self::StatelessInProcess, Self::Irreversible];

    /// Total canonical lowercase snake-case spelling for this effect posture.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::StatelessInProcess => "stateless_in_process",
            Self::Irreversible => "irreversible",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::StatelessInProcess => 1,
            Self::Irreversible => 2,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeEffectPosture,
    EnvelopeEffectPostureAdmissionReturn,
    EnvelopeDeclarationDomain::EffectPosture
);

impl EnvelopeFinalityMode {
    /// Complete ordered array of all `3` closed [`EnvelopeFinalityMode`] variants.
    pub const ALL: [Self; 3] = [Self::Compensable, Self::Resumable, Self::Terminal];

    /// Total canonical lowercase snake-case spelling for this finality mode.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Compensable => "compensable",
            Self::Resumable => "resumable",
            Self::Terminal => "terminal",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8..=3_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::Compensable => 1,
            Self::Resumable => 2,
            Self::Terminal => 3,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeFinalityMode,
    EnvelopeFinalityModeAdmissionReturn,
    EnvelopeDeclarationDomain::FinalityMode
);

impl EnvelopeCrashRepetitionPolicy {
    /// Complete ordered array of both closed [`EnvelopeCrashRepetitionPolicy`] variants.
    pub const ALL: [Self; 2] = [
        Self::DeterministicReplaySafe,
        Self::SingleUseWrapCoinsGuarded,
    ];

    /// Total canonical lowercase snake-case spelling for this crash-repetition policy.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::DeterministicReplaySafe => "deterministic_replay_safe",
            Self::SingleUseWrapCoinsGuarded => "single_use_wrap_coins_guarded",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`, `2_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::DeterministicReplaySafe => 1,
            Self::SingleUseWrapCoinsGuarded => 2,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    EnvelopeCrashRepetitionPolicy,
    EnvelopeCrashRepetitionPolicyAdmissionReturn,
    EnvelopeDeclarationDomain::CrashRepetition
);

impl PairwiseSyncedSecretsFormDescriptor {
    /// Complete ordered array of all closed [`PairwiseSyncedSecretsFormDescriptor`] variants.
    pub const ALL: [Self; 1] = [Self::RecipientEnvelopeSecretBundle];

    /// Total canonical lowercase snake-case spelling (`"pairwise_synced_recipient_envelope_secrets"`).
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::RecipientEnvelopeSecretBundle => "pairwise_synced_recipient_envelope_secrets",
        }
    }

    /// Distinct nonzero `u8` wire code (`1_u8`).
    #[must_use]
    pub const fn wire_code(self) -> u8 {
        match self {
            Self::RecipientEnvelopeSecretBundle => 1,
        }
    }

    /// Projects the synced [`SecretMaterialKind`] (`RecipientEnvelopeSecret`).
    #[must_use]
    pub const fn material_kind(self) -> SecretMaterialKind {
        match self {
            Self::RecipientEnvelopeSecretBundle => SecretMaterialKind::RecipientEnvelopeSecret,
        }
    }

    /// Projects the synced [`SecretCustodyClass`] (`CustodyProtected`).
    #[must_use]
    pub const fn custody_class(self) -> SecretCustodyClass {
        match self {
            Self::RecipientEnvelopeSecretBundle => SecretCustodyClass::CustodyProtected,
        }
    }

    /// Returns the inclusive minimum plaintext byte length (`16`).
    #[must_use]
    pub const fn min_byte_length(self) -> usize {
        match self {
            Self::RecipientEnvelopeSecretBundle => MIN_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
        }
    }

    /// Returns the inclusive maximum plaintext byte length (`262_128`).
    #[must_use]
    pub const fn max_byte_length(self) -> usize {
        match self {
            Self::RecipientEnvelopeSecretBundle => MAX_PAIRWISE_PLAINTEXT_SECRETS_BYTES,
        }
    }
}

impl_closed_u8_identifier_admissions!(
    PairwiseSyncedSecretsFormDescriptor,
    PairwiseSyncedSecretsFormDescriptorAdmissionReturn,
    EnvelopeDeclarationDomain::SyncedSecretsForm
);

impl VerifiedPopFormDescriptor {
    /// Projects the [`EnvelopeChannelRole`] owning this verified PoP binding.
    #[must_use]
    pub const fn channel_role(self) -> EnvelopeChannelRole {
        match self {
            Self::RecipientRegistration { .. } => EnvelopeChannelRole::RecipientDelivery,
            Self::PairwiseDeviceBinding { .. } => EnvelopeChannelRole::PairwiseDevicePairing,
        }
    }

    /// Projects the verified [`EnvelopeAlgebraIdentifier`] (delegating `PairwiseDeviceBinding` to [`super::interface::PairwiseHpkeKemId::envelope_algebra`]).
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        match self {
            Self::RecipientRegistration { algebra, .. } => algebra,
            Self::PairwiseDeviceBinding { hpke_kem_id, .. } => hpke_kem_id.envelope_algebra(),
        }
    }
}

impl EnvelopeStagePlanParams {
    /// Projects the [`EnvelopeOperation`] governed by this stage plan-parameter bundle.
    #[must_use]
    pub const fn operation(&self) -> EnvelopeOperation {
        match self {
            Self::RecipientGenerateKeys(_) | Self::PairwiseGenerateKeys(_) => {
                EnvelopeOperation::GenerateKeys
            }
            Self::RecipientVerifyPop(_) | Self::PairwiseVerifyPop(_) => {
                EnvelopeOperation::VerifyPop
            }
            Self::RecipientWrap(_) | Self::PairwiseWrap(_) => EnvelopeOperation::Wrap,
            Self::RecipientUnwrap(_) | Self::PairwiseUnwrap(_) => EnvelopeOperation::Unwrap,
        }
    }

    /// Projects the [`EnvelopeChannelRole`] governed by this stage plan-parameter bundle.
    #[must_use]
    pub const fn channel_role(&self) -> EnvelopeChannelRole {
        match self {
            Self::RecipientGenerateKeys(_)
            | Self::RecipientVerifyPop(_)
            | Self::RecipientWrap(_)
            | Self::RecipientUnwrap(_) => EnvelopeChannelRole::RecipientDelivery,
            Self::PairwiseGenerateKeys(_)
            | Self::PairwiseVerifyPop(_)
            | Self::PairwiseWrap(_)
            | Self::PairwiseUnwrap(_) => EnvelopeChannelRole::PairwiseDevicePairing,
        }
    }
}

impl EnvelopeInputForms {
    /// Projects the [`EnvelopeOperation`] governed by this input-form bundle.
    #[must_use]
    pub const fn operation(&self) -> EnvelopeOperation {
        match self {
            Self::RecipientGenerateKeys(_) | Self::PairwiseGenerateKeys(_) => {
                EnvelopeOperation::GenerateKeys
            }
            Self::RecipientVerifyPop(_) | Self::PairwiseVerifyPop(_) => {
                EnvelopeOperation::VerifyPop
            }
            Self::RecipientWrap(_) | Self::PairwiseWrap(_) => EnvelopeOperation::Wrap,
            Self::RecipientUnwrap(_) | Self::PairwiseUnwrap(_) => EnvelopeOperation::Unwrap,
        }
    }

    /// Projects the [`EnvelopeChannelRole`] governed by this input-form bundle.
    #[must_use]
    pub const fn channel_role(&self) -> EnvelopeChannelRole {
        match self {
            Self::RecipientGenerateKeys(_)
            | Self::RecipientVerifyPop(_)
            | Self::RecipientWrap(_)
            | Self::RecipientUnwrap(_) => EnvelopeChannelRole::RecipientDelivery,
            Self::PairwiseGenerateKeys(_)
            | Self::PairwiseVerifyPop(_)
            | Self::PairwiseWrap(_)
            | Self::PairwiseUnwrap(_) => EnvelopeChannelRole::PairwiseDevicePairing,
        }
    }
}

impl EnvelopeOutputForms {
    /// Projects the [`EnvelopeOperation`] governed by this output-form bundle.
    #[must_use]
    pub const fn operation(&self) -> EnvelopeOperation {
        match self {
            Self::RecipientGenerateKeys(_) | Self::PairwiseGenerateKeys(_) => {
                EnvelopeOperation::GenerateKeys
            }
            Self::RecipientVerifyPop(_) | Self::PairwiseVerifyPop(_) => {
                EnvelopeOperation::VerifyPop
            }
            Self::RecipientWrap(_) | Self::PairwiseWrap(_) => EnvelopeOperation::Wrap,
            Self::RecipientUnwrap(_) | Self::PairwiseUnwrap(_) => EnvelopeOperation::Unwrap,
        }
    }

    /// Projects the [`EnvelopeChannelRole`] governed by this output-form bundle.
    #[must_use]
    pub const fn channel_role(&self) -> EnvelopeChannelRole {
        match self {
            Self::RecipientGenerateKeys(_)
            | Self::RecipientVerifyPop(_)
            | Self::RecipientWrap(_)
            | Self::RecipientUnwrap(_) => EnvelopeChannelRole::RecipientDelivery,
            Self::PairwiseGenerateKeys(_)
            | Self::PairwiseVerifyPop(_)
            | Self::PairwiseWrap(_)
            | Self::PairwiseUnwrap(_) => EnvelopeChannelRole::PairwiseDevicePairing,
        }
    }
}

impl EnvelopeDeclaredEffect {
    /// Projects the closed [`EnvelopeEffectPosture`] identifier.
    #[must_use]
    pub const fn effect_posture(self) -> EnvelopeEffectPosture {
        match self {
            Self::StatelessInProcess => EnvelopeEffectPosture::StatelessInProcess,
            Self::Irreversible { .. } => EnvelopeEffectPosture::Irreversible,
        }
    }

    /// Returns `true` when this declaration performs an irreversible side effect.
    #[must_use]
    pub const fn performs_irreversible_effect(self) -> bool {
        match self {
            Self::StatelessInProcess => false,
            Self::Irreversible { .. } => true,
        }
    }

    /// Projects the [`EnvelopeFinalityMode`], or `None` when stateless in-process.
    #[must_use]
    pub const fn finality_mode(self) -> Option<EnvelopeFinalityMode> {
        match self {
            Self::StatelessInProcess => None,
            Self::Irreversible { finality_mode, .. } => Some(finality_mode),
        }
    }

    /// Reports whether a post-admission refusal can follow the member's own irreversible effect (`false` when stateless).
    #[must_use]
    pub const fn refusal_can_follow_own_effect(self) -> bool {
        match self {
            Self::StatelessInProcess => false,
            Self::Irreversible {
                refusal_can_follow_own_effect,
                ..
            } => refusal_can_follow_own_effect,
        }
    }
}
