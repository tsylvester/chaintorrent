//! Soundness-profile validation, interval and wrapper descriptor projections, output-form projections, and secret-free error formatting for [`super`].

use std::error::Error;
use std::fmt::{Display, Formatter};

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementVersion, VerifierForm,
};
use protocol_products::deployment_identity::{
    EntitlementIdFormDescriptor, IntervalIndexFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::EnvelopeAlgebraIdentifier;

use super::interface::{
    EXACT_LNP22_NORM_RELAXATION_C_BAR, EXACT_LNP22_NORM_SLACK_ALPHA,
    FORBIDDEN_OUTER_PARALLEL_REPETITIONS, LNP22_QROM_CHALLENGE_DIGEST_BITS,
    LNP22_QROM_FIAT_SHAMIR_ROUNDS, Lnp22QromSoundnessProfile, Lnp22QromSoundnessProfileParams,
    Lnp22QromSoundnessProfileReturn,
};
use super::interface_declarations::{
    DeliveryProofAuthorSecretSlotExpectation, DeliveryProofDeclarationError,
    DeliveryProofIntervalSlotForms, DeliveryProofOutputForm, DeliveryProofWitnessSlotExpectation,
    DeliveryProofWrapCoinsSlotExpectation,
};

impl Lnp22QromSoundnessProfile {
    /// Validates and constructs an [`Lnp22QromSoundnessProfile`] enforcing `c_bar == 1`, `alpha == 1`, `4` rounds, `512` bits, and `0` outer parallel repetitions (`CD-02`, `CR-09`, `X31`).
    pub const fn try_new(
        params: Lnp22QromSoundnessProfileParams,
    ) -> Lnp22QromSoundnessProfileReturn {
        if params.norm_relaxation_c_bar != EXACT_LNP22_NORM_RELAXATION_C_BAR {
            return Err(DeliveryProofDeclarationError::NonUnitLnp22NormRelaxation {
                attempted_c_bar: params.norm_relaxation_c_bar,
            });
        }
        if params.norm_slack_alpha != EXACT_LNP22_NORM_SLACK_ALPHA {
            return Err(DeliveryProofDeclarationError::NonUnitLnp22NormSlack {
                attempted_alpha_slack: params.norm_slack_alpha,
            });
        }
        if params.fiat_shamir_rounds != LNP22_QROM_FIAT_SHAMIR_ROUNDS {
            return Err(
                DeliveryProofDeclarationError::InvalidLnp22FiatShamirRoundCount {
                    expected_rounds: LNP22_QROM_FIAT_SHAMIR_ROUNDS,
                    actual_rounds: params.fiat_shamir_rounds,
                },
            );
        }
        if params.challenge_digest_bits != LNP22_QROM_CHALLENGE_DIGEST_BITS {
            return Err(
                DeliveryProofDeclarationError::InvalidLnp22ChallengeDigestBits {
                    expected_bits: LNP22_QROM_CHALLENGE_DIGEST_BITS,
                    actual_bits: params.challenge_digest_bits,
                },
            );
        }
        if params.outer_parallel_repetitions != FORBIDDEN_OUTER_PARALLEL_REPETITIONS {
            return Err(
                DeliveryProofDeclarationError::OuterParallelRepetitionForbidden {
                    attempted_repetitions: params.outer_parallel_repetitions,
                },
            );
        }
        Ok(Self {
            norm_relaxation_c_bar: params.norm_relaxation_c_bar,
            norm_slack_alpha: params.norm_slack_alpha,
            fiat_shamir_rounds: params.fiat_shamir_rounds,
            challenge_digest_bits: params.challenge_digest_bits,
            outer_parallel_repetitions: params.outer_parallel_repetitions,
        })
    }

    /// Returns the validated unit norm-lifting relaxation constant `c_bar` (`1_u8`).
    #[must_use]
    pub const fn norm_relaxation_c_bar(self) -> u8 {
        self.norm_relaxation_c_bar
    }

    /// Returns the validated unit binary-decomposition norm-slack constant `alpha` (`1_u8`).
    #[must_use]
    pub const fn norm_slack_alpha(self) -> u8 {
        self.norm_slack_alpha
    }

    /// Returns the validated round-chained QROM Fiat-Shamir round count (`4_u8`).
    #[must_use]
    pub const fn fiat_shamir_rounds(self) -> u8 {
        self.fiat_shamir_rounds
    }

    /// Returns the validated `cSHAKE256-512` challenge digest width in bits (`512_u16`).
    #[must_use]
    pub const fn challenge_digest_bits(self) -> u16 {
        self.challenge_digest_bits
    }

    /// Returns the validated outer parallel repetition count (`0_u8`).
    #[must_use]
    pub const fn outer_parallel_repetitions(self) -> u8 {
        self.outer_parallel_repetitions
    }
}

pub(super) const fn interval_slot_forms_for_purpose(
    purpose: DeliveryPurpose,
) -> DeliveryProofIntervalSlotForms {
    match purpose {
        DeliveryPurpose::Mint => DeliveryProofIntervalSlotForms {
            old_interval_form: IntervalIndexFormDescriptor::GenesisZero,
            new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
        },
        DeliveryPurpose::Grant => DeliveryProofIntervalSlotForms {
            old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
            new_interval_form: IntervalIndexFormDescriptor::GenesisZero,
        },
        DeliveryPurpose::Resale | DeliveryPurpose::Replacement => DeliveryProofIntervalSlotForms {
            old_interval_form: IntervalIndexFormDescriptor::UnconstrainedU64,
            new_interval_form: IntervalIndexFormDescriptor::PostGenesisPositive,
        },
    }
}

const fn secret_form_for_material_kind(
    material_kind: SecretMaterialKind,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    match material_kind {
        SecretMaterialKind::IdentitySigningKey => SecretFormDescriptor::IdentitySigningKey {
            declared_byte_length,
        },
        SecretMaterialKind::PostQuantumAnchorKey => SecretFormDescriptor::PostQuantumAnchorKey {
            declared_byte_length,
        },
        SecretMaterialKind::RecipientEnvelopeSecret => {
            SecretFormDescriptor::RecipientEnvelopeSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::IssuanceSecret => SecretFormDescriptor::IssuanceSecret {
            declared_byte_length,
        },
        SecretMaterialKind::HolderSeed => SecretFormDescriptor::HolderSeed {
            declared_byte_length,
        },
        SecretMaterialKind::PublisherDerivationSeed => {
            SecretFormDescriptor::PublisherDerivationSeed {
                declared_byte_length,
            }
        }
        SecretMaterialKind::WrappingKey => SecretFormDescriptor::WrappingKey {
            declared_byte_length,
        },
        SecretMaterialKind::DecryptedCredential => SecretFormDescriptor::DecryptedCredential {
            declared_byte_length,
        },
        SecretMaterialKind::PieceGroupKey => SecretFormDescriptor::PieceGroupKey {
            declared_byte_length,
        },
        SecretMaterialKind::VerificationSecret => SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        SecretMaterialKind::CipherState => SecretFormDescriptor::CipherState {
            declared_byte_length,
        },
        SecretMaterialKind::EphemeralPairingSecret => {
            SecretFormDescriptor::EphemeralPairingSecret {
                declared_byte_length,
            }
        }
        SecretMaterialKind::TrapdoorSetupIntermediate => {
            SecretFormDescriptor::TrapdoorSetupIntermediate {
                declared_byte_length,
            }
        }
        SecretMaterialKind::ProtocolWitness => SecretFormDescriptor::ProtocolWitness {
            declared_byte_length,
        },
        SecretMaterialKind::DerivedKeyMaterial => SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length,
        },
        SecretMaterialKind::EntropyDraw => SecretFormDescriptor::EntropyDraw {
            declared_byte_length,
        },
    }
}

impl DeliveryProofWitnessSlotExpectation {
    /// Projects the expected [`SingleUseFormDescriptor`] (`AssetScoped` or `EntitlementScoped`) for `declared_byte_length`.
    #[must_use]
    pub const fn expected_single_use_form(
        self,
        declared_byte_length: usize,
    ) -> SingleUseFormDescriptor {
        let secret_form = secret_form_for_material_kind(self.material_kind, declared_byte_length);
        self.witness_form
            .identity_scope()
            .to_single_use_form_descriptor(secret_form)
    }
}

impl DeliveryProofWrapCoinsSlotExpectation {
    /// Projects the expected [`SingleUseFormDescriptor`] (`AssetScoped`, `EntitlementScoped`, or `Unscoped`) for `declared_byte_length`.
    #[must_use]
    pub const fn expected_single_use_form(
        self,
        declared_byte_length: usize,
    ) -> SingleUseFormDescriptor {
        let secret_form = secret_form_for_material_kind(self.material_kind, declared_byte_length);
        self.wrap_coins_form.single_use_form_descriptor(secret_form)
    }
}

impl DeliveryProofAuthorSecretSlotExpectation {
    /// Projects the expected [`SecretFormDescriptor`] (`RecipientEnvelopeSecret`) for `declared_byte_length`.
    #[must_use]
    pub const fn expected_secret_form(self, declared_byte_length: usize) -> SecretFormDescriptor {
        secret_form_for_material_kind(self.material_kind, declared_byte_length)
    }
}

impl DeliveryProofOutputForm {
    /// Reports whether this stage output emits a new [`DeliveryProofFormDescriptor`] product (`true` on proving operations, `false` on `Verify`).
    #[must_use]
    pub const fn operation_produces_proof_product(self) -> bool {
        match self {
            Self::EmittedDeliveryProof { .. } => true,
            Self::VerifiedDelivery { .. } => false,
        }
    }

    /// Projects the bound [`DeliveryStatementFormDescriptor`].
    #[must_use]
    pub const fn statement_form(self) -> DeliveryStatementFormDescriptor {
        match self {
            Self::EmittedDeliveryProof { statement_form, .. }
            | Self::VerifiedDelivery { statement_form, .. } => statement_form,
        }
    }

    /// Projects the emitted or verified [`DeliveryProofFormDescriptor`].
    #[must_use]
    pub const fn proof_form(self) -> DeliveryProofFormDescriptor {
        match self {
            Self::EmittedDeliveryProof { proof_form, .. }
            | Self::VerifiedDelivery { proof_form, .. } => proof_form,
        }
    }

    /// Projects the bound [`VerifierForm`].
    #[must_use]
    pub const fn verifier_form(self) -> VerifierForm {
        self.statement_form().verifier_form()
    }

    /// Projects the bound [`DeliveryStatementVersion`].
    #[must_use]
    pub const fn statement_version(self) -> DeliveryStatementVersion {
        self.statement_form().statement_version()
    }

    /// Projects the bound [`CredentialForm`].
    #[must_use]
    pub const fn credential_form(self) -> CredentialForm {
        match self {
            Self::EmittedDeliveryProof {
                credential_form, ..
            }
            | Self::VerifiedDelivery {
                credential_form, ..
            } => credential_form,
        }
    }

    /// Projects the bound [`IdentityScope`].
    #[must_use]
    pub const fn identity_scope(self) -> IdentityScope {
        self.credential_form().identity_scope()
    }

    /// Projects the bound [`AlgebraicCapabilityChoice`].
    #[must_use]
    pub const fn capability_choice(self) -> AlgebraicCapabilityChoice {
        self.credential_form().capability_choice()
    }

    /// Projects the bound [`EnvelopeAlgebraIdentifier`].
    #[must_use]
    pub const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier {
        self.statement_form().envelope_algebra()
    }

    /// Projects the bound [`SuiteChainFormsIdentifier`].
    #[must_use]
    pub const fn chain_forms(self) -> SuiteChainFormsIdentifier {
        match self {
            Self::EmittedDeliveryProof { chain_forms, .. }
            | Self::VerifiedDelivery { chain_forms, .. } => chain_forms,
        }
    }

    /// Projects the required [`PrincipalIdFormDescriptor`].
    #[must_use]
    pub const fn principal_form(self) -> PrincipalIdFormDescriptor {
        self.chain_forms().principal_form()
    }

    /// Projects the required [`EntitlementIdFormDescriptor`].
    #[must_use]
    pub const fn entitlement_form(self) -> EntitlementIdFormDescriptor {
        self.chain_forms().entitlement_form()
    }

    /// Reports whether this output form carries `Bytes64(shared_t3_context_digest)` (`S32`).
    #[must_use]
    pub const fn carries_shared_t3_context_digest(self) -> bool {
        self.statement_form().carries_shared_t3_context_digest()
    }
}

impl Display for DeliveryProofDeclarationError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DeliveryStatements(error) => error.fmt(f),
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier spelling '{unrecognized_name}' for domain {}",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code {wire_code} for domain {}",
                domain.name()
            ),
            Self::NonUnitLnp22NormRelaxation { attempted_c_bar } => write!(
                f,
                "LNP22 norm-lifting relaxation c_bar must be 1, received {attempted_c_bar}"
            ),
            Self::NonUnitLnp22NormSlack {
                attempted_alpha_slack,
            } => write!(
                f,
                "LNP22 binary-decomposition norm slack alpha must be 1, received {attempted_alpha_slack}"
            ),
            Self::InvalidLnp22FiatShamirRoundCount {
                expected_rounds,
                actual_rounds,
            } => write!(
                f,
                "LNP22 QROM Fiat-Shamir round count must be {expected_rounds}, received {actual_rounds}"
            ),
            Self::InvalidLnp22ChallengeDigestBits {
                expected_bits,
                actual_bits,
            } => write!(
                f,
                "LNP22 QROM challenge digest width must be {expected_bits} bits, received {actual_bits}"
            ),
            Self::OuterParallelRepetitionForbidden {
                attempted_repetitions,
            } => write!(
                f,
                "outer parallel repetition is forbidden on LNP22 proofs (expected 0, received {attempted_repetitions})"
            ),
            Self::MissingLnp22SoundnessProfile { identifier } => write!(
                f,
                "delivery-proof member {} requires an LNP22 QROM soundness profile",
                identifier.name()
            ),
            Self::UnexpectedLnp22SoundnessProfile { identifier } => write!(
                f,
                "classical delivery-proof member {} must not carry an LNP22 QROM soundness profile",
                identifier.name()
            ),
            Self::NonRecipientEnvelopeAlgebra { envelope_algebra } => write!(
                f,
                "non-recipient envelope algebra {} is not admitted for delivery-proof declarations",
                envelope_algebra.name()
            ),
            Self::EmptyAdmittedFormSet { identifier, slot } => write!(
                f,
                "delivery-proof member {} declared an empty admitted form set for slot {}",
                identifier.name(),
                slot.name()
            ),
            Self::DeclarationCapabilityMismatch {
                identifier,
                expected_choice,
                actual_choice,
            } => write!(
                f,
                "delivery-proof member {} expects capability choice {}, received {}",
                identifier.name(),
                expected_choice.name(),
                actual_choice.name()
            ),
            Self::DeclarationConstructionMismatch { identifier } => write!(
                f,
                "delivery-proof member {} suite constructions or admitted slot forms violate member invariants",
                identifier.name()
            ),
            Self::DeclarationCollaboratorMismatch { identifier } => write!(
                f,
                "delivery-proof member {} pairing collaborator projections disagree with member invariants",
                identifier.name()
            ),
            Self::UnadmittedVerifierForm {
                identifier,
                verifier_form,
            } => write!(
                f,
                "delivery-proof member {} does not admit verifier form {}",
                identifier.name(),
                verifier_form.name()
            ),
            Self::UnadmittedCredentialForm {
                identifier,
                credential_form,
            } => write!(
                f,
                "delivery-proof member {} does not admit credential form {}",
                identifier.name(),
                credential_form.name()
            ),
            Self::IncompatibleVerifierAndCredentialForm {
                verifier_form,
                credential_form,
            } => write!(
                f,
                "verifier form {} is incompatible with credential form {}",
                verifier_form.name(),
                credential_form.name()
            ),
            Self::UnadmittedChainForms {
                identifier,
                chain_forms,
            } => write!(
                f,
                "delivery-proof member {} does not admit chain-forms profile {}",
                identifier.name(),
                chain_forms.name()
            ),
            Self::DisallowedPurposeForOperation { operation, purpose } => write!(
                f,
                "delivery purpose {} is disallowed for operation {}",
                purpose.name(),
                operation.name()
            ),
            Self::HolderAssistedGrantRefusedForEntitlementScope {
                credential_form,
                identity_scope,
            } => write!(
                f,
                "holder-assisted grant refused for credential form {} under scope {}",
                credential_form.name(),
                identity_scope.name()
            ),
        }
    }
}

impl Error for DeliveryProofDeclarationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::DeliveryStatements(error) => Some(error),
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::NonUnitLnp22NormRelaxation { .. }
            | Self::NonUnitLnp22NormSlack { .. }
            | Self::InvalidLnp22FiatShamirRoundCount { .. }
            | Self::InvalidLnp22ChallengeDigestBits { .. }
            | Self::OuterParallelRepetitionForbidden { .. }
            | Self::MissingLnp22SoundnessProfile { .. }
            | Self::UnexpectedLnp22SoundnessProfile { .. }
            | Self::NonRecipientEnvelopeAlgebra { .. }
            | Self::EmptyAdmittedFormSet { .. }
            | Self::DeclarationCapabilityMismatch { .. }
            | Self::DeclarationConstructionMismatch { .. }
            | Self::DeclarationCollaboratorMismatch { .. }
            | Self::UnadmittedVerifierForm { .. }
            | Self::UnadmittedCredentialForm { .. }
            | Self::IncompatibleVerifierAndCredentialForm { .. }
            | Self::UnadmittedChainForms { .. }
            | Self::DisallowedPurposeForOperation { .. }
            | Self::HolderAssistedGrantRefusedForEntitlementScope { .. } => None,
        }
    }
}
