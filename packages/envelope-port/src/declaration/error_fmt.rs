//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`EnvelopeDeclarationError`].

use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteEnvelopeConstructionIdentifier,
};
use protocol_products::credential_forms::AlgebraicCapabilityChoice;
use protocol_products::key_commitment::DidKeyAgreementSuiteIdentifier;

use super::interface::{EnvelopeDeclarationError, PairwiseHpkeKemId};

const fn option_capability_name(choice: Option<AlgebraicCapabilityChoice>) -> &'static str {
    match choice {
        Some(value) => value.name(),
        None => "none",
    }
}

const fn option_construction_name(
    construction: Option<SuiteEnvelopeConstructionIdentifier>,
) -> &'static str {
    match construction {
        Some(value) => value.name(),
        None => "none",
    }
}

const fn option_statement_form_name(
    form: Option<CompatibilityStatementFormDescriptor>,
) -> &'static str {
    match form {
        Some(value) => value.name(),
        None => "none",
    }
}

const fn option_kem_id_name(kem_id: Option<PairwiseHpkeKemId>) -> &'static str {
    match kem_id {
        Some(value) => value.name(),
        None => "none",
    }
}

const fn option_did_suite_name(suite: Option<DidKeyAgreementSuiteIdentifier>) -> &'static str {
    match suite {
        Some(value) => value.name(),
        None => "none",
    }
}

const fn option_material_kind_name(kind: Option<SecretMaterialKind>) -> &'static str {
    match kind {
        Some(value) => value.name(),
        None => "none",
    }
}

impl std::fmt::Display for EnvelopeDeclarationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownIdentifierName {
                domain,
                unrecognized_name,
            } => write!(
                f,
                "unrecognized identifier `{unrecognized_name}` in envelope declaration domain `{}`",
                domain.name()
            ),
            Self::UnknownWireCode { domain, wire_code } => write!(
                f,
                "unrecognized wire code `{wire_code}` in envelope declaration domain `{}`",
                domain.name()
            ),
            Self::UnknownHpkeKemId { iana_kem_id } => write!(
                f,
                "unadmitted Q17g IANA HPKE KEM identifier `0x{iana_kem_id:04x}`"
            ),
            Self::AlgebraMismatch {
                identifier,
                expected_algebra,
                actual_algebra,
            } => write!(
                f,
                "envelope member `{}` expects algebra `{}`, got `{}`",
                identifier.name(),
                expected_algebra.name(),
                actual_algebra.name()
            ),
            Self::ChannelRoleMismatch {
                identifier,
                expected_role,
                actual_role,
            } => write!(
                f,
                "envelope member `{}` expects channel role `{}`, got `{}`",
                identifier.name(),
                expected_role.name(),
                actual_role.name()
            ),
            Self::CapabilityChoiceMismatch {
                identifier,
                expected_choice,
                actual_choice,
            } => write!(
                f,
                "envelope member `{}` expects capability choice `{}`, got `{}`",
                identifier.name(),
                option_capability_name(*expected_choice),
                option_capability_name(*actual_choice)
            ),
            Self::SuiteConstructionMismatch {
                identifier,
                expected_construction,
                actual_construction,
            } => write!(
                f,
                "envelope member `{}` expects suite construction `{}`, got `{}`",
                identifier.name(),
                option_construction_name(*expected_construction),
                option_construction_name(*actual_construction)
            ),
            Self::CompatibilityStatementFormMismatch {
                identifier,
                expected_form,
                actual_form,
            } => write!(
                f,
                "envelope member `{}` expects compatibility statement form `{}`, got `{}`",
                identifier.name(),
                option_statement_form_name(*expected_form),
                option_statement_form_name(*actual_form)
            ),
            Self::HpkeKemIdMismatch {
                identifier,
                expected_kem_id,
                actual_kem_id,
            } => write!(
                f,
                "envelope member `{}` expects pairwise HPKE KEM `{}`, got `{}`",
                identifier.name(),
                option_kem_id_name(*expected_kem_id),
                option_kem_id_name(*actual_kem_id)
            ),
            Self::DidKeyAgreementSuiteMismatch {
                identifier,
                expected_suite,
                actual_suite,
            } => write!(
                f,
                "envelope member `{}` expects DID key-agreement suite `{}`, got `{}`",
                identifier.name(),
                option_did_suite_name(*expected_suite),
                option_did_suite_name(*actual_suite)
            ),
            Self::KeyOrPopFormMismatch { identifier } => write!(
                f,
                "public-key, secret-key, or PoP form descriptor does not match envelope member `{}`",
                identifier.name()
            ),
            Self::SecretKeyCustodyMismatch {
                identifier,
                expected_material_kind,
                actual_material_kind,
                expected_custody_class,
                actual_custody_class,
            } => write!(
                f,
                "envelope member `{}` expects secret-key custody `{}:{}` , got `{}:{}`",
                identifier.name(),
                expected_material_kind.name(),
                expected_custody_class.name(),
                actual_material_kind.name(),
                actual_custody_class.name()
            ),
            Self::HolderSeedDisallowedOnEnvelopeChannel { identifier } => write!(
                f,
                "envelope member `{}` refuses `{}` on envelope-port channels",
                identifier.name(),
                SecretMaterialKind::HolderSeed.name()
            ),
            Self::SeedByteBoundsMismatch {
                expected_min_bytes,
                expected_max_bytes,
                actual_min_bytes,
                actual_max_bytes,
            } => write!(
                f,
                "key-generation seed bounds `[{actual_min_bytes}, {actual_max_bytes}]` or material kinds do not match `[{expected_min_bytes}, {expected_max_bytes}]`"
            ),
            Self::PairwiseSecretsBoundsMismatch {
                identifier,
                actual_material_kind,
                actual_min_bytes,
                actual_max_bytes,
            } => write!(
                f,
                "envelope member `{}` pairwise secret bounds `{}` `[{actual_min_bytes}, {actual_max_bytes}]` are invalid",
                identifier.name(),
                option_material_kind_name(*actual_material_kind)
            ),
            Self::AcceptedFormsMismatch { identifier } => write!(
                f,
                "accepted credential, envelope, wrap-coins, or commit-mode forms do not match envelope member `{}`",
                identifier.name()
            ),
            Self::AdmittedChainFormsMismatch { identifier } => write!(
                f,
                "admitted chain-forms slice does not match envelope member `{}`",
                identifier.name()
            ),
            Self::AdmittedSuiteKdfMismatch { identifier } => write!(
                f,
                "admitted suite-KDF slice does not match envelope member `{}`",
                identifier.name()
            ),
            Self::AdmittedHashToScalarMismatch { identifier } => write!(
                f,
                "admitted hash-to-scalar slice does not match envelope member `{}`",
                identifier.name()
            ),
            Self::OperationSlotOrRelationMismatch {
                identifier,
                operation,
            } => write!(
                f,
                "operation `{}` slot, relation, or inheritance declaration does not match envelope member `{}`",
                operation.name(),
                identifier.name()
            ),
            Self::IrreversibleEffectDisallowedForEnvelopeFamily {
                identifier,
                finality_mode,
            } => write!(
                f,
                "stateless envelope member `{}` refuses irreversible finality mode `{}`",
                identifier.name(),
                finality_mode.name()
            ),
            Self::CrashRepetitionPolicyMismatch {
                identifier,
                expected_policy,
                actual_policy,
            } => write!(
                f,
                "envelope member `{}` expects crash-repetition policy `{}`, got `{}`",
                identifier.name(),
                expected_policy.name(),
                actual_policy.name()
            ),
            Self::PostAdmissionRefusalMustBeDeclared { identifier } => write!(
                f,
                "envelope member `{}` must declare post-admission value refusal capability",
                identifier.name()
            ),
        }
    }
}

impl std::error::Error for EnvelopeDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UnknownIdentifierName { .. }
            | Self::UnknownWireCode { .. }
            | Self::UnknownHpkeKemId { .. }
            | Self::AlgebraMismatch { .. }
            | Self::ChannelRoleMismatch { .. }
            | Self::CapabilityChoiceMismatch { .. }
            | Self::SuiteConstructionMismatch { .. }
            | Self::CompatibilityStatementFormMismatch { .. }
            | Self::HpkeKemIdMismatch { .. }
            | Self::DidKeyAgreementSuiteMismatch { .. }
            | Self::KeyOrPopFormMismatch { .. }
            | Self::SecretKeyCustodyMismatch { .. }
            | Self::HolderSeedDisallowedOnEnvelopeChannel { .. }
            | Self::SeedByteBoundsMismatch { .. }
            | Self::PairwiseSecretsBoundsMismatch { .. }
            | Self::AcceptedFormsMismatch { .. }
            | Self::AdmittedChainFormsMismatch { .. }
            | Self::AdmittedSuiteKdfMismatch { .. }
            | Self::AdmittedHashToScalarMismatch { .. }
            | Self::OperationSlotOrRelationMismatch { .. }
            | Self::IrreversibleEffectDisallowedForEnvelopeFamily { .. }
            | Self::CrashRepetitionPolicyMismatch { .. }
            | Self::PostAdmissionRefusalMustBeDeclared { .. } => None,
        }
    }
}
