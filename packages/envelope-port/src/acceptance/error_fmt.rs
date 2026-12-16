//! Secret-free `std::fmt::Display` and `std::error::Error` implementations for [`EnvelopeCompositionRefusal`].

use crate::declaration::PairwiseHpkeKemId;

use super::interface::EnvelopeCompositionRefusal;

const fn option_pairwise_kem_name(kem_id: Option<PairwiseHpkeKemId>) -> &'static str {
    match kem_id {
        Some(value) => value.name(),
        None => "none",
    }
}

impl std::fmt::Display for EnvelopeCompositionRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ChannelRoleMismatch {
                member,
                declared_role,
                attempted_role,
            } => write!(
                f,
                "envelope member `{}` declares channel role `{}`, refusing `{}` stage",
                member.name(),
                declared_role.name(),
                attempted_role.name()
            ),
            Self::StageBundleDisagreement {
                member,
                plan_role,
                plan_operation,
                input_role,
                input_operation,
            } => write!(
                f,
                "envelope member `{}` stage plan `{}:{}` disagrees with input bundle `{}:{}`",
                member.name(),
                plan_role.name(),
                plan_operation.name(),
                input_role.name(),
                input_operation.name()
            ),
            Self::DisallowedChainForms {
                member,
                operation,
                attempted_chain_forms,
            } => write!(
                f,
                "envelope member `{}` operation `{}` refuses chain-forms profile `{}`",
                member.name(),
                operation.name(),
                attempted_chain_forms.name()
            ),
            Self::ClassicalSignerCommitmentOnPostQuantumChain {
                member,
                operation,
                relation,
                chain_forms,
                attempted_signer_form,
            } => write!(
                f,
                "envelope member `{}` operation `{}` relation `{}` refuses signer commitment form `{}` on `{}`",
                member.name(),
                operation.name(),
                relation.name(),
                attempted_signer_form.name(),
                chain_forms.name()
            ),
            Self::PairwiseKemCodePointDisagreement {
                member,
                operation,
                declared_kem_id,
                attempted_kem_id,
            } => write!(
                f,
                "envelope member `{}` operation `{}` declares pairwise HPKE KEM `{}`, refusing `{}`",
                member.name(),
                operation.name(),
                option_pairwise_kem_name(*declared_kem_id),
                attempted_kem_id.name()
            ),
            Self::IncompatibleCredentialAlgebra {
                member,
                operation,
                relation,
                member_algebra,
                attempted_credential_form,
            } => write!(
                f,
                "envelope member `{}` operation `{}` relation `{}` algebra `{}` refuses credential form `{}`",
                member.name(),
                operation.name(),
                relation.name(),
                member_algebra.name(),
                attempted_credential_form.name()
            ),
            Self::DisallowedWrapCommitMode {
                member,
                operation,
                relation,
                wrap_coins_scope,
                attempted_commit_mode,
            } => write!(
                f,
                "envelope member `{}` operation `{}` relation `{}` scope `{}` refuses single-use commit mode `{}`",
                member.name(),
                operation.name(),
                relation.name(),
                wrap_coins_scope.name(),
                attempted_commit_mode.name()
            ),
            Self::DisallowedSeedMaterialKind {
                member,
                operation,
                slot,
                attempted_material_kind,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` refuses seed material kind `{}`",
                member.name(),
                operation.name(),
                slot.name(),
                attempted_material_kind.name()
            ),
            Self::SeedByteLengthOutOfBounds {
                member,
                operation,
                slot,
                min_bytes,
                max_bytes,
                attempted_bytes,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` requires seed length in `[{min_bytes}, {max_bytes}]`, got `{attempted_bytes}`",
                member.name(),
                operation.name(),
                slot.name()
            ),
            Self::PrincipalFormDisagreement {
                member,
                operation,
                slot,
                relation,
                chain_forms,
                expected_form,
                actual_form,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` relation `{}` chain `{}` expects principal form `{}`, got `{}`",
                member.name(),
                operation.name(),
                slot.name(),
                relation.name(),
                chain_forms.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::SignerKeyCommitmentFormDisagreement {
                member,
                operation,
                slot,
                relation,
                expected_form,
                actual_form,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` relation `{}` expects signer commitment form `{}`, got `{}`",
                member.name(),
                operation.name(),
                slot.name(),
                relation.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::SecretKeyFormDisagreement {
                member,
                operation,
                slot,
                relation,
                expected_form,
                actual_form,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` relation `{}` expects secret-key form `{}`, got `{}`",
                member.name(),
                operation.name(),
                slot.name(),
                relation.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::PublicKeyFormDisagreement {
                member,
                operation,
                slot,
                relation,
                expected_form,
                actual_form,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` relation `{}` expects public-key form `{}`, got `{}`",
                member.name(),
                operation.name(),
                slot.name(),
                relation.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::PopStatementFormDisagreement {
                member,
                operation,
                slot,
                relation,
                expected_form,
                actual_form,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` relation `{}` expects PoP statement form `{}`, got `{}`",
                member.name(),
                operation.name(),
                slot.name(),
                relation.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::NonInitialPairwisePqAnchor {
                member,
                operation,
                slot,
                relation,
                actual_form,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` relation `{}` refuses non-initial anchor form `{}`",
                member.name(),
                operation.name(),
                slot.name(),
                relation.name(),
                actual_form.name()
            ),
            Self::CredentialPayloadFormDisagreement {
                member,
                operation,
                slot,
                relation,
                expected_form,
                actual_form,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` relation `{}` expects credential payload form `{}`, got `{}`",
                member.name(),
                operation.name(),
                slot.name(),
                relation.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::DisallowedPairwiseSecretsMaterialKind {
                member,
                operation,
                slot,
                relation,
                expected_material_kind,
                attempted_material_kind,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` relation `{}` expects secret material `{}`, got `{}`",
                member.name(),
                operation.name(),
                slot.name(),
                relation.name(),
                expected_material_kind.name(),
                attempted_material_kind.name()
            ),
            Self::PairwiseSecretsByteLengthOutOfBounds {
                member,
                operation,
                slot,
                relation,
                min_bytes,
                max_bytes,
                attempted_bytes,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` relation `{}` requires plaintext length in `[{min_bytes}, {max_bytes}]`, got `{attempted_bytes}`",
                member.name(),
                operation.name(),
                slot.name(),
                relation.name()
            ),
            Self::WrapCoinsFormDisagreement {
                member,
                operation,
                slot,
                relation,
                expected_form,
                actual_form,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` relation `{}` expects wrap-coins form `{}`, got `{}`",
                member.name(),
                operation.name(),
                slot.name(),
                relation.name(),
                expected_form.name(),
                actual_form.name()
            ),
            Self::WrappedEnvelopeFormDisagreement {
                member,
                operation,
                slot,
                relation,
                expected_form,
                actual_form,
            } => write!(
                f,
                "envelope member `{}` operation `{}` slot `{}` relation `{}` expects wrapped envelope form `{}`, got `{}`",
                member.name(),
                operation.name(),
                slot.name(),
                relation.name(),
                expected_form.name(),
                actual_form.name()
            ),
        }
    }
}

impl std::error::Error for EnvelopeCompositionRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ChannelRoleMismatch { .. }
            | Self::StageBundleDisagreement { .. }
            | Self::DisallowedChainForms { .. }
            | Self::ClassicalSignerCommitmentOnPostQuantumChain { .. }
            | Self::PairwiseKemCodePointDisagreement { .. }
            | Self::IncompatibleCredentialAlgebra { .. }
            | Self::DisallowedWrapCommitMode { .. }
            | Self::DisallowedSeedMaterialKind { .. }
            | Self::SeedByteLengthOutOfBounds { .. }
            | Self::PrincipalFormDisagreement { .. }
            | Self::SignerKeyCommitmentFormDisagreement { .. }
            | Self::SecretKeyFormDisagreement { .. }
            | Self::PublicKeyFormDisagreement { .. }
            | Self::PopStatementFormDisagreement { .. }
            | Self::NonInitialPairwisePqAnchor { .. }
            | Self::CredentialPayloadFormDisagreement { .. }
            | Self::DisallowedPairwiseSecretsMaterialKind { .. }
            | Self::PairwiseSecretsByteLengthOutOfBounds { .. }
            | Self::WrapCoinsFormDisagreement { .. }
            | Self::WrappedEnvelopeFormDisagreement { .. } => None,
        }
    }
}
