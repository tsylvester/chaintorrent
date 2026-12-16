//! Reusable `test-support` sample member error, single-use recovery fixture builder, and `KemErrorParts` / `KemError` builders for [`super`].

#![allow(clippy::expect_used)]

use protocol_products::capsule_and_key_forms::{
    SingleUseEncapsulatedKeyProductConstructorParamsOverrides,
    build_single_use_encapsulated_key_product,
};
use protocol_products::credential_forms::{
    IssuanceSecretProductConstructorParamsOverrides,
    ReissueWitnessProductConstructorParamsOverrides,
    SingleUseCredentialProductConstructorParamsOverrides, build_issuance_secret_product,
    build_reissue_witness_product, build_single_use_credential_product,
};

use super::interface::{
    KemDisposition, KemError, KemErrorCause, KemErrorParts, KemSingleUseProductKind,
    KemUnconsumedInput,
};

/// Concrete-independent thread-safe test member error for exercising opaque [`KemErrorCause::MemberSource`] downcasting without concrete or vendor coupling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SampleKemMemberError {
    /// Synthetic algebraic invariant refusal inside a test member.
    AlgebraicInvariantRefused,
    /// Synthetic inner collaborator failure inside a test member.
    InnerCollaboratorFailure,
}

impl std::fmt::Display for SampleKemMemberError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AlgebraicInvariantRefused => {
                f.write_str("sample kem member error: algebraic invariant refused")
            }
            Self::InnerCollaboratorFailure => {
                f.write_str("sample kem member error: inner collaborator failure")
            }
        }
    }
}

impl std::error::Error for SampleKemMemberError {}

/// Builds a valid move-only [`KemUnconsumedInput`] for the requested [`KemSingleUseProductKind`] over `protocol-products` builders.
#[must_use]
pub fn build_kem_unconsumed_input_for_kind(kind: KemSingleUseProductKind) -> KemUnconsumedInput {
    match kind {
        KemSingleUseProductKind::IssuanceSecret => {
            KemUnconsumedInput::IssuanceSecret(build_issuance_secret_product(
                IssuanceSecretProductConstructorParamsOverrides::default(),
            ))
        }
        KemSingleUseProductKind::Credential => {
            KemUnconsumedInput::Credential(build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides::default(),
            ))
        }
        KemSingleUseProductKind::ReissueWitness => {
            KemUnconsumedInput::ReissueWitness(build_reissue_witness_product(
                ReissueWitnessProductConstructorParamsOverrides::default(),
            ))
        }
        KemSingleUseProductKind::EncapsulatedKey => {
            KemUnconsumedInput::EncapsulatedKey(build_single_use_encapsulated_key_product(
                SingleUseEncapsulatedKeyProductConstructorParamsOverrides::default(),
            ))
        }
    }
}

/// Optional field overrides for [`build_kem_error_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KemErrorPartsOverrides {
    /// Optional replacement [`KemDisposition`].
    pub disposition: Option<KemDisposition>,
    /// Optional replacement [`KemErrorCause`].
    pub cause: Option<KemErrorCause>,
    /// Optional replacement `Option<KemUnconsumedInput>` (`Some(None)` clears recovery; `Some(Some(input))` attaches `input`).
    pub unconsumed_single_use: Option<Option<KemUnconsumedInput>>,
}

/// Builds recovery-consistent [`KemErrorParts`] defaulting unoverridden pre-effect dispositions and causes to an unconsumed [`KemSingleUseProductKind::IssuanceSecret`] fixture.
#[must_use]
pub fn build_kem_error_parts(overrides: KemErrorPartsOverrides) -> KemErrorParts {
    let disposition = overrides
        .disposition
        .unwrap_or(KemDisposition::ValueRefusal);
    let cause = overrides.cause.unwrap_or_else(|| {
        KemErrorCause::from_member_error(SampleKemMemberError::AlgebraicInvariantRefused)
    });
    let admits_recovery =
        disposition.admits_single_use_recovery() && cause.admits_single_use_recovery();
    let unconsumed_single_use = match overrides.unconsumed_single_use {
        Some(explicit) => explicit,
        None => {
            if admits_recovery {
                Some(build_kem_unconsumed_input_for_kind(
                    KemSingleUseProductKind::IssuanceSecret,
                ))
            } else {
                None
            }
        }
    };
    KemErrorParts {
        disposition,
        cause,
        unconsumed_single_use,
    }
}

/// Optional field overrides for [`build_kem_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct KemErrorOverrides {
    /// Optional replacement [`KemDisposition`] selecting the constructed [`KemError`] variant.
    pub disposition: Option<KemDisposition>,
    /// Optional replacement [`KemErrorCause`].
    pub cause: Option<KemErrorCause>,
    /// Optional replacement `Option<KemUnconsumedInput>` attached on pre-effect dispositions (`ValueRefusal` and `PreEffectFailure`).
    pub unconsumed_single_use: Option<Option<KemUnconsumedInput>>,
}

/// Builds a valid move-only [`KemError`] aligned with [`build_kem_error_parts`] defaults across all four [`KemDisposition`] variants.
#[must_use]
pub fn build_kem_error(overrides: KemErrorOverrides) -> KemError {
    let parts = build_kem_error_parts(KemErrorPartsOverrides {
        disposition: overrides.disposition,
        cause: overrides.cause,
        unconsumed_single_use: overrides.unconsumed_single_use,
    });
    match parts.disposition {
        KemDisposition::ValueRefusal => KemError::ValueRefusal {
            cause: parts.cause,
            unconsumed_single_use: parts.unconsumed_single_use,
        },
        KemDisposition::PreEffectFailure => KemError::PreEffectFailure {
            cause: parts.cause,
            unconsumed_single_use: parts.unconsumed_single_use,
        },
        KemDisposition::SettledPostEffectFailure => {
            KemError::SettledPostEffectFailure { cause: parts.cause }
        }
        KemDisposition::AmbiguousInFlightFailure => {
            KemError::AmbiguousInFlightFailure { cause: parts.cause }
        }
    }
}
