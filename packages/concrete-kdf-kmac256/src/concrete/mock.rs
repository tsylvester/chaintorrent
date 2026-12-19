//! Reusable `test-support` builders constructing real [`super::Kmac256Kdf`] instances with zero concrete-class mocks.

#![allow(clippy::expect_used)]

use kdf_port::declaration::KdfIdentifier;

use crate::declaration::KMAC256_DECLARATION_MEMBER;
use crate::settings::{
    Kmac256Settings, Kmac256SettingsConstructorParamsOverrides, build_kmac256_settings,
};

use super::interface::{Kmac256Kdf, Kmac256KdfConstructorParams};

/// Optional field overrides for [`build_kmac256_kdf_constructor_params`] and [`build_kmac256_kdf`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256KdfConstructorParamsOverrides {
    /// Optional replacement [`KdfIdentifier`] member (defaults to [`KdfIdentifier::Kmac256`]).
    pub member: Option<KdfIdentifier>,
    /// Optional replacement pre-admitted [`Kmac256Settings`] (defaults to [`build_kmac256_settings`]).
    pub settings: Option<Kmac256Settings>,
}

/// Builds a valid [`Kmac256KdfConstructorParams`] defaulting to [`KdfIdentifier::Kmac256`] and pre-admitted zero-setting [`Kmac256Settings`].
#[must_use]
pub fn build_kmac256_kdf_constructor_params(
    overrides: Kmac256KdfConstructorParamsOverrides,
) -> Kmac256KdfConstructorParams {
    Kmac256KdfConstructorParams {
        member: overrides.member.unwrap_or(KMAC256_DECLARATION_MEMBER),
        settings: overrides.settings.unwrap_or_else(|| {
            build_kmac256_settings(Kmac256SettingsConstructorParamsOverrides::default())
        }),
    }
}

/// Builds a real post-fold [`Kmac256Kdf`] instance from [`build_kmac256_kdf_constructor_params`] with zero concrete-class mocks.
#[must_use]
pub fn build_kmac256_kdf(overrides: Kmac256KdfConstructorParamsOverrides) -> Kmac256Kdf {
    Kmac256Kdf::try_new(build_kmac256_kdf_constructor_params(overrides)).expect(
        "default or caller-supplied valid Kmac256KdfConstructorParams construct a real Kmac256Kdf instance",
    )
}
