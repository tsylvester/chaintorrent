//! Reusable `test-support` owned-object overrides and builders for [`super`] (`CR-03`, `IW-07`,
//! `LC-13`, `LC08`).

use crate::settings::{P256Settings, P256SettingsOverrides, build_p256_settings};

use super::interface::{P256SignatureConcrete, P256SignatureConcreteParams};

/// Optional field overrides for [`build_p256_signature_concrete_params`] and
/// [`build_p256_signature_concrete`] (`CR-03`, `LC08`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct P256SignatureConcreteParamsOverrides {
    /// Optional replacement admitted [`P256Settings`] (defaults to
    /// `build_p256_settings(Default::default())`).
    pub settings: Option<P256Settings>,
}

/// Builds valid [`P256SignatureConcreteParams`] defaulting `settings` via
/// [`build_p256_settings`] (`CR-03`, `LC08`).
#[must_use]
pub fn build_p256_signature_concrete_params(
    overrides: P256SignatureConcreteParamsOverrides,
) -> P256SignatureConcreteParams {
    P256SignatureConcreteParams {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_p256_settings(P256SettingsOverrides::default())),
    }
}

/// Builds a real [`P256SignatureConcrete`] instance via [`P256SignatureConcrete::new`] (`CR-03`,
/// `IW-07`, `LC-13`, `LC08`).
#[must_use]
pub fn build_p256_signature_concrete(
    overrides: P256SignatureConcreteParamsOverrides,
) -> P256SignatureConcrete {
    P256SignatureConcrete::new(build_p256_signature_concrete_params(overrides))
}
