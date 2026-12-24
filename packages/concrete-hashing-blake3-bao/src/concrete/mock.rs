//! Reusable `test-support` builders and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use hashing_port::call::HashingCallMember;

use crate::settings::{Blake3BaoSettings, Blake3BaoSettingsOverrides, build_blake3_bao_settings};

use super::interface::{
    ConstructBlake3BaoHashingDeps, ConstructBlake3BaoHashingFn, ConstructBlake3BaoHashingParams,
    ConstructBlake3BaoHashingPayload, ConstructBlake3BaoHashingReturn,
    ConstructBlake3BaoHashingSuccessReturn,
};

/// Optional field overrides for [`build_construct_blake3_bao_hashing_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConstructBlake3BaoHashingDepsOverrides {}

/// Builds a valid fieldless [`ConstructBlake3BaoHashingDeps`] value.
#[must_use]
pub const fn build_construct_blake3_bao_hashing_deps(
    overrides: ConstructBlake3BaoHashingDepsOverrides,
) -> ConstructBlake3BaoHashingDeps {
    let ConstructBlake3BaoHashingDepsOverrides {} = overrides;
    ConstructBlake3BaoHashingDeps {}
}

/// Optional field overrides for [`build_construct_blake3_bao_hashing_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConstructBlake3BaoHashingParamsOverrides {}

/// Builds a valid fieldless [`ConstructBlake3BaoHashingParams`] value.
#[must_use]
pub const fn build_construct_blake3_bao_hashing_params(
    overrides: ConstructBlake3BaoHashingParamsOverrides,
) -> ConstructBlake3BaoHashingParams {
    let ConstructBlake3BaoHashingParamsOverrides {} = overrides;
    ConstructBlake3BaoHashingParams {}
}

/// Optional field overrides for [`build_construct_blake3_bao_hashing_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConstructBlake3BaoHashingPayloadOverrides {
    /// Optional replacement admitted [`Blake3BaoSettings`] token.
    pub settings: Option<Blake3BaoSettings>,
}

/// Builds a valid [`ConstructBlake3BaoHashingPayload`] defaulting `settings` through
/// [`build_blake3_bao_settings`].
#[must_use]
pub fn build_construct_blake3_bao_hashing_payload(
    overrides: ConstructBlake3BaoHashingPayloadOverrides,
) -> ConstructBlake3BaoHashingPayload {
    ConstructBlake3BaoHashingPayload {
        settings: overrides
            .settings
            .unwrap_or_else(|| build_blake3_bao_settings(Blake3BaoSettingsOverrides::default())),
    }
}

/// Optional field overrides for [`build_construct_blake3_bao_hashing_success_return`].
#[derive(Clone, Debug, Default)]
pub struct ConstructBlake3BaoHashingSuccessReturnOverrides {
    /// Optional replacement constructed [`HashingCallMember`].
    pub member: Option<HashingCallMember>,
}

/// Builds a valid [`ConstructBlake3BaoHashingSuccessReturn`] defaulting `member` through
/// [`super::construct_blake3_bao_hashing`].
#[must_use]
pub fn build_construct_blake3_bao_hashing_success_return(
    overrides: ConstructBlake3BaoHashingSuccessReturnOverrides,
) -> ConstructBlake3BaoHashingSuccessReturn {
    let member = overrides.member.unwrap_or_else(|| {
        let deps = build_construct_blake3_bao_hashing_deps(
            ConstructBlake3BaoHashingDepsOverrides::default(),
        );
        let params = build_construct_blake3_bao_hashing_params(
            ConstructBlake3BaoHashingParamsOverrides::default(),
        );
        let payload = build_construct_blake3_bao_hashing_payload(
            ConstructBlake3BaoHashingPayloadOverrides::default(),
        );
        super::construct_blake3_bao_hashing(&deps, params, payload)
            .expect("static BLAKE3/Bao hashing concrete construction must succeed")
            .member
    });
    ConstructBlake3BaoHashingSuccessReturn { member }
}

/// Standalone function mock conforming to [`ConstructBlake3BaoHashingFn`] with zero extra
/// parameters.
pub fn mock_construct_blake3_bao_hashing(
    deps: &ConstructBlake3BaoHashingDeps,
    params: ConstructBlake3BaoHashingParams,
    payload: ConstructBlake3BaoHashingPayload,
) -> ConstructBlake3BaoHashingReturn {
    let ConstructBlake3BaoHashingDeps {} = *deps;
    let ConstructBlake3BaoHashingParams {} = params;
    let _settings = payload.settings;
    Ok(build_construct_blake3_bao_hashing_success_return(
        ConstructBlake3BaoHashingSuccessReturnOverrides::default(),
    ))
}

const _: ConstructBlake3BaoHashingFn = mock_construct_blake3_bao_hashing;
