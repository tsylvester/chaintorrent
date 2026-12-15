//! Reusable `test-support` `Overrides` and `build_*` builders for [`WrapCoinsProduct`], [`WrapCoinsCommitError`], and conformance runner types, plus [`mock_run_envelope_forms_conformance`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{SecretMaterialKind, SecretWrapper, SecretWrapperError};
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;

use crate::credential_forms::{CredentialForm, PAIRING_SCALAR_BYTES};
use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides,
    build_parameter_set_digest,
};

use super::interface::{
    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, MIN_MLWE_WRAP_COINS_BYTES, P384_SECRET_SCALAR_BYTES,
    WrapCoinsFormDescriptor,
};
use super::interface_envelope_and_error::{
    AlternativeDWrapCoinsView, ElGamalWrapCoinsView, MlKem1024P384PairwiseWrapCoinsView,
    MlKem1024PairwiseWrapCoinsView, MlweWrapCoinsView, WrapCoinsCommitError, WrapCoinsProduct,
    WrapCoinsProductConstructorParams, WrapCoinsProductReceiptParams, WrapCoinsView,
};
use super::interface_error::{
    EnvelopeFormsConformanceCheck, EnvelopeFormsConformanceDeps, EnvelopeFormsConformanceParams,
    EnvelopeFormsConformancePayload, EnvelopeFormsConformanceReturn,
    EnvelopeFormsConformanceSuccessReturn, EnvelopeFormsError, EnvelopeFormsProductSample,
    EnvelopeFormsRegressionCase,
};
use super::mock::{
    EnvelopePublicKeyProductConstructorParamsOverrides, build_envelope_public_key_product,
    wrap_secret_for_kind,
};
use super::mock_envelope::DEFAULT_TRANSCRIPT_DIGEST_BYTE;
use super::mock_secret_key::wrap_ephemeral_pairing_secret;

pub(super) const DEFAULT_LATTICE_WRAP_COINS_BYTE: u8 = 0x47;
pub(super) const DEFAULT_COIN_RHO_BYTE: u8 = 0x58;
pub(super) const DEFAULT_COIN_SIGMA_BYTE: u8 = 0x69;
pub(super) const DEFAULT_HEDGED_COIN_M_BYTE: u8 = 0x7A;
pub(super) const DEFAULT_P384_WRAP_SCALAR_BYTE: u8 = 0x8B;
pub(super) const DEFAULT_CONFORMANCE_SEED_BYTE: u8 = 0x9C;

pub(super) fn wrap_protocol_witness_secret(secret_bytes: Vec<u8>) -> SecretWrapper {
    wrap_secret_for_kind(SecretMaterialKind::ProtocolWitness, secret_bytes)
}

/// Optional field overrides for [`build_mlwe_wrap_coins_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlweWrapCoinsViewOverrides {
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `Module-LWE` wrap coins [`SecretWrapper`].
    pub lattice_wrap_coins: Option<SecretWrapper>,
}

/// Builds a valid [`MlweWrapCoinsView`].
pub fn build_mlwe_wrap_coins_view(overrides: MlweWrapCoinsViewOverrides) -> MlweWrapCoinsView {
    MlweWrapCoinsView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        lattice_wrap_coins: overrides.lattice_wrap_coins.unwrap_or_else(|| {
            wrap_protocol_witness_secret(vec![
                DEFAULT_LATTICE_WRAP_COINS_BYTE;
                MIN_MLWE_WRAP_COINS_BYTES
            ])
        }),
    }
}

/// Optional field overrides for [`build_elgamal_wrap_coins_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ElGamalWrapCoinsViewOverrides {
    /// Optional replacement [`CredentialForm`] (`BonehBoyenBls12_381Asset` by default).
    pub credential_form: Option<CredentialForm>,
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `32`-byte `G1` coin `rho` [`SecretWrapper`].
    pub coin_rho: Option<SecretWrapper>,
    /// Optional replacement `32`-byte `G2` coin `sigma` [`SecretWrapper`].
    pub coin_sigma: Option<SecretWrapper>,
}

/// Builds a valid [`ElGamalWrapCoinsView`] with distinct `coin_rho != coin_sigma`.
pub fn build_elgamal_wrap_coins_view(
    overrides: ElGamalWrapCoinsViewOverrides,
) -> ElGamalWrapCoinsView {
    ElGamalWrapCoinsView {
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::BonehBoyenBls12_381Asset),
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        coin_rho: overrides.coin_rho.unwrap_or_else(|| {
            wrap_protocol_witness_secret(vec![DEFAULT_COIN_RHO_BYTE; PAIRING_SCALAR_BYTES])
        }),
        coin_sigma: overrides.coin_sigma.unwrap_or_else(|| {
            wrap_protocol_witness_secret(vec![DEFAULT_COIN_SIGMA_BYTE; PAIRING_SCALAR_BYTES])
        }),
    }
}

/// Optional field overrides for [`build_alternative_d_wrap_coins_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlternativeDWrapCoinsViewOverrides {
    /// Optional replacement [`ParameterSetDigest`].
    pub parameter_set_digest: Option<ParameterSetDigest>,
    /// Optional replacement `Module-LWE` wrap coins [`SecretWrapper`].
    pub lattice_wrap_coins: Option<SecretWrapper>,
    /// Optional replacement `32`-byte `G1` coin `rho` [`SecretWrapper`].
    pub coin_rho: Option<SecretWrapper>,
    /// Optional replacement `32`-byte `G2` coin `sigma` [`SecretWrapper`].
    pub coin_sigma: Option<SecretWrapper>,
}

/// Builds a valid [`AlternativeDWrapCoinsView`] with distinct `coin_rho != coin_sigma`.
pub fn build_alternative_d_wrap_coins_view(
    overrides: AlternativeDWrapCoinsViewOverrides,
) -> AlternativeDWrapCoinsView {
    AlternativeDWrapCoinsView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        lattice_wrap_coins: overrides.lattice_wrap_coins.unwrap_or_else(|| {
            wrap_protocol_witness_secret(vec![
                DEFAULT_LATTICE_WRAP_COINS_BYTE;
                MIN_MLWE_WRAP_COINS_BYTES
            ])
        }),
        coin_rho: overrides.coin_rho.unwrap_or_else(|| {
            wrap_protocol_witness_secret(vec![DEFAULT_COIN_RHO_BYTE; PAIRING_SCALAR_BYTES])
        }),
        coin_sigma: overrides.coin_sigma.unwrap_or_else(|| {
            wrap_protocol_witness_secret(vec![DEFAULT_COIN_SIGMA_BYTE; PAIRING_SCALAR_BYTES])
        }),
    }
}

/// Optional field overrides for [`build_ml_kem_1024_pairwise_wrap_coins_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlKem1024PairwiseWrapCoinsViewOverrides {
    /// Optional replacement `64`-byte transcript digest.
    pub transcript_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `32`-byte hedged coin `m` [`SecretWrapper`].
    pub hedged_mlkem_coin_m: Option<SecretWrapper>,
}

/// Builds a valid [`MlKem1024PairwiseWrapCoinsView`].
pub fn build_ml_kem_1024_pairwise_wrap_coins_view(
    overrides: MlKem1024PairwiseWrapCoinsViewOverrides,
) -> MlKem1024PairwiseWrapCoinsView {
    MlKem1024PairwiseWrapCoinsView {
        transcript_digest: overrides
            .transcript_digest
            .unwrap_or([DEFAULT_TRANSCRIPT_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        hedged_mlkem_coin_m: overrides.hedged_mlkem_coin_m.unwrap_or_else(|| {
            wrap_ephemeral_pairing_secret(vec![
                DEFAULT_HEDGED_COIN_M_BYTE;
                FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES
            ])
        }),
    }
}

/// Optional field overrides for [`build_ml_kem_1024_p384_pairwise_wrap_coins_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MlKem1024P384PairwiseWrapCoinsViewOverrides {
    /// Optional replacement `64`-byte transcript digest.
    pub transcript_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `32`-byte hedged coin `m` [`SecretWrapper`].
    pub hedged_mlkem_coin_m: Option<SecretWrapper>,
    /// Optional replacement `48`-byte `P-384` ephemeral scalar [`SecretWrapper`].
    pub p384_ephemeral_scalar: Option<SecretWrapper>,
}

/// Builds a valid [`MlKem1024P384PairwiseWrapCoinsView`].
pub fn build_ml_kem_1024_p384_pairwise_wrap_coins_view(
    overrides: MlKem1024P384PairwiseWrapCoinsViewOverrides,
) -> MlKem1024P384PairwiseWrapCoinsView {
    MlKem1024P384PairwiseWrapCoinsView {
        transcript_digest: overrides
            .transcript_digest
            .unwrap_or([DEFAULT_TRANSCRIPT_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        hedged_mlkem_coin_m: overrides.hedged_mlkem_coin_m.unwrap_or_else(|| {
            wrap_ephemeral_pairing_secret(vec![
                DEFAULT_HEDGED_COIN_M_BYTE;
                FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES
            ])
        }),
        p384_ephemeral_scalar: overrides.p384_ephemeral_scalar.unwrap_or_else(|| {
            wrap_ephemeral_pairing_secret(vec![
                DEFAULT_P384_WRAP_SCALAR_BYTE;
                P384_SECRET_SCALAR_BYTES
            ])
        }),
    }
}

pub(super) fn default_wrap_coins_view_for_form(form: WrapCoinsFormDescriptor) -> WrapCoinsView {
    match form {
        WrapCoinsFormDescriptor::C12MpCat5AssetMlwe => WrapCoinsView::C12MpCat5AssetMlwe(
            build_mlwe_wrap_coins_view(MlweWrapCoinsViewOverrides::default()),
        ),
        WrapCoinsFormDescriptor::C12MpCat3AssetMlwe => WrapCoinsView::C12MpCat3AssetMlwe(
            build_mlwe_wrap_coins_view(MlweWrapCoinsViewOverrides::default()),
        ),
        WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
            WrapCoinsView::BonehBoyenBls12_381AssetElGamal(build_elgamal_wrap_coins_view(
                ElGamalWrapCoinsViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    ..ElGamalWrapCoinsViewOverrides::default()
                },
            ))
        }
        WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
            WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(build_elgamal_wrap_coins_view(
                ElGamalWrapCoinsViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Entitlement),
                    ..ElGamalWrapCoinsViewOverrides::default()
                },
            ))
        }
        WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal => {
            WrapCoinsView::BonehBoyenBn254AssetElGamal(build_elgamal_wrap_coins_view(
                ElGamalWrapCoinsViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBn254Asset),
                    ..ElGamalWrapCoinsViewOverrides::default()
                },
            ))
        }
        WrapCoinsFormDescriptor::BonehBoyenBn254EntitlementElGamal => {
            WrapCoinsView::BonehBoyenBn254EntitlementElGamal(build_elgamal_wrap_coins_view(
                ElGamalWrapCoinsViewOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
                    ..ElGamalWrapCoinsViewOverrides::default()
                },
            ))
        }
        WrapCoinsFormDescriptor::AlternativeDDualEntitlement => {
            WrapCoinsView::AlternativeDDualEntitlement(build_alternative_d_wrap_coins_view(
                AlternativeDWrapCoinsViewOverrides::default(),
            ))
        }
        WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync => {
            WrapCoinsView::MlKem1024PairwiseSecretSync(build_ml_kem_1024_pairwise_wrap_coins_view(
                MlKem1024PairwiseWrapCoinsViewOverrides::default(),
            ))
        }
        WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync => {
            WrapCoinsView::MlKem1024P384PairwiseSecretSync(
                build_ml_kem_1024_p384_pairwise_wrap_coins_view(
                    MlKem1024P384PairwiseWrapCoinsViewOverrides::default(),
                ),
            )
        }
    }
}

/// Optional field overrides for [`build_wrap_coins_product_constructor_params`] and [`build_wrap_coins_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WrapCoinsProductConstructorParamsOverrides {
    /// Optional replacement [`WrapCoinsFormDescriptor`].
    pub form_descriptor: Option<WrapCoinsFormDescriptor>,
    /// Optional replacement [`WrapCoinsView`].
    pub view: Option<WrapCoinsView>,
}

/// Builds valid [`WrapCoinsProductConstructorParams`], aligning unspecified `form_descriptor` or `view`.
pub fn build_wrap_coins_product_constructor_params(
    overrides: WrapCoinsProductConstructorParamsOverrides,
) -> WrapCoinsProductConstructorParams {
    match overrides.view {
        Some(explicit_view) => WrapCoinsProductConstructorParams {
            form_descriptor: overrides
                .form_descriptor
                .unwrap_or_else(|| explicit_view.form_descriptor()),
            view: explicit_view,
        },
        None => {
            let form_descriptor = overrides
                .form_descriptor
                .unwrap_or(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal);
            WrapCoinsProductConstructorParams {
                form_descriptor,
                view: default_wrap_coins_view_for_form(form_descriptor),
            }
        }
    }
}

/// Builds a real [`WrapCoinsProduct`] via [`WrapCoinsProduct::try_new`].
pub fn build_wrap_coins_product(
    overrides: WrapCoinsProductConstructorParamsOverrides,
) -> WrapCoinsProduct {
    WrapCoinsProduct::try_new(build_wrap_coins_product_constructor_params(overrides))
        .expect("built WrapCoinsProductConstructorParams satisfy wrap-coins invariants")
}

/// Optional field overrides for [`build_wrap_coins_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct WrapCoinsProductReceiptParamsOverrides {
    /// Optional replacement accepted [`WrapCoinsFormDescriptor`].
    pub accepted_form: Option<WrapCoinsFormDescriptor>,
}

/// Builds [`WrapCoinsProductReceiptParams`].
pub fn build_wrap_coins_product_receipt_params(
    overrides: WrapCoinsProductReceiptParamsOverrides,
) -> WrapCoinsProductReceiptParams {
    WrapCoinsProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal),
    }
}

/// Optional field overrides for [`build_wrap_coins_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WrapCoinsCommitErrorOverrides {
    /// Optional replacement [`EnvelopeFormsError`] refusal reason.
    pub reason: Option<EnvelopeFormsError>,
    /// Optional replacement unconsumed [`WrapCoinsProduct`].
    pub unconsumed: Option<WrapCoinsProduct>,
}

/// Builds a [`WrapCoinsCommitError`] with memory-only durable-store refusal defaults.
pub fn build_wrap_coins_commit_error(
    overrides: WrapCoinsCommitErrorOverrides,
) -> WrapCoinsCommitError {
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides::default())
    });
    let material_kind = unconsumed.form_descriptor().secret_material_kind();
    let reason = overrides
        .reason
        .unwrap_or(EnvelopeFormsError::SingleUseWrapper(
            SingleUseWrapperError::SecretWrapper(
                SecretWrapperError::MemoryOnlySecretPersistenceRefused { material_kind },
            ),
        ));
    WrapCoinsCommitError {
        reason,
        unconsumed: Box::new(unconsumed),
    }
}

/// Optional field overrides for [`build_envelope_forms_regression_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeFormsRegressionCaseOverrides {
    /// Optional replacement [`EnvelopeFormsConformanceCheck`].
    pub check: Option<EnvelopeFormsConformanceCheck>,
    /// Optional replacement [`EnvelopeFormsProductSample`].
    pub sample: Option<EnvelopeFormsProductSample>,
}

/// Builds a valid [`EnvelopeFormsRegressionCase`].
pub fn build_envelope_forms_regression_case(
    overrides: EnvelopeFormsRegressionCaseOverrides,
) -> EnvelopeFormsRegressionCase {
    EnvelopeFormsRegressionCase {
        check: overrides
            .check
            .unwrap_or(EnvelopeFormsConformanceCheck::EnvelopePublicKeyValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            EnvelopeFormsProductSample::EnvelopePublicKey(build_envelope_public_key_product(
                EnvelopePublicKeyProductConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Unit overrides struct for [`build_envelope_forms_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnvelopeFormsConformanceDepsOverrides;

/// Builds [`EnvelopeFormsConformanceDeps`].
pub fn build_envelope_forms_conformance_deps(
    _overrides: EnvelopeFormsConformanceDepsOverrides,
) -> EnvelopeFormsConformanceDeps {
    EnvelopeFormsConformanceDeps
}

/// Optional field overrides for [`build_envelope_forms_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnvelopeFormsConformanceParamsOverrides {
    /// Optional replacement `proptest` case count (`8` by default).
    pub proptest_cases: Option<u32>,
    /// Optional replacement `32`-byte ChaCha seed.
    pub seed: Option<[u8; 32]>,
}

/// Builds [`EnvelopeFormsConformanceParams`].
pub fn build_envelope_forms_conformance_params(
    overrides: EnvelopeFormsConformanceParamsOverrides,
) -> EnvelopeFormsConformanceParams {
    EnvelopeFormsConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(8),
        seed: overrides
            .seed
            .unwrap_or([DEFAULT_CONFORMANCE_SEED_BYTE; 32]),
    }
}

/// Optional field overrides for [`build_envelope_forms_conformance_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EnvelopeFormsConformancePayloadOverrides {
    /// Optional replacement persisted regression-case vector.
    pub regression_cases: Option<Vec<EnvelopeFormsRegressionCase>>,
}

/// Builds [`EnvelopeFormsConformancePayload`].
pub fn build_envelope_forms_conformance_payload(
    overrides: EnvelopeFormsConformancePayloadOverrides,
) -> EnvelopeFormsConformancePayload {
    EnvelopeFormsConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_envelope_forms_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnvelopeFormsConformanceSuccessReturnOverrides {
    /// Optional replacement verified case count (`78` by default).
    pub cases_verified: Option<usize>,
}

/// Builds [`EnvelopeFormsConformanceSuccessReturn`].
pub fn build_envelope_forms_conformance_success_return(
    overrides: EnvelopeFormsConformanceSuccessReturnOverrides,
) -> EnvelopeFormsConformanceSuccessReturn {
    EnvelopeFormsConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(78),
    }
}

/// Production-typed standalone function mock for [`super::run_envelope_forms_conformance`].
pub fn mock_run_envelope_forms_conformance(
    _deps: &EnvelopeFormsConformanceDeps,
    _params: EnvelopeFormsConformanceParams,
    _payload: EnvelopeFormsConformancePayload,
) -> EnvelopeFormsConformanceReturn {
    Ok(build_envelope_forms_conformance_success_return(
        EnvelopeFormsConformanceSuccessReturnOverrides::default(),
    ))
}
