//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and `mock_run_credential_forms_conformance` for reissue-witness views/products and form-conformance runner types.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;

use crate::deployment_identity::{
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, build_parameter_set_digest,
};

use super::interface::{
    MIN_C12_MP_COSET_PERTURBATION_R_BYTES, MIN_C12_MP_CREDENTIAL_E_REST_BYTES,
    PAIRING_SCALAR_BYTES, ReissueWitnessFormDescriptor,
};
use super::interface_witness_and_error::{
    AlternativeDMintWitnessMaterialView, AlternativeDTransferWitnessMaterialView,
    BonehBoyenMintWitnessMaterialView, BonehBoyenTransferWitnessMaterialView,
    C12MpMintWitnessMaterialView, C12MpTransferWitnessMaterialView,
    CredentialFormsConformanceCheck, CredentialFormsConformanceDeps,
    CredentialFormsConformanceParams, CredentialFormsConformancePayload,
    CredentialFormsConformanceReturn, CredentialFormsConformanceSuccessReturn,
    CredentialFormsError, CredentialFormsProductSample, CredentialFormsRegressionCase,
    ReissueWitnessCommitError, ReissueWitnessProduct, ReissueWitnessProductConstructorParams,
    ReissueWitnessProductReceiptParams, ReissueWitnessView,
};
use super::mock::{
    DEFAULT_COSET_R_BYTE, DEFAULT_CREDENTIAL_E_REST_BYTE, DEFAULT_ISSUANCE_SCALAR_R_BYTE,
    DEFAULT_RERANDOM_SCALAR_S_BYTE, DEFAULT_SCALAR_ALPHA_BYTE,
    ParameterSetProductConstructorParamsOverrides, build_parameter_set_product,
    wrap_protocol_witness_bytes,
};

/// Optional field overrides for [`build_c12_mp_mint_witness_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpMintWitnessMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub credential_e_rest: Option<SecretWrapper>,
}

/// Builds a valid [`C12MpMintWitnessMaterialView`].
pub fn build_c12_mp_mint_witness_material_view(
    overrides: C12MpMintWitnessMaterialViewOverrides,
) -> C12MpMintWitnessMaterialView {
    C12MpMintWitnessMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        credential_e_rest: overrides.credential_e_rest.unwrap_or_else(|| {
            wrap_protocol_witness_bytes(vec![
                DEFAULT_CREDENTIAL_E_REST_BYTE;
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES
            ])
        }),
    }
}

/// Optional field overrides for [`build_c12_mp_transfer_witness_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpTransferWitnessMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub credential_e_rest: Option<SecretWrapper>,
    pub coset_perturbation_r: Option<SecretWrapper>,
}

/// Builds a valid [`C12MpTransferWitnessMaterialView`].
pub fn build_c12_mp_transfer_witness_material_view(
    overrides: C12MpTransferWitnessMaterialViewOverrides,
) -> C12MpTransferWitnessMaterialView {
    C12MpTransferWitnessMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        credential_e_rest: overrides.credential_e_rest.unwrap_or_else(|| {
            wrap_protocol_witness_bytes(vec![
                DEFAULT_CREDENTIAL_E_REST_BYTE;
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES
            ])
        }),
        coset_perturbation_r: overrides.coset_perturbation_r.unwrap_or_else(|| {
            wrap_protocol_witness_bytes(vec![
                DEFAULT_COSET_R_BYTE;
                MIN_C12_MP_COSET_PERTURBATION_R_BYTES
            ])
        }),
    }
}

/// Optional field overrides for [`build_boneh_boyen_mint_witness_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BonehBoyenMintWitnessMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub master_scalar_alpha: Option<SecretWrapper>,
    pub issuance_scalar_r: Option<SecretWrapper>,
}

/// Builds a valid [`BonehBoyenMintWitnessMaterialView`].
pub fn build_boneh_boyen_mint_witness_material_view(
    overrides: BonehBoyenMintWitnessMaterialViewOverrides,
) -> BonehBoyenMintWitnessMaterialView {
    BonehBoyenMintWitnessMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        master_scalar_alpha: overrides.master_scalar_alpha.unwrap_or_else(|| {
            wrap_protocol_witness_bytes(vec![DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES])
        }),
        issuance_scalar_r: overrides.issuance_scalar_r.unwrap_or_else(|| {
            wrap_protocol_witness_bytes(vec![DEFAULT_ISSUANCE_SCALAR_R_BYTE; PAIRING_SCALAR_BYTES])
        }),
    }
}

/// Optional field overrides for [`build_boneh_boyen_transfer_witness_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BonehBoyenTransferWitnessMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub rerandomization_scalar_s: Option<SecretWrapper>,
}

/// Builds a valid [`BonehBoyenTransferWitnessMaterialView`].
pub fn build_boneh_boyen_transfer_witness_material_view(
    overrides: BonehBoyenTransferWitnessMaterialViewOverrides,
) -> BonehBoyenTransferWitnessMaterialView {
    BonehBoyenTransferWitnessMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        rerandomization_scalar_s: overrides.rerandomization_scalar_s.unwrap_or_else(|| {
            wrap_protocol_witness_bytes(vec![DEFAULT_RERANDOM_SCALAR_S_BYTE; PAIRING_SCALAR_BYTES])
        }),
    }
}

/// Optional field overrides for [`build_alternative_d_mint_witness_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlternativeDMintWitnessMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub credential_e_rest: Option<SecretWrapper>,
    pub master_scalar_alpha: Option<SecretWrapper>,
    pub issuance_scalar_r: Option<SecretWrapper>,
}

/// Builds a valid [`AlternativeDMintWitnessMaterialView`].
pub fn build_alternative_d_mint_witness_material_view(
    overrides: AlternativeDMintWitnessMaterialViewOverrides,
) -> AlternativeDMintWitnessMaterialView {
    AlternativeDMintWitnessMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        credential_e_rest: overrides.credential_e_rest.unwrap_or_else(|| {
            wrap_protocol_witness_bytes(vec![
                DEFAULT_CREDENTIAL_E_REST_BYTE;
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES
            ])
        }),
        master_scalar_alpha: overrides.master_scalar_alpha.unwrap_or_else(|| {
            wrap_protocol_witness_bytes(vec![DEFAULT_SCALAR_ALPHA_BYTE; PAIRING_SCALAR_BYTES])
        }),
        issuance_scalar_r: overrides.issuance_scalar_r.unwrap_or_else(|| {
            wrap_protocol_witness_bytes(vec![DEFAULT_ISSUANCE_SCALAR_R_BYTE; PAIRING_SCALAR_BYTES])
        }),
    }
}

/// Optional field overrides for [`build_alternative_d_transfer_witness_material_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlternativeDTransferWitnessMaterialViewOverrides {
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub credential_e_rest: Option<SecretWrapper>,
    pub coset_perturbation_r: Option<SecretWrapper>,
    pub rerandomization_scalar_s: Option<SecretWrapper>,
}

/// Builds a valid [`AlternativeDTransferWitnessMaterialView`].
pub fn build_alternative_d_transfer_witness_material_view(
    overrides: AlternativeDTransferWitnessMaterialViewOverrides,
) -> AlternativeDTransferWitnessMaterialView {
    AlternativeDTransferWitnessMaterialView {
        parameter_set_digest: overrides.parameter_set_digest.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        credential_e_rest: overrides.credential_e_rest.unwrap_or_else(|| {
            wrap_protocol_witness_bytes(vec![
                DEFAULT_CREDENTIAL_E_REST_BYTE;
                MIN_C12_MP_CREDENTIAL_E_REST_BYTES
            ])
        }),
        coset_perturbation_r: overrides.coset_perturbation_r.unwrap_or_else(|| {
            wrap_protocol_witness_bytes(vec![
                DEFAULT_COSET_R_BYTE;
                MIN_C12_MP_COSET_PERTURBATION_R_BYTES
            ])
        }),
        rerandomization_scalar_s: overrides.rerandomization_scalar_s.unwrap_or_else(|| {
            wrap_protocol_witness_bytes(vec![DEFAULT_RERANDOM_SCALAR_S_BYTE; PAIRING_SCALAR_BYTES])
        }),
    }
}

pub(super) fn default_reissue_witness_view_for_form(
    form: ReissueWitnessFormDescriptor,
) -> ReissueWitnessView {
    match form {
        ReissueWitnessFormDescriptor::C12MpCat5AssetMint => {
            ReissueWitnessView::C12MpCat5AssetMint(build_c12_mp_mint_witness_material_view(
                C12MpMintWitnessMaterialViewOverrides::default(),
            ))
        }
        ReissueWitnessFormDescriptor::C12MpCat5AssetTransfer => {
            ReissueWitnessView::C12MpCat5AssetTransfer(build_c12_mp_transfer_witness_material_view(
                C12MpTransferWitnessMaterialViewOverrides::default(),
            ))
        }
        ReissueWitnessFormDescriptor::C12MpCat3AssetMint => {
            ReissueWitnessView::C12MpCat3AssetMint(build_c12_mp_mint_witness_material_view(
                C12MpMintWitnessMaterialViewOverrides::default(),
            ))
        }
        ReissueWitnessFormDescriptor::C12MpCat3AssetTransfer => {
            ReissueWitnessView::C12MpCat3AssetTransfer(build_c12_mp_transfer_witness_material_view(
                C12MpTransferWitnessMaterialViewOverrides::default(),
            ))
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint => {
            ReissueWitnessView::BonehBoyenBls12_381AssetMint(
                build_boneh_boyen_mint_witness_material_view(
                    BonehBoyenMintWitnessMaterialViewOverrides::default(),
                ),
            )
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetTransfer => {
            ReissueWitnessView::BonehBoyenBls12_381AssetTransfer(
                build_boneh_boyen_transfer_witness_material_view(
                    BonehBoyenTransferWitnessMaterialViewOverrides::default(),
                ),
            )
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementMint => {
            ReissueWitnessView::BonehBoyenBls12_381EntitlementMint(
                build_boneh_boyen_mint_witness_material_view(
                    BonehBoyenMintWitnessMaterialViewOverrides::default(),
                ),
            )
        }
        ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer => {
            ReissueWitnessView::BonehBoyenBls12_381EntitlementTransfer(
                build_boneh_boyen_transfer_witness_material_view(
                    BonehBoyenTransferWitnessMaterialViewOverrides::default(),
                ),
            )
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254AssetMint => {
            ReissueWitnessView::BonehBoyenBn254AssetMint(
                build_boneh_boyen_mint_witness_material_view(
                    BonehBoyenMintWitnessMaterialViewOverrides::default(),
                ),
            )
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254AssetTransfer => {
            ReissueWitnessView::BonehBoyenBn254AssetTransfer(
                build_boneh_boyen_transfer_witness_material_view(
                    BonehBoyenTransferWitnessMaterialViewOverrides::default(),
                ),
            )
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementMint => {
            ReissueWitnessView::BonehBoyenBn254EntitlementMint(
                build_boneh_boyen_mint_witness_material_view(
                    BonehBoyenMintWitnessMaterialViewOverrides::default(),
                ),
            )
        }
        ReissueWitnessFormDescriptor::BonehBoyenBn254EntitlementTransfer => {
            ReissueWitnessView::BonehBoyenBn254EntitlementTransfer(
                build_boneh_boyen_transfer_witness_material_view(
                    BonehBoyenTransferWitnessMaterialViewOverrides::default(),
                ),
            )
        }
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementMint => {
            ReissueWitnessView::AlternativeDDualEntitlementMint(
                build_alternative_d_mint_witness_material_view(
                    AlternativeDMintWitnessMaterialViewOverrides::default(),
                ),
            )
        }
        ReissueWitnessFormDescriptor::AlternativeDDualEntitlementTransfer => {
            ReissueWitnessView::AlternativeDDualEntitlementTransfer(
                build_alternative_d_transfer_witness_material_view(
                    AlternativeDTransferWitnessMaterialViewOverrides::default(),
                ),
            )
        }
    }
}

/// Optional field overrides for [`build_reissue_witness_product_constructor_params`] and [`build_reissue_witness_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReissueWitnessProductConstructorParamsOverrides {
    pub form_descriptor: Option<ReissueWitnessFormDescriptor>,
    pub view: Option<ReissueWitnessView>,
}

/// Builds valid [`ReissueWitnessProductConstructorParams`].
pub fn build_reissue_witness_product_constructor_params(
    overrides: ReissueWitnessProductConstructorParamsOverrides,
) -> ReissueWitnessProductConstructorParams {
    let (form_descriptor, view) = match (overrides.form_descriptor, overrides.view) {
        (Some(form), Some(explicit_view)) => (form, explicit_view),
        (None, Some(explicit_view)) => (explicit_view.form_descriptor(), explicit_view),
        (Some(form), None) => (form, default_reissue_witness_view_for_form(form)),
        (None, None) => {
            let default_form = ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint;
            (
                default_form,
                default_reissue_witness_view_for_form(default_form),
            )
        }
    };
    ReissueWitnessProductConstructorParams {
        form_descriptor,
        view,
    }
}

/// Builds a real move-only [`ReissueWitnessProduct`] via [`ReissueWitnessProduct::try_new`].
pub fn build_reissue_witness_product(
    overrides: ReissueWitnessProductConstructorParamsOverrides,
) -> ReissueWitnessProduct {
    ReissueWitnessProduct::try_new(build_reissue_witness_product_constructor_params(overrides))
        .expect(
            "built ReissueWitnessProductConstructorParams satisfy ReissueWitnessProduct invariants",
        )
}

/// Optional field overrides for [`build_reissue_witness_product_receipt_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ReissueWitnessProductReceiptParamsOverrides {
    pub accepted_form: Option<ReissueWitnessFormDescriptor>,
}

/// Builds [`ReissueWitnessProductReceiptParams`].
pub fn build_reissue_witness_product_receipt_params(
    overrides: ReissueWitnessProductReceiptParamsOverrides,
) -> ReissueWitnessProductReceiptParams {
    ReissueWitnessProductReceiptParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(ReissueWitnessFormDescriptor::BonehBoyenBls12_381AssetMint),
    }
}

/// Optional field overrides for [`build_reissue_witness_commit_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReissueWitnessCommitErrorOverrides {
    pub reason: Option<CredentialFormsError>,
    pub unconsumed: Option<ReissueWitnessProduct>,
}

/// Builds a valid move-only [`ReissueWitnessCommitError`].
pub fn build_reissue_witness_commit_error(
    overrides: ReissueWitnessCommitErrorOverrides,
) -> ReissueWitnessCommitError {
    let unconsumed = overrides.unconsumed.unwrap_or_else(|| {
        build_reissue_witness_product(ReissueWitnessProductConstructorParamsOverrides {
            form_descriptor: Some(
                ReissueWitnessFormDescriptor::BonehBoyenBls12_381EntitlementTransfer,
            ),
            view: None,
        })
    });
    let reason = overrides.reason.unwrap_or_else(|| {
        let scope = unconsumed
            .form_descriptor()
            .identity_scope()
            .to_single_use_scope();
        CredentialFormsError::SingleUseWrapper(
            SingleUseWrapperError::HolderAssistedGrantRefusedForScope { scope },
        )
    });
    ReissueWitnessCommitError {
        reason,
        unconsumed: Box::new(unconsumed),
    }
}

/// Unit overrides struct for [`build_credential_forms_conformance_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CredentialFormsConformanceDepsOverrides;

/// Builds [`CredentialFormsConformanceDeps`].
pub fn build_credential_forms_conformance_deps(
    _overrides: CredentialFormsConformanceDepsOverrides,
) -> CredentialFormsConformanceDeps {
    CredentialFormsConformanceDeps
}

/// Optional field overrides for [`build_credential_forms_conformance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CredentialFormsConformanceParamsOverrides {
    pub proptest_cases: Option<u32>,
    pub seed: Option<[u8; 32]>,
}

/// Builds [`CredentialFormsConformanceParams`].
pub fn build_credential_forms_conformance_params(
    overrides: CredentialFormsConformanceParamsOverrides,
) -> CredentialFormsConformanceParams {
    CredentialFormsConformanceParams {
        proptest_cases: overrides.proptest_cases.unwrap_or(16),
        seed: overrides.seed.unwrap_or([0x4C_u8; 32]),
    }
}

/// Optional field overrides for [`build_credential_forms_regression_case`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CredentialFormsRegressionCaseOverrides {
    pub check: Option<CredentialFormsConformanceCheck>,
    pub sample: Option<CredentialFormsProductSample>,
}

/// Builds [`CredentialFormsRegressionCase`].
pub fn build_credential_forms_regression_case(
    overrides: CredentialFormsRegressionCaseOverrides,
) -> CredentialFormsRegressionCase {
    CredentialFormsRegressionCase {
        check: overrides
            .check
            .unwrap_or(CredentialFormsConformanceCheck::ParameterSetValidRoundTrip),
        sample: overrides.sample.unwrap_or_else(|| {
            CredentialFormsProductSample::ParameterSet(build_parameter_set_product(
                ParameterSetProductConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_credential_forms_conformance_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CredentialFormsConformancePayloadOverrides {
    pub regression_cases: Option<Vec<CredentialFormsRegressionCase>>,
}

/// Builds [`CredentialFormsConformancePayload`].
pub fn build_credential_forms_conformance_payload(
    overrides: CredentialFormsConformancePayloadOverrides,
) -> CredentialFormsConformancePayload {
    CredentialFormsConformancePayload {
        regression_cases: overrides.regression_cases.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_credential_forms_conformance_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct CredentialFormsConformanceSuccessReturnOverrides {
    pub cases_verified: Option<usize>,
}

/// Builds [`CredentialFormsConformanceSuccessReturn`].
pub fn build_credential_forms_conformance_success_return(
    overrides: CredentialFormsConformanceSuccessReturnOverrides,
) -> CredentialFormsConformanceSuccessReturn {
    CredentialFormsConformanceSuccessReturn {
        cases_verified: overrides.cases_verified.unwrap_or(1),
    }
}

/// Production-typed function mock for [`super::run_credential_forms_conformance`].
pub fn mock_run_credential_forms_conformance(
    _deps: &CredentialFormsConformanceDeps,
    _params: CredentialFormsConformanceParams,
    _payload: CredentialFormsConformancePayload,
) -> CredentialFormsConformanceReturn {
    Ok(build_credential_forms_conformance_success_return(
        CredentialFormsConformanceSuccessReturnOverrides::default(),
    ))
}
