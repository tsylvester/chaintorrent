//! Reusable `test-support` `Overrides` and `build_*` builders for [`super::IBb1KemCapability`] method `Params` and `Payload` structs.

#![allow(clippy::too_many_arguments)]

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::credential_forms::{
    CredentialForm, CredentialProductFormDescriptor, IssuanceSecretFormDescriptor,
    IssuanceSecretProduct, IssuanceSecretProductConstructorParamsOverrides,
    ParameterSetFormDescriptor, ParameterSetProduct, SingleUseCredentialProduct,
    SingleUseCredentialProductConstructorParamsOverrides, build_issuance_secret_product,
    build_single_use_credential_product,
};

use super::interface::Bb1ReissuePurpose;
use super::interface_capability::{
    Bb1BindIdentityParams, Bb1BindIdentityPayload, Bb1CheckCredentialParams,
    Bb1CheckCredentialPayload, Bb1DeclarationParams, Bb1DeclarationPayload,
    Bb1DecodeParameterSetParams, Bb1DecodeParameterSetPayload, Bb1HashAlgorithmParams,
    Bb1HashAlgorithmPayload, Bb1IssueMaterialParams, Bb1IssueMaterialPayload, Bb1IssueParams,
    Bb1IssuePayload, Bb1ReissueMaterialParams, Bb1ReissueMaterialPayload, Bb1ReissueParams,
    Bb1ReissuePayload, Bb1SealIssuanceSecretParams, Bb1SealIssuanceSecretPayload, Bb1SetupParams,
    Bb1SetupPayload,
};
use super::interface_types::{
    Bb1BoundIdentity, Bb1CredentialRef, Bb1IdentityTarget, Bb1PublicGeneratorsPayload,
};

/// Optional field overrides for [`build_bb1_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1DeclarationParamsOverrides;

/// Builds [`Bb1DeclarationParams`].
#[must_use]
pub const fn build_bb1_declaration_params(
    _overrides: Bb1DeclarationParamsOverrides,
) -> Bb1DeclarationParams {
    Bb1DeclarationParams
}

/// Optional field overrides for [`build_bb1_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1DeclarationPayloadOverrides;

/// Builds [`Bb1DeclarationPayload`].
#[must_use]
pub const fn build_bb1_declaration_payload(
    _overrides: Bb1DeclarationPayloadOverrides,
) -> Bb1DeclarationPayload {
    Bb1DeclarationPayload
}

/// Optional field overrides for [`build_bb1_hash_algorithm_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1HashAlgorithmParamsOverrides;

/// Builds [`Bb1HashAlgorithmParams`].
#[must_use]
pub const fn build_bb1_hash_algorithm_params(
    _overrides: Bb1HashAlgorithmParamsOverrides,
) -> Bb1HashAlgorithmParams {
    Bb1HashAlgorithmParams
}

/// Optional field overrides for [`build_bb1_hash_algorithm_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1HashAlgorithmPayloadOverrides;

/// Builds [`Bb1HashAlgorithmPayload`].
#[must_use]
pub const fn build_bb1_hash_algorithm_payload(
    _overrides: Bb1HashAlgorithmPayloadOverrides,
) -> Bb1HashAlgorithmPayload {
    Bb1HashAlgorithmPayload
}

/// Optional field overrides for [`build_bb1_decode_parameter_set_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1DecodeParameterSetParamsOverrides {
    /// Optional replacement `accepted_form`.
    pub accepted_form: Option<ParameterSetFormDescriptor>,
}

/// Builds [`Bb1DecodeParameterSetParams`] (`BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_bb1_decode_parameter_set_params(
    overrides: Bb1DecodeParameterSetParamsOverrides,
) -> Bb1DecodeParameterSetParams {
    Bb1DecodeParameterSetParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
    }
}

/// Optional field overrides for [`build_bb1_decode_parameter_set_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1DecodeParameterSetPayloadOverrides;

/// Builds [`Bb1DecodeParameterSetPayload`] over a handed `parameter_set` borrow.
#[must_use]
pub const fn build_bb1_decode_parameter_set_payload<'a>(
    parameter_set: &'a ParameterSetProduct,
    _overrides: Bb1DecodeParameterSetPayloadOverrides,
) -> Bb1DecodeParameterSetPayload<'a> {
    Bb1DecodeParameterSetPayload { parameter_set }
}

/// Optional field overrides for [`build_bb1_setup_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1SetupParamsOverrides {
    /// Optional replacement [`CredentialForm`].
    pub credential_form: Option<CredentialForm>,
}

/// Builds [`Bb1SetupParams`] (`BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_bb1_setup_params(overrides: Bb1SetupParamsOverrides) -> Bb1SetupParams {
    Bb1SetupParams {
        credential_form: overrides
            .credential_form
            .unwrap_or(CredentialForm::BonehBoyenBn254Asset),
    }
}

/// Optional field overrides for [`build_bb1_setup_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1SetupPayloadOverrides;

/// Builds [`Bb1SetupPayload`] over handed `master_scalar_coin` and `public_generators` inputs.
#[must_use]
pub const fn build_bb1_setup_payload<'a>(
    master_scalar_coin: &'a SecretWrapper,
    public_generators: Bb1PublicGeneratorsPayload<'a>,
    _overrides: Bb1SetupPayloadOverrides,
) -> Bb1SetupPayload<'a> {
    Bb1SetupPayload {
        master_scalar_coin,
        public_generators,
    }
}

/// Optional field overrides for [`build_bb1_seal_issuance_secret_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1SealIssuanceSecretParamsOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
}

/// Builds [`Bb1SealIssuanceSecretParams`] (`BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_bb1_seal_issuance_secret_params(
    overrides: Bb1SealIssuanceSecretParamsOverrides,
) -> Bb1SealIssuanceSecretParams {
    Bb1SealIssuanceSecretParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
    }
}

/// Optional field overrides for [`build_bb1_seal_issuance_secret_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1SealIssuanceSecretPayloadOverrides;

/// Builds [`Bb1SealIssuanceSecretPayload`] over handed `parameter_set` and `master_scalar_alpha` borrows.
#[must_use]
pub const fn build_bb1_seal_issuance_secret_payload<'a>(
    parameter_set: &'a ParameterSetProduct,
    master_scalar_alpha: &'a SecretWrapper,
    _overrides: Bb1SealIssuanceSecretPayloadOverrides,
) -> Bb1SealIssuanceSecretPayload<'a> {
    Bb1SealIssuanceSecretPayload {
        parameter_set,
        master_scalar_alpha,
    }
}

/// Optional field overrides for [`build_bb1_bind_identity_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1BindIdentityParamsOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
}

/// Builds [`Bb1BindIdentityParams`] (`BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_bb1_bind_identity_params(
    overrides: Bb1BindIdentityParamsOverrides,
) -> Bb1BindIdentityParams {
    Bb1BindIdentityParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
    }
}

/// Optional field overrides for [`build_bb1_bind_identity_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1BindIdentityPayloadOverrides;

/// Builds [`Bb1BindIdentityPayload`] over handed `parameter_set` and `target` inputs.
#[must_use]
pub const fn build_bb1_bind_identity_payload<'a>(
    parameter_set: &'a ParameterSetProduct,
    target: Bb1IdentityTarget<'a>,
    _overrides: Bb1BindIdentityPayloadOverrides,
) -> Bb1BindIdentityPayload<'a> {
    Bb1BindIdentityPayload {
        parameter_set,
        target,
    }
}

/// Optional field overrides for [`build_bb1_issue_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1IssueMaterialParamsOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
}

/// Builds [`Bb1IssueMaterialParams`] (`BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_bb1_issue_material_params(
    overrides: Bb1IssueMaterialParamsOverrides,
) -> Bb1IssueMaterialParams {
    Bb1IssueMaterialParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
    }
}

/// Optional field overrides for [`build_bb1_issue_material_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1IssueMaterialPayloadOverrides;

/// Builds [`Bb1IssueMaterialPayload`] over handed borrows.
#[must_use]
pub const fn build_bb1_issue_material_payload<'a, S, G1>(
    parameter_set: &'a ParameterSetProduct,
    bound_identity: &'a Bb1BoundIdentity<S, G1>,
    master_scalar_alpha: &'a SecretWrapper,
    issuance_coin_r: &'a SecretWrapper,
    _overrides: Bb1IssueMaterialPayloadOverrides,
) -> Bb1IssueMaterialPayload<'a, S, G1> {
    Bb1IssueMaterialPayload {
        parameter_set,
        bound_identity,
        master_scalar_alpha,
        issuance_coin_r,
    }
}

/// Optional field overrides for [`build_bb1_issue_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1IssueParamsOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
}

/// Builds [`Bb1IssueParams`] (`BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_bb1_issue_params(overrides: Bb1IssueParamsOverrides) -> Bb1IssueParams {
    Bb1IssueParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
    }
}

/// Optional field overrides for [`build_bb1_issue_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Bb1IssuePayloadOverrides {
    /// Optional replacement [`IssuanceSecretProduct`].
    pub issuance_secret: Option<IssuanceSecretProduct>,
}

/// Builds [`Bb1IssuePayload`] over handed borrows and an overridable owned [`IssuanceSecretProduct`].
#[must_use]
pub fn build_bb1_issue_payload<'a, S, G1>(
    parameter_set: &'a ParameterSetProduct,
    bound_identity: &'a Bb1BoundIdentity<S, G1>,
    issuance_coin_r: &'a SecretWrapper,
    overrides: Bb1IssuePayloadOverrides,
) -> Bb1IssuePayload<'a, S, G1> {
    let default_form = IssuanceSecretFormDescriptor::from_credential_form(
        parameter_set.form_descriptor().credential_form(),
    );
    Bb1IssuePayload {
        parameter_set,
        bound_identity,
        issuance_secret: overrides.issuance_secret.unwrap_or_else(|| {
            build_issuance_secret_product(IssuanceSecretProductConstructorParamsOverrides {
                form_descriptor: Some(default_form),
                view: None,
            })
        }),
        issuance_coin_r,
    }
}

/// Optional field overrides for [`build_bb1_reissue_material_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1ReissueMaterialParamsOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement [`Bb1ReissuePurpose`].
    pub purpose: Option<Bb1ReissuePurpose>,
}

/// Builds [`Bb1ReissueMaterialParams`] (`BonehBoyenBn254Asset` and `SaleTransfer` by default).
#[must_use]
pub fn build_bb1_reissue_material_params(
    overrides: Bb1ReissueMaterialParamsOverrides,
) -> Bb1ReissueMaterialParams {
    Bb1ReissueMaterialParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
        purpose: overrides.purpose.unwrap_or(Bb1ReissuePurpose::SaleTransfer),
    }
}

/// Optional field overrides for [`build_bb1_reissue_material_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1ReissueMaterialPayloadOverrides;

/// Builds [`Bb1ReissueMaterialPayload`] over handed borrows.
#[must_use]
pub const fn build_bb1_reissue_material_payload<'a, S, G1>(
    parameter_set: &'a ParameterSetProduct,
    bound_identity: &'a Bb1BoundIdentity<S, G1>,
    point_a_g1: &'a SecretWrapper,
    point_b_g2: &'a SecretWrapper,
    rerandomization_coin_s: &'a SecretWrapper,
    _overrides: Bb1ReissueMaterialPayloadOverrides,
) -> Bb1ReissueMaterialPayload<'a, S, G1> {
    Bb1ReissueMaterialPayload {
        parameter_set,
        bound_identity,
        point_a_g1,
        point_b_g2,
        rerandomization_coin_s,
    }
}

/// Optional field overrides for [`build_bb1_reissue_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1ReissueParamsOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
    /// Optional replacement [`Bb1ReissuePurpose`].
    pub purpose: Option<Bb1ReissuePurpose>,
}

/// Builds [`Bb1ReissueParams`] (`BonehBoyenBn254Asset` and `SaleTransfer` by default).
#[must_use]
pub fn build_bb1_reissue_params(overrides: Bb1ReissueParamsOverrides) -> Bb1ReissueParams {
    Bb1ReissueParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
        purpose: overrides.purpose.unwrap_or(Bb1ReissuePurpose::SaleTransfer),
    }
}

/// Optional field overrides for [`build_bb1_reissue_payload`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Bb1ReissuePayloadOverrides {
    /// Optional replacement [`SingleUseCredentialProduct`].
    pub credential: Option<SingleUseCredentialProduct>,
}

/// Builds [`Bb1ReissuePayload`] over handed borrows and an overridable owned [`SingleUseCredentialProduct`].
#[must_use]
pub fn build_bb1_reissue_payload<'a, S, G1>(
    parameter_set: &'a ParameterSetProduct,
    bound_identity: &'a Bb1BoundIdentity<S, G1>,
    rerandomization_coin_s: &'a SecretWrapper,
    overrides: Bb1ReissuePayloadOverrides,
) -> Bb1ReissuePayload<'a, S, G1> {
    let default_form = CredentialProductFormDescriptor::from_credential_form(
        parameter_set.form_descriptor().credential_form(),
    );
    Bb1ReissuePayload {
        parameter_set,
        bound_identity,
        credential: overrides.credential.unwrap_or_else(|| {
            build_single_use_credential_product(
                SingleUseCredentialProductConstructorParamsOverrides {
                    form_descriptor: Some(default_form),
                    view: None,
                },
            )
        }),
        rerandomization_coin_s,
    }
}

/// Optional field overrides for [`build_bb1_check_credential_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1CheckCredentialParamsOverrides {
    /// Optional replacement `parameter_set_form`.
    pub parameter_set_form: Option<ParameterSetFormDescriptor>,
}

/// Builds [`Bb1CheckCredentialParams`] (`BonehBoyenBn254Asset` by default).
#[must_use]
pub fn build_bb1_check_credential_params(
    overrides: Bb1CheckCredentialParamsOverrides,
) -> Bb1CheckCredentialParams {
    Bb1CheckCredentialParams {
        parameter_set_form: overrides
            .parameter_set_form
            .unwrap_or(ParameterSetFormDescriptor::BonehBoyenBn254Asset),
    }
}

/// Optional field overrides for [`build_bb1_check_credential_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Bb1CheckCredentialPayloadOverrides;

/// Builds [`Bb1CheckCredentialPayload`] over handed borrows.
#[must_use]
pub const fn build_bb1_check_credential_payload<'a, S, G1>(
    parameter_set: &'a ParameterSetProduct,
    bound_identity: &'a Bb1BoundIdentity<S, G1>,
    credential: Bb1CredentialRef<'a>,
    _overrides: Bb1CheckCredentialPayloadOverrides,
) -> Bb1CheckCredentialPayload<'a, S, G1> {
    Bb1CheckCredentialPayload {
        parameter_set,
        bound_identity,
        credential,
    }
}
