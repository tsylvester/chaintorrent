//! Reusable `test-support` owned-object builders and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use entropy_port::declaration::{
    ENTROPY_DRAW_HEADER_BYTE_LENGTH, ENTROPY_REQUEST_ENCODING_BYTE_LENGTH,
    EntropyDrawFormDescriptor, EntropyDrawFormDescriptorOverrides, EntropyPlanParams,
    EntropyPlanParamsOverrides, EntropyRequestFormDescriptor,
    EntropyRequestFormDescriptorOverrides, build_entropy_draw_form_descriptor,
    build_entropy_plan_params, build_entropy_request_form_descriptor,
};

use crate::settings::{
    DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH, OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
    OS_ENTROPY_MIN_DRAW_BYTE_LENGTH, OsEntropySettingsConstructorParamsOverrides,
    build_os_entropy_settings,
};

use super::interface::{
    DeclareOsEntropyDeps, DeclareOsEntropyParams, DeclareOsEntropyPayload, DeclareOsEntropyReturn,
    DeclareOsEntropySuccessReturn, OsEntropyDeclaration, OsEntropyDeclarationConstructorParams,
    OsEntropyDeclarationScope, OsEntropyResolvedForms,
};

/// Optional field overrides for [`build_os_entropy_declaration_constructor_params`] and [`build_os_entropy_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OsEntropyDeclarationConstructorParamsOverrides {
    /// Optional replacement scope selection governing `scoped_declaration` and `handle_scope`.
    pub scope: Option<OsEntropyDeclarationScope>,
}

/// Builds valid [`OsEntropyDeclarationConstructorParams`] defaulting `scope` to [`OsEntropyDeclarationScope::AdmittedSettings`] over [`build_os_entropy_settings`] (`32..=64`).
#[must_use]
pub fn build_os_entropy_declaration_constructor_params(
    overrides: OsEntropyDeclarationConstructorParamsOverrides,
) -> OsEntropyDeclarationConstructorParams {
    OsEntropyDeclarationConstructorParams {
        scope: overrides
            .scope
            .unwrap_or_else(|| OsEntropyDeclarationScope::AdmittedSettings {
                settings: build_os_entropy_settings(
                    OsEntropySettingsConstructorParamsOverrides::default(),
                ),
            }),
    }
}

/// Builds a validated [`OsEntropyDeclaration`] defaulting to the interior `32..=64` holder scope inside `1..=4096`.
#[must_use]
pub fn build_os_entropy_declaration(
    overrides: OsEntropyDeclarationConstructorParamsOverrides,
) -> OsEntropyDeclaration {
    OsEntropyDeclaration::try_new(build_os_entropy_declaration_constructor_params(overrides))
        .expect("built OsEntropyDeclarationConstructorParams satisfy OS entropy declaration bounds")
}

/// Optional field overrides for [`build_os_entropy_resolved_forms`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OsEntropyResolvedFormsOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<EntropyPlanParams>,
    /// Optional replacement request slot form descriptor.
    pub request_form: Option<EntropyRequestFormDescriptor>,
    /// Optional replacement draw slot form descriptor.
    pub draw_form: Option<EntropyDrawFormDescriptor>,
    /// Optional replacement raw payload secret-wrapper form descriptor.
    pub payload_secret_form: Option<SecretFormDescriptor>,
    /// Optional replacement framed draw-product secret-wrapper form descriptor.
    pub framed_encoding_secret_form: Option<SecretFormDescriptor>,
    /// Optional replacement canonical request product frame byte length.
    pub request_encoding_byte_length: Option<usize>,
    /// Optional replacement canonical draw product frame byte length.
    pub framed_draw_encoding_byte_length: Option<usize>,
}

/// Builds a valid [`OsEntropyResolvedForms`] record defaulting to [`DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH`] (`32`).
#[must_use]
pub fn build_os_entropy_resolved_forms(
    overrides: OsEntropyResolvedFormsOverrides,
) -> OsEntropyResolvedForms {
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_entropy_plan_params(EntropyPlanParamsOverrides {
            draw_byte_length: Some(DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH),
        })
    });
    let base_draw_width = if (OS_ENTROPY_MIN_DRAW_BYTE_LENGTH..=OS_ENTROPY_MAX_DRAW_BYTE_LENGTH)
        .contains(&plan_params.draw_byte_length)
    {
        plan_params.draw_byte_length
    } else {
        DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH
    };
    let request_form = overrides.request_form.unwrap_or_else(|| {
        build_entropy_request_form_descriptor(EntropyRequestFormDescriptorOverrides {
            draw_byte_length: Some(base_draw_width),
        })
    });
    let draw_form = overrides.draw_form.unwrap_or_else(|| {
        build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
            draw_byte_length: Some(base_draw_width),
        })
    });
    let payload_secret_form = overrides
        .payload_secret_form
        .unwrap_or_else(|| draw_form.secret_form_descriptor());
    let framed_draw_encoding_byte_length = overrides
        .framed_draw_encoding_byte_length
        .unwrap_or_else(|| {
            ENTROPY_DRAW_HEADER_BYTE_LENGTH
                .checked_add(base_draw_width)
                .expect("valid OS entropy draw width plus 6-byte header fits in usize")
        });
    let framed_encoding_secret_form =
        overrides
            .framed_encoding_secret_form
            .unwrap_or(SecretFormDescriptor::EntropyDraw {
                declared_byte_length: framed_draw_encoding_byte_length,
            });
    let request_encoding_byte_length = overrides
        .request_encoding_byte_length
        .unwrap_or(ENTROPY_REQUEST_ENCODING_BYTE_LENGTH);
    OsEntropyResolvedForms {
        plan_params,
        request_form,
        draw_form,
        payload_secret_form,
        framed_encoding_secret_form,
        request_encoding_byte_length,
        framed_draw_encoding_byte_length,
    }
}

/// Optional field overrides for [`build_declare_os_entropy_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclareOsEntropyDepsOverrides {}

/// Builds a valid fieldless [`DeclareOsEntropyDeps`] instance.
#[must_use]
pub const fn build_declare_os_entropy_deps(
    overrides: DeclareOsEntropyDepsOverrides,
) -> DeclareOsEntropyDeps {
    let DeclareOsEntropyDepsOverrides {} = overrides;
    DeclareOsEntropyDeps {}
}

/// Optional field overrides for [`build_declare_os_entropy_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclareOsEntropyParamsOverrides {
    /// Optional replacement scope selection governing `scoped_declaration` and `handle_scope`.
    pub scope: Option<OsEntropyDeclarationScope>,
}

/// Builds valid [`DeclareOsEntropyParams`] defaulting `scope` to [`OsEntropyDeclarationScope::AdmittedSettings`] over [`build_os_entropy_settings`] (`32..=64`).
#[must_use]
pub fn build_declare_os_entropy_params(
    overrides: DeclareOsEntropyParamsOverrides,
) -> DeclareOsEntropyParams {
    DeclareOsEntropyParams {
        scope: overrides
            .scope
            .unwrap_or_else(|| OsEntropyDeclarationScope::AdmittedSettings {
                settings: build_os_entropy_settings(
                    OsEntropySettingsConstructorParamsOverrides::default(),
                ),
            }),
    }
}

/// Optional field overrides for [`build_declare_os_entropy_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclareOsEntropyPayloadOverrides {}

/// Builds a valid fieldless [`DeclareOsEntropyPayload`] instance.
#[must_use]
pub const fn build_declare_os_entropy_payload(
    overrides: DeclareOsEntropyPayloadOverrides,
) -> DeclareOsEntropyPayload {
    let DeclareOsEntropyPayloadOverrides {} = overrides;
    DeclareOsEntropyPayload {}
}

/// Optional field overrides for [`build_declare_os_entropy_success_return`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclareOsEntropySuccessReturnOverrides {
    /// Optional replacement validated [`OsEntropyDeclaration`].
    pub declaration: Option<OsEntropyDeclaration>,
}

/// Builds a valid [`DeclareOsEntropySuccessReturn`] instance defaulting to the `32..=64` built [`OsEntropyDeclaration`].
#[must_use]
pub fn build_declare_os_entropy_success_return(
    overrides: DeclareOsEntropySuccessReturnOverrides,
) -> DeclareOsEntropySuccessReturn {
    DeclareOsEntropySuccessReturn {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_os_entropy_declaration(OsEntropyDeclarationConstructorParamsOverrides::default())
        }),
    }
}

/// Production-typed function mock implementing [`super::DeclareOsEntropyFn`] and returning built `32..=64` defaults.
pub fn mock_declare_os_entropy(
    _deps: &DeclareOsEntropyDeps,
    _params: DeclareOsEntropyParams,
    _payload: DeclareOsEntropyPayload,
) -> DeclareOsEntropyReturn {
    Ok(build_declare_os_entropy_success_return(
        DeclareOsEntropySuccessReturnOverrides::default(),
    ))
}
