//! Reusable `test-support` builders and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use crate::settings::{
    Kmac256Settings, Kmac256SettingsConstructorParamsOverrides, build_kmac256_settings,
};
use kdf_port::declaration::{
    KdfIdentifier, KdfMemberDeclaration, KdfMemberDeclarationConstructorParamsOverrides,
    KdfPlanParams, KdfPlanParamsConstructorParamsOverrides, KdfSlotForms, KdfSlotFormsOverrides,
    build_kdf_member_declaration, build_kdf_plan_params, build_kdf_slot_forms,
};
use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::SuiteKdfIdentifier;

use super::interface::{
    KMAC256_DECLARATION_MEMBER, KMAC256_SIDECAR_WRAP_SUITE, KMAC256_SUITE_KDF,
    Kmac256DeclarationDeps, Kmac256DeclarationParams, Kmac256DeclarationPayload,
    Kmac256DeclarationReturn, Kmac256DeclarationSuccessReturn, Kmac256StaticDeclaration,
    Kmac256StaticDeclarationAdmittedParams, Kmac256StaticDeclarationConstructorParams,
    Kmac256ValidateInvocationFormsParams, Kmac256ValidatedInvocationForms,
};

/// Optional field overrides for [`build_kmac256_static_declaration_admitted_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256StaticDeclarationAdmittedParamsOverrides {
    /// Optional replacement nullable [`Kmac256Settings`] binding (defaults to `Some(build_kmac256_settings(default))`).
    pub admitted_settings: Option<Option<Kmac256Settings>>,
}

/// Builds a valid [`Kmac256StaticDeclarationAdmittedParams`] instance defaulting to pre-admitted [`Kmac256Settings`].
#[must_use]
pub fn build_kmac256_static_declaration_admitted_params(
    overrides: Kmac256StaticDeclarationAdmittedParamsOverrides,
) -> Kmac256StaticDeclarationAdmittedParams {
    Kmac256StaticDeclarationAdmittedParams {
        admitted_settings: overrides.admitted_settings.unwrap_or_else(|| {
            Some(build_kmac256_settings(
                Kmac256SettingsConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_kmac256_static_declaration_constructor_params`] and [`build_kmac256_static_declaration`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256StaticDeclarationConstructorParamsOverrides {
    /// Optional replacement [`KdfIdentifier`] member (defaults to [`KdfIdentifier::Kmac256`]).
    pub member: Option<KdfIdentifier>,
    /// Optional replacement [`SuiteKdfIdentifier`] suite KDF (defaults to [`SuiteKdfIdentifier::Kmac256`]).
    pub suite_kdf: Option<SuiteKdfIdentifier>,
    /// Optional replacement [`SidecarWrapSuiteIdentifier`] sidecar wrap suite (defaults to [`SidecarWrapSuiteIdentifier::Kmac256OptionH1`]).
    pub sidecar_wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    /// Optional replacement nullable [`Kmac256Settings`] binding (defaults to `Some(build_kmac256_settings(default))`).
    pub admitted_settings: Option<Option<Kmac256Settings>>,
}

/// Builds a valid [`Kmac256StaticDeclarationConstructorParams`] instance defaulting to Option H1 `KMAC256` identifiers and admitted settings.
#[must_use]
pub fn build_kmac256_static_declaration_constructor_params(
    overrides: Kmac256StaticDeclarationConstructorParamsOverrides,
) -> Kmac256StaticDeclarationConstructorParams {
    Kmac256StaticDeclarationConstructorParams {
        member: overrides.member.unwrap_or(KMAC256_DECLARATION_MEMBER),
        suite_kdf: overrides.suite_kdf.unwrap_or(KMAC256_SUITE_KDF),
        sidecar_wrap_suite: overrides
            .sidecar_wrap_suite
            .unwrap_or(KMAC256_SIDECAR_WRAP_SUITE),
        admitted_settings: overrides.admitted_settings.unwrap_or_else(|| {
            Some(build_kmac256_settings(
                Kmac256SettingsConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Builds a valid [`Kmac256StaticDeclaration`] instance from [`build_kmac256_static_declaration_constructor_params`].
#[must_use]
pub fn build_kmac256_static_declaration(
    overrides: Kmac256StaticDeclarationConstructorParamsOverrides,
) -> Kmac256StaticDeclaration {
    Kmac256StaticDeclaration::try_new(build_kmac256_static_declaration_constructor_params(
        overrides,
    ))
    .expect(
        "default or caller-supplied valid Kmac256StaticDeclarationConstructorParams align with KMAC256 identifiers",
    )
}

/// Optional field overrides for [`build_kmac256_validate_invocation_forms_params`] and [`build_kmac256_validated_invocation_forms`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256ValidateInvocationFormsParamsOverrides {
    /// Optional replacement [`KdfPlanParams`] (defaults to `PublisherRoot` `512`-bit seed derivation).
    pub plan_params: Option<KdfPlanParams>,
    /// Optional replacement [`KdfSlotForms`] (defaults to single-key `512`-bit publisher seed over `BoundedPublicTranscript`).
    pub slot_forms: Option<KdfSlotForms>,
}

/// Builds a valid [`Kmac256ValidateInvocationFormsParams`] instance defaulting to `PublisherRoot` `512`-bit single-key seed derivation.
#[must_use]
pub fn build_kmac256_validate_invocation_forms_params(
    overrides: Kmac256ValidateInvocationFormsParamsOverrides,
) -> Kmac256ValidateInvocationFormsParams {
    Kmac256ValidateInvocationFormsParams {
        plan_params: overrides.plan_params.unwrap_or_else(|| {
            build_kdf_plan_params(KdfPlanParamsConstructorParamsOverrides::default())
        }),
        slot_forms: overrides
            .slot_forms
            .unwrap_or_else(|| build_kdf_slot_forms(KdfSlotFormsOverrides::default())),
    }
}

/// Builds a valid [`Kmac256ValidatedInvocationForms`] instance from [`build_kmac256_validate_invocation_forms_params`].
#[must_use]
pub fn build_kmac256_validated_invocation_forms(
    overrides: Kmac256ValidateInvocationFormsParamsOverrides,
) -> Kmac256ValidatedInvocationForms {
    Kmac256ValidatedInvocationForms::try_new(build_kmac256_validate_invocation_forms_params(
        overrides,
    ))
    .expect(
        "default or caller-supplied valid Kmac256ValidateInvocationFormsParams satisfy Option H1 cross-slot invariants",
    )
}

/// Optional field overrides for [`build_kmac256_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256DeclarationDepsOverrides {}

/// Builds a valid fieldless [`Kmac256DeclarationDeps`] instance.
#[must_use]
pub const fn build_kmac256_declaration_deps(
    overrides: Kmac256DeclarationDepsOverrides,
) -> Kmac256DeclarationDeps {
    let Kmac256DeclarationDepsOverrides {} = overrides;
    Kmac256DeclarationDeps {}
}

/// Optional field overrides for [`build_kmac256_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256DeclarationParamsOverrides {
    /// Optional replacement [`KdfIdentifier`] member (defaults to [`KdfIdentifier::Kmac256`]).
    pub member: Option<KdfIdentifier>,
}

/// Builds a valid [`Kmac256DeclarationParams`] instance defaulting to [`KdfIdentifier::Kmac256`].
#[must_use]
pub fn build_kmac256_declaration_params(
    overrides: Kmac256DeclarationParamsOverrides,
) -> Kmac256DeclarationParams {
    Kmac256DeclarationParams {
        member: overrides.member.unwrap_or(KMAC256_DECLARATION_MEMBER),
    }
}

/// Optional field overrides for [`build_kmac256_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256DeclarationPayloadOverrides {
    /// Optional replacement nullable [`Kmac256Settings`] binding (defaults to `Some(build_kmac256_settings(default))`).
    pub admitted_settings: Option<Option<Kmac256Settings>>,
}

/// Builds a valid [`Kmac256DeclarationPayload`] instance defaulting to pre-admitted [`Kmac256Settings`].
#[must_use]
pub fn build_kmac256_declaration_payload(
    overrides: Kmac256DeclarationPayloadOverrides,
) -> Kmac256DeclarationPayload {
    Kmac256DeclarationPayload {
        admitted_settings: overrides.admitted_settings.unwrap_or_else(|| {
            Some(build_kmac256_settings(
                Kmac256SettingsConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_kmac256_declaration_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kmac256DeclarationSuccessReturnOverrides {
    /// Optional replacement [`KdfMemberDeclaration`] (defaults to [`KdfIdentifier::Kmac256`] canonical declaration).
    pub member_declaration: Option<KdfMemberDeclaration>,
    /// Optional replacement [`Kmac256StaticDeclaration`].
    pub static_declaration: Option<Kmac256StaticDeclaration>,
}

/// Builds a valid [`Kmac256DeclarationSuccessReturn`] instance defaulting to canonical Option H1 `KMAC256` declarations.
#[must_use]
pub fn build_kmac256_declaration_success_return(
    overrides: Kmac256DeclarationSuccessReturnOverrides,
) -> Kmac256DeclarationSuccessReturn {
    Kmac256DeclarationSuccessReturn {
        member_declaration: overrides.member_declaration.unwrap_or_else(|| {
            build_kdf_member_declaration(KdfMemberDeclarationConstructorParamsOverrides::default())
        }),
        static_declaration: overrides.static_declaration.unwrap_or_else(|| {
            build_kmac256_static_declaration(
                Kmac256StaticDeclarationConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Standalone function mock matching [`super::Kmac256DeclarationFn`] and returning built defaults.
pub fn mock_kmac256_declaration(
    deps: &Kmac256DeclarationDeps,
    params: Kmac256DeclarationParams,
    payload: Kmac256DeclarationPayload,
) -> Kmac256DeclarationReturn {
    let Kmac256DeclarationDeps {} = *deps;
    let _ = (params, payload);
    Ok(build_kmac256_declaration_success_return(
        Kmac256DeclarationSuccessReturnOverrides::default(),
    ))
}
