//! Reusable `test-support` owned-object `Overrides` and `build_*` builders for [`super`] non-empty domain-context bounds, declared component exclusions, infallible typed stage plan parameters, and scheme-typed member declaration parameters (`CR-03@v2`, `S40`, `X33`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::num::NonZeroU8;

use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES, MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES, SignatureIdentifier,
    SignatureLayerRole, SignatureOperationKind,
};
use super::interface_plan_and_forms::{
    DeclaredComponentExclusions, DeclaredComponentExclusionsConstructorParams,
    EmptyDeclaredComponentExclusionsParams, ExactNonEmptyDomainContextBoundsParams,
    FullNonEmptyDomainContextBoundsParams, MlDsa87AcceptedMessageForm, MlDsa87SigningKeyForm,
    NonEmptyDomainContextBounds, NonEmptyDomainContextBoundsConstructorParams,
    SignatureContextPolicyBounds, SignatureMemberDeclarationFromSchemeParams,
    SignatureSchemeDeclarationForms, SignatureStagePlanParamsFromTypedParams,
};

const DEFAULT_EXACT_CONTEXT_BYTES: u8 = 35;

/// Unit overrides struct for [`build_full_non_empty_domain_context_bounds_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct FullNonEmptyDomainContextBoundsParamsOverrides;

/// Builds [`FullNonEmptyDomainContextBoundsParams`].
pub fn build_full_non_empty_domain_context_bounds_params(
    _overrides: FullNonEmptyDomainContextBoundsParamsOverrides,
) -> FullNonEmptyDomainContextBoundsParams {
    FullNonEmptyDomainContextBoundsParams {}
}

/// Optional field overrides for [`build_exact_non_empty_domain_context_bounds_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ExactNonEmptyDomainContextBoundsParamsOverrides {
    /// Optional replacement non-zero single-octet domain-context length (`35` by default).
    pub exact_bytes: Option<NonZeroU8>,
}

/// Builds valid [`ExactNonEmptyDomainContextBoundsParams`] defaulting to `35` bytes.
pub fn build_exact_non_empty_domain_context_bounds_params(
    overrides: ExactNonEmptyDomainContextBoundsParamsOverrides,
) -> ExactNonEmptyDomainContextBoundsParams {
    ExactNonEmptyDomainContextBoundsParams {
        exact_bytes: overrides.exact_bytes.unwrap_or_else(|| {
            NonZeroU8::new(DEFAULT_EXACT_CONTEXT_BYTES)
                .expect("constant DEFAULT_EXACT_CONTEXT_BYTES is non-zero")
        }),
    }
}

/// Optional field overrides for [`build_non_empty_domain_context_bounds_constructor_params`] and [`build_non_empty_domain_context_bounds`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct NonEmptyDomainContextBoundsConstructorParamsOverrides {
    /// Optional replacement inclusive lower domain-context byte bound (`1` by default).
    pub min_bytes: Option<usize>,
    /// Optional replacement inclusive upper domain-context byte bound (`255` by default).
    pub max_bytes: Option<usize>,
}

/// Builds valid [`NonEmptyDomainContextBoundsConstructorParams`] defaulting to `1..=255`.
pub fn build_non_empty_domain_context_bounds_constructor_params(
    overrides: NonEmptyDomainContextBoundsConstructorParamsOverrides,
) -> NonEmptyDomainContextBoundsConstructorParams {
    NonEmptyDomainContextBoundsConstructorParams {
        min_bytes: overrides
            .min_bytes
            .unwrap_or(MIN_NON_EMPTY_DOMAIN_CONTEXT_BYTES),
        max_bytes: overrides
            .max_bytes
            .unwrap_or(MAX_SIGNATURE_DOMAIN_CONTEXT_BYTES),
    }
}

/// Builds a real [`NonEmptyDomainContextBounds`] via [`NonEmptyDomainContextBounds::try_new`].
pub fn build_non_empty_domain_context_bounds(
    overrides: NonEmptyDomainContextBoundsConstructorParamsOverrides,
) -> NonEmptyDomainContextBounds {
    NonEmptyDomainContextBounds::try_new(build_non_empty_domain_context_bounds_constructor_params(
        overrides,
    ))
    .expect("built NonEmptyDomainContextBoundsConstructorParams satisfy 1 <= min_bytes <= max_bytes <= 255")
}

/// Unit overrides struct for [`build_empty_declared_component_exclusions_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EmptyDeclaredComponentExclusionsParamsOverrides;

/// Builds [`EmptyDeclaredComponentExclusionsParams`].
pub fn build_empty_declared_component_exclusions_params(
    _overrides: EmptyDeclaredComponentExclusionsParamsOverrides,
) -> EmptyDeclaredComponentExclusionsParams {
    EmptyDeclaredComponentExclusionsParams {}
}

/// Optional field overrides for [`build_declared_component_exclusions_constructor_params`] and [`build_declared_component_exclusions`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct DeclaredComponentExclusionsConstructorParamsOverrides {
    /// Optional replacement ordered set of non-zero `64`-byte excluded component commitments (empty by default).
    pub commitments: Option<BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>>,
}

/// Builds valid [`DeclaredComponentExclusionsConstructorParams`].
pub fn build_declared_component_exclusions_constructor_params(
    overrides: DeclaredComponentExclusionsConstructorParamsOverrides,
) -> DeclaredComponentExclusionsConstructorParams {
    DeclaredComponentExclusionsConstructorParams {
        commitments: overrides.commitments.unwrap_or_default(),
    }
}

/// Builds a real [`DeclaredComponentExclusions`] via [`DeclaredComponentExclusions::try_new`].
pub fn build_declared_component_exclusions(
    overrides: DeclaredComponentExclusionsConstructorParamsOverrides,
) -> DeclaredComponentExclusions {
    DeclaredComponentExclusions::try_new(build_declared_component_exclusions_constructor_params(
        overrides,
    ))
    .expect(
        "built DeclaredComponentExclusionsConstructorParams satisfy non-zero bounded S40 exclusions",
    )
}

/// Optional field overrides for [`build_signature_stage_plan_params_from_typed_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureStagePlanParamsFromTypedParamsOverrides {
    /// Optional replacement [`SignatureOperationKind`].
    pub operation: Option<SignatureOperationKind>,
    /// Optional replacement [`SignatureLayerRole`].
    pub layer_role: Option<SignatureLayerRole>,
    /// Optional replacement [`SignatureContextPolicyBounds`].
    pub context_policy_bounds: Option<SignatureContextPolicyBounds>,
    /// Optional replacement [`DeclaredComponentExclusions`].
    pub disallowed_component_exclusions: Option<DeclaredComponentExclusions>,
}

/// Builds valid [`SignatureStagePlanParamsFromTypedParams`] aligned with `layer_role`.
pub fn build_signature_stage_plan_params_from_typed_params(
    overrides: SignatureStagePlanParamsFromTypedParamsOverrides,
) -> SignatureStagePlanParamsFromTypedParams {
    let operation = overrides.operation.unwrap_or(SignatureOperationKind::Sign);
    let layer_role = overrides
        .layer_role
        .unwrap_or(SignatureLayerRole::HandshakeAndContent);
    let context_policy_bounds = overrides.context_policy_bounds.unwrap_or_else(|| {
        if layer_role == SignatureLayerRole::DidRfc9964Profile {
            SignatureContextPolicyBounds::EmptyExternalStandard
        } else {
            SignatureContextPolicyBounds::RequiredNonEmpty {
                declared_bounds: NonEmptyDomainContextBounds::full_policy_range(
                    build_full_non_empty_domain_context_bounds_params(
                        FullNonEmptyDomainContextBoundsParamsOverrides,
                    ),
                ),
            }
        }
    });
    let disallowed_component_exclusions =
        overrides
            .disallowed_component_exclusions
            .unwrap_or_else(|| {
                DeclaredComponentExclusions::empty(
                    build_empty_declared_component_exclusions_params(
                        EmptyDeclaredComponentExclusionsParamsOverrides,
                    ),
                )
            });
    SignatureStagePlanParamsFromTypedParams {
        operation,
        layer_role,
        context_policy_bounds,
        disallowed_component_exclusions,
    }
}

/// Optional field overrides for [`build_signature_member_declaration_from_scheme_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct SignatureMemberDeclarationFromSchemeParamsOverrides {
    /// Optional replacement [`SignatureIdentifier`].
    pub member_identifier: Option<SignatureIdentifier>,
    /// Optional replacement [`SignatureSchemeDeclarationForms`].
    pub scheme_forms: Option<SignatureSchemeDeclarationForms>,
}

/// Builds valid [`SignatureMemberDeclarationFromSchemeParams`] defaulting to `MlDsa87`.
pub fn build_signature_member_declaration_from_scheme_params(
    overrides: SignatureMemberDeclarationFromSchemeParamsOverrides,
) -> SignatureMemberDeclarationFromSchemeParams {
    let member_identifier = overrides
        .member_identifier
        .unwrap_or(SignatureIdentifier::MlDsa87);
    let scheme_forms =
        overrides
            .scheme_forms
            .unwrap_or_else(|| SignatureSchemeDeclarationForms::MlDsa87 {
                primary_signing_key_form: MlDsa87SigningKeyForm::IdentitySeed,
                additional_signing_key_forms: BTreeSet::from(MlDsa87SigningKeyForm::ALL),
                primary_message_form:
                    MlDsa87AcceptedMessageForm::HandshakeAndContentNonEmptyContext,
                additional_message_forms: BTreeSet::from(MlDsa87AcceptedMessageForm::ALL),
            });
    SignatureMemberDeclarationFromSchemeParams {
        member_identifier,
        scheme_forms,
    }
}
