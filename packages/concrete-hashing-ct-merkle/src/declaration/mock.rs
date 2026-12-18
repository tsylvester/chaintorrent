//! Reusable `test-support` builders and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUsePayloadKind, SingleUseScope,
};
use hashing_port::declaration::{
    HashingIdentifier, HashingMemberDeclarationConstructorParams, HashingOperationKind,
    HashingSecretInputForm, HashingSecretInputFormOverrides, HashingSecretXofOutputForm,
    HashingSecretXofOutputFormOverrides, HashingSingleUseInputForm,
    HashingSingleUseInputFormOverrides, build_hashing_secret_input_form,
    build_hashing_secret_xof_output_form, build_hashing_single_use_input_form,
};
use protocol_products::merkle_commitment::{MerkleObjectRole, PlaintextRootDisclosureMode};

use crate::settings::{
    CT_MERKLE_MEMBER_IDENTIFIER, CtMerkleSettings, CtMerkleSettingsConstructorParamsOverrides,
    build_ct_merkle_settings,
};

use super::interface::{
    AdmitCtMerkleSecretInputFormParams, AdmitCtMerkleSecretOutputFormParams,
    AdmitCtMerkleSingleUseInputFormParams, AdmitCtMerkleVerificationSecretFormParams,
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_SECURITY_TIER, CT_MERKLE_VERIFICATION_SECRET_BYTES,
    CtMerkleAdmittedSingleUseForm, CtMerkleDeclaration, CtMerkleDeclarationConstructorParams,
    DeclareCtMerkleMemberDeps, DeclareCtMerkleMemberParams, DeclareCtMerkleMemberPayload,
    DeclareCtMerkleMemberReturn, DeclareCtMerkleMemberSuccessReturn,
    ResolveCtMerkleTreeCompressionParams,
};

/// Optional field overrides for [`build_ct_merkle_declaration_constructor_params`] and
/// [`build_ct_merkle_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleDeclarationConstructorParamsOverrides {
    /// Optional replacement [`HashingMemberDeclarationConstructorParams`].
    pub member_declaration_params: Option<HashingMemberDeclarationConstructorParams>,
    /// Optional replacement `admitted_settings` (`Some(None)` overrides the default `Some(CtMerkleSettings)` to `None`).
    pub admitted_settings: Option<Option<CtMerkleSettings>>,
}

/// Builds a valid [`CtMerkleDeclarationConstructorParams`] defaulting to
/// [`CtMerkleDeclaration::canonical_member_declaration_params`] and `Some(CtMerkleSettings)`.
#[must_use]
pub fn build_ct_merkle_declaration_constructor_params(
    overrides: CtMerkleDeclarationConstructorParamsOverrides,
) -> CtMerkleDeclarationConstructorParams {
    CtMerkleDeclarationConstructorParams {
        member_declaration_params: overrides
            .member_declaration_params
            .unwrap_or_else(CtMerkleDeclaration::canonical_member_declaration_params),
        admitted_settings: overrides.admitted_settings.unwrap_or_else(|| {
            Some(build_ct_merkle_settings(
                CtMerkleSettingsConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Builds a valid real [`CtMerkleDeclaration`] via [`CtMerkleDeclaration::try_new`].
#[must_use]
pub fn build_ct_merkle_declaration(
    overrides: CtMerkleDeclarationConstructorParamsOverrides,
) -> CtMerkleDeclaration {
    CtMerkleDeclaration::try_new(build_ct_merkle_declaration_constructor_params(overrides)).expect(
        "canonical CT-Merkle declaration constructor params construct a valid CtMerkleDeclaration",
    )
}

/// Optional field overrides for [`build_resolve_ct_merkle_tree_compression_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResolveCtMerkleTreeCompressionParamsOverrides {
    /// Optional replacement [`MerkleObjectRole`] (defaults to [`MerkleObjectRole::Plaintext`]).
    pub object_role: Option<MerkleObjectRole>,
    /// Optional replacement `disclosure_mode` (defaults to `Some(PlaintextRootDisclosureMode::Public)`).
    pub disclosure_mode: Option<Option<PlaintextRootDisclosureMode>>,
}

/// Builds a valid [`ResolveCtMerkleTreeCompressionParams`] defaulting to [`MerkleObjectRole::Plaintext`] and
/// `Some(PlaintextRootDisclosureMode::Public)`.
#[must_use]
pub fn build_resolve_ct_merkle_tree_compression_params(
    overrides: ResolveCtMerkleTreeCompressionParamsOverrides,
) -> ResolveCtMerkleTreeCompressionParams {
    ResolveCtMerkleTreeCompressionParams {
        object_role: overrides.object_role.unwrap_or(MerkleObjectRole::Plaintext),
        disclosure_mode: overrides
            .disclosure_mode
            .unwrap_or(Some(PlaintextRootDisclosureMode::Public)),
    }
}

/// Optional field overrides for [`build_admit_ct_merkle_verification_secret_form_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitCtMerkleVerificationSecretFormParamsOverrides {
    /// Optional replacement [`SecretFormDescriptor`].
    pub secret_form: Option<SecretFormDescriptor>,
}

/// Builds a valid [`AdmitCtMerkleVerificationSecretFormParams`] defaulting to `32`-byte `VerificationSecret`.
#[must_use]
pub fn build_admit_ct_merkle_verification_secret_form_params(
    overrides: AdmitCtMerkleVerificationSecretFormParamsOverrides,
) -> AdmitCtMerkleVerificationSecretFormParams {
    AdmitCtMerkleVerificationSecretFormParams {
        secret_form: overrides
            .secret_form
            .unwrap_or(SecretFormDescriptor::VerificationSecret {
                declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
            }),
    }
}

/// Optional field overrides for [`build_admit_ct_merkle_secret_input_form_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitCtMerkleSecretInputFormParamsOverrides {
    /// Optional replacement [`HashingSecretInputForm`].
    pub input_form: Option<HashingSecretInputForm>,
}

/// Builds a valid [`AdmitCtMerkleSecretInputFormParams`] defaulting via [`build_hashing_secret_input_form`].
#[must_use]
pub fn build_admit_ct_merkle_secret_input_form_params(
    overrides: AdmitCtMerkleSecretInputFormParamsOverrides,
) -> AdmitCtMerkleSecretInputFormParams {
    AdmitCtMerkleSecretInputFormParams {
        input_form: overrides.input_form.unwrap_or_else(|| {
            build_hashing_secret_input_form(HashingSecretInputFormOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_admit_ct_merkle_single_use_input_form_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitCtMerkleSingleUseInputFormParamsOverrides {
    /// Optional replacement [`HashingSingleUseInputForm`].
    pub input_form: Option<HashingSingleUseInputForm>,
}

/// Builds a valid [`AdmitCtMerkleSingleUseInputFormParams`] defaulting via [`build_hashing_single_use_input_form`].
#[must_use]
pub fn build_admit_ct_merkle_single_use_input_form_params(
    overrides: AdmitCtMerkleSingleUseInputFormParamsOverrides,
) -> AdmitCtMerkleSingleUseInputFormParams {
    AdmitCtMerkleSingleUseInputFormParams {
        input_form: overrides.input_form.unwrap_or_else(|| {
            build_hashing_single_use_input_form(HashingSingleUseInputFormOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_ct_merkle_admitted_single_use_form`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CtMerkleAdmittedSingleUseFormOverrides {
    /// Optional replacement [`SingleUseFormDescriptor`].
    pub single_use_form: Option<SingleUseFormDescriptor>,
    /// Optional replacement [`SingleUseScope`] (defaults to `single_use_form.scope()`).
    pub scope: Option<SingleUseScope>,
    /// Optional replacement [`SingleUsePayloadKind`] (defaults to `single_use_form.payload_kind()`).
    pub payload_kind: Option<SingleUsePayloadKind>,
}

/// Builds a valid [`CtMerkleAdmittedSingleUseForm`] aligned with [`build_hashing_single_use_input_form`] defaults.
#[must_use]
pub fn build_ct_merkle_admitted_single_use_form(
    overrides: CtMerkleAdmittedSingleUseFormOverrides,
) -> CtMerkleAdmittedSingleUseForm {
    let single_use_form = overrides.single_use_form.unwrap_or_else(|| {
        build_hashing_single_use_input_form(HashingSingleUseInputFormOverrides::default())
            .single_use_form
    });
    CtMerkleAdmittedSingleUseForm {
        single_use_form,
        scope: overrides.scope.unwrap_or_else(|| single_use_form.scope()),
        payload_kind: overrides
            .payload_kind
            .unwrap_or_else(|| single_use_form.payload_kind()),
    }
}

/// Optional field overrides for [`build_admit_ct_merkle_secret_output_form_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitCtMerkleSecretOutputFormParamsOverrides {
    /// Optional replacement [`HashingOperationKind`] (defaults to [`HashingOperationKind::DigestBytes64`]).
    pub operation_kind: Option<HashingOperationKind>,
    /// Optional replacement [`HashingSecretXofOutputForm`].
    pub output_form: Option<HashingSecretXofOutputForm>,
}

/// Builds a valid [`AdmitCtMerkleSecretOutputFormParams`] defaulting to [`HashingOperationKind::DigestBytes64`] and a
/// [`CT_MERKLE_SECURITY_TIER`] `64`-byte [`HashingSecretXofOutputForm`].
#[must_use]
pub fn build_admit_ct_merkle_secret_output_form_params(
    overrides: AdmitCtMerkleSecretOutputFormParamsOverrides,
) -> AdmitCtMerkleSecretOutputFormParams {
    AdmitCtMerkleSecretOutputFormParams {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(HashingOperationKind::DigestBytes64),
        output_form: overrides.output_form.unwrap_or_else(|| {
            build_hashing_secret_xof_output_form(HashingSecretXofOutputFormOverrides {
                security_tier: Some(CT_MERKLE_SECURITY_TIER),
                customization_mode: None,
                output_secret_form: Some(SecretFormDescriptor::DerivedKeyMaterial {
                    declared_byte_length: CT_MERKLE_CHAINING_VALUE_BYTES,
                }),
            })
        }),
    }
}

/// Optional field overrides for [`build_declare_ct_merkle_member_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareCtMerkleMemberDepsOverrides {}

/// Builds a valid fieldless [`DeclareCtMerkleMemberDeps`].
#[must_use]
pub fn build_declare_ct_merkle_member_deps(
    _overrides: DeclareCtMerkleMemberDepsOverrides,
) -> DeclareCtMerkleMemberDeps {
    DeclareCtMerkleMemberDeps {}
}

/// Optional field overrides for [`build_declare_ct_merkle_member_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareCtMerkleMemberParamsOverrides {
    /// Optional replacement [`HashingIdentifier`] (defaults to [`CT_MERKLE_MEMBER_IDENTIFIER`]).
    pub member_identifier: Option<HashingIdentifier>,
}

/// Builds a valid [`DeclareCtMerkleMemberParams`] defaulting to [`CT_MERKLE_MEMBER_IDENTIFIER`].
#[must_use]
pub fn build_declare_ct_merkle_member_params(
    overrides: DeclareCtMerkleMemberParamsOverrides,
) -> DeclareCtMerkleMemberParams {
    DeclareCtMerkleMemberParams {
        member_identifier: overrides
            .member_identifier
            .unwrap_or(CT_MERKLE_MEMBER_IDENTIFIER),
    }
}

/// Optional field overrides for [`build_declare_ct_merkle_member_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeclareCtMerkleMemberPayloadOverrides {
    /// Optional replacement `admitted_settings` (defaults to `Some(CtMerkleSettings)`).
    pub admitted_settings: Option<Option<CtMerkleSettings>>,
}

/// Builds a valid [`DeclareCtMerkleMemberPayload`] defaulting to `Some(CtMerkleSettings)`.
#[must_use]
pub fn build_declare_ct_merkle_member_payload(
    overrides: DeclareCtMerkleMemberPayloadOverrides,
) -> DeclareCtMerkleMemberPayload {
    DeclareCtMerkleMemberPayload {
        admitted_settings: overrides.admitted_settings.unwrap_or_else(|| {
            Some(build_ct_merkle_settings(
                CtMerkleSettingsConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_declare_ct_merkle_member_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeclareCtMerkleMemberSuccessReturnOverrides {
    /// Optional replacement [`CtMerkleDeclaration`].
    pub declaration: Option<CtMerkleDeclaration>,
}

/// Builds a valid [`DeclareCtMerkleMemberSuccessReturn`].
#[must_use]
pub fn build_declare_ct_merkle_member_success_return(
    overrides: DeclareCtMerkleMemberSuccessReturnOverrides,
) -> DeclareCtMerkleMemberSuccessReturn {
    DeclareCtMerkleMemberSuccessReturn {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_ct_merkle_declaration(CtMerkleDeclarationConstructorParamsOverrides::default())
        }),
    }
}

/// Standalone function mock implementing [`super::DeclareCtMerkleMemberFn`] with zero extra parameters.
pub fn mock_declare_ct_merkle_member(
    _deps: &DeclareCtMerkleMemberDeps,
    _params: DeclareCtMerkleMemberParams,
    _payload: DeclareCtMerkleMemberPayload,
) -> DeclareCtMerkleMemberReturn {
    Ok(build_declare_ct_merkle_member_success_return(
        DeclareCtMerkleMemberSuccessReturnOverrides::default(),
    ))
}
