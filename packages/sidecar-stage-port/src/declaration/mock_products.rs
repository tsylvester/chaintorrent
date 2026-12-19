//! Reusable `test-support` `<Type>Overrides` and `build_<type>` builders for [`KeyedVerificationSidecarEntry`], [`HeaderSidecarBundle`], and [`ValidatedSidecarGateProduct`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use protocol_products::capsule_and_key_forms::{
    CapsuleProduct, SidecarEntryFormDescriptor, SidecarEntryProduct, SidecarWrapSuiteIdentifier,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardProduct, ReleaseCompatibilitySetProduct,
};
use protocol_products::credential_forms::{CredentialForm, ParameterSetProduct};
use protocol_products::deployment_identity::{
    CompatibilitySuiteId, DeploymentId, DeploymentIdConstructorParamsOverrides, ParameterSetDigest,
    ParameterSetDigestConstructorParamsOverrides, build_deployment_id, build_parameter_set_digest,
};
use protocol_products::merkle_commitment::{
    MerkleOutboardProduct, MerkleRootProduct, VERIFICATION_SECRET_BYTE_LENGTH,
};
use protocol_products::piece_geometry::{
    CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES, GroupIndex, PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
    PieceGeometryProduct,
};
use protocol_products::swarm_locators::SwarmLocatorProduct;

use super::interface::{
    DecodeHeaderSidecarBundleParams, DecodeKeyedVerificationSidecarEntryParams,
    DecodeValidatedSidecarGateParams, HeaderSidecarBundle, HeaderSidecarBundleConstructorParams,
    HeaderSidecarBundleForm, HeaderSidecarBundleView, KeyedVerificationSidecarEntry,
    KeyedVerificationSidecarEntryConstructorParams, KeyedVerificationSidecarEntryView,
    ValidatedSidecarGateConstructorParams, ValidatedSidecarGateForm, ValidatedSidecarGateProduct,
    ValidatedSidecarGateView,
};
use super::mock::{
    HeaderSidecarBundleFormOverrides, ValidatedSidecarGateFormOverrides,
    build_header_sidecar_bundle_form, build_validated_sidecar_gate_form,
};
use super::mock_fixtures::{
    DEFAULT_SIDECAR_ROOT_FILL, DEFAULT_WRAPPED_MASK_FILL, build_aligned_bundle_view_for_form,
    build_aligned_gate_fixture_context, build_capsule_for_credential_form,
};

/// Optional field overrides for [`build_keyed_verification_sidecar_entry_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyedVerificationSidecarEntryViewOverrides {
    pub deployment_id: Option<DeploymentId>,
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub wrap_suite: Option<SidecarWrapSuiteIdentifier>,
    pub capsule: Option<CapsuleProduct>,
    pub wrapped_verification_secret_bytes: Option<[u8; VERIFICATION_SECRET_BYTE_LENGTH]>,
}

/// Builds a valid [`KeyedVerificationSidecarEntryView`] (`C12MpCat5Asset`, `Kmac256OptionH1` by default).
#[must_use]
pub fn build_keyed_verification_sidecar_entry_view(
    overrides: KeyedVerificationSidecarEntryViewOverrides,
) -> KeyedVerificationSidecarEntryView {
    let deployment_id = overrides
        .deployment_id
        .unwrap_or_else(|| build_deployment_id(DeploymentIdConstructorParamsOverrides::default()));
    let parameter_set_digest = overrides.parameter_set_digest.unwrap_or_else(|| {
        build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
    });
    let capsule = overrides.capsule.unwrap_or_else(|| {
        build_capsule_for_credential_form(
            CredentialForm::C12MpCat5Asset,
            parameter_set_digest.clone(),
            0x31,
        )
    });
    KeyedVerificationSidecarEntryView {
        deployment_id,
        parameter_set_digest,
        wrap_suite: overrides
            .wrap_suite
            .unwrap_or(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
        capsule,
        wrapped_verification_secret_bytes: overrides
            .wrapped_verification_secret_bytes
            .unwrap_or([DEFAULT_WRAPPED_MASK_FILL; VERIFICATION_SECRET_BYTE_LENGTH]),
    }
}

/// Optional field overrides for [`build_keyed_verification_sidecar_entry_constructor_params`] and [`build_keyed_verification_sidecar_entry`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyedVerificationSidecarEntryConstructorParamsOverrides {
    pub form: Option<SidecarEntryFormDescriptor>,
    pub view: Option<KeyedVerificationSidecarEntryView>,
}

/// Override alias for [`build_keyed_verification_sidecar_entry`].
pub type KeyedVerificationSidecarEntryOverrides =
    KeyedVerificationSidecarEntryConstructorParamsOverrides;

/// Builds valid [`KeyedVerificationSidecarEntryConstructorParams`], aligning `form` and `view` when only one is overridden.
#[must_use]
pub fn build_keyed_verification_sidecar_entry_constructor_params(
    overrides: KeyedVerificationSidecarEntryConstructorParamsOverrides,
) -> KeyedVerificationSidecarEntryConstructorParams {
    let (form, view) = match (overrides.form, overrides.view) {
        (Some(form), Some(view)) => (form, view),
        (Some(form), None) => {
            let digest =
                build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default());
            let capsule =
                build_capsule_for_credential_form(form.credential_form(), digest.clone(), 0x31);
            let view = build_keyed_verification_sidecar_entry_view(
                KeyedVerificationSidecarEntryViewOverrides {
                    deployment_id: None,
                    parameter_set_digest: Some(digest),
                    wrap_suite: Some(form.wrap_suite()),
                    capsule: Some(capsule),
                    wrapped_verification_secret_bytes: None,
                },
            );
            (form, view)
        }
        (None, Some(view)) => {
            let resolved = view
                .form()
                .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256);
            (resolved, view)
        }
        (None, None) => (
            SidecarEntryFormDescriptor::C12MpCat5AssetKmac256,
            build_keyed_verification_sidecar_entry_view(
                KeyedVerificationSidecarEntryViewOverrides::default(),
            ),
        ),
    };
    KeyedVerificationSidecarEntryConstructorParams { form, view }
}

/// Builds a validated real [`KeyedVerificationSidecarEntry`] via [`KeyedVerificationSidecarEntry::try_new`].
#[must_use]
pub fn build_keyed_verification_sidecar_entry(
    overrides: KeyedVerificationSidecarEntryOverrides,
) -> KeyedVerificationSidecarEntry {
    KeyedVerificationSidecarEntry::try_new(
        build_keyed_verification_sidecar_entry_constructor_params(overrides),
    )
    .expect("built KeyedVerificationSidecarEntryConstructorParams satisfy entry invariants")
}

/// Optional field overrides for [`build_decode_keyed_verification_sidecar_entry_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeKeyedVerificationSidecarEntryParamsOverrides {
    pub accepted_form: Option<SidecarEntryFormDescriptor>,
}

/// Builds [`DecodeKeyedVerificationSidecarEntryParams`].
#[must_use]
pub fn build_decode_keyed_verification_sidecar_entry_params(
    overrides: DecodeKeyedVerificationSidecarEntryParamsOverrides,
) -> DecodeKeyedVerificationSidecarEntryParams {
    DecodeKeyedVerificationSidecarEntryParams {
        accepted_form: overrides
            .accepted_form
            .unwrap_or(SidecarEntryFormDescriptor::C12MpCat5AssetKmac256),
    }
}

/// Optional field overrides for [`build_header_sidecar_bundle_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderSidecarBundleViewOverrides {
    pub deployment_id: Option<DeploymentId>,
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub piece_geometry: Option<PieceGeometryProduct>,
    pub entries: Option<Vec<SidecarEntryProduct>>,
    pub keyed_verification_entry: Option<Option<KeyedVerificationSidecarEntry>>,
    pub sidecar_root: Option<MerkleRootProduct>,
    pub sidecar_outboard: Option<MerkleOutboardProduct>,
}

/// Builds a valid [`HeaderSidecarBundleView`] aligned with the default [`HeaderSidecarBundleForm`].
#[must_use]
pub fn build_header_sidecar_bundle_view(
    overrides: HeaderSidecarBundleViewOverrides,
) -> HeaderSidecarBundleView {
    let default_form =
        build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides::default());
    let base = build_aligned_bundle_view_for_form(
        default_form,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        2,
        DEFAULT_SIDECAR_ROOT_FILL,
    );
    HeaderSidecarBundleView {
        deployment_id: overrides.deployment_id.unwrap_or(base.deployment_id),
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or(base.parameter_set_digest),
        piece_geometry: overrides.piece_geometry.unwrap_or(base.piece_geometry),
        entries: overrides.entries.unwrap_or(base.entries),
        keyed_verification_entry: overrides
            .keyed_verification_entry
            .unwrap_or(base.keyed_verification_entry),
        sidecar_root: overrides.sidecar_root.unwrap_or(base.sidecar_root),
        sidecar_outboard: overrides.sidecar_outboard.unwrap_or(base.sidecar_outboard),
    }
}

/// Optional field overrides for [`build_header_sidecar_bundle_constructor_params`] and [`build_header_sidecar_bundle`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderSidecarBundleConstructorParamsOverrides {
    pub form: Option<HeaderSidecarBundleForm>,
    pub view: Option<HeaderSidecarBundleView>,
}

/// Override alias for [`build_header_sidecar_bundle`].
pub type HeaderSidecarBundleOverrides = HeaderSidecarBundleConstructorParamsOverrides;

/// Builds valid [`HeaderSidecarBundleConstructorParams`], aligning `view` with `form` when `view` is unspecified.
#[must_use]
pub fn build_header_sidecar_bundle_constructor_params(
    overrides: HeaderSidecarBundleConstructorParamsOverrides,
) -> HeaderSidecarBundleConstructorParams {
    let form = overrides.form.unwrap_or_else(|| {
        build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides::default())
    });
    let default_group_bytes = if form
        .credential_form()
        .capability_choice()
        .uses_lattice_algebra()
    {
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES
    } else {
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES
    };
    let view = overrides.view.unwrap_or_else(|| {
        build_aligned_bundle_view_for_form(form, default_group_bytes, 2, DEFAULT_SIDECAR_ROOT_FILL)
    });
    HeaderSidecarBundleConstructorParams { form, view }
}

/// Builds a validated real [`HeaderSidecarBundle`] via [`HeaderSidecarBundle::try_new`].
#[must_use]
pub fn build_header_sidecar_bundle(overrides: HeaderSidecarBundleOverrides) -> HeaderSidecarBundle {
    HeaderSidecarBundle::try_new(build_header_sidecar_bundle_constructor_params(overrides))
        .expect("built HeaderSidecarBundleConstructorParams satisfy bundle invariants")
}

/// Optional field overrides for [`build_decode_header_sidecar_bundle_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeHeaderSidecarBundleParamsOverrides {
    pub accepted_form: Option<HeaderSidecarBundleForm>,
}

/// Builds [`DecodeHeaderSidecarBundleParams`].
#[must_use]
pub fn build_decode_header_sidecar_bundle_params(
    overrides: DecodeHeaderSidecarBundleParamsOverrides,
) -> DecodeHeaderSidecarBundleParams {
    DecodeHeaderSidecarBundleParams {
        accepted_form: overrides.accepted_form.unwrap_or_else(|| {
            build_header_sidecar_bundle_form(HeaderSidecarBundleFormOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_validated_sidecar_gate_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedSidecarGateViewOverrides {
    pub deployment_id: Option<DeploymentId>,
    pub compatibility_suite_id: Option<CompatibilitySuiteId>,
    pub parameter_set_digest: Option<ParameterSetDigest>,
    pub piece_geometry: Option<PieceGeometryProduct>,
    pub sidecar_root: Option<MerkleRootProduct>,
    pub authenticated_locators: Option<Vec<SwarmLocatorProduct>>,
    pub validated_entries: Option<Vec<SidecarEntryProduct>>,
    pub validated_keyed_verification_entry: Option<Option<KeyedVerificationSidecarEntry>>,
    pub target_group_index: Option<Option<GroupIndex>>,
}

/// Builds a valid [`ValidatedSidecarGateView`] aligned with the default [`ValidatedSidecarGateForm`].
#[must_use]
pub fn build_validated_sidecar_gate_view(
    overrides: ValidatedSidecarGateViewOverrides,
) -> ValidatedSidecarGateView {
    let default_form =
        build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides::default());
    let base = build_aligned_gate_fixture_context(
        default_form,
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES,
        2,
        0,
        0x44,
    )
    .gate_view;
    ValidatedSidecarGateView {
        deployment_id: overrides.deployment_id.unwrap_or(base.deployment_id),
        compatibility_suite_id: overrides
            .compatibility_suite_id
            .unwrap_or(base.compatibility_suite_id),
        parameter_set_digest: overrides
            .parameter_set_digest
            .unwrap_or(base.parameter_set_digest),
        piece_geometry: overrides.piece_geometry.unwrap_or(base.piece_geometry),
        sidecar_root: overrides.sidecar_root.unwrap_or(base.sidecar_root),
        authenticated_locators: overrides
            .authenticated_locators
            .unwrap_or(base.authenticated_locators),
        validated_entries: overrides
            .validated_entries
            .unwrap_or(base.validated_entries),
        validated_keyed_verification_entry: overrides
            .validated_keyed_verification_entry
            .unwrap_or(base.validated_keyed_verification_entry),
        target_group_index: overrides
            .target_group_index
            .unwrap_or(base.target_group_index),
    }
}

/// Optional field overrides for [`build_validated_sidecar_gate_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedSidecarGateConstructorParamsOverrides {
    pub form: Option<ValidatedSidecarGateForm>,
    pub view: Option<ValidatedSidecarGateView>,
}

/// Builds [`ValidatedSidecarGateConstructorParams`] borrowing handed `hash_card`, `admitted_release_set`, and `parameter_set` ahead of `overrides`.
#[must_use]
pub fn build_validated_sidecar_gate_constructor_params<'a>(
    hash_card: &'a DeploymentHashCardProduct,
    admitted_release_set: Option<&'a ReleaseCompatibilitySetProduct>,
    parameter_set: &'a ParameterSetProduct,
    overrides: ValidatedSidecarGateConstructorParamsOverrides,
) -> ValidatedSidecarGateConstructorParams<'a> {
    let form = overrides.form.unwrap_or_else(|| {
        build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides::default())
    });
    let default_group_bytes = if form
        .credential_form()
        .capability_choice()
        .uses_lattice_algebra()
    {
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES
    } else {
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES
    };
    let view = overrides.view.unwrap_or_else(|| {
        build_aligned_gate_fixture_context(form, default_group_bytes, 2, 0, 0x44).gate_view
    });
    ValidatedSidecarGateConstructorParams {
        hash_card,
        admitted_release_set,
        parameter_set,
        form,
        view,
    }
}

/// Optional field overrides for [`build_validated_sidecar_gate_product`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedSidecarGateProductOverrides {
    pub hash_card: Option<DeploymentHashCardProduct>,
    pub admitted_release_set: Option<Option<ReleaseCompatibilitySetProduct>>,
    pub parameter_set: Option<ParameterSetProduct>,
    pub form: Option<ValidatedSidecarGateForm>,
    pub view: Option<ValidatedSidecarGateView>,
}

/// Builds a validated real [`ValidatedSidecarGateProduct`] via [`ValidatedSidecarGateProduct::try_new`].
#[must_use]
pub fn build_validated_sidecar_gate_product(
    overrides: ValidatedSidecarGateProductOverrides,
) -> ValidatedSidecarGateProduct {
    let form = overrides.form.unwrap_or_else(|| {
        build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides::default())
    });
    let default_group_bytes = if form
        .credential_form()
        .capability_choice()
        .uses_lattice_algebra()
    {
        PQ_DEFAULT_PIECE_GROUP_SIZE_BYTES
    } else {
        CLASSICAL_DEFAULT_PIECE_GROUP_SIZE_BYTES
    };
    let aligned = build_aligned_gate_fixture_context(form, default_group_bytes, 2, 0, 0x44);
    let hash_card = overrides.hash_card.unwrap_or(aligned.hash_card);
    let admitted_release_set = overrides
        .admitted_release_set
        .unwrap_or(aligned.admitted_release_set);
    let parameter_set = overrides.parameter_set.unwrap_or(aligned.parameter_set);
    let view = overrides.view.unwrap_or(aligned.gate_view);
    ValidatedSidecarGateProduct::try_new(ValidatedSidecarGateConstructorParams {
        hash_card: &hash_card,
        admitted_release_set: admitted_release_set.as_ref(),
        parameter_set: &parameter_set,
        form,
        view,
    })
    .expect(
        "built ValidatedSidecarGateConstructorParams satisfy 4-phase pre-decapsulation invariants",
    )
}

/// Optional field overrides for [`build_decode_validated_sidecar_gate_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DecodeValidatedSidecarGateParamsOverrides {
    pub accepted_form: Option<ValidatedSidecarGateForm>,
}

/// Builds [`DecodeValidatedSidecarGateParams`].
#[must_use]
pub fn build_decode_validated_sidecar_gate_params(
    overrides: DecodeValidatedSidecarGateParamsOverrides,
) -> DecodeValidatedSidecarGateParams {
    DecodeValidatedSidecarGateParams {
        accepted_form: overrides.accepted_form.unwrap_or_else(|| {
            build_validated_sidecar_gate_form(ValidatedSidecarGateFormOverrides::default())
        }),
    }
}
