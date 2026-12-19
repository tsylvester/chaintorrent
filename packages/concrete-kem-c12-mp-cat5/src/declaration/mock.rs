//! Reusable `test-support` owned-object `Overrides` and `build_*` builders and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use entropy_port::declaration::{
    EntropyDrawBounds, EntropyDrawBoundsConstructorParamsOverrides, EntropyHandleScope,
    EntropyHandleScopeConstructorParamsOverrides, EntropyIdentifier, build_entropy_draw_bounds,
    build_entropy_handle_scope,
};
use hashing_port::declaration::{
    HashingByteInputRole, HashingCustomizationMode, HashingIdentifier, HashingOperationKind,
    HashingSecurityTier,
};
use kdf_port::declaration::{
    KdfCrossSlotRelation, KdfDomainProfile, KdfIdentifier, KdfOperationMode,
    KdfOutputWidthDescriptor,
};
use kem_port::declaration::{
    KemIdentifier, KemMemberDeclaration, KemMemberDeclarationConstructorParamsOverrides,
    build_kem_member_declaration,
};

use crate::settings::{
    C12MpCat5Settings, C12MpCat5SettingsConstructorParamsOverrides, build_c12_mp_cat5_settings,
};

use super::interface::{
    C12_MP_CAT5_DECLARATION_MEMBER, C12_MP_CAT5_HASHING_CUSTOMIZATION_MODE,
    C12_MP_CAT5_HASHING_INPUT_ROLE, C12_MP_CAT5_HASHING_OPERATIONS,
    C12_MP_CAT5_HASHING_SECURITY_TIER, C12_MP_CAT5_INNER_ENTROPY_MEMBER,
    C12_MP_CAT5_INNER_HASHING_MEMBER, C12_MP_CAT5_INNER_KDF_MEMBER,
    C12_MP_CAT5_KDF_CROSS_SLOT_RELATION, C12_MP_CAT5_KDF_ENCAPS_PROFILE,
    C12_MP_CAT5_KDF_ENCAPS_WIDTH, C12_MP_CAT5_KDF_OPERATION_MODE,
    C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES, C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES,
    C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES, C12MpCat5Declaration,
    C12MpCat5DeclarationConstructorParams, C12MpCat5InnerFamily, C12MpCat5InnerSelections,
    C12MpCat5InnerSelectionsConstructorParams, ResolveC12MpCat5DeclarationDeps,
    ResolveC12MpCat5DeclarationParams, ResolveC12MpCat5DeclarationPayload,
    ResolveC12MpCat5DeclarationReturn, ResolveC12MpCat5DeclarationSuccessReturn,
};

/// Optional field overrides for [`build_c12_mp_cat5_inner_selections_constructor_params`] and [`build_c12_mp_cat5_inner_selections`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpCat5InnerSelectionsConstructorParamsOverrides {
    /// Optional replacement inner collaborator family set (defaults to `{ Entropy, Hashing, Kdf }`).
    pub declared_families: Option<BTreeSet<C12MpCat5InnerFamily>>,
    /// Optional replacement inner `entropy-port` member (defaults to `EntropyIdentifier::Os`).
    pub entropy_member: Option<EntropyIdentifier>,
    /// Optional replacement entropy draw-width interval (defaults to `32..=512`).
    pub entropy_draw_bounds: Option<EntropyDrawBounds>,
    /// Optional replacement holder `EntropyHandleScope` (defaults to `entropy_draw_bounds` within `1..=4096`).
    pub entropy_handle_scope: Option<EntropyHandleScope>,
    /// Optional replacement inner `hashing-port` member (defaults to `HashingIdentifier::CtMerkle`).
    pub hashing_member: Option<HashingIdentifier>,
    /// Optional replacement inner `hashing-port` security tier (defaults to `PostQuantumCategory5`).
    pub hashing_security_tier: Option<HashingSecurityTier>,
    /// Optional replacement inner `hashing-port` customization mode (defaults to `DomainSeparated`).
    pub hashing_customization_mode: Option<HashingCustomizationMode>,
    /// Optional replacement inner `hashing-port` byte-input role (defaults to `DomainMessage`).
    pub hashing_byte_input_role: Option<HashingByteInputRole>,
    /// Optional replacement inner `hashing-port` operation set (defaults to `{ DigestBytes64, ExpandXof }`).
    pub hashing_operations: Option<BTreeSet<HashingOperationKind>>,
    /// Optional replacement XOF output byte ceiling floor (defaults to `131_072`).
    pub min_hashing_xof_ceiling_bytes: Option<usize>,
    /// Optional replacement inner `kdf-port` member (defaults to `KdfIdentifier::Kmac256`).
    pub kdf_member: Option<KdfIdentifier>,
    /// Optional replacement inner `kdf-port` operation mode (defaults to `DomainSeparatedDerivation`).
    pub kdf_operation_mode: Option<KdfOperationMode>,
    /// Optional replacement inner `kdf-port` domain profile (defaults to `KemEncapsulatedKey`).
    pub kdf_domain_profile: Option<KdfDomainProfile>,
    /// Optional replacement inner `kdf-port` output-width descriptor (defaults to `Bits512`).
    pub kdf_output_width: Option<KdfOutputWidthDescriptor>,
    /// Optional replacement inner `kdf-port` cross-slot relation (defaults to `KemEncapsulatedLatticeWidthAndForm`).
    pub kdf_cross_slot_relation: Option<KdfCrossSlotRelation>,
}

/// Builds valid [`C12MpCat5InnerSelectionsConstructorParams`] defaulting to the canonical Category 5 `C12-MP` inner-family selections.
#[must_use]
pub fn build_c12_mp_cat5_inner_selections_constructor_params(
    overrides: C12MpCat5InnerSelectionsConstructorParamsOverrides,
) -> C12MpCat5InnerSelectionsConstructorParams {
    let entropy_draw_bounds = overrides.entropy_draw_bounds.unwrap_or_else(|| {
        build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
            min_draw_byte_length: Some(C12_MP_CAT5_MIN_ENTROPY_DRAW_BYTES),
            max_draw_byte_length: Some(C12_MP_CAT5_MAX_ENTROPY_DRAW_BYTES),
        })
    });
    let entropy_handle_scope = overrides.entropy_handle_scope.unwrap_or_else(|| {
        build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
            member_draw_bounds: None,
            holder_draw_bounds: Some(entropy_draw_bounds),
        })
    });

    C12MpCat5InnerSelectionsConstructorParams {
        declared_families: overrides
            .declared_families
            .unwrap_or_else(|| BTreeSet::from(C12MpCat5InnerFamily::ALL)),
        entropy_member: overrides
            .entropy_member
            .unwrap_or(C12_MP_CAT5_INNER_ENTROPY_MEMBER),
        entropy_draw_bounds,
        entropy_handle_scope,
        hashing_member: overrides
            .hashing_member
            .unwrap_or(C12_MP_CAT5_INNER_HASHING_MEMBER),
        hashing_security_tier: overrides
            .hashing_security_tier
            .unwrap_or(C12_MP_CAT5_HASHING_SECURITY_TIER),
        hashing_customization_mode: overrides
            .hashing_customization_mode
            .unwrap_or(C12_MP_CAT5_HASHING_CUSTOMIZATION_MODE),
        hashing_byte_input_role: overrides
            .hashing_byte_input_role
            .unwrap_or(C12_MP_CAT5_HASHING_INPUT_ROLE),
        hashing_operations: overrides
            .hashing_operations
            .unwrap_or_else(|| BTreeSet::from(C12_MP_CAT5_HASHING_OPERATIONS)),
        min_hashing_xof_ceiling_bytes: overrides
            .min_hashing_xof_ceiling_bytes
            .unwrap_or(C12_MP_CAT5_MIN_HASHING_XOF_CEILING_BYTES),
        kdf_member: overrides.kdf_member.unwrap_or(C12_MP_CAT5_INNER_KDF_MEMBER),
        kdf_operation_mode: overrides
            .kdf_operation_mode
            .unwrap_or(C12_MP_CAT5_KDF_OPERATION_MODE),
        kdf_domain_profile: overrides
            .kdf_domain_profile
            .unwrap_or(C12_MP_CAT5_KDF_ENCAPS_PROFILE),
        kdf_output_width: overrides
            .kdf_output_width
            .unwrap_or(C12_MP_CAT5_KDF_ENCAPS_WIDTH),
        kdf_cross_slot_relation: overrides
            .kdf_cross_slot_relation
            .unwrap_or(C12_MP_CAT5_KDF_CROSS_SLOT_RELATION),
    }
}

/// Builds a validated [`C12MpCat5InnerSelections`] through [`C12MpCat5InnerSelections::try_new`].
#[must_use]
pub fn build_c12_mp_cat5_inner_selections(
    overrides: C12MpCat5InnerSelectionsConstructorParamsOverrides,
) -> C12MpCat5InnerSelections {
    C12MpCat5InnerSelections::try_new(build_c12_mp_cat5_inner_selections_constructor_params(
        overrides,
    ))
    .expect("built C12MpCat5InnerSelectionsConstructorParams satisfy Category 5 C12-MP inner-selection invariants")
}

/// Optional field overrides for [`build_c12_mp_cat5_declaration_constructor_params`] and [`build_c12_mp_cat5_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct C12MpCat5DeclarationConstructorParamsOverrides {
    /// Optional replacement [`C12MpCat5Settings`] (defaults to [`build_c12_mp_cat5_settings`]).
    pub settings: Option<C12MpCat5Settings>,
    /// Optional replacement [`KemMemberDeclaration`] (defaults to `KemIdentifier::C12MpCat5` via [`build_kem_member_declaration`]).
    pub kem_declaration: Option<KemMemberDeclaration>,
    /// Optional replacement [`C12MpCat5InnerSelections`] (defaults to [`build_c12_mp_cat5_inner_selections`]).
    pub inner_selections: Option<C12MpCat5InnerSelections>,
}

/// Builds valid [`C12MpCat5DeclarationConstructorParams`] defaulting to `KemIdentifier::C12MpCat5`.
#[must_use]
pub fn build_c12_mp_cat5_declaration_constructor_params(
    overrides: C12MpCat5DeclarationConstructorParamsOverrides,
) -> C12MpCat5DeclarationConstructorParams {
    C12MpCat5DeclarationConstructorParams {
        settings: overrides.settings.unwrap_or_else(|| {
            build_c12_mp_cat5_settings(C12MpCat5SettingsConstructorParamsOverrides::default())
        }),
        kem_declaration: overrides.kem_declaration.unwrap_or_else(|| {
            build_kem_member_declaration(KemMemberDeclarationConstructorParamsOverrides {
                identifier: Some(C12_MP_CAT5_DECLARATION_MEMBER),
                ..KemMemberDeclarationConstructorParamsOverrides::default()
            })
        }),
        inner_selections: overrides.inner_selections.unwrap_or_else(|| {
            build_c12_mp_cat5_inner_selections(
                C12MpCat5InnerSelectionsConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Builds a validated [`C12MpCat5Declaration`] through [`C12MpCat5Declaration::try_new`].
#[must_use]
pub fn build_c12_mp_cat5_declaration(
    overrides: C12MpCat5DeclarationConstructorParamsOverrides,
) -> C12MpCat5Declaration {
    C12MpCat5Declaration::try_new(build_c12_mp_cat5_declaration_constructor_params(overrides))
        .expect(
            "built C12MpCat5DeclarationConstructorParams satisfy Category 5 C12-MP declaration invariants",
        )
}

/// Optional field overrides for [`build_resolve_c12_mp_cat5_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolveC12MpCat5DeclarationDepsOverrides {}

/// Builds valid [`ResolveC12MpCat5DeclarationDeps`].
#[must_use]
pub const fn build_resolve_c12_mp_cat5_declaration_deps(
    _overrides: ResolveC12MpCat5DeclarationDepsOverrides,
) -> ResolveC12MpCat5DeclarationDeps {
    ResolveC12MpCat5DeclarationDeps {}
}

/// Optional field overrides for [`build_resolve_c12_mp_cat5_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolveC12MpCat5DeclarationParamsOverrides {
    /// Optional replacement `kem-port` member identifier (defaults to [`C12_MP_CAT5_DECLARATION_MEMBER`]).
    pub expected_member: Option<KemIdentifier>,
}

/// Builds valid [`ResolveC12MpCat5DeclarationParams`] defaulting to `KemIdentifier::C12MpCat5`.
#[must_use]
pub fn build_resolve_c12_mp_cat5_declaration_params(
    overrides: ResolveC12MpCat5DeclarationParamsOverrides,
) -> ResolveC12MpCat5DeclarationParams {
    ResolveC12MpCat5DeclarationParams {
        expected_member: overrides
            .expected_member
            .unwrap_or(C12_MP_CAT5_DECLARATION_MEMBER),
    }
}

/// Optional field overrides for [`build_resolve_c12_mp_cat5_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolveC12MpCat5DeclarationPayloadOverrides {
    /// Optional replacement [`C12MpCat5Settings`] (defaults to [`build_c12_mp_cat5_settings`]).
    pub settings: Option<C12MpCat5Settings>,
}

/// Builds valid [`ResolveC12MpCat5DeclarationPayload`].
#[must_use]
pub fn build_resolve_c12_mp_cat5_declaration_payload(
    overrides: ResolveC12MpCat5DeclarationPayloadOverrides,
) -> ResolveC12MpCat5DeclarationPayload {
    ResolveC12MpCat5DeclarationPayload {
        settings: overrides.settings.unwrap_or_else(|| {
            build_c12_mp_cat5_settings(C12MpCat5SettingsConstructorParamsOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_resolve_c12_mp_cat5_declaration_success_return`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ResolveC12MpCat5DeclarationSuccessReturnOverrides {
    /// Optional replacement [`C12MpCat5Declaration`] (defaults to [`build_c12_mp_cat5_declaration`]).
    pub declaration: Option<C12MpCat5Declaration>,
}

/// Builds a valid [`ResolveC12MpCat5DeclarationSuccessReturn`].
#[must_use]
pub fn build_resolve_c12_mp_cat5_declaration_success_return(
    overrides: ResolveC12MpCat5DeclarationSuccessReturnOverrides,
) -> ResolveC12MpCat5DeclarationSuccessReturn {
    ResolveC12MpCat5DeclarationSuccessReturn {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_c12_mp_cat5_declaration(C12MpCat5DeclarationConstructorParamsOverrides::default())
        }),
    }
}

/// Standalone function mock matching [`super::ResolveC12MpCat5DeclarationFn`].
pub fn mock_resolve_c12_mp_cat5_declaration(
    _deps: &ResolveC12MpCat5DeclarationDeps,
    _params: ResolveC12MpCat5DeclarationParams,
    _payload: ResolveC12MpCat5DeclarationPayload,
) -> ResolveC12MpCat5DeclarationReturn {
    Ok(build_resolve_c12_mp_cat5_declaration_success_return(
        ResolveC12MpCat5DeclarationSuccessReturnOverrides::default(),
    ))
}
