//! Reusable `test-support` owned-object `*Overrides` structs, `build_*` builders, and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use chain_forms_port::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainWordLayout,
};
use entropy_port::declaration::{
    EntropyDrawBoundsConstructorParamsOverrides, EntropyHandleScope,
    EntropyHandleScopeConstructorParamsOverrides, EntropyIdentifier, MAX_ENTROPY_DRAW_BYTE_LENGTH,
    MIN_ENTROPY_DRAW_BYTE_LENGTH, build_entropy_draw_bounds, build_entropy_handle_scope,
};
use envelope_port::declaration::{EnvelopeChannelRole, EnvelopeIdentifier};
use hashing_port::declaration::{HashingIdentifier, HashingSecurityTier};
use kem_port::declaration::{KemIdentifier, KemSupportedScopes};
use proof_port::declaration::DeliveryProofMemberDeclaration;

use crate::settings::{
    SchnorrBls12_381ArkworksSettings, SchnorrBls12_381ArkworksSettingsOverrides,
    build_schnorr_bls12_381_arkworks_settings,
};

use super::interface::{
    AssembleSchnorrBls12_381ArkworksDeclarationDeps, AssembleSchnorrBls12_381ArkworksDeclarationFn,
    AssembleSchnorrBls12_381ArkworksDeclarationParams,
    AssembleSchnorrBls12_381ArkworksDeclarationPayload,
    AssembleSchnorrBls12_381ArkworksDeclarationReturn, MAX_PROVER_MASKING_ENTROPY_BYTES,
    MIN_PROVER_MASKING_ENTROPY_BYTES, SchnorrBls12_381ArkworksDeclaration,
    SchnorrBls12_381ArkworksDeclarationParams, SchnorrBls12_381ArkworksInnerSelections,
};

/// Optional field overrides for [`build_assemble_schnorr_bls12_381_arkworks_declaration_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssembleSchnorrBls12_381ArkworksDeclarationDepsOverrides {}

/// Builds a valid fieldless [`AssembleSchnorrBls12_381ArkworksDeclarationDeps`].
#[must_use]
pub const fn build_assemble_schnorr_bls12_381_arkworks_declaration_deps(
    overrides: AssembleSchnorrBls12_381ArkworksDeclarationDepsOverrides,
) -> AssembleSchnorrBls12_381ArkworksDeclarationDeps {
    let AssembleSchnorrBls12_381ArkworksDeclarationDepsOverrides {} = overrides;
    AssembleSchnorrBls12_381ArkworksDeclarationDeps {}
}

/// Optional field overrides for [`build_assemble_schnorr_bls12_381_arkworks_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssembleSchnorrBls12_381ArkworksDeclarationParamsOverrides {}

/// Builds a valid fieldless [`AssembleSchnorrBls12_381ArkworksDeclarationParams`].
#[must_use]
pub const fn build_assemble_schnorr_bls12_381_arkworks_declaration_params(
    overrides: AssembleSchnorrBls12_381ArkworksDeclarationParamsOverrides,
) -> AssembleSchnorrBls12_381ArkworksDeclarationParams {
    let AssembleSchnorrBls12_381ArkworksDeclarationParamsOverrides {} = overrides;
    AssembleSchnorrBls12_381ArkworksDeclarationParams {}
}

/// Optional field overrides for [`build_assemble_schnorr_bls12_381_arkworks_declaration_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AssembleSchnorrBls12_381ArkworksDeclarationPayloadOverrides {
    /// Optional replacement admitted [`SchnorrBls12_381ArkworksSettings`].
    pub admitted_settings: Option<SchnorrBls12_381ArkworksSettings>,
}

/// Builds a valid [`AssembleSchnorrBls12_381ArkworksDeclarationPayload`] defaulting to [`build_schnorr_bls12_381_arkworks_settings`].
#[must_use]
pub fn build_assemble_schnorr_bls12_381_arkworks_declaration_payload(
    overrides: AssembleSchnorrBls12_381ArkworksDeclarationPayloadOverrides,
) -> AssembleSchnorrBls12_381ArkworksDeclarationPayload {
    let admitted_settings = overrides.admitted_settings.unwrap_or_else(|| {
        build_schnorr_bls12_381_arkworks_settings(
            SchnorrBls12_381ArkworksSettingsOverrides::default(),
        )
    });
    AssembleSchnorrBls12_381ArkworksDeclarationPayload { admitted_settings }
}

/// Optional field overrides for [`build_schnorr_bls12_381_arkworks_declaration_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksDeclarationParamsOverrides {
    /// Optional replacement admitted [`SchnorrBls12_381ArkworksSettings`].
    pub admitted_settings: Option<SchnorrBls12_381ArkworksSettings>,
}

/// Builds a valid [`SchnorrBls12_381ArkworksDeclarationParams`] defaulting to [`build_schnorr_bls12_381_arkworks_settings`].
#[must_use]
pub fn build_schnorr_bls12_381_arkworks_declaration_params(
    overrides: SchnorrBls12_381ArkworksDeclarationParamsOverrides,
) -> SchnorrBls12_381ArkworksDeclarationParams {
    let admitted_settings = overrides.admitted_settings.unwrap_or_else(|| {
        build_schnorr_bls12_381_arkworks_settings(
            SchnorrBls12_381ArkworksSettingsOverrides::default(),
        )
    });
    SchnorrBls12_381ArkworksDeclarationParams { admitted_settings }
}

/// Optional field overrides for [`build_schnorr_bls12_381_arkworks_inner_selections`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksInnerSelectionsOverrides {
    /// Optional replacement [`EntropyIdentifier`].
    pub entropy_identifier: Option<EntropyIdentifier>,
    /// Optional replacement [`EntropyHandleScope`].
    pub entropy_handle_scope: Option<EntropyHandleScope>,
    /// Optional replacement [`HashingIdentifier`].
    pub hashing_identifier: Option<HashingIdentifier>,
    /// Optional replacement [`HashingSecurityTier`].
    pub hashing_security_tier: Option<HashingSecurityTier>,
    /// Optional replacement [`ChainFormsIdentifier`].
    pub chain_forms_identifier: Option<ChainFormsIdentifier>,
    /// Optional replacement [`ChainWordLayout`].
    pub chain_word_layout: Option<ChainWordLayout>,
    /// Optional replacement [`ChainDeliveryTranscriptFormDescriptor`].
    pub delivery_transcript_form: Option<ChainDeliveryTranscriptFormDescriptor>,
    /// Optional replacement [`KemIdentifier`].
    pub kem_identifier: Option<KemIdentifier>,
    /// Optional replacement [`KemSupportedScopes`].
    pub kem_supported_scopes: Option<KemSupportedScopes>,
    /// Optional replacement [`EnvelopeIdentifier`].
    pub envelope_identifier: Option<EnvelopeIdentifier>,
    /// Optional replacement [`EnvelopeChannelRole`].
    pub envelope_channel_role: Option<EnvelopeChannelRole>,
}

/// Builds a valid [`SchnorrBls12_381ArkworksInnerSelections`] defaulting to the concrete's five fixed inner collaborator selections and `[32, 384]` masking-entropy scope.
#[must_use]
pub fn build_schnorr_bls12_381_arkworks_inner_selections(
    overrides: SchnorrBls12_381ArkworksInnerSelectionsOverrides,
) -> SchnorrBls12_381ArkworksInnerSelections {
    let entropy_handle_scope = overrides.entropy_handle_scope.unwrap_or_else(|| {
        let member_draw_bounds =
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(MIN_ENTROPY_DRAW_BYTE_LENGTH),
                max_draw_byte_length: Some(MAX_ENTROPY_DRAW_BYTE_LENGTH),
            });
        let holder_draw_bounds =
            build_entropy_draw_bounds(EntropyDrawBoundsConstructorParamsOverrides {
                min_draw_byte_length: Some(MIN_PROVER_MASKING_ENTROPY_BYTES),
                max_draw_byte_length: Some(MAX_PROVER_MASKING_ENTROPY_BYTES),
            });
        build_entropy_handle_scope(EntropyHandleScopeConstructorParamsOverrides {
            member_draw_bounds: Some(member_draw_bounds),
            holder_draw_bounds: Some(holder_draw_bounds),
        })
    });
    SchnorrBls12_381ArkworksInnerSelections {
        entropy_identifier: overrides
            .entropy_identifier
            .unwrap_or(EntropyIdentifier::Os),
        entropy_handle_scope,
        hashing_identifier: overrides
            .hashing_identifier
            .unwrap_or(HashingIdentifier::CtMerkle),
        hashing_security_tier: overrides
            .hashing_security_tier
            .unwrap_or(HashingSecurityTier::PostQuantumCategory5),
        chain_forms_identifier: overrides
            .chain_forms_identifier
            .unwrap_or(ChainFormsIdentifier::Evm),
        chain_word_layout: overrides
            .chain_word_layout
            .unwrap_or(ChainWordLayout::EvmWords256),
        delivery_transcript_form: overrides
            .delivery_transcript_form
            .unwrap_or(ChainDeliveryTranscriptFormDescriptor::EvmChainedSchnorr),
        kem_identifier: overrides
            .kem_identifier
            .unwrap_or(KemIdentifier::Bb1Bls12_381Arkworks),
        kem_supported_scopes: overrides
            .kem_supported_scopes
            .unwrap_or(KemSupportedScopes::AssetAndEntitlement),
        envelope_identifier: overrides
            .envelope_identifier
            .unwrap_or(EnvelopeIdentifier::ElgamalBls12_381Arkworks),
        envelope_channel_role: overrides
            .envelope_channel_role
            .unwrap_or(EnvelopeChannelRole::RecipientDelivery),
    }
}

/// Optional field overrides for [`build_schnorr_bls12_381_arkworks_declaration`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchnorrBls12_381ArkworksDeclarationOverrides {
    /// Optional replacement admitted [`SchnorrBls12_381ArkworksSettings`].
    pub admitted_settings: Option<SchnorrBls12_381ArkworksSettings>,
    /// Optional replacement [`DeliveryProofMemberDeclaration`].
    pub member_declaration: Option<DeliveryProofMemberDeclaration>,
    /// Optional replacement [`SchnorrBls12_381ArkworksInnerSelections`].
    pub inner_selections: Option<SchnorrBls12_381ArkworksInnerSelections>,
    /// Optional replacement admitted [`SingleUseScope`] set.
    pub admitted_single_use_scopes: Option<BTreeSet<SingleUseScope>>,
}

/// Builds a validated [`SchnorrBls12_381ArkworksDeclaration`] via [`SchnorrBls12_381ArkworksDeclaration::try_new`] and applies any supplied overrides.
#[must_use]
pub fn build_schnorr_bls12_381_arkworks_declaration(
    overrides: SchnorrBls12_381ArkworksDeclarationOverrides,
) -> SchnorrBls12_381ArkworksDeclaration {
    let admitted_settings = overrides.admitted_settings.unwrap_or_else(|| {
        build_schnorr_bls12_381_arkworks_settings(
            SchnorrBls12_381ArkworksSettingsOverrides::default(),
        )
    });
    let mut declaration =
        SchnorrBls12_381ArkworksDeclaration::try_new(SchnorrBls12_381ArkworksDeclarationParams {
            admitted_settings,
        })
        .expect("static SchnorrBls12_381ArkworksDeclaration::try_new must succeed");
    if let Some(member_declaration) = overrides.member_declaration {
        declaration.member_declaration = member_declaration;
    }
    if let Some(inner_selections) = overrides.inner_selections {
        declaration.inner_selections = inner_selections;
    }
    if let Some(admitted_single_use_scopes) = overrides.admitted_single_use_scopes {
        declaration.admitted_single_use_scopes = admitted_single_use_scopes;
    }
    declaration
}

/// Standalone function mock matching [`AssembleSchnorrBls12_381ArkworksDeclarationFn`] and returning `Ok(build_schnorr_bls12_381_arkworks_declaration(...))`.
pub fn mock_assemble_schnorr_bls12_381_arkworks_declaration(
    deps: &AssembleSchnorrBls12_381ArkworksDeclarationDeps,
    params: AssembleSchnorrBls12_381ArkworksDeclarationParams,
    payload: AssembleSchnorrBls12_381ArkworksDeclarationPayload,
) -> AssembleSchnorrBls12_381ArkworksDeclarationReturn {
    let AssembleSchnorrBls12_381ArkworksDeclarationDeps {} = *deps;
    let AssembleSchnorrBls12_381ArkworksDeclarationParams {} = params;
    Ok(build_schnorr_bls12_381_arkworks_declaration(
        SchnorrBls12_381ArkworksDeclarationOverrides {
            admitted_settings: Some(payload.admitted_settings),
            ..SchnorrBls12_381ArkworksDeclarationOverrides::default()
        },
    ))
}

const _: AssembleSchnorrBls12_381ArkworksDeclarationFn =
    mock_assemble_schnorr_bls12_381_arkworks_declaration;
