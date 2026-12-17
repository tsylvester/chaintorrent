//! Reusable `test-support` `Overrides` and `build_*` builders for verification anchors, public-key/envelope points, and statement materials.

use pairing_capability::pairing_trait::{
    DeclarationParams, DeclarationPayload, EncodePointParams, GroupConstantParams,
    GroupConstantPayload, GroupElementBuilderOverrides, GroupInspectPayload, IPairingCapability,
    PairingCurveIdentifier, SourceGroupEncodingFormat, build_g1_element, build_g2_element,
};
use protocol_products::delivery_statements::{DeliveryPurpose, VerifierForm};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{SchnorrIdentityScope, SchnorrStatementContext};
use super::interface_material::{
    SchnorrEnvelopePoints, SchnorrMintStatementMaterial, SchnorrPublicKeyPoints,
    SchnorrTransferStatementMaterial, SchnorrVerificationAnchor,
};
use super::mock::{
    DEFAULT_PARAM_DIGEST_BYTE, DEFAULT_PREV_ENVELOPE_DIGEST_BYTE,
    SchnorrStatementContextConstructorParamsOverrides, build_schnorr_statement_context,
    default_verifier_form_for_curve,
};

/// Generic optional field overrides for [`build_schnorr_verification_anchor`] without `Default` bounds on `G1` or `G2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrVerificationAnchorOverrides<G1, G2> {
    /// Optional replacement [`PairingCurveIdentifier`].
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement [`VerifierForm`].
    pub verifier_form: Option<VerifierForm>,
    /// Optional replacement [`SchnorrIdentityScope`].
    pub identity_scope: Option<SchnorrIdentityScope>,
    /// Optional replacement `parameter_set_digest_bytes`.
    pub parameter_set_digest_bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `g1`.
    pub g1: Option<G1>,
    /// Optional replacement `g2`.
    pub g2: Option<G2>,
    /// Optional replacement `hpub_g2`.
    pub hpub_g2: Option<G2>,
    /// Optional replacement `target_point_f_i_g1`.
    pub target_point_f_i_g1: Option<G1>,
    /// Optional replacement `g1_evm_bytes`.
    pub g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `g2_evm_bytes`.
    pub g2_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `hpub_g2_evm_bytes`.
    pub hpub_g2_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `target_point_f_i_g1_evm_bytes`.
    pub target_point_f_i_g1_evm_bytes: Option<Vec<u8>>,
}

impl<G1, G2> Default for SchnorrVerificationAnchorOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            curve: None,
            verifier_form: None,
            identity_scope: None,
            parameter_set_digest_bytes: None,
            g1: None,
            g2: None,
            hpub_g2: None,
            target_point_f_i_g1: None,
            g1_evm_bytes: None,
            g2_evm_bytes: None,
            hpub_g2_evm_bytes: None,
            target_point_f_i_g1_evm_bytes: None,
        }
    }
}

/// Builds a valid [`SchnorrVerificationAnchor`] over handed `pairing`.
#[must_use]
pub fn build_schnorr_verification_anchor<P: IPairingCapability>(
    pairing: &P,
    overrides: SchnorrVerificationAnchorOverrides<P::G1Element, P::G2Element>,
) -> SchnorrVerificationAnchor<P::G1Element, P::G2Element> {
    let decl_curve = pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let curve = overrides.curve.unwrap_or(decl_curve);
    let verifier_form = overrides
        .verifier_form
        .unwrap_or_else(|| default_verifier_form_for_curve(decl_curve));
    let identity_scope =
        overrides
            .identity_scope
            .unwrap_or(if verifier_form.is_conjunctive_hybrid() {
                SchnorrIdentityScope::Entitlement
            } else {
                SchnorrIdentityScope::Asset
            });
    let g1 = overrides
        .g1
        .unwrap_or_else(|| pairing.g1_generator(GroupConstantParams, GroupConstantPayload));
    let g2 = overrides
        .g2
        .unwrap_or_else(|| pairing.g2_generator(GroupConstantParams, GroupConstantPayload));
    let hpub_g2 = overrides.hpub_g2.unwrap_or_else(|| {
        build_g2_element(pairing, GroupElementBuilderOverrides { seed: Some(19) })
    });
    let target_point_f_i_g1 = overrides.target_point_f_i_g1.unwrap_or_else(|| {
        build_g1_element(pairing, GroupElementBuilderOverrides { seed: Some(29) })
    });
    let fmt = EncodePointParams {
        format: SourceGroupEncodingFormat::EvmPrecompile,
    };
    let g1_evm_bytes = overrides.g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(fmt, GroupInspectPayload { element: &g1 })
            .bytes
    });
    let g2_evm_bytes = overrides.g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(fmt, GroupInspectPayload { element: &g2 })
            .bytes
    });
    let hpub_g2_evm_bytes = overrides.hpub_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(fmt, GroupInspectPayload { element: &hpub_g2 })
            .bytes
    });
    let target_point_f_i_g1_evm_bytes =
        overrides.target_point_f_i_g1_evm_bytes.unwrap_or_else(|| {
            pairing
                .encode_g1(
                    fmt,
                    GroupInspectPayload {
                        element: &target_point_f_i_g1,
                    },
                )
                .bytes
        });
    SchnorrVerificationAnchor {
        curve,
        verifier_form,
        identity_scope,
        parameter_set_digest_bytes: overrides
            .parameter_set_digest_bytes
            .unwrap_or([DEFAULT_PARAM_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
        g1,
        g2,
        hpub_g2,
        target_point_f_i_g1,
        g1_evm_bytes,
        g2_evm_bytes,
        hpub_g2_evm_bytes,
        target_point_f_i_g1_evm_bytes,
    }
}

/// Generic optional field overrides for [`build_schnorr_public_key_points`] without `Default` bounds on `G1` or `G2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrPublicKeyPointsOverrides<G1, G2> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `pk1_g1`.
    pub pk1_g1: Option<G1>,
    /// Optional replacement `pk2_g2`.
    pub pk2_g2: Option<G2>,
    /// Optional replacement `pk1_g1_evm_bytes`.
    pub pk1_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `pk2_g2_evm_bytes`.
    pub pk2_g2_evm_bytes: Option<Vec<u8>>,
}

impl<G1, G2> Default for SchnorrPublicKeyPointsOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            curve: None,
            pk1_g1: None,
            pk2_g2: None,
            pk1_g1_evm_bytes: None,
            pk2_g2_evm_bytes: None,
        }
    }
}

/// Builds valid [`SchnorrPublicKeyPoints`] over handed `pairing`.
#[must_use]
pub fn build_schnorr_public_key_points<P: IPairingCapability>(
    pairing: &P,
    overrides: SchnorrPublicKeyPointsOverrides<P::G1Element, P::G2Element>,
) -> SchnorrPublicKeyPoints<P::G1Element, P::G2Element> {
    let curve = overrides.curve.unwrap_or_else(|| {
        pairing
            .declaration(DeclarationParams, DeclarationPayload)
            .curve()
    });
    let pk1_g1 = overrides.pk1_g1.unwrap_or_else(|| {
        build_g1_element(pairing, GroupElementBuilderOverrides { seed: Some(7) })
    });
    let pk2_g2 = overrides.pk2_g2.unwrap_or_else(|| {
        build_g2_element(pairing, GroupElementBuilderOverrides { seed: Some(11) })
    });
    let fmt = EncodePointParams {
        format: SourceGroupEncodingFormat::EvmPrecompile,
    };
    let pk1_g1_evm_bytes = overrides.pk1_g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(fmt, GroupInspectPayload { element: &pk1_g1 })
            .bytes
    });
    let pk2_g2_evm_bytes = overrides.pk2_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(fmt, GroupInspectPayload { element: &pk2_g2 })
            .bytes
    });
    SchnorrPublicKeyPoints {
        curve,
        pk1_g1,
        pk2_g2,
        pk1_g1_evm_bytes,
        pk2_g2_evm_bytes,
    }
}

/// Generic optional field overrides for [`build_schnorr_envelope_points`] without `Default` bounds on `G1` or `G2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrEnvelopePointsOverrides<G1, G2> {
    /// Optional replacement `curve`.
    pub curve: Option<PairingCurveIdentifier>,
    /// Optional replacement `c1_g1`.
    pub c1_g1: Option<G1>,
    /// Optional replacement `c2_g1`.
    pub c2_g1: Option<G1>,
    /// Optional replacement `d1_g2`.
    pub d1_g2: Option<G2>,
    /// Optional replacement `d2_g2`.
    pub d2_g2: Option<G2>,
    /// Optional replacement `c1_g1_evm_bytes`.
    pub c1_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `c2_g1_evm_bytes`.
    pub c2_g1_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `d1_g2_evm_bytes`.
    pub d1_g2_evm_bytes: Option<Vec<u8>>,
    /// Optional replacement `d2_g2_evm_bytes`.
    pub d2_g2_evm_bytes: Option<Vec<u8>>,
}

impl<G1, G2> Default for SchnorrEnvelopePointsOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            curve: None,
            c1_g1: None,
            c2_g1: None,
            d1_g2: None,
            d2_g2: None,
            c1_g1_evm_bytes: None,
            c2_g1_evm_bytes: None,
            d1_g2_evm_bytes: None,
            d2_g2_evm_bytes: None,
        }
    }
}

/// Builds valid [`SchnorrEnvelopePoints`] over handed `pairing`.
#[must_use]
pub fn build_schnorr_envelope_points<P: IPairingCapability>(
    pairing: &P,
    overrides: SchnorrEnvelopePointsOverrides<P::G1Element, P::G2Element>,
) -> SchnorrEnvelopePoints<P::G1Element, P::G2Element> {
    let curve = overrides.curve.unwrap_or_else(|| {
        pairing
            .declaration(DeclarationParams, DeclarationPayload)
            .curve()
    });
    let c1_g1 = overrides.c1_g1.unwrap_or_else(|| {
        build_g1_element(pairing, GroupElementBuilderOverrides { seed: Some(31) })
    });
    let c2_g1 = overrides.c2_g1.unwrap_or_else(|| {
        build_g1_element(pairing, GroupElementBuilderOverrides { seed: Some(37) })
    });
    let d1_g2 = overrides.d1_g2.unwrap_or_else(|| {
        build_g2_element(pairing, GroupElementBuilderOverrides { seed: Some(41) })
    });
    let d2_g2 = overrides.d2_g2.unwrap_or_else(|| {
        build_g2_element(pairing, GroupElementBuilderOverrides { seed: Some(43) })
    });
    let fmt = EncodePointParams {
        format: SourceGroupEncodingFormat::EvmPrecompile,
    };
    let c1_g1_evm_bytes = overrides.c1_g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(fmt, GroupInspectPayload { element: &c1_g1 })
            .bytes
    });
    let c2_g1_evm_bytes = overrides.c2_g1_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g1(fmt, GroupInspectPayload { element: &c2_g1 })
            .bytes
    });
    let d1_g2_evm_bytes = overrides.d1_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(fmt, GroupInspectPayload { element: &d1_g2 })
            .bytes
    });
    let d2_g2_evm_bytes = overrides.d2_g2_evm_bytes.unwrap_or_else(|| {
        pairing
            .encode_g2(fmt, GroupInspectPayload { element: &d2_g2 })
            .bytes
    });
    SchnorrEnvelopePoints {
        curve,
        c1_g1,
        c2_g1,
        d1_g2,
        d2_g2,
        c1_g1_evm_bytes,
        c2_g1_evm_bytes,
        d1_g2_evm_bytes,
        d2_g2_evm_bytes,
    }
}

/// Generic optional field overrides for [`build_schnorr_mint_statement_material`] without `Default` bounds on `G1` or `G2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrMintStatementMaterialOverrides<G1, G2> {
    /// Optional replacement `context`.
    pub context: Option<SchnorrStatementContext>,
    /// Optional replacement `recipient_public_key`.
    pub recipient_public_key: Option<SchnorrPublicKeyPoints<G1, G2>>,
    /// Optional replacement `new_envelope`.
    pub new_envelope: Option<SchnorrEnvelopePoints<G1, G2>>,
}

impl<G1, G2> Default for SchnorrMintStatementMaterialOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            context: None,
            recipient_public_key: None,
            new_envelope: None,
        }
    }
}

/// Builds valid [`SchnorrMintStatementMaterial`] over handed `pairing`.
#[must_use]
pub fn build_schnorr_mint_statement_material<P: IPairingCapability>(
    pairing: &P,
    overrides: SchnorrMintStatementMaterialOverrides<P::G1Element, P::G2Element>,
) -> SchnorrMintStatementMaterial<P::G1Element, P::G2Element> {
    let curve = pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let context = overrides.context.unwrap_or_else(|| {
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(default_verifier_form_for_curve(curve)),
            purpose: Some(DeliveryPurpose::Mint),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        })
    });
    SchnorrMintStatementMaterial {
        context,
        recipient_public_key: overrides.recipient_public_key.unwrap_or_else(|| {
            build_schnorr_public_key_points(pairing, SchnorrPublicKeyPointsOverrides::default())
        }),
        new_envelope: overrides.new_envelope.unwrap_or_else(|| {
            build_schnorr_envelope_points(pairing, SchnorrEnvelopePointsOverrides::default())
        }),
    }
}

/// Generic optional field overrides for [`build_schnorr_transfer_statement_material`] without `Default` bounds on `G1` or `G2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrTransferStatementMaterialOverrides<G1, G2> {
    /// Optional replacement `context`.
    pub context: Option<SchnorrStatementContext>,
    /// Optional replacement `author_public_key`.
    pub author_public_key: Option<SchnorrPublicKeyPoints<G1, G2>>,
    /// Optional replacement `recipient_public_key`.
    pub recipient_public_key: Option<SchnorrPublicKeyPoints<G1, G2>>,
    /// Optional replacement `previous_envelope_digest`.
    pub previous_envelope_digest: Option<[u8; BYTES64_IDENTIFIER_BYTES]>,
    /// Optional replacement `previous_envelope`.
    pub previous_envelope: Option<SchnorrEnvelopePoints<G1, G2>>,
    /// Optional replacement `new_envelope`.
    pub new_envelope: Option<SchnorrEnvelopePoints<G1, G2>>,
}

impl<G1, G2> Default for SchnorrTransferStatementMaterialOverrides<G1, G2> {
    fn default() -> Self {
        Self {
            context: None,
            author_public_key: None,
            recipient_public_key: None,
            previous_envelope_digest: None,
            previous_envelope: None,
            new_envelope: None,
        }
    }
}

/// Builds valid [`SchnorrTransferStatementMaterial`] over handed `pairing`.
#[must_use]
pub fn build_schnorr_transfer_statement_material<P: IPairingCapability>(
    pairing: &P,
    overrides: SchnorrTransferStatementMaterialOverrides<P::G1Element, P::G2Element>,
) -> SchnorrTransferStatementMaterial<P::G1Element, P::G2Element> {
    let curve = pairing
        .declaration(DeclarationParams, DeclarationPayload)
        .curve();
    let context = overrides.context.unwrap_or_else(|| {
        build_schnorr_statement_context(SchnorrStatementContextConstructorParamsOverrides {
            verifier_form: Some(default_verifier_form_for_curve(curve)),
            purpose: Some(DeliveryPurpose::Resale),
            ..SchnorrStatementContextConstructorParamsOverrides::default()
        })
    });
    let previous_envelope = overrides.previous_envelope.unwrap_or_else(|| {
        build_schnorr_envelope_points(
            pairing,
            SchnorrEnvelopePointsOverrides {
                c1_g1: Some(build_g1_element(
                    pairing,
                    GroupElementBuilderOverrides { seed: Some(53) },
                )),
                ..SchnorrEnvelopePointsOverrides::default()
            },
        )
    });
    let new_envelope = overrides.new_envelope.unwrap_or_else(|| {
        build_schnorr_envelope_points(pairing, SchnorrEnvelopePointsOverrides::default())
    });
    SchnorrTransferStatementMaterial {
        context,
        author_public_key: overrides.author_public_key.unwrap_or_else(|| {
            build_schnorr_public_key_points(
                pairing,
                SchnorrPublicKeyPointsOverrides {
                    pk1_g1: Some(build_g1_element(
                        pairing,
                        GroupElementBuilderOverrides { seed: Some(47) },
                    )),
                    ..SchnorrPublicKeyPointsOverrides::default()
                },
            )
        }),
        recipient_public_key: overrides.recipient_public_key.unwrap_or_else(|| {
            build_schnorr_public_key_points(pairing, SchnorrPublicKeyPointsOverrides::default())
        }),
        previous_envelope_digest: overrides.previous_envelope_digest.unwrap_or_else(|| {
            context
                .previous_envelope_digest()
                .unwrap_or([DEFAULT_PREV_ENVELOPE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES])
        }),
        previous_envelope,
        new_envelope,
    }
}
