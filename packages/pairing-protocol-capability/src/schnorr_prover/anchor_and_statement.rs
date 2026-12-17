//! Parameter-set extraction, verification-anchor decoding, BB1-material conversion, and deterministic BB1 anchor resolution for [`super`].

use hash_to_scalar_capability::scalar_hash_trait::{
    HashBytesToScalarParams, HashBytesToScalarPayload, IHashToScalarCapability,
    ScalarHashDomainTag, ScalarHashDomainTagConstructorParams,
};
use pairing_capability::pairing_trait::{
    DecodePointParams, DecodeScalarParams, DecodeScalarPayload, EncodePointParams,
    EncodedPointPayload, GroupBinaryParams, GroupBinaryPayload, GroupConstantParams,
    GroupConstantPayload, GroupInspectParams, GroupInspectPayload, GroupScalarMulParams,
    GroupScalarMulPayload, IPairingCapability, IdentityPointPolicy, PairingCapabilityError,
    PairingGroupIdentifier, ScalarZeroPolicy, SourceGroupEncodingFormat,
};
use protocol_products::credential_forms::{
    CredentialForm, IdentityScope, ParameterSetFormDescriptor, ParameterSetProduct,
    ParameterSetProductReceiptParams, ParameterSetView,
};
use protocol_products::delivery_statements::VerifierForm;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;

use crate::bb1_kem::{
    BB1_ASSET_IDENTITY_DOMAIN_TAG, BB1_ENTITLEMENT_IDENTITY_DOMAIN_TAG,
    MAX_BB1_IDENTITY_COMPONENT_BYTES, MIN_BB1_IDENTITY_COMPONENT_BYTES,
};

use super::capability_and_hygiene::checked_transcript_step;
use super::interface::{
    ExtractedParameterSetPoints, InternalExtractedParamSetReturn, SchnorrContextField,
    SchnorrIdentityScope,
};
use super::interface_capability::{
    AnchorFromBb1MaterialParams, AnchorFromBb1MaterialPayload, DecodeVerificationAnchorParams,
    DecodeVerificationAnchorPayload, DecodeVerificationAnchorReturn,
    ResolveVerificationAnchorParams, ResolveVerificationAnchorPayload,
    ResolveVerificationAnchorReturn,
};
use super::interface_error::SchnorrProverError;
use super::interface_material::{SchnorrProverCapability, SchnorrVerificationAnchor};

struct AssembleAnchorInput<G1, G2> {
    verifier_form: VerifierForm,
    identity_scope: SchnorrIdentityScope,
    parameter_set_digest_bytes: [u8; BYTES64_IDENTIFIER_BYTES],
    g1: G1,
    g2: G2,
    hpub_g2: G2,
    target_point_f_i_g1: G1,
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> SchnorrProverCapability<P, H> {
    pub(super) fn extract_and_validate_parameter_set(
        &self,
        credential_form: CredentialForm,
        parameter_set_product: &ParameterSetProduct,
    ) -> InternalExtractedParamSetReturn<P::G1Element, P::G2Element> {
        let accepted_form = ParameterSetFormDescriptor::from_credential_form(credential_form);
        let ps_view = parameter_set_product
            .decode_receipt(ParameterSetProductReceiptParams { accepted_form })
            .map_err(SchnorrProverError::CredentialForms)?;
        let parameter_set_digest_bytes = ps_view
            .parameter_set_digest()
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(SchnorrProverError::DeploymentIdentity)?
            .bytes;

        let p = self.pairing();
        let dp = DecodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
            identity_policy: IdentityPointPolicy::Reject,
        };
        let (g1, u0, u1, g2, hpub) = match &ps_view {
            ParameterSetView::BonehBoyenBls12_381Asset(v)
            | ParameterSetView::BonehBoyenBls12_381Entitlement(v) => (
                p.decode_g1(dp, EncodedPointPayload { bytes: &v.g1 })
                    .map_err(SchnorrProverError::PairingCapability)?,
                p.decode_g1(dp, EncodedPointPayload { bytes: &v.u0 })
                    .map_err(SchnorrProverError::PairingCapability)?,
                p.decode_g1(dp, EncodedPointPayload { bytes: &v.u1 })
                    .map_err(SchnorrProverError::PairingCapability)?,
                p.decode_g2(dp, EncodedPointPayload { bytes: &v.g2 })
                    .map_err(SchnorrProverError::PairingCapability)?,
                p.decode_g2(dp, EncodedPointPayload { bytes: &v.hpub })
                    .map_err(SchnorrProverError::PairingCapability)?,
            ),
            ParameterSetView::BonehBoyenBn254Asset(v)
            | ParameterSetView::BonehBoyenBn254Entitlement(v) => (
                p.decode_g1(dp, EncodedPointPayload { bytes: &v.g1 })
                    .map_err(SchnorrProverError::PairingCapability)?,
                p.decode_g1(dp, EncodedPointPayload { bytes: &v.u0 })
                    .map_err(SchnorrProverError::PairingCapability)?,
                p.decode_g1(dp, EncodedPointPayload { bytes: &v.u1 })
                    .map_err(SchnorrProverError::PairingCapability)?,
                p.decode_g2(dp, EncodedPointPayload { bytes: &v.g2 })
                    .map_err(SchnorrProverError::PairingCapability)?,
                p.decode_g2(dp, EncodedPointPayload { bytes: &v.hpub })
                    .map_err(SchnorrProverError::PairingCapability)?,
            ),
            ParameterSetView::AlternativeDDualEntitlement(v) => (
                p.decode_g1(dp, EncodedPointPayload { bytes: &v.g1 })
                    .map_err(SchnorrProverError::PairingCapability)?,
                p.decode_g1(dp, EncodedPointPayload { bytes: &v.u0 })
                    .map_err(SchnorrProverError::PairingCapability)?,
                p.decode_g1(dp, EncodedPointPayload { bytes: &v.u1 })
                    .map_err(SchnorrProverError::PairingCapability)?,
                p.decode_g2(dp, EncodedPointPayload { bytes: &v.g2 })
                    .map_err(SchnorrProverError::PairingCapability)?,
                p.decode_g2(dp, EncodedPointPayload { bytes: &v.hpub })
                    .map_err(SchnorrProverError::PairingCapability)?,
            ),
            ParameterSetView::C12MpCat5Asset(_) | ParameterSetView::C12MpCat3Asset(_) => {
                return Err(SchnorrProverError::NonPairingVerifierForm {
                    verifier_form: VerifierForm::Lnp22VeCat5RegimeB,
                });
            }
        };

        if g1 != p.g1_generator(GroupConstantParams, GroupConstantPayload) {
            return Err(SchnorrProverError::ParameterSetGeneratorMismatch {
                group: PairingGroupIdentifier::G1,
            });
        }
        if g2 != p.g2_generator(GroupConstantParams, GroupConstantPayload) {
            return Err(SchnorrProverError::ParameterSetGeneratorMismatch {
                group: PairingGroupIdentifier::G2,
            });
        }
        Ok(ExtractedParameterSetPoints {
            parameter_set_digest_bytes,
            g1,
            u0,
            u1,
            g2,
            hpub,
        })
    }

    fn assemble_anchor(
        &self,
        input: AssembleAnchorInput<P::G1Element, P::G2Element>,
    ) -> SchnorrVerificationAnchor<P::G1Element, P::G2Element> {
        let p = self.pairing();
        let fmt = EncodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
        };
        let g1_evm_bytes = p
            .encode_g1(fmt, GroupInspectPayload { element: &input.g1 })
            .bytes;
        let g2_evm_bytes = p
            .encode_g2(fmt, GroupInspectPayload { element: &input.g2 })
            .bytes;
        let hpub_g2_evm_bytes = p
            .encode_g2(
                fmt,
                GroupInspectPayload {
                    element: &input.hpub_g2,
                },
            )
            .bytes;
        let target_point_f_i_g1_evm_bytes = p
            .encode_g1(
                fmt,
                GroupInspectPayload {
                    element: &input.target_point_f_i_g1,
                },
            )
            .bytes;
        SchnorrVerificationAnchor {
            curve: self.declaration.curve(),
            verifier_form: input.verifier_form,
            identity_scope: input.identity_scope,
            parameter_set_digest_bytes: input.parameter_set_digest_bytes,
            g1: input.g1,
            g2: input.g2,
            hpub_g2: input.hpub_g2,
            target_point_f_i_g1: input.target_point_f_i_g1,
            g1_evm_bytes,
            g2_evm_bytes,
            hpub_g2_evm_bytes,
            target_point_f_i_g1_evm_bytes,
        }
    }

    pub(super) fn decode_verification_anchor_impl(
        &self,
        params: DecodeVerificationAnchorParams,
        payload: DecodeVerificationAnchorPayload<'_>,
    ) -> DecodeVerificationAnchorReturn<P::G1Element, P::G2Element> {
        let _ = self.validate_verifier_and_scope(params.verifier_form, params.identity_scope)?;
        if payload.parameter_set_digest_bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::ParameterSetDigest,
            });
        }
        let p = self.pairing();
        let dp = DecodePointParams {
            format: SourceGroupEncodingFormat::EvmPrecompile,
            identity_policy: IdentityPointPolicy::Reject,
        };
        let hpub_g2 = p
            .decode_g2(
                dp,
                EncodedPointPayload {
                    bytes: payload.hpub_g2_evm_bytes,
                },
            )
            .map_err(|err| match err {
                PairingCapabilityError::IdentityPointDisallowed { group, .. } => {
                    SchnorrProverError::IdentityAnchorElement { group }
                }
                PairingCapabilityError::UnrecognizedIdentifier { .. }
                | PairingCapabilityError::VerifierFormIncompatibleWithCurve { .. }
                | PairingCapabilityError::TargetEncodingIncompatibleWithCurve { .. }
                | PairingCapabilityError::ScalarModulusIncompatibleWithCurve { .. }
                | PairingCapabilityError::CollaboratorCurveMismatch { .. }
                | PairingCapabilityError::CollaboratorVerifierFormMismatch { .. }
                | PairingCapabilityError::CollaboratorTargetEncodingMismatch { .. }
                | PairingCapabilityError::CollaboratorScalarModulusMismatch { .. }
                | PairingCapabilityError::InvalidScalarByteLength { .. }
                | PairingCapabilityError::NonCanonicalScalar { .. }
                | PairingCapabilityError::ZeroScalarDisallowed { .. }
                | PairingCapabilityError::InvalidPointByteLength { .. }
                | PairingCapabilityError::MalformedPointEncodingFlags { .. }
                | PairingCapabilityError::CoordinateOutOfField { .. }
                | PairingCapabilityError::PointNotOnCurve { .. }
                | PairingCapabilityError::PointOutsidePrimeSubgroup { .. }
                | PairingCapabilityError::EmptyMsmTerms { .. }
                | PairingCapabilityError::MsmTermsExceedMaximum { .. }
                | PairingCapabilityError::EmptyPairingTerms
                | PairingCapabilityError::PairingTermsExceedMaximum { .. }
                | PairingCapabilityError::SecretWrapper { .. } => {
                    SchnorrProverError::PairingCapability(err)
                }
            })?;
        let target_point_f_i_g1 = p
            .decode_g1(
                dp,
                EncodedPointPayload {
                    bytes: payload.target_point_f_i_g1_evm_bytes,
                },
            )
            .map_err(|err| match err {
                PairingCapabilityError::IdentityPointDisallowed { .. } => {
                    SchnorrProverError::IdentityTargetPointIsIdentity
                }
                PairingCapabilityError::UnrecognizedIdentifier { .. }
                | PairingCapabilityError::VerifierFormIncompatibleWithCurve { .. }
                | PairingCapabilityError::TargetEncodingIncompatibleWithCurve { .. }
                | PairingCapabilityError::ScalarModulusIncompatibleWithCurve { .. }
                | PairingCapabilityError::CollaboratorCurveMismatch { .. }
                | PairingCapabilityError::CollaboratorVerifierFormMismatch { .. }
                | PairingCapabilityError::CollaboratorTargetEncodingMismatch { .. }
                | PairingCapabilityError::CollaboratorScalarModulusMismatch { .. }
                | PairingCapabilityError::InvalidScalarByteLength { .. }
                | PairingCapabilityError::NonCanonicalScalar { .. }
                | PairingCapabilityError::ZeroScalarDisallowed { .. }
                | PairingCapabilityError::InvalidPointByteLength { .. }
                | PairingCapabilityError::MalformedPointEncodingFlags { .. }
                | PairingCapabilityError::CoordinateOutOfField { .. }
                | PairingCapabilityError::PointNotOnCurve { .. }
                | PairingCapabilityError::PointOutsidePrimeSubgroup { .. }
                | PairingCapabilityError::EmptyMsmTerms { .. }
                | PairingCapabilityError::MsmTermsExceedMaximum { .. }
                | PairingCapabilityError::EmptyPairingTerms
                | PairingCapabilityError::PairingTermsExceedMaximum { .. }
                | PairingCapabilityError::SecretWrapper { .. } => {
                    SchnorrProverError::PairingCapability(err)
                }
            })?;
        let g1 = p.g1_generator(GroupConstantParams, GroupConstantPayload);
        let g2 = p.g2_generator(GroupConstantParams, GroupConstantPayload);
        Ok(self.assemble_anchor(AssembleAnchorInput {
            verifier_form: params.verifier_form,
            identity_scope: params.identity_scope,
            parameter_set_digest_bytes: payload.parameter_set_digest_bytes,
            g1,
            g2,
            hpub_g2,
            target_point_f_i_g1,
        }))
    }

    pub(super) fn anchor_from_bb1_material_impl(
        &self,
        params: AnchorFromBb1MaterialParams,
        payload: AnchorFromBb1MaterialPayload<'_, P::Scalar, P::G1Element, P::G2Element>,
    ) -> DecodeVerificationAnchorReturn<P::G1Element, P::G2Element> {
        let expected_form =
            self.validate_verifier_and_scope(params.verifier_form, params.identity_scope)?;
        if payload.parameter_set_digest_bytes == [0_u8; BYTES64_IDENTIFIER_BYTES] {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::ParameterSetDigest,
            });
        }
        let ps = payload.decoded_parameter_set;
        let bi = payload.bound_identity;
        if ps.curve != self.declaration.curve() {
            return Err(SchnorrProverError::CurveDisagreement {
                expected_curve: self.declaration.curve(),
                actual_curve: ps.curve,
            });
        }
        if bi.curve != self.declaration.curve() {
            return Err(SchnorrProverError::CurveDisagreement {
                expected_curve: self.declaration.curve(),
                actual_curve: bi.curve,
            });
        }
        if ps.credential_form != expected_form {
            return Err(SchnorrProverError::CredentialFormDisagreement {
                expected_form,
                actual_form: ps.credential_form,
            });
        }
        if bi.credential_form != expected_form {
            return Err(SchnorrProverError::CredentialFormDisagreement {
                expected_form,
                actual_form: bi.credential_form,
            });
        }
        let ps_scope = SchnorrIdentityScope::from_credential_identity_scope(ps.identity_scope);
        if ps_scope != params.identity_scope {
            return Err(SchnorrProverError::IdentityScopeDisagreement {
                expected_scope: params.identity_scope,
                actual_scope: ps_scope,
            });
        }
        let bi_scope = SchnorrIdentityScope::from_credential_identity_scope(bi.identity_scope);
        if bi_scope != params.identity_scope {
            return Err(SchnorrProverError::IdentityScopeDisagreement {
                expected_scope: params.identity_scope,
                actual_scope: bi_scope,
            });
        }

        let p = self.pairing();
        if p.g1_is_identity(GroupInspectParams, GroupInspectPayload { element: &ps.g1 })
            || p.g1_is_identity(GroupInspectParams, GroupInspectPayload { element: &ps.u0 })
            || p.g1_is_identity(GroupInspectParams, GroupInspectPayload { element: &ps.u1 })
        {
            return Err(SchnorrProverError::IdentityAnchorElement {
                group: PairingGroupIdentifier::G1,
            });
        }
        if ps.g1 != p.g1_generator(GroupConstantParams, GroupConstantPayload) {
            return Err(SchnorrProverError::ParameterSetGeneratorMismatch {
                group: PairingGroupIdentifier::G1,
            });
        }
        if p.g2_is_identity(GroupInspectParams, GroupInspectPayload { element: &ps.g2 })
            || p.g2_is_identity(
                GroupInspectParams,
                GroupInspectPayload { element: &ps.hpub },
            )
        {
            return Err(SchnorrProverError::IdentityAnchorElement {
                group: PairingGroupIdentifier::G2,
            });
        }
        if ps.g2 != p.g2_generator(GroupConstantParams, GroupConstantPayload) {
            return Err(SchnorrProverError::ParameterSetGeneratorMismatch {
                group: PairingGroupIdentifier::G2,
            });
        }
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &bi.target_point_f_i,
            },
        ) {
            return Err(SchnorrProverError::IdentityTargetPointIsIdentity);
        }

        let u1_i = p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &ps.u1,
                scalar: &bi.identity_scalar_i,
            },
        );
        let expected_f_i = p.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &ps.u0,
                rhs: &u1_i,
            },
        );
        if expected_f_i != bi.target_point_f_i {
            return Err(SchnorrProverError::InconsistentMaterialEncoding);
        }
        let expected_evm = p
            .encode_g1(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload {
                    element: &bi.target_point_f_i,
                },
            )
            .bytes;
        if expected_evm != bi.target_point_f_i_evm_bytes {
            return Err(SchnorrProverError::InconsistentMaterialEncoding);
        }

        Ok(self.assemble_anchor(AssembleAnchorInput {
            verifier_form: params.verifier_form,
            identity_scope: params.identity_scope,
            parameter_set_digest_bytes: payload.parameter_set_digest_bytes,
            g1: ps.g1.clone(),
            g2: ps.g2.clone(),
            hpub_g2: ps.hpub.clone(),
            target_point_f_i_g1: bi.target_point_f_i.clone(),
        }))
    }

    pub(super) fn resolve_verification_anchor_impl(
        &self,
        params: ResolveVerificationAnchorParams,
        payload: ResolveVerificationAnchorPayload<'_>,
    ) -> ResolveVerificationAnchorReturn<P::G1Element, P::G2Element> {
        let credential_form =
            self.validate_verifier_and_scope(params.verifier_form, params.identity_scope)?;
        let extracted = self
            .extract_and_validate_parameter_set(credential_form, payload.parameter_set_product)?;
        if payload.asset_root_bytes == [0_u8; MERKLE_ROOT_BYTE_LENGTH] {
            return Err(SchnorrProverError::ZeroContextComponent {
                field: SchnorrContextField::AssetRoot,
            });
        }
        let expects_ent = params.identity_scope == SchnorrIdentityScope::Entitlement;
        if payload.target_entitlement_bytes.is_some() != expects_ent {
            return Err(SchnorrProverError::IdentityScopeDisagreement {
                expected_scope: params.identity_scope,
                actual_scope: if payload.target_entitlement_bytes.is_some() {
                    SchnorrIdentityScope::Entitlement
                } else {
                    SchnorrIdentityScope::Asset
                },
            });
        }

        let (domain_tag_str, identity_transcript): (&str, Vec<u8>) =
            match payload.target_entitlement_bytes {
                None => {
                    let step = checked_transcript_step(1_usize, payload.asset_root_bytes.len())?;
                    let mut buf = Vec::with_capacity(step.next_total);
                    buf.push(IdentityScope::Asset.wire_code());
                    buf.extend_from_slice(&step.len_u32.to_be_bytes());
                    buf.extend_from_slice(&payload.asset_root_bytes);
                    (BB1_ASSET_IDENTITY_DOMAIN_TAG, buf)
                }
                Some(ent_slice) => {
                    let actual_bytes = ent_slice.len();
                    if !(MIN_BB1_IDENTITY_COMPONENT_BYTES..=MAX_BB1_IDENTITY_COMPONENT_BYTES)
                        .contains(&actual_bytes)
                    {
                        return Err(SchnorrProverError::IdentityComponentLengthOutOfBounds {
                            min_bytes: MIN_BB1_IDENTITY_COMPONENT_BYTES,
                            max_bytes: MAX_BB1_IDENTITY_COMPONENT_BYTES,
                            actual_bytes,
                        });
                    }
                    if ent_slice.iter().all(|&b| b == 0_u8) {
                        return Err(SchnorrProverError::ZeroContextComponent {
                            field: SchnorrContextField::TargetEntitlement,
                        });
                    }
                    let step1 = checked_transcript_step(1_usize, payload.asset_root_bytes.len())?;
                    let step2 = checked_transcript_step(step1.next_total, ent_slice.len())?;
                    let mut buf = Vec::with_capacity(step2.next_total);
                    buf.push(IdentityScope::Entitlement.wire_code());
                    buf.extend_from_slice(&step1.len_u32.to_be_bytes());
                    buf.extend_from_slice(&payload.asset_root_bytes);
                    buf.extend_from_slice(&step2.len_u32.to_be_bytes());
                    buf.extend_from_slice(ent_slice);
                    (BB1_ENTITLEMENT_IDENTITY_DOMAIN_TAG, buf)
                }
            };

        let domain_tag = ScalarHashDomainTag::try_new(ScalarHashDomainTagConstructorParams {
            tag: String::from(domain_tag_str),
        })
        .map_err(SchnorrProverError::ScalarHash)?;
        let hashed = self
            .scalar_hash()
            .hash_bytes_to_scalar(
                HashBytesToScalarParams {
                    modulus_id: self.declaration.scalar_modulus_id(),
                    domain_tag,
                },
                HashBytesToScalarPayload {
                    bytes: &identity_transcript,
                },
            )
            .map_err(SchnorrProverError::ScalarHash)?;
        let p = self.pairing();
        let identity_scalar_i = p
            .decode_scalar(
                DecodeScalarParams {
                    zero_policy: ScalarZeroPolicy::Allow,
                },
                DecodeScalarPayload {
                    bytes: hashed.scalar.as_be_bytes(),
                },
            )
            .map_err(SchnorrProverError::PairingCapability)?;
        let u1_i = p.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &extracted.u1,
                scalar: &identity_scalar_i,
            },
        );
        let target_point_f_i_g1 = p.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &extracted.u0,
                rhs: &u1_i,
            },
        );
        if p.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &target_point_f_i_g1,
            },
        ) {
            return Err(SchnorrProverError::IdentityTargetPointIsIdentity);
        }
        Ok(self.assemble_anchor(AssembleAnchorInput {
            verifier_form: params.verifier_form,
            identity_scope: params.identity_scope,
            parameter_set_digest_bytes: extracted.parameter_set_digest_bytes,
            g1: extracted.g1,
            g2: extracted.g2,
            hpub_g2: extracted.hpub,
            target_point_f_i_g1,
        }))
    }
}
