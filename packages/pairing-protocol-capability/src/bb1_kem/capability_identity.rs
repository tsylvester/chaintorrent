//! Identity transcript domain separation, `bind_identity`, and cross-slot `Bb1BoundIdentity` validation for [`super::Bb1KemCapability`].

use hash_to_scalar_capability::scalar_hash_trait::{
    HashBytesToScalarParams, HashBytesToScalarPayload, IHashToScalarCapability,
    ScalarHashDomainTag, ScalarHashDomainTagConstructorParams,
};
use pairing_capability::pairing_trait::{
    DecodeScalarParams, DecodeScalarPayload, EncodePointParams, GroupBinaryParams,
    GroupBinaryPayload, GroupInspectParams, GroupInspectPayload, GroupScalarMulParams,
    GroupScalarMulPayload, IPairingCapability, ScalarZeroPolicy, SourceGroupEncodingFormat,
};
use protocol_products::credential_forms::IdentityScope;

use super::interface::{
    BB1_ASSET_IDENTITY_DOMAIN_TAG, BB1_ENTITLEMENT_IDENTITY_DOMAIN_TAG, Bb1KemCapability,
    Bb1KemError, IdentityTranscriptAndTag, InternalIdentityTranscriptReturn, InternalKemReturn,
    InternalUnitReturn, MAX_BB1_IDENTITY_COMPONENT_BYTES, MIN_BB1_IDENTITY_COMPONENT_BYTES,
};
use super::interface_capability::{
    Bb1BindIdentityParams, Bb1BindIdentityPayload, Bb1BindIdentityReturn,
    Bb1DecodeParameterSetParams, Bb1DecodeParameterSetPayload,
};
use super::interface_types::{Bb1BoundIdentity, Bb1DecodedParameterSet, Bb1IdentityTarget};

fn validate_identity_component_u32(slice: &[u8]) -> InternalKemReturn<u32> {
    let actual_bytes = slice.len();
    if !(MIN_BB1_IDENTITY_COMPONENT_BYTES..=MAX_BB1_IDENTITY_COMPONENT_BYTES)
        .contains(&actual_bytes)
    {
        return Err(Bb1KemError::IdentityComponentLengthOutOfBounds {
            min_bytes: MIN_BB1_IDENTITY_COMPONENT_BYTES,
            max_bytes: MAX_BB1_IDENTITY_COMPONENT_BYTES,
            actual_bytes,
        });
    }
    u32::try_from(actual_bytes).map_err(|_| Bb1KemError::IdentityComponentLengthOutOfBounds {
        min_bytes: MIN_BB1_IDENTITY_COMPONENT_BYTES,
        max_bytes: MAX_BB1_IDENTITY_COMPONENT_BYTES,
        actual_bytes,
    })
}

fn build_identity_transcript(target: Bb1IdentityTarget<'_>) -> InternalIdentityTranscriptReturn {
    match target {
        Bb1IdentityTarget::Asset { asset_id_bytes } => {
            let asset_len_u32 = validate_identity_component_u32(asset_id_bytes)?;
            let Some(capacity) = 1_usize
                .checked_add(4)
                .and_then(|n| n.checked_add(asset_id_bytes.len()))
            else {
                return Err(Bb1KemError::IdentityComponentLengthOutOfBounds {
                    min_bytes: MIN_BB1_IDENTITY_COMPONENT_BYTES,
                    max_bytes: MAX_BB1_IDENTITY_COMPONENT_BYTES,
                    actual_bytes: asset_id_bytes.len(),
                });
            };
            let domain_tag = ScalarHashDomainTag::try_new(ScalarHashDomainTagConstructorParams {
                tag: String::from(BB1_ASSET_IDENTITY_DOMAIN_TAG),
            })
            .map_err(Bb1KemError::ScalarHash)?;
            let mut transcript = Vec::with_capacity(capacity);
            transcript.push(IdentityScope::Asset.wire_code());
            transcript.extend_from_slice(&asset_len_u32.to_be_bytes());
            transcript.extend_from_slice(asset_id_bytes);
            Ok(IdentityTranscriptAndTag {
                domain_tag,
                transcript,
            })
        }
        Bb1IdentityTarget::Entitlement {
            asset_id_bytes,
            entitlement_id_bytes,
        } => {
            let asset_len_u32 = validate_identity_component_u32(asset_id_bytes)?;
            let entitlement_len_u32 = validate_identity_component_u32(entitlement_id_bytes)?;
            let Some(capacity) = 1_usize
                .checked_add(4)
                .and_then(|n| n.checked_add(asset_id_bytes.len()))
                .and_then(|n| n.checked_add(4))
                .and_then(|n| n.checked_add(entitlement_id_bytes.len()))
            else {
                return Err(Bb1KemError::IdentityComponentLengthOutOfBounds {
                    min_bytes: MIN_BB1_IDENTITY_COMPONENT_BYTES,
                    max_bytes: MAX_BB1_IDENTITY_COMPONENT_BYTES,
                    actual_bytes: entitlement_id_bytes.len(),
                });
            };
            let domain_tag = ScalarHashDomainTag::try_new(ScalarHashDomainTagConstructorParams {
                tag: String::from(BB1_ENTITLEMENT_IDENTITY_DOMAIN_TAG),
            })
            .map_err(Bb1KemError::ScalarHash)?;
            let mut transcript = Vec::with_capacity(capacity);
            transcript.push(IdentityScope::Entitlement.wire_code());
            transcript.extend_from_slice(&asset_len_u32.to_be_bytes());
            transcript.extend_from_slice(asset_id_bytes);
            transcript.extend_from_slice(&entitlement_len_u32.to_be_bytes());
            transcript.extend_from_slice(entitlement_id_bytes);
            Ok(IdentityTranscriptAndTag {
                domain_tag,
                transcript,
            })
        }
    }
}

impl<P: IPairingCapability, H: IHashToScalarCapability + 'static> Bb1KemCapability<P, H> {
    pub(super) fn bind_identity_impl(
        &self,
        params: Bb1BindIdentityParams,
        payload: Bb1BindIdentityPayload<'_>,
    ) -> Bb1BindIdentityReturn<P::Scalar, P::G1Element> {
        let decoded = self
            .decode_parameter_set_with_view(
                Bb1DecodeParameterSetParams {
                    accepted_form: params.parameter_set_form,
                },
                Bb1DecodeParameterSetPayload {
                    parameter_set: payload.parameter_set,
                },
            )?
            .decoded;
        let parameter_set_scope = params.parameter_set_form.identity_scope();
        let target_scope = payload.target.target_scope();
        if parameter_set_scope != target_scope {
            return Err(Bb1KemError::IdentityTargetScopeMismatch {
                parameter_set_scope,
                target_scope,
            });
        }
        let prepared = build_identity_transcript(payload.target)?;
        let hashed = self
            .scalar_hash
            .hash_bytes_to_scalar(
                HashBytesToScalarParams {
                    modulus_id: self.scalar_modulus_id,
                    domain_tag: prepared.domain_tag,
                },
                HashBytesToScalarPayload {
                    bytes: &prepared.transcript,
                },
            )
            .map_err(Bb1KemError::ScalarHash)?;
        let identity_scalar_i = self
            .pairing
            .decode_scalar(
                DecodeScalarParams {
                    zero_policy: ScalarZeroPolicy::Allow,
                },
                DecodeScalarPayload {
                    bytes: hashed.scalar.as_be_bytes(),
                },
            )
            .map_err(Bb1KemError::PairingCapability)?;
        let u1_to_i = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &decoded.u1,
                scalar: &identity_scalar_i,
            },
        );
        let target_point_f_i = self.pairing.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &decoded.u0,
                rhs: &u1_to_i,
            },
        );
        if self.pairing.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &target_point_f_i,
            },
        ) {
            return Err(Bb1KemError::IdentityTargetPointIsIdentity);
        }
        let target_point_f_i_evm_bytes = self
            .pairing
            .encode_g1(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload {
                    element: &target_point_f_i,
                },
            )
            .bytes;
        Ok(Bb1BoundIdentity {
            credential_form: decoded.credential_form,
            identity_scope: decoded.identity_scope,
            curve: decoded.curve,
            identity_scalar_i,
            target_point_f_i,
            target_point_f_i_evm_bytes,
        })
    }

    pub(super) fn validate_bound_identity(
        &self,
        decoded: &Bb1DecodedParameterSet<P::G1Element, P::G2Element>,
        bound_identity: &Bb1BoundIdentity<P::Scalar, P::G1Element>,
    ) -> InternalUnitReturn {
        if bound_identity.credential_form != decoded.credential_form {
            return Err(Bb1KemError::CredentialFormDisagreement {
                expected_form: decoded.credential_form,
                actual_form: bound_identity.credential_form,
            });
        }
        if bound_identity.identity_scope != decoded.identity_scope {
            return Err(Bb1KemError::IdentityTargetScopeMismatch {
                parameter_set_scope: decoded.identity_scope,
                target_scope: bound_identity.identity_scope,
            });
        }
        if bound_identity.curve != decoded.curve {
            return Err(Bb1KemError::CredentialFormCurveMismatch {
                expected_curve: decoded.curve,
                credential_form: bound_identity.credential_form,
            });
        }
        if self.pairing.g1_is_identity(
            GroupInspectParams,
            GroupInspectPayload {
                element: &bound_identity.target_point_f_i,
            },
        ) {
            return Err(Bb1KemError::IdentityTargetPointIsIdentity);
        }
        let u1_to_i = self.pairing.g1_mul(
            GroupScalarMulParams,
            GroupScalarMulPayload {
                element: &decoded.u1,
                scalar: &bound_identity.identity_scalar_i,
            },
        );
        let expected_f_i = self.pairing.g1_add(
            GroupBinaryParams,
            GroupBinaryPayload {
                lhs: &decoded.u0,
                rhs: &u1_to_i,
            },
        );
        if bound_identity.target_point_f_i != expected_f_i {
            return Err(Bb1KemError::BoundIdentityTargetPointMismatch);
        }
        let expected_evm_bytes = self
            .pairing
            .encode_g1(
                EncodePointParams {
                    format: SourceGroupEncodingFormat::EvmPrecompile,
                },
                GroupInspectPayload {
                    element: &expected_f_i,
                },
            )
            .bytes;
        if bound_identity.target_point_f_i_evm_bytes != expected_evm_bytes {
            return Err(Bb1KemError::BoundIdentityTargetPointMismatch);
        }
        Ok(())
    }
}
