//! [`EnvelopeSecretKeyProduct`] form encoder, borrow-decoding receipt decoder, `IW-05` custody-class persistence gating (`expose_for_custody`), and `KMAC256` keyed digest.

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapper, SecretWrapperConstructorParams,
};
use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};
use zeroize::Zeroize;

use crate::credential_forms::{CredentialSecretKeyedDigestParams, PAIRING_SCALAR_BYTES};

use super::interface::{
    EnvelopeSecretKeyFormDescriptor, FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
    InternalFieldValueReturn, InternalSecretWrapperReturn, InternalUnitReturn,
    MAX_MLWE_SECRET_KEY_BYTES, MIN_MLWE_SECRET_KEY_BYTES, P384_SECRET_SCALAR_BYTES,
};
use super::interface_error::EnvelopeFormsError;
use super::interface_keys_and_pop::{
    AlternativeDSecretKeyView, ElGamalRecipientSecretKeyView, EnvelopeCustodyBytesReturn,
    EnvelopeKeyedDigestReturn, EnvelopeSecretKeyProduct, EnvelopeSecretKeyProductConstructorParams,
    EnvelopeSecretKeyProductDecodeReceiptReturn, EnvelopeSecretKeyProductReceiptParams,
    EnvelopeSecretKeyProductTryNewReturn, EnvelopeSecretKeyView,
    MlKem1024P384PairwiseSecretKeyView, MlKem1024PairwiseSecretKeyView, MlweEnvelopeSecretKeyView,
};
use super::products_public_key::{
    PRODUCT_TAG_SECRET_KEY, compute_secret_wrapper_keyed_digest, copy_fixed_array, ct_bytes_eq,
    ct_is_non_empty_all_zero, decode_initial_pq_anchor, decode_suite_id_product,
    decode_versioned_evm_frame, encode_versioned_evm_frame, extract_initial_pq_anchor,
    extract_suite_id_bytes, validate_wire_algebra_tag,
};

macro_rules! map_secret_material_kind {
    ($kind:expr, $len:expr, [ $($variant:ident),* $(,)? ]) => {
        match $kind {
            $( SecretMaterialKind::$variant => SecretFormDescriptor::$variant { declared_byte_length: $len }, )*
        }
    };
}

pub(super) const fn secret_descriptor_for_kind(
    material_kind: SecretMaterialKind,
    declared_byte_length: usize,
) -> SecretFormDescriptor {
    map_secret_material_kind!(
        material_kind,
        declared_byte_length,
        [
            IdentitySigningKey,
            PostQuantumAnchorKey,
            RecipientEnvelopeSecret,
            IssuanceSecret,
            HolderSeed,
            PublisherDerivationSeed,
            WrappingKey,
            DecryptedCredential,
            PieceGroupKey,
            VerificationSecret,
            CipherState,
            EphemeralPairingSecret,
            TrapdoorSetupIntermediate,
            ProtocolWitness,
            DerivedKeyMaterial,
            EntropyDraw,
        ]
    )
}

pub(super) fn wrap_secret_bytes(
    material_kind: SecretMaterialKind,
    secret_bytes: Vec<u8>,
) -> InternalSecretWrapperReturn {
    let declared_byte_length = secret_bytes.len();
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: secret_descriptor_for_kind(material_kind, declared_byte_length),
        secret_bytes,
    })
    .map_err(EnvelopeFormsError::SecretWrapper)
}

pub(super) fn zeroize_field_values(fields: &mut [FieldValue]) {
    for field in fields {
        match field {
            FieldValue::Bytes(buf) => buf.zeroize(),
            FieldValue::Bytes32(arr) | FieldValue::Uint256(arr) => arr.zeroize(),
            FieldValue::Bytes64(arr) => arr.zeroize(),
            FieldValue::Bytes20(arr) => arr.zeroize(),
            FieldValue::Bool(val) => val.zeroize(),
            FieldValue::Uint8(val) => val.zeroize(),
            FieldValue::Uint16(val) => val.zeroize(),
            FieldValue::Uint32(val) => val.zeroize(),
            FieldValue::Uint64(val) => val.zeroize(),
        }
    }
}

fn validate_secret_key_component(
    wrapper: &SecretWrapper,
    expected_kind: SecretMaterialKind,
    min_bytes: usize,
    max_bytes: usize,
) -> InternalUnitReturn {
    let actual_kind = wrapper.form_descriptor().material_kind();
    if actual_kind != expected_kind {
        return Err(EnvelopeFormsError::EnvelopeSecretKeyMaterialMismatch {
            expected_kind,
            actual_kind,
        });
    }
    let actual_bytes = wrapper.form_descriptor().declared_byte_length();
    if actual_bytes < min_bytes || actual_bytes > max_bytes {
        return Err(EnvelopeFormsError::EnvelopeSecretKeyByteLengthOutOfBounds {
            min_bytes,
            max_bytes,
            actual_bytes,
        });
    }
    if ct_is_non_empty_all_zero(wrapper.expose_secret_bytes()) {
        return Err(EnvelopeFormsError::ZeroEnvelopeSecretKeyComponent);
    }
    Ok(())
}

fn encode_secret_scalar_field(
    wrapper: &SecretWrapper,
    field_index: usize,
) -> InternalFieldValueReturn {
    let mut scalar_arr =
        copy_fixed_array::<PAIRING_SCALAR_BYTES>(wrapper.expose_secret_bytes(), field_index)?;
    let field = FieldValue::Bytes32(scalar_arr);
    scalar_arr.zeroize();
    Ok(field)
}

impl EnvelopeSecretKeyProduct {
    /// Validates and canonically ABI-encodes a recipient (`CustodyProtected`) or `Q17g` pairwise (`MemoryOnly` `dk_pair` per `IW-05`) [`EnvelopeSecretKeyView`].
    pub fn try_new(
        params: EnvelopeSecretKeyProductConstructorParams,
    ) -> EnvelopeSecretKeyProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(EnvelopeFormsError::EnvelopeSecretKeyFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let expected_kind = params.form_descriptor.secret_material_kind();
        let alg_code = params.form_descriptor.envelope_algebra().wire_code();
        let schema = params.form_descriptor.schema()?;

        let mut fields = match params.view {
            EnvelopeSecretKeyView::ModuleLweCat5Recipient(m)
            | EnvelopeSecretKeyView::ModuleLweCat3Recipient(m) => {
                validate_secret_key_component(
                    &m.short_secret_s_b,
                    expected_kind,
                    MIN_MLWE_SECRET_KEY_BYTES,
                    MAX_MLWE_SECRET_KEY_BYTES,
                )?;
                let suite_bytes = extract_suite_id_bytes(&m.suite_id)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes(m.short_secret_s_b.expose_secret_bytes().to_vec()),
                ]
            }
            EnvelopeSecretKeyView::ElGamalBls12_381Recipient(m)
            | EnvelopeSecretKeyView::ElGamalBn254Recipient(m) => {
                validate_secret_key_component(
                    &m.scalar_x,
                    expected_kind,
                    PAIRING_SCALAR_BYTES,
                    PAIRING_SCALAR_BYTES,
                )?;
                validate_secret_key_component(
                    &m.scalar_y,
                    expected_kind,
                    PAIRING_SCALAR_BYTES,
                    PAIRING_SCALAR_BYTES,
                )?;
                if ct_bytes_eq(
                    m.scalar_x.expose_secret_bytes(),
                    m.scalar_y.expose_secret_bytes(),
                ) {
                    return Err(EnvelopeFormsError::DuplicateElGamalSecretScalars);
                }
                let suite_bytes = extract_suite_id_bytes(&m.suite_id)?;
                let field_x = encode_secret_scalar_field(&m.scalar_x, 2)?;
                let field_y = encode_secret_scalar_field(&m.scalar_y, 3)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Bytes64(suite_bytes),
                    field_x,
                    field_y,
                ]
            }
            EnvelopeSecretKeyView::AlternativeDDualRecipient(m) => {
                validate_secret_key_component(
                    &m.short_secret_s_b,
                    expected_kind,
                    MIN_MLWE_SECRET_KEY_BYTES,
                    MAX_MLWE_SECRET_KEY_BYTES,
                )?;
                validate_secret_key_component(
                    &m.scalar_x,
                    expected_kind,
                    PAIRING_SCALAR_BYTES,
                    PAIRING_SCALAR_BYTES,
                )?;
                validate_secret_key_component(
                    &m.scalar_y,
                    expected_kind,
                    PAIRING_SCALAR_BYTES,
                    PAIRING_SCALAR_BYTES,
                )?;
                if ct_bytes_eq(
                    m.scalar_x.expose_secret_bytes(),
                    m.scalar_y.expose_secret_bytes(),
                ) {
                    return Err(EnvelopeFormsError::DuplicateElGamalSecretScalars);
                }
                let suite_bytes = extract_suite_id_bytes(&m.suite_id)?;
                let field_x = encode_secret_scalar_field(&m.scalar_x, 3)?;
                let field_y = encode_secret_scalar_field(&m.scalar_y, 4)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes(m.short_secret_s_b.expose_secret_bytes().to_vec()),
                    field_x,
                    field_y,
                ]
            }
            EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(m) => {
                let pq = extract_initial_pq_anchor(&m.reader_pq_key_commitment)?;
                validate_secret_key_component(
                    &m.decapsulation_key_dk,
                    expected_kind,
                    FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
                    FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
                )?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint16(pq.scheme_code),
                    FieldValue::Bytes64(pq.commitment),
                    FieldValue::Bytes(m.decapsulation_key_dk.expose_secret_bytes().to_vec()),
                ]
            }
            EnvelopeSecretKeyView::MlKem1024P384PairwiseEphemeral(m) => {
                let pq = extract_initial_pq_anchor(&m.reader_pq_key_commitment)?;
                validate_secret_key_component(
                    &m.decapsulation_key_dk,
                    expected_kind,
                    FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
                    FIPS203_ML_KEM_1024_DECAPSULATION_KEY_BYTES,
                )?;
                validate_secret_key_component(
                    &m.p384_secret_scalar,
                    expected_kind,
                    P384_SECRET_SCALAR_BYTES,
                    P384_SECRET_SCALAR_BYTES,
                )?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint16(pq.scheme_code),
                    FieldValue::Bytes64(pq.commitment),
                    FieldValue::Bytes(m.decapsulation_key_dk.expose_secret_bytes().to_vec()),
                    FieldValue::Bytes(m.p384_secret_scalar.expose_secret_bytes().to_vec()),
                ]
            }
        };

        let encode_outcome = encode_versioned_evm_frame(schema, fields.clone());
        zeroize_field_values(&mut fields);
        let encoded_bytes = encode_outcome?;
        let encoding = wrap_secret_bytes(expected_kind, encoded_bytes)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`EnvelopeSecretKeyFormDescriptor`] without exposing secret bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> EnvelopeSecretKeyFormDescriptor {
        self.form_descriptor
    }

    /// Borrow-decoding receipt-decoder conformance check returning [`EnvelopeSecretKeyView`].
    pub fn decode_receipt(
        &self,
        params: EnvelopeSecretKeyProductReceiptParams,
    ) -> EnvelopeSecretKeyProductDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(EnvelopeFormsError::EnvelopeSecretKeyFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let expected_kind = params.accepted_form.secret_material_kind();
        let actual_kind = self.encoding.form_descriptor().material_kind();
        if actual_kind != expected_kind {
            return Err(EnvelopeFormsError::EnvelopeSecretKeyMaterialMismatch {
                expected_kind,
                actual_kind,
            });
        }
        let frame = decode_versioned_evm_frame(
            params.accepted_form.schema()?,
            self.encoding.expose_secret_bytes(),
        )?;
        let expected_algebra = params.accepted_form.envelope_algebra();

        match params.accepted_form {
            EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient
            | EnvelopeSecretKeyFormDescriptor::ModuleLweCat3Recipient => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes(sb_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 3,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let mut staged_sb = sb_raw.clone();
                if let Err(err) = validate_wire_algebra_tag(*raw_alg, expected_algebra) {
                    staged_sb.zeroize();
                    return Err(err);
                }
                let suite_id = match decode_suite_id_product(*suite_bytes) {
                    Ok(s) => s,
                    Err(err) => {
                        staged_sb.zeroize();
                        return Err(err);
                    }
                };
                if ct_is_non_empty_all_zero(&staged_sb) {
                    staged_sb.zeroize();
                    return Err(EnvelopeFormsError::ZeroEnvelopeSecretKeyComponent);
                }
                let short_secret_s_b = wrap_secret_bytes(expected_kind, staged_sb)?;
                let inner = MlweEnvelopeSecretKeyView {
                    suite_id,
                    short_secret_s_b,
                };
                if params.accepted_form == EnvelopeSecretKeyFormDescriptor::ModuleLweCat5Recipient {
                    Ok(EnvelopeSecretKeyView::ModuleLweCat5Recipient(inner))
                } else {
                    Ok(EnvelopeSecretKeyView::ModuleLweCat3Recipient(inner))
                }
            }
            EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
            | EnvelopeSecretKeyFormDescriptor::ElGamalBn254Recipient => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes32(x_raw),
                    FieldValue::Bytes32(y_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 4,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let mut staged_x = x_raw.to_vec();
                let mut staged_y = y_raw.to_vec();
                if let Err(err) = validate_wire_algebra_tag(*raw_alg, expected_algebra) {
                    staged_x.zeroize();
                    staged_y.zeroize();
                    return Err(err);
                }
                let suite_id = match decode_suite_id_product(*suite_bytes) {
                    Ok(s) => s,
                    Err(err) => {
                        staged_x.zeroize();
                        staged_y.zeroize();
                        return Err(err);
                    }
                };
                if ct_is_non_empty_all_zero(&staged_x) || ct_is_non_empty_all_zero(&staged_y) {
                    staged_x.zeroize();
                    staged_y.zeroize();
                    return Err(EnvelopeFormsError::ZeroEnvelopeSecretKeyComponent);
                }
                if ct_bytes_eq(&staged_x, &staged_y) {
                    staged_x.zeroize();
                    staged_y.zeroize();
                    return Err(EnvelopeFormsError::DuplicateElGamalSecretScalars);
                }
                let inner = ElGamalRecipientSecretKeyView {
                    suite_id,
                    scalar_x: wrap_secret_bytes(expected_kind, staged_x)?,
                    scalar_y: wrap_secret_bytes(expected_kind, staged_y)?,
                };
                if params.accepted_form
                    == EnvelopeSecretKeyFormDescriptor::ElGamalBls12_381Recipient
                {
                    Ok(EnvelopeSecretKeyView::ElGamalBls12_381Recipient(inner))
                } else {
                    Ok(EnvelopeSecretKeyView::ElGamalBn254Recipient(inner))
                }
            }
            EnvelopeSecretKeyFormDescriptor::AlternativeDDualRecipient => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Bytes64(suite_bytes),
                    FieldValue::Bytes(sb_raw),
                    FieldValue::Bytes32(x_raw),
                    FieldValue::Bytes32(y_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 5,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let mut staged_sb = sb_raw.clone();
                let mut staged_x = x_raw.to_vec();
                let mut staged_y = y_raw.to_vec();
                if let Err(err) = validate_wire_algebra_tag(*raw_alg, expected_algebra) {
                    staged_sb.zeroize();
                    staged_x.zeroize();
                    staged_y.zeroize();
                    return Err(err);
                }
                let suite_id = match decode_suite_id_product(*suite_bytes) {
                    Ok(s) => s,
                    Err(err) => {
                        staged_sb.zeroize();
                        staged_x.zeroize();
                        staged_y.zeroize();
                        return Err(err);
                    }
                };
                if ct_is_non_empty_all_zero(&staged_sb)
                    || ct_is_non_empty_all_zero(&staged_x)
                    || ct_is_non_empty_all_zero(&staged_y)
                {
                    staged_sb.zeroize();
                    staged_x.zeroize();
                    staged_y.zeroize();
                    return Err(EnvelopeFormsError::ZeroEnvelopeSecretKeyComponent);
                }
                if ct_bytes_eq(&staged_x, &staged_y) {
                    staged_sb.zeroize();
                    staged_x.zeroize();
                    staged_y.zeroize();
                    return Err(EnvelopeFormsError::DuplicateElGamalSecretScalars);
                }
                Ok(EnvelopeSecretKeyView::AlternativeDDualRecipient(
                    AlternativeDSecretKeyView {
                        suite_id,
                        short_secret_s_b: wrap_secret_bytes(expected_kind, staged_sb)?,
                        scalar_x: wrap_secret_bytes(expected_kind, staged_x)?,
                        scalar_y: wrap_secret_bytes(expected_kind, staged_y)?,
                    },
                ))
            }
            EnvelopeSecretKeyFormDescriptor::MlKem1024PairwiseEphemeral => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint16(scheme_code),
                    FieldValue::Bytes64(anchor_bytes),
                    FieldValue::Bytes(dk_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 4,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let mut staged_dk = dk_raw.clone();
                if let Err(err) = validate_wire_algebra_tag(*raw_alg, expected_algebra) {
                    staged_dk.zeroize();
                    return Err(err);
                }
                let reader_pq_key_commitment =
                    match decode_initial_pq_anchor(*scheme_code, *anchor_bytes) {
                        Ok(a) => a,
                        Err(err) => {
                            staged_dk.zeroize();
                            return Err(err);
                        }
                    };
                if ct_is_non_empty_all_zero(&staged_dk) {
                    staged_dk.zeroize();
                    return Err(EnvelopeFormsError::ZeroEnvelopeSecretKeyComponent);
                }
                Ok(EnvelopeSecretKeyView::MlKem1024PairwiseEphemeral(
                    MlKem1024PairwiseSecretKeyView {
                        reader_pq_key_commitment,
                        decapsulation_key_dk: wrap_secret_bytes(expected_kind, staged_dk)?,
                    },
                ))
            }
            EnvelopeSecretKeyFormDescriptor::MlKem1024P384PairwiseEphemeral => {
                let [
                    FieldValue::Uint8(raw_alg),
                    FieldValue::Uint16(scheme_code),
                    FieldValue::Bytes64(anchor_bytes),
                    FieldValue::Bytes(dk_raw),
                    FieldValue::Bytes(p384_raw),
                ] = frame.fields()
                else {
                    return Err(EnvelopeFormsError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 5,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let mut staged_dk = dk_raw.clone();
                let mut staged_p384 = p384_raw.clone();
                if let Err(err) = validate_wire_algebra_tag(*raw_alg, expected_algebra) {
                    staged_dk.zeroize();
                    staged_p384.zeroize();
                    return Err(err);
                }
                let reader_pq_key_commitment =
                    match decode_initial_pq_anchor(*scheme_code, *anchor_bytes) {
                        Ok(a) => a,
                        Err(err) => {
                            staged_dk.zeroize();
                            staged_p384.zeroize();
                            return Err(err);
                        }
                    };
                if ct_is_non_empty_all_zero(&staged_dk) || ct_is_non_empty_all_zero(&staged_p384) {
                    staged_dk.zeroize();
                    staged_p384.zeroize();
                    return Err(EnvelopeFormsError::ZeroEnvelopeSecretKeyComponent);
                }
                Ok(EnvelopeSecretKeyView::MlKem1024P384PairwiseEphemeral(
                    MlKem1024P384PairwiseSecretKeyView {
                        reader_pq_key_commitment,
                        decapsulation_key_dk: wrap_secret_bytes(expected_kind, staged_dk)?,
                        p384_secret_scalar: wrap_secret_bytes(expected_kind, staged_p384)?,
                    },
                ))
            }
        }
    }

    /// Custody-gated raw encoding borrow admitting `CustodyProtected` recipient keys and refusing `MemoryOnly` `Q17g` pairwise `dk_pair` keys (`IW-05`).
    pub fn expose_for_custody(&self) -> EnvelopeCustodyBytesReturn<'_> {
        self.encoding
            .expose_for_custody()
            .map_err(EnvelopeFormsError::SecretWrapper)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secret bytes.
    pub fn keyed_digest(
        &self,
        params: CredentialSecretKeyedDigestParams<'_>,
    ) -> EnvelopeKeyedDigestReturn {
        compute_secret_wrapper_keyed_digest(
            PRODUCT_TAG_SECRET_KEY,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
