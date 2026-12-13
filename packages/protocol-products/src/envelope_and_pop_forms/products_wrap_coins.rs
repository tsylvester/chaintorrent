//! Move-only [`WrapCoinsProduct`] form encoder (`try_new`), form-descriptor reader (`form_descriptor`), memory-only custody refusal (`expose_for_custody`), holder-assisted grant gating (`admit_holder_assisted_grant`), `KMAC256` keyed digest (`keyed_digest`), and consuming single-use `commit` / `into_unconsumed` recovery.

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind, SecretWrapper};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitParams, SingleUseFormDescriptor, SingleUseScope, SingleUseWrapper,
    SingleUseWrapperConstructorParams,
};
use canonical_codec::field_frame::FieldValue;
use zeroize::Zeroize;

use crate::credential_forms::{
    CredentialForm, CredentialSecretKeyedDigestParams, PAIRING_SCALAR_BYTES,
};
use crate::deployment_identity::BYTES64_IDENTIFIER_BYTES;

use super::interface::{
    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES, InternalFieldValueReturn,
    InternalSingleUseWrapperReturn, InternalUnitReturn, MAX_MLWE_WRAP_COINS_BYTES,
    MIN_MLWE_WRAP_COINS_BYTES, P384_SECRET_SCALAR_BYTES, WrapCoinsFormDescriptor,
};
use super::interface_envelope_and_error::{
    WrapCoinsCommitError, WrapCoinsCommitReturn, WrapCoinsGrantAdmissionReturn, WrapCoinsProduct,
    WrapCoinsProductConstructorParams, WrapCoinsProductTryNewReturn, WrapCoinsView,
};
use super::interface_error::EnvelopeFormsError;
use super::interface_keys_and_pop::{EnvelopeCustodyBytesReturn, EnvelopeKeyedDigestReturn};
use super::products_public_key::{
    PRODUCT_TAG_WRAP_COINS, compute_single_use_wrapper_keyed_digest, copy_fixed_array, ct_bytes_eq,
    ct_is_non_empty_all_zero, encode_evm_frame, extract_param_digest_bytes,
};
use super::products_secret_key::{wrap_secret_bytes, zeroize_field_values};

pub(super) const fn single_use_form_for_scope(
    scope: SingleUseScope,
    secret_form: SecretFormDescriptor,
) -> SingleUseFormDescriptor {
    match scope {
        SingleUseScope::Unscoped => SingleUseFormDescriptor::Unscoped { secret_form },
        SingleUseScope::AssetScope => SingleUseFormDescriptor::AssetScoped { secret_form },
        SingleUseScope::EntitlementScope => {
            SingleUseFormDescriptor::EntitlementScoped { secret_form }
        }
    }
}

fn wrap_single_use_bytes(
    scope: SingleUseScope,
    material_kind: SecretMaterialKind,
    encoded_bytes: Vec<u8>,
) -> InternalSingleUseWrapperReturn {
    let secret = wrap_secret_bytes(material_kind, encoded_bytes)?;
    let secret_form = secret.form_descriptor();
    SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: single_use_form_for_scope(scope, secret_form),
        secret,
    })
    .map_err(EnvelopeFormsError::SingleUseWrapper)
}

fn validate_wrap_coin_component(
    wrapper: &SecretWrapper,
    expected_kind: SecretMaterialKind,
    min_bytes: usize,
    max_bytes: usize,
) -> InternalUnitReturn {
    let actual_kind = wrapper.form_descriptor().material_kind();
    if actual_kind != expected_kind {
        return Err(EnvelopeFormsError::WrapCoinsMaterialMismatch {
            expected_kind,
            actual_kind,
        });
    }
    let actual_bytes = wrapper.form_descriptor().declared_byte_length();
    if actual_bytes < min_bytes || actual_bytes > max_bytes {
        return Err(EnvelopeFormsError::WrapCoinsByteLengthOutOfBounds {
            min_bytes,
            max_bytes,
            actual_bytes,
        });
    }
    if ct_is_non_empty_all_zero(wrapper.expose_secret_bytes()) {
        return Err(EnvelopeFormsError::ZeroWrapCoinsComponent);
    }
    Ok(())
}

fn encode_wrap_coin_bytes32(
    wrapper: &SecretWrapper,
    field_index: usize,
) -> InternalFieldValueReturn {
    let mut arr =
        copy_fixed_array::<PAIRING_SCALAR_BYTES>(wrapper.expose_secret_bytes(), field_index)?;
    let field = FieldValue::Bytes32(arr);
    arr.zeroize();
    Ok(field)
}

impl WrapCoinsProduct {
    /// Validates and canonically ABI-encodes single-use memory-only wrap randomness (`ProtocolWitness` on recipient forms; `Unscoped` `EphemeralPairingSecret` on `Q17g` pairwise forms per `IW-05`).
    pub fn try_new(params: WrapCoinsProductConstructorParams) -> WrapCoinsProductTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(EnvelopeFormsError::WrapCoinsFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let expected_kind = params.form_descriptor.secret_material_kind();
        let single_use_scope = params.form_descriptor.single_use_scope();
        let alg_code = params.form_descriptor.envelope_algebra().wire_code();
        let schema = params.form_descriptor.schema()?;

        let mut fields = match params.view {
            WrapCoinsView::C12MpAssetMlwe(m) => {
                validate_wrap_coin_component(
                    &m.lattice_wrap_coins,
                    expected_kind,
                    MIN_MLWE_WRAP_COINS_BYTES,
                    MAX_MLWE_WRAP_COINS_BYTES,
                )?;
                let digest_bytes = extract_param_digest_bytes(&m.parameter_set_digest)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint8(CredentialForm::C12MpAsset.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(m.lattice_wrap_coins.expose_secret_bytes().to_vec()),
                ]
            }
            WrapCoinsView::BonehBoyenBls12_381AssetElGamal(m)
            | WrapCoinsView::BonehBoyenBls12_381EntitlementElGamal(m)
            | WrapCoinsView::BonehBoyenBn254AssetElGamal(m)
            | WrapCoinsView::BonehBoyenBn254EntitlementElGamal(m) => {
                let expected_cf = match params.form_descriptor {
                    WrapCoinsFormDescriptor::BonehBoyenBls12_381AssetElGamal => {
                        CredentialForm::BonehBoyenBls12_381Asset
                    }
                    WrapCoinsFormDescriptor::BonehBoyenBls12_381EntitlementElGamal => {
                        CredentialForm::BonehBoyenBls12_381Entitlement
                    }
                    WrapCoinsFormDescriptor::BonehBoyenBn254AssetElGamal => {
                        CredentialForm::BonehBoyenBn254Asset
                    }
                    _ => CredentialForm::BonehBoyenBn254Entitlement,
                };
                if m.credential_form != expected_cf {
                    return Err(EnvelopeFormsError::CredentialFormMismatch {
                        expected_form: expected_cf,
                        actual_form: m.credential_form,
                    });
                }
                validate_wrap_coin_component(
                    &m.coin_rho,
                    expected_kind,
                    PAIRING_SCALAR_BYTES,
                    PAIRING_SCALAR_BYTES,
                )?;
                validate_wrap_coin_component(
                    &m.coin_sigma,
                    expected_kind,
                    PAIRING_SCALAR_BYTES,
                    PAIRING_SCALAR_BYTES,
                )?;
                if ct_bytes_eq(
                    m.coin_rho.expose_secret_bytes(),
                    m.coin_sigma.expose_secret_bytes(),
                ) {
                    return Err(EnvelopeFormsError::DuplicateElGamalWrapCoins);
                }
                let digest_bytes = extract_param_digest_bytes(&m.parameter_set_digest)?;
                let field_rho = encode_wrap_coin_bytes32(&m.coin_rho, 3)?;
                let field_sigma = encode_wrap_coin_bytes32(&m.coin_sigma, 4)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint8(expected_cf.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    field_rho,
                    field_sigma,
                ]
            }
            WrapCoinsView::AlternativeDDualEntitlement(m) => {
                validate_wrap_coin_component(
                    &m.lattice_wrap_coins,
                    expected_kind,
                    MIN_MLWE_WRAP_COINS_BYTES,
                    MAX_MLWE_WRAP_COINS_BYTES,
                )?;
                validate_wrap_coin_component(
                    &m.coin_rho,
                    expected_kind,
                    PAIRING_SCALAR_BYTES,
                    PAIRING_SCALAR_BYTES,
                )?;
                validate_wrap_coin_component(
                    &m.coin_sigma,
                    expected_kind,
                    PAIRING_SCALAR_BYTES,
                    PAIRING_SCALAR_BYTES,
                )?;
                if ct_bytes_eq(
                    m.coin_rho.expose_secret_bytes(),
                    m.coin_sigma.expose_secret_bytes(),
                ) {
                    return Err(EnvelopeFormsError::DuplicateElGamalWrapCoins);
                }
                let digest_bytes = extract_param_digest_bytes(&m.parameter_set_digest)?;
                let field_rho = encode_wrap_coin_bytes32(&m.coin_rho, 4)?;
                let field_sigma = encode_wrap_coin_bytes32(&m.coin_sigma, 5)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Uint8(CredentialForm::AlternativeDDualEntitlement.wire_code()),
                    FieldValue::Bytes64(digest_bytes),
                    FieldValue::Bytes(m.lattice_wrap_coins.expose_secret_bytes().to_vec()),
                    field_rho,
                    field_sigma,
                ]
            }
            WrapCoinsView::MlKem1024PairwiseSecretSync(m) => {
                validate_wrap_coin_component(
                    &m.hedged_mlkem_coin_m,
                    expected_kind,
                    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
                    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
                )?;
                if m.transcript_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(EnvelopeFormsError::ZeroWrapCoinsComponent);
                }
                let field_m = encode_wrap_coin_bytes32(&m.hedged_mlkem_coin_m, 2)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Bytes64(m.transcript_digest),
                    field_m,
                ]
            }
            WrapCoinsView::MlKem1024P384PairwiseSecretSync(m) => {
                validate_wrap_coin_component(
                    &m.hedged_mlkem_coin_m,
                    expected_kind,
                    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
                    FIPS203_ML_KEM_1024_HEDGED_COIN_M_BYTES,
                )?;
                validate_wrap_coin_component(
                    &m.p384_ephemeral_scalar,
                    expected_kind,
                    P384_SECRET_SCALAR_BYTES,
                    P384_SECRET_SCALAR_BYTES,
                )?;
                if m.transcript_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(EnvelopeFormsError::ZeroWrapCoinsComponent);
                }
                let field_m = encode_wrap_coin_bytes32(&m.hedged_mlkem_coin_m, 2)?;
                vec![
                    FieldValue::Uint8(alg_code),
                    FieldValue::Bytes64(m.transcript_digest),
                    field_m,
                    FieldValue::Bytes(m.p384_ephemeral_scalar.expose_secret_bytes().to_vec()),
                ]
            }
        };

        let encode_outcome = encode_evm_frame(schema, fields.clone());
        zeroize_field_values(&mut fields);
        let encoded_bytes = encode_outcome?;
        let encoding = wrap_single_use_bytes(single_use_scope, expected_kind, encoded_bytes)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads this product's closed [`WrapCoinsFormDescriptor`] without exposing secret bytes or consuming `self`.
    #[must_use]
    pub const fn form_descriptor(&self) -> WrapCoinsFormDescriptor {
        self.form_descriptor
    }

    /// Always refuses at-rest custody persistence on `MemoryOnly` wrap randomness without consuming `self` (`IW-05`).
    pub fn expose_for_custody(&self) -> EnvelopeCustodyBytesReturn<'_> {
        self.encoding
            .expose_for_custody()
            .map_err(EnvelopeFormsError::SingleUseWrapper)
    }

    /// Admits holder-assisted grant emission on `AssetScope` wrap coins and refuses `EntitlementScope` and `Unscoped` forms without consuming `self`.
    pub fn admit_holder_assisted_grant(&self) -> WrapCoinsGrantAdmissionReturn {
        self.encoding
            .admit_holder_assisted_grant()
            .map(|_| self.form_descriptor)
            .map_err(EnvelopeFormsError::SingleUseWrapper)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing secret bytes or consuming `self`.
    pub fn keyed_digest(
        &self,
        params: CredentialSecretKeyedDigestParams<'_>,
    ) -> EnvelopeKeyedDigestReturn {
        compute_single_use_wrapper_keyed_digest(
            PRODUCT_TAG_WRAP_COINS,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }

    /// Consumes `self` once under an admitted [`SingleUseCommitParams::mode`], or returns `self` unconsumed inside [`WrapCoinsCommitError`].
    pub fn commit(self, params: SingleUseCommitParams) -> WrapCoinsCommitReturn {
        let form_descriptor = self.form_descriptor;
        match self.encoding.commit(params) {
            Ok(receipt) => Ok(receipt),
            Err(commit_err) => {
                let reason = commit_err.reason;
                let unconsumed_wrapper = commit_err.into_unconsumed();
                Err(WrapCoinsCommitError {
                    reason,
                    unconsumed: Self {
                        form_descriptor,
                        encoding: unconsumed_wrapper,
                    },
                })
            }
        }
    }
}

impl WrapCoinsCommitError {
    /// Consumes this refusal error by value and recovers the intact unconsumed [`WrapCoinsProduct`].
    #[must_use]
    pub fn into_unconsumed(self) -> WrapCoinsProduct {
        self.unconsumed
    }
}
