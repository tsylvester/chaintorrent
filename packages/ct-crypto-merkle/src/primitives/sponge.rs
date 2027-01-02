//! `Digest64`, `Sha512State`, `Shake256Xof`, `Cshake256Xof`, and `Kmac256State` implementations
//! confining `sha2`, `tiny-keccak`, `subtle`, and `zeroize` privately for [`super`].

use ct_boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use sha2::{Digest as _, Sha512};
use subtle::{Choice, ConstantTimeEq};
use tiny_keccak::{CShake, Hasher, Kmac, Shake};
use zeroize::{Zeroize, Zeroizing};

use super::interface::{
    BYTES64_DIGEST_BYTES, CryptoPrimitivesError, Digest64, MAX_CSHAKE_FUNCTION_NAME_BYTES,
    MAX_CUSTOMIZATION_BYTES, MAX_KMAC_KEY_BYTES, MAX_KMAC_OUTPUT_BYTES, MAX_XOF_OUTPUT_BYTES,
    MIN_KMAC_KEY_BYTES, MIN_KMAC_OUTPUT_BYTES, MIN_XOF_OUTPUT_BYTES,
};
use super::interface_ops::{
    Cshake256DigestReturn, Cshake256Params, Cshake256Payload, Cshake256Xof, Cshake256XofReturn,
    Kmac256DigestReturn, Kmac256DualPrfKeyPayload, Kmac256InitParams, Kmac256KeyPayload,
    Kmac256KeySource, Kmac256Payload, Kmac256State, Kmac256StateReturn, KmacBytesReturn,
    KmacCustomizationMode, KmacOutputParams, SecretKmacOutputParams, SecretKmacReturn,
    SecretXofOutputParams, SecretXofReturn, Sha512DigestPayload, Sha512State, Sha512StateParams,
    Shake256DigestPayload, Shake256StateParams, Shake256Xof, SpongeChunkPayload, XofBytesReturn,
    XofOutputParams,
};

const DUAL_PRF_FIELD_COUNT_U16: u16 = 2;
const DUAL_PRF_BYTES_WIRE_TAG: u8 = 0x0A;
const DUAL_PRF_HEADER_OVERHEAD_BYTES: usize = 12;

pub(super) fn ct_eq_slice_bytes(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && bool::from(left.ct_eq(right))
}

fn validate_cshake_params(params: Cshake256Params<'_>) -> Result<(), CryptoPrimitivesError> {
    if params.function_name.len() > MAX_CSHAKE_FUNCTION_NAME_BYTES {
        return Err(CryptoPrimitivesError::CshakeFunctionNameTooLong {
            actual_bytes: params.function_name.len(),
            max_bytes: MAX_CSHAKE_FUNCTION_NAME_BYTES,
        });
    }
    if params.customization.len() > MAX_CUSTOMIZATION_BYTES {
        return Err(CryptoPrimitivesError::CustomizationTooLong {
            actual_bytes: params.customization.len(),
            max_bytes: MAX_CUSTOMIZATION_BYTES,
        });
    }
    if params.function_name.is_empty() && params.customization.is_empty() {
        return Err(CryptoPrimitivesError::EmptyCshakeDomainSeparation);
    }
    Ok(())
}

fn validate_kmac_customization<'a>(
    mode: KmacCustomizationMode<'a>,
) -> Result<&'a [u8], CryptoPrimitivesError> {
    match mode {
        KmacCustomizationMode::DomainSeparated(tag) => {
            if tag.is_empty() {
                return Err(CryptoPrimitivesError::EmptyKmacCustomization);
            }
            if tag.len() > MAX_CUSTOMIZATION_BYTES {
                return Err(CryptoPrimitivesError::CustomizationTooLong {
                    actual_bytes: tag.len(),
                    max_bytes: MAX_CUSTOMIZATION_BYTES,
                });
            }
            Ok(tag)
        }
        KmacCustomizationMode::UnlabeledCavp => Ok(b""),
    }
}

fn extract_kmac_key_bytes<'a>(
    source: Kmac256KeySource<'a>,
) -> Result<&'a [u8], CryptoPrimitivesError> {
    let slice = match source {
        Kmac256KeySource::WrappedSecret(secret) => secret.expose_secret_bytes(),
        Kmac256KeySource::RawKeySlice(raw) => raw,
    };
    let actual_bytes = slice.len();
    if !(MIN_KMAC_KEY_BYTES..=MAX_KMAC_KEY_BYTES).contains(&actual_bytes) {
        return Err(CryptoPrimitivesError::KmacKeyLengthOutOfRange {
            min_bytes: MIN_KMAC_KEY_BYTES,
            max_bytes: MAX_KMAC_KEY_BYTES,
            actual_bytes,
        });
    }
    Ok(slice)
}

fn wrap_secret_output(
    output_secret_form: SecretFormDescriptor,
    mut buf: Vec<u8>,
) -> Result<SecretWrapper, CryptoPrimitivesError> {
    match SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: output_secret_form,
        secret_bytes: buf,
    }) {
        Ok(wrapper) => Ok(wrapper),
        Err(err) => {
            buf = Vec::new();
            buf.zeroize();
            Err(CryptoPrimitivesError::SecretWrapper(err))
        }
    }
}

impl ConstantTimeEq for Digest64 {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.ct_eq(&other.bytes)
    }
}

impl PartialEq for Digest64 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl core::hash::Hash for Digest64 {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl Digest64 {
    /// Wraps a `64`-byte array into a [`Digest64`] value object.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; BYTES64_DIGEST_BYTES]) -> Self {
        Self { bytes }
    }

    /// Borrows the underlying `64`-byte digest array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; BYTES64_DIGEST_BYTES] {
        &self.bytes
    }

    /// Copies out the `64`-byte digest array by value.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; BYTES64_DIGEST_BYTES] {
        self.bytes
    }

    /// Returns `true` in constant time iff all `64` bytes are `0_u8`.
    #[must_use]
    pub fn is_all_zero(&self) -> bool {
        bool::from(self.bytes.ct_eq(&[0_u8; BYTES64_DIGEST_BYTES]))
    }

    /// Compares `self` against a `64`-byte array in constant time.
    #[must_use]
    pub fn ct_eq_bytes(&self, candidate: &[u8; BYTES64_DIGEST_BYTES]) -> bool {
        bool::from(self.bytes.ct_eq(candidate))
    }

    /// Compares `self` against an untrusted byte slice in constant time (`false` if length != `64`).
    #[must_use]
    pub fn ct_eq_slice(&self, candidate: &[u8]) -> bool {
        ct_eq_slice_bytes(&self.bytes, candidate)
    }

    /// Computes a one-shot `64`-byte `FIPS 180-4` `SHA-512` digest over `payload.input_bytes`.
    #[must_use]
    pub fn sha512(payload: Sha512DigestPayload<'_>) -> Self {
        let mut state = Sha512State::new(Sha512StateParams);
        state.update(SpongeChunkPayload {
            chunk_bytes: payload.input_bytes,
        });
        state.finalize()
    }

    /// Computes a one-shot `64`-byte uncustomized `FIPS 202` `SHAKE256` digest over
    /// `payload.input_bytes`.
    #[must_use]
    pub fn shake256(payload: Shake256DigestPayload<'_>) -> Self {
        let mut state = Shake256Xof::new(Shake256StateParams);
        state.update(SpongeChunkPayload {
            chunk_bytes: payload.input_bytes,
        });
        state.finalize_digest64()
    }

    /// Computes a one-shot `64`-byte domain-separated `NIST SP 800-185` `cSHAKE256-512` digest.
    pub fn cshake256(
        params: Cshake256Params<'_>,
        payload: Cshake256Payload<'_>,
    ) -> Cshake256DigestReturn {
        let mut state = Cshake256Xof::try_new(params)?;
        state.update(SpongeChunkPayload {
            chunk_bytes: payload.input_bytes,
        });
        Ok(state.finalize_digest64())
    }

    /// Computes a one-shot `64`-byte `NIST SP 800-185` `KMAC256` digest (`L = 512`).
    pub fn kmac256(
        params: Kmac256InitParams<'_>,
        payload: Kmac256Payload<'_>,
    ) -> Kmac256DigestReturn {
        let mut state = Kmac256State::try_new(params, Kmac256KeyPayload { key: payload.key })?;
        state.update(SpongeChunkPayload {
            chunk_bytes: payload.input_bytes,
        });
        Ok(state.finalize_digest64())
    }
}

impl Sha512State {
    /// Initializes an empty incremental `FIPS 180-4` `SHA-512` state.
    #[must_use]
    pub fn new(_params: Sha512StateParams) -> Self {
        Self {
            inner: Sha512::new(),
            absorbed_bytes: 0,
        }
    }

    /// Absorbs `payload.chunk_bytes` into the `SHA-512` state.
    pub fn update(&mut self, payload: SpongeChunkPayload<'_>) {
        if !payload.chunk_bytes.is_empty() {
            self.inner.update(payload.chunk_bytes);
            let chunk_u64 = u64::try_from(payload.chunk_bytes.len()).unwrap_or(u64::MAX);
            self.absorbed_bytes = self.absorbed_bytes.saturating_add(chunk_u64);
        }
    }

    /// Returns the saturating total number of absorbed input bytes.
    #[must_use]
    pub const fn absorbed_byte_length(&self) -> u64 {
        self.absorbed_bytes
    }

    /// Finalizes the `SHA-512` state into a `64`-byte [`Digest64`].
    #[must_use]
    pub fn finalize(self) -> Digest64 {
        let raw = self.inner.finalize();
        let mut bytes = [0_u8; BYTES64_DIGEST_BYTES];
        bytes.copy_from_slice(&raw);
        Digest64 { bytes }
    }
}

impl Shake256Xof {
    /// Initializes an empty uncustomized `FIPS 202` `SHAKE256` extendable-output sponge.
    #[must_use]
    pub fn new(_params: Shake256StateParams) -> Self {
        Self {
            inner: Shake::v256(),
            absorbed_bytes: 0,
        }
    }

    /// Absorbs `payload.chunk_bytes` into the `SHAKE256` sponge.
    pub fn update(&mut self, payload: SpongeChunkPayload<'_>) {
        if !payload.chunk_bytes.is_empty() {
            self.inner.update(payload.chunk_bytes);
            let chunk_u64 = u64::try_from(payload.chunk_bytes.len()).unwrap_or(u64::MAX);
            self.absorbed_bytes = self.absorbed_bytes.saturating_add(chunk_u64);
        }
    }

    /// Returns the saturating total number of absorbed input bytes.
    #[must_use]
    pub const fn absorbed_byte_length(&self) -> u64 {
        self.absorbed_bytes
    }

    /// Squeezes a fixed `64`-byte [`Digest64`] from the `SHAKE256` sponge.
    #[must_use]
    pub fn finalize_digest64(self) -> Digest64 {
        let mut bytes = [0_u8; BYTES64_DIGEST_BYTES];
        self.inner.finalize(&mut bytes);
        Digest64 { bytes }
    }

    /// Squeezes `params.output_byte_length` public bytes (`1..=262_144`).
    pub fn squeeze_bytes(self, params: XofOutputParams) -> XofBytesReturn {
        let actual_bytes = params.output_byte_length;
        if !(MIN_XOF_OUTPUT_BYTES..=MAX_XOF_OUTPUT_BYTES).contains(&actual_bytes) {
            return Err(CryptoPrimitivesError::XofOutputLengthOutOfRange {
                min_bytes: MIN_XOF_OUTPUT_BYTES,
                max_bytes: MAX_XOF_OUTPUT_BYTES,
                actual_bytes,
            });
        }
        let mut out = vec![0_u8; actual_bytes];
        self.inner.finalize(&mut out);
        Ok(out)
    }

    /// Squeezes secret-wrapped XOF bytes directly into [`SecretWrapper`] custody (`1..=262_144`).
    pub fn squeeze_secret(self, params: SecretXofOutputParams) -> SecretXofReturn {
        let actual_bytes = params.output_secret_form.declared_byte_length();
        if !(MIN_XOF_OUTPUT_BYTES..=MAX_XOF_OUTPUT_BYTES).contains(&actual_bytes) {
            return Err(CryptoPrimitivesError::XofOutputLengthOutOfRange {
                min_bytes: MIN_XOF_OUTPUT_BYTES,
                max_bytes: MAX_XOF_OUTPUT_BYTES,
                actual_bytes,
            });
        }
        let mut buf = vec![0_u8; actual_bytes];
        self.inner.finalize(&mut buf);
        wrap_secret_output(params.output_secret_form, buf)
    }
}

impl Cshake256Xof {
    /// Validates `params` and initializes a domain-separated `NIST SP 800-185` `cSHAKE256` sponge.
    pub fn try_new(params: Cshake256Params<'_>) -> Cshake256XofReturn {
        validate_cshake_params(params)?;
        Ok(Self {
            inner: CShake::v256(params.function_name, params.customization),
            absorbed_bytes: 0,
        })
    }

    /// Absorbs `payload.chunk_bytes` into the `cSHAKE256` sponge.
    pub fn update(&mut self, payload: SpongeChunkPayload<'_>) {
        if !payload.chunk_bytes.is_empty() {
            self.inner.update(payload.chunk_bytes);
            let chunk_u64 = u64::try_from(payload.chunk_bytes.len()).unwrap_or(u64::MAX);
            self.absorbed_bytes = self.absorbed_bytes.saturating_add(chunk_u64);
        }
    }

    /// Returns the saturating total number of absorbed input bytes.
    #[must_use]
    pub const fn absorbed_byte_length(&self) -> u64 {
        self.absorbed_bytes
    }

    /// Squeezes a fixed `64`-byte [`Digest64`] from the `cSHAKE256` sponge (`cSHAKE256-512`).
    #[must_use]
    pub fn finalize_digest64(self) -> Digest64 {
        let mut bytes = [0_u8; BYTES64_DIGEST_BYTES];
        self.inner.finalize(&mut bytes);
        Digest64 { bytes }
    }

    /// Squeezes `params.output_byte_length` public bytes (`1..=262_144`).
    pub fn squeeze_bytes(self, params: XofOutputParams) -> XofBytesReturn {
        let actual_bytes = params.output_byte_length;
        if !(MIN_XOF_OUTPUT_BYTES..=MAX_XOF_OUTPUT_BYTES).contains(&actual_bytes) {
            return Err(CryptoPrimitivesError::XofOutputLengthOutOfRange {
                min_bytes: MIN_XOF_OUTPUT_BYTES,
                max_bytes: MAX_XOF_OUTPUT_BYTES,
                actual_bytes,
            });
        }
        let mut out = vec![0_u8; actual_bytes];
        self.inner.finalize(&mut out);
        Ok(out)
    }

    /// Squeezes secret-wrapped XOF bytes directly into [`SecretWrapper`] custody (`1..=262_144`).
    pub fn squeeze_secret(self, params: SecretXofOutputParams) -> SecretXofReturn {
        let actual_bytes = params.output_secret_form.declared_byte_length();
        if !(MIN_XOF_OUTPUT_BYTES..=MAX_XOF_OUTPUT_BYTES).contains(&actual_bytes) {
            return Err(CryptoPrimitivesError::XofOutputLengthOutOfRange {
                min_bytes: MIN_XOF_OUTPUT_BYTES,
                max_bytes: MAX_XOF_OUTPUT_BYTES,
                actual_bytes,
            });
        }
        let mut buf = vec![0_u8; actual_bytes];
        self.inner.finalize(&mut buf);
        wrap_secret_output(params.output_secret_form, buf)
    }
}

impl Kmac256State {
    /// Validates single-key `KMAC256` bounds and initializes `tiny_keccak::Kmac::v256`.
    pub fn try_new(
        params: Kmac256InitParams<'_>,
        payload: Kmac256KeyPayload<'_>,
    ) -> Kmac256StateReturn {
        let customization = validate_kmac_customization(params.customization_mode)?;
        let key_bytes = extract_kmac_key_bytes(payload.key)?;
        Ok(Self {
            inner: Kmac::v256(key_bytes, customization),
            absorbed_bytes: 0,
        })
    }

    /// Frames `(primary_key, secondary_key)` injectively in canonical `FieldFrame` wire order
    /// (`0x0002 || 0x0A || u32be(|k1|) || k1 || 0x0A || u32be(|k2|) || k2`) inside a zeroizing
    /// buffer, initializes `KMAC256`, and scrubs the composite key buffer immediately (`CR-05`).
    pub fn try_new_dual_prf(
        params: Kmac256InitParams<'_>,
        payload: Kmac256DualPrfKeyPayload<'_>,
    ) -> Kmac256StateReturn {
        let customization = validate_kmac_customization(params.customization_mode)?;
        let primary_bytes = extract_kmac_key_bytes(payload.primary_key)?;
        let secondary_bytes = extract_kmac_key_bytes(payload.secondary_key)?;

        let primary_len_u32 = u32::try_from(primary_bytes.len()).map_err(|_| {
            CryptoPrimitivesError::KmacKeyLengthOutOfRange {
                min_bytes: MIN_KMAC_KEY_BYTES,
                max_bytes: MAX_KMAC_KEY_BYTES,
                actual_bytes: primary_bytes.len(),
            }
        })?;
        let secondary_len_u32 = u32::try_from(secondary_bytes.len()).map_err(|_| {
            CryptoPrimitivesError::KmacKeyLengthOutOfRange {
                min_bytes: MIN_KMAC_KEY_BYTES,
                max_bytes: MAX_KMAC_KEY_BYTES,
                actual_bytes: secondary_bytes.len(),
            }
        })?;
        let capacity = DUAL_PRF_HEADER_OVERHEAD_BYTES
            .checked_add(primary_bytes.len())
            .and_then(|n| n.checked_add(secondary_bytes.len()))
            .ok_or(CryptoPrimitivesError::KmacKeyLengthOutOfRange {
                min_bytes: MIN_KMAC_KEY_BYTES,
                max_bytes: MAX_KMAC_KEY_BYTES,
                actual_bytes: primary_bytes.len(),
            })?;

        let mut dual_key = Zeroizing::new(Vec::with_capacity(capacity));
        dual_key.extend_from_slice(&DUAL_PRF_FIELD_COUNT_U16.to_be_bytes());
        dual_key.push(DUAL_PRF_BYTES_WIRE_TAG);
        dual_key.extend_from_slice(&primary_len_u32.to_be_bytes());
        dual_key.extend_from_slice(primary_bytes);
        dual_key.push(DUAL_PRF_BYTES_WIRE_TAG);
        dual_key.extend_from_slice(&secondary_len_u32.to_be_bytes());
        dual_key.extend_from_slice(secondary_bytes);

        let inner = Kmac::v256(&dual_key, customization);
        drop(dual_key);
        Ok(Self {
            inner,
            absorbed_bytes: 0,
        })
    }

    /// Absorbs `payload.chunk_bytes` into message `X` of `KMAC256(K, X, L, S)`.
    pub fn update(&mut self, payload: SpongeChunkPayload<'_>) {
        if !payload.chunk_bytes.is_empty() {
            self.inner.update(payload.chunk_bytes);
            let chunk_u64 = u64::try_from(payload.chunk_bytes.len()).unwrap_or(u64::MAX);
            self.absorbed_bytes = self.absorbed_bytes.saturating_add(chunk_u64);
        }
    }

    /// Returns the saturating total number of absorbed message bytes.
    #[must_use]
    pub const fn absorbed_byte_length(&self) -> u64 {
        self.absorbed_bytes
    }

    /// Finalizes `KMAC256` with `L = 512` bits into a `64`-byte [`Digest64`].
    #[must_use]
    pub fn finalize_digest64(self) -> Digest64 {
        let mut bytes = [0_u8; BYTES64_DIGEST_BYTES];
        self.inner.finalize(&mut bytes);
        Digest64 { bytes }
    }

    /// Finalizes `KMAC256` with `L = params.output_byte_length * 8` bits (`16..=262_144` bytes).
    pub fn finalize_bytes(self, params: KmacOutputParams) -> KmacBytesReturn {
        let actual_bytes = params.output_byte_length;
        if !(MIN_KMAC_OUTPUT_BYTES..=MAX_KMAC_OUTPUT_BYTES).contains(&actual_bytes)
            || actual_bytes.checked_mul(8).is_none()
        {
            return Err(CryptoPrimitivesError::KmacOutputLengthOutOfRange {
                min_bytes: MIN_KMAC_OUTPUT_BYTES,
                max_bytes: MAX_KMAC_OUTPUT_BYTES,
                actual_bytes,
            });
        }
        let mut out = vec![0_u8; actual_bytes];
        self.inner.finalize(&mut out);
        Ok(out)
    }

    /// Finalizes `KMAC256` directly into [`SecretWrapper`] zeroize-on-drop custody
    /// (`16..=262_144` bytes).
    pub fn finalize_secret(self, params: SecretKmacOutputParams) -> SecretKmacReturn {
        let actual_bytes = params.output_secret_form.declared_byte_length();
        if !(MIN_KMAC_OUTPUT_BYTES..=MAX_KMAC_OUTPUT_BYTES).contains(&actual_bytes)
            || actual_bytes.checked_mul(8).is_none()
        {
            return Err(CryptoPrimitivesError::KmacOutputLengthOutOfRange {
                min_bytes: MIN_KMAC_OUTPUT_BYTES,
                max_bytes: MAX_KMAC_OUTPUT_BYTES,
                actual_bytes,
            });
        }
        let mut buf = vec![0_u8; actual_bytes];
        self.inner.finalize(&mut buf);
        wrap_secret_output(params.output_secret_form, buf)
    }
}
