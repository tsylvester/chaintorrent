//! Secret-safe `KMAC256` payload fingerprinting implementation for [`super::InputFingerprint`].

use tiny_keccak::{Hasher, Kmac};

use crate::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, KeyedDigestParams, MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
    MAX_DIGEST_KEY_BYTE_LENGTH,
};

use super::interface::{
    CompositeInputFingerprintParams, IdempotencyPrimitiveError, InputFingerprint,
    InputFingerprintConstructorParams, InputFingerprintReturn,
    MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH, MAX_FINGERPRINT_SECRET_DIGEST_COUNT,
    SecretInputFingerprintParams,
};

impl InputFingerprint {
    /// Admits a non-zero `64`-byte [`KeyedDigest`] into an [`InputFingerprint`].
    pub fn try_new(params: InputFingerprintConstructorParams) -> InputFingerprintReturn {
        if params.digest.bytes == [0_u8; KEYED_DIGEST_BYTE_LENGTH] {
            return Err(IdempotencyPrimitiveError::ZeroInputFingerprintDigest);
        }
        Ok(Self {
            digest: params.digest,
        })
    }

    /// Derives an [`InputFingerprint`] directly from a borrowed [`crate::secret_wrapper::SecretWrapper`] without exposing raw secret bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: XA-03@v4, BRANCH-FINGERPRINT-FROM-SECRET-SUCCESS, BRANCH-FINGERPRINT-VERIFY-MATCH, BRANCH-FINGERPRINT-VERIFY-MISMATCH
    /// // Contract: InputFingerprint::from_secret_wrapper derives a keyed fingerprint without exposing secret bytes and verify_matches detects payload divergence.
    /// // Arrange: two SecretWrapper instances holding distinct secret payloads under the same form descriptor.
    /// // Act: derive InputFingerprint values for both wrappers and verify one against the other.
    /// // Assert: matching verification succeeds and divergent verification returns Err(InputFingerprintMismatch).
    /// use ct_boundary_wrappers::idempotency_primitives::{
    ///     IdempotencyPrimitiveError, InputFingerprint, SecretInputFingerprintParams,
    /// };
    /// use ct_boundary_wrappers::secret_wrapper::{
    ///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
    /// };
    ///
    /// // Arrange
    /// let first_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
    ///     form_descriptor: SecretFormDescriptor::HolderSeed {
    ///         declared_byte_length: 4,
    ///     },
    ///     secret_bytes: vec![0x01, 0x02, 0x03, 0x04],
    /// })
    /// .map_err(IdempotencyPrimitiveError::SecretWrapper)?;
    /// let second_secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
    ///     form_descriptor: SecretFormDescriptor::HolderSeed {
    ///         declared_byte_length: 4,
    ///     },
    ///     secret_bytes: vec![0x01, 0x02, 0x03, 0x09],
    /// })
    /// .map_err(IdempotencyPrimitiveError::SecretWrapper)?;
    ///
    /// // Act
    /// let recorded = InputFingerprint::from_secret_wrapper(SecretInputFingerprintParams {
    ///     secret: &first_secret,
    ///     digest_key: b"stage-fingerprint-key",
    ///     customization: b"chaintorrent.stage.fingerprint.v1",
    ///     public_context: b"slot-0",
    /// })?;
    /// let divergent = InputFingerprint::from_secret_wrapper(SecretInputFingerprintParams {
    ///     secret: &second_secret,
    ///     digest_key: b"stage-fingerprint-key",
    ///     customization: b"chaintorrent.stage.fingerprint.v1",
    ///     public_context: b"slot-0",
    /// })?;
    /// let mismatch = recorded.verify_matches(&divergent);
    ///
    /// // Assert
    /// assert_eq!(recorded.verify_matches(&recorded)?, recorded);
    /// assert_eq!(mismatch, Err(IdempotencyPrimitiveError::InputFingerprintMismatch));
    /// Ok::<(), IdempotencyPrimitiveError>(())
    /// ```
    pub fn from_secret_wrapper(params: SecretInputFingerprintParams<'_>) -> InputFingerprintReturn {
        let digest = params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: params.customization,
                context: params.public_context,
            })
            .map_err(IdempotencyPrimitiveError::SecretWrapper)?;
        Self::try_new(InputFingerprintConstructorParams { digest })
    }

    /// Derives a domain-separated `KMAC256` [`InputFingerprint`] across canonical public input bytes and ordered pre-computed secret [`KeyedDigest`] slices.
    pub fn from_components(params: CompositeInputFingerprintParams<'_>) -> InputFingerprintReturn {
        if params.digest_key.is_empty() {
            return Err(IdempotencyPrimitiveError::EmptyFingerprintDigestKey);
        }
        if params.digest_key.len() > MAX_DIGEST_KEY_BYTE_LENGTH {
            return Err(
                IdempotencyPrimitiveError::FingerprintDigestKeyExceedsMaximum {
                    actual_byte_length: params.digest_key.len(),
                    max_byte_length: MAX_DIGEST_KEY_BYTE_LENGTH,
                },
            );
        }
        if params.customization.is_empty() {
            return Err(IdempotencyPrimitiveError::EmptyFingerprintCustomization);
        }
        if params.customization.len() > MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH {
            return Err(
                IdempotencyPrimitiveError::FingerprintCustomizationExceedsMaximum {
                    actual_byte_length: params.customization.len(),
                    max_byte_length: MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH,
                },
            );
        }
        if params.public_input_bytes.is_empty() && params.secret_digests.is_empty() {
            return Err(IdempotencyPrimitiveError::EmptyFingerprintInput);
        }
        if params.public_input_bytes.len() > MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH {
            return Err(
                IdempotencyPrimitiveError::FingerprintPublicInputExceedsMaximum {
                    actual_byte_length: params.public_input_bytes.len(),
                    max_byte_length: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
                },
            );
        }
        if params.secret_digests.len() > MAX_FINGERPRINT_SECRET_DIGEST_COUNT {
            return Err(
                IdempotencyPrimitiveError::FingerprintSecretDigestCountExceedsMaximum {
                    actual_count: params.secret_digests.len(),
                    max_count: MAX_FINGERPRINT_SECRET_DIGEST_COUNT,
                },
            );
        }

        let Ok(public_len_u32) = u32::try_from(params.public_input_bytes.len()) else {
            return Err(
                IdempotencyPrimitiveError::FingerprintPublicInputExceedsMaximum {
                    actual_byte_length: params.public_input_bytes.len(),
                    max_byte_length: MAX_FINGERPRINT_PUBLIC_INPUT_BYTE_LENGTH,
                },
            );
        };
        let Ok(secret_count_u32) = u32::try_from(params.secret_digests.len()) else {
            return Err(
                IdempotencyPrimitiveError::FingerprintSecretDigestCountExceedsMaximum {
                    actual_count: params.secret_digests.len(),
                    max_count: MAX_FINGERPRINT_SECRET_DIGEST_COUNT,
                },
            );
        };

        let mut kmac = Kmac::v256(params.digest_key, params.customization);
        kmac.update(&public_len_u32.to_le_bytes());
        kmac.update(params.public_input_bytes);
        kmac.update(&secret_count_u32.to_le_bytes());
        for digest in params.secret_digests {
            kmac.update(&digest.bytes);
        }

        let mut bytes = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
        kmac.finalize(&mut bytes);
        Self::try_new(InputFingerprintConstructorParams {
            digest: KeyedDigest { bytes },
        })
    }

    /// Returns a copy of the wrapped `64`-byte [`KeyedDigest`].
    #[must_use]
    pub const fn keyed_digest(&self) -> KeyedDigest {
        self.digest
    }

    /// Borrows the wrapped `64`-byte digest array in place.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEYED_DIGEST_BYTE_LENGTH] {
        &self.digest.bytes
    }

    /// Verifies that `candidate` matches this recorded [`InputFingerprint`] before idempotent replay or resumption.
    pub fn verify_matches(&self, candidate: &Self) -> InputFingerprintReturn {
        if self == candidate {
            Ok(*self)
        } else {
            Err(IdempotencyPrimitiveError::InputFingerprintMismatch)
        }
    }
}
