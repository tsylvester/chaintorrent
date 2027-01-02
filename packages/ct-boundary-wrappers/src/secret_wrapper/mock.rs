//! Reusable `test-support` builders for [`super`] owned types.

#![allow(clippy::expect_used)]

use super::interface::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigest, KeyedDigestParams, MAX_SECRET_BYTE_LENGTH,
    MIN_SECRET_BYTE_LENGTH, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};

const DEFAULT_SECRET_BYTE_LENGTH: usize = 32;
const DEFAULT_SECRET_FILL_BYTE: u8 = 0x5A;
const DEFAULT_DIGEST_KEY: &[u8] = b"chaintorrent-test-kmac256-key-01";
const DEFAULT_DIGEST_CUSTOMIZATION: &[u8] = b"chaintorrent.secret_wrapper.v1";
const DEFAULT_DIGEST_CONTEXT: &[u8] = b"default-test-transcript-context";
const DEFAULT_KEYED_DIGEST_FILL_BYTE: u8 = 0xA5;

/// Optional field overrides for [`build_secret_wrapper_constructor_params`] and [`build_secret_wrapper`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SecretWrapperConstructorParamsOverrides {
    /// Optional replacement [`SecretFormDescriptor`].
    pub form_descriptor: Option<SecretFormDescriptor>,
    /// Optional replacement secret byte vector.
    pub secret_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`SecretWrapperConstructorParams`] instance with documented defaults and field overrides.
pub fn build_secret_wrapper_constructor_params(
    overrides: SecretWrapperConstructorParamsOverrides,
) -> SecretWrapperConstructorParams {
    let form_descriptor =
        overrides
            .form_descriptor
            .unwrap_or(SecretFormDescriptor::IdentitySigningKey {
                declared_byte_length: DEFAULT_SECRET_BYTE_LENGTH,
            });
    let secret_bytes = overrides.secret_bytes.unwrap_or_else(|| {
        let declared = form_descriptor.declared_byte_length();
        if (MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH).contains(&declared) {
            vec![DEFAULT_SECRET_FILL_BYTE; declared]
        } else {
            vec![DEFAULT_SECRET_FILL_BYTE; DEFAULT_SECRET_BYTE_LENGTH]
        }
    });
    SecretWrapperConstructorParams {
        form_descriptor,
        secret_bytes,
    }
}

/// Builds a valid real [`SecretWrapper`] instance from [`build_secret_wrapper_constructor_params`].
pub fn build_secret_wrapper(overrides: SecretWrapperConstructorParamsOverrides) -> SecretWrapper {
    SecretWrapper::try_new(build_secret_wrapper_constructor_params(overrides))
        .expect("built SecretWrapperConstructorParams satisfy declared secret length bounds")
}

/// Optional field overrides for [`build_keyed_digest_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyedDigestParamsOverrides<'a> {
    /// Optional replacement `KMAC256` key slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement `KMAC256` customization domain tag slice.
    pub customization: Option<&'a [u8]>,
    /// Optional replacement public transcript context slice.
    pub context: Option<&'a [u8]>,
}

/// Builds a valid [`KeyedDigestParams`] instance with documented non-empty key, customization, and context defaults.
pub fn build_keyed_digest_params<'a>(
    overrides: KeyedDigestParamsOverrides<'a>,
) -> KeyedDigestParams<'a> {
    KeyedDigestParams {
        digest_key: overrides.digest_key.unwrap_or(DEFAULT_DIGEST_KEY),
        customization: overrides
            .customization
            .unwrap_or(DEFAULT_DIGEST_CUSTOMIZATION),
        context: overrides.context.unwrap_or(DEFAULT_DIGEST_CONTEXT),
    }
}

/// Optional field overrides for [`build_keyed_digest`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct KeyedDigestOverrides {
    /// Optional replacement `64`-byte digest array.
    pub bytes: Option<[u8; KEYED_DIGEST_BYTE_LENGTH]>,
}

/// Builds a valid [`KeyedDigest`] instance with documented `64`-byte defaults.
pub fn build_keyed_digest(overrides: KeyedDigestOverrides) -> KeyedDigest {
    KeyedDigest {
        bytes: overrides
            .bytes
            .unwrap_or([DEFAULT_KEYED_DIGEST_FILL_BYTE; KEYED_DIGEST_BYTE_LENGTH]),
    }
}
