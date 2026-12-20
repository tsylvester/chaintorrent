//! Owned non-cloneable [`super::IpcControlPrincipalProduct`] form encoder, receipt decoder, secret-free metadata decoder, keyed fingerprinter, and form-descriptor-only `Debug`/`Display`.

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams};

use super::interface::{
    IPC_DECLARATION_KEYED_DIGEST_CUSTOMIZATION, IpcCallerAuthorityTier,
    IpcControlPrincipalConstructorParams, IpcControlPrincipalDecodeReceiptReturn,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalMetadataDecodeReturn,
    IpcControlPrincipalMetadataView, IpcControlPrincipalProduct, IpcControlPrincipalReceiptParams,
    IpcControlPrincipalTryNewReturn, IpcControlPrincipalView, IpcDeclarationDomain,
    IpcDeclarationError, IpcEncodingVersion, IpcKeyedDigestReturn, IpcPrincipalAuthMechanism,
    IpcProductKeyedDigestParams, MAX_IPC_DIGEST_CONTEXT_BYTES,
    RawIpcControlPrincipalMetadataDecodeParams,
};
use super::wire_helpers::{
    PRODUCT_TAG_CONTROL_PRINCIPAL, checked_digest_dimensions, decode_principal_canonical,
    encode_principal_canonical, parse_bool_flag, read_byte_at,
};

impl IpcControlPrincipalProduct {
    /// Validates form, authority tier, authentication mechanism, principal binding, and optional memory-only [`boundary_wrappers::secret_wrapper::SecretWrapper`] token.
    pub fn try_new(
        params: IpcControlPrincipalConstructorParams,
    ) -> IpcControlPrincipalTryNewReturn {
        let validated_form = params.form_descriptor.validate()?;
        let expected_mechanism = validated_form.auth_mechanism();
        if params.view.auth_mechanism != expected_mechanism {
            return Err(IpcDeclarationError::AuthMechanismMismatch {
                expected: expected_mechanism,
                actual: params.view.auth_mechanism,
            });
        }
        if !params
            .view
            .auth_mechanism
            .admits_authority_tier(params.view.authority_tier)
        {
            return Err(IpcDeclarationError::AuthMechanismRefusesAuthorityTier {
                mechanism: params.view.auth_mechanism,
                tier: params.view.authority_tier,
            });
        }
        let max_tier = validated_form.max_authority_tier();
        if !max_tier.satisfies_required_tier(params.view.authority_tier) {
            return Err(IpcDeclarationError::AuthorityTierExceedsFormMaximum {
                requested_tier: params.view.authority_tier,
                max_tier,
            });
        }

        let encoded_principal = match (validated_form.principal_form(), &params.view.principal) {
            (None, Some(_)) => {
                return Err(IpcDeclarationError::UnexpectedPrincipalForPackageCaller);
            }
            (Some(_), None) => return Err(IpcDeclarationError::MissingPrincipalForControlCaller),
            (None, None) => None,
            (Some(expected_pf), Some(principal)) => {
                Some(encode_principal_canonical(principal, expected_pf)?)
            }
        };

        let has_secret_token = match (validated_form.token_secret_form(), &params.view.auth_token) {
            (None, Some(_)) => {
                return Err(IpcDeclarationError::UnexpectedAuthTokenForMechanism {
                    mechanism: expected_mechanism,
                });
            }
            (Some(_), None) => return Err(IpcDeclarationError::MissingAuthTokenForTokenFile),
            (None, None) => false,
            (Some(expected_token_form), Some(token)) => {
                let actual_token_form = token.form_descriptor();
                if actual_token_form != expected_token_form {
                    return Err(IpcDeclarationError::AuthTokenFormMismatch {
                        expected: expected_token_form,
                        actual: actual_token_form,
                    });
                }
                true
            }
        };

        let principal_width = encoded_principal.as_ref().map_or(0_usize, Vec::len);
        let cap = 6_usize
            .checked_add(principal_width)
            .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
        let mut encoding = Vec::with_capacity(cap);
        encoding.push(IpcEncodingVersion::V1.wire_code());
        encoding.push(validated_form.wire_code());
        encoding.push(params.view.auth_mechanism.wire_code());
        encoding.push(params.view.authority_tier.wire_code());
        if let Some(principal_bytes) = encoded_principal {
            encoding.push(1_u8);
            encoding.extend_from_slice(&principal_bytes);
        } else {
            encoding.push(0_u8);
        }
        encoding.push(u8::from(has_secret_token));

        Ok(Self {
            form_descriptor: validated_form,
            encoding,
            auth_token: params.view.auth_token,
        })
    }

    /// Returns the closed [`IpcControlPrincipalFormDescriptor`] without exposing secret token or metadata bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> IpcControlPrincipalFormDescriptor {
        self.form_descriptor
    }

    /// Sole consumer receipt decoder verifying `self.form_descriptor == params.accepted_form`, canonical metadata, and auth-token custody before returning [`IpcControlPrincipalView`].
    pub fn decode_receipt(
        &self,
        params: IpcControlPrincipalReceiptParams,
    ) -> IpcControlPrincipalDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(IpcDeclarationError::ReceiptFormMismatch {
                domain: IpcDeclarationDomain::ControlPrincipalForm,
            });
        }
        let metadata = Self::decode_metadata_bytes(RawIpcControlPrincipalMetadataDecodeParams {
            accepted_form: params.accepted_form,
            raw_bytes: &self.encoding,
        })?;
        match (params.accepted_form.token_secret_form(), &self.auth_token) {
            (None, Some(_)) => {
                return Err(IpcDeclarationError::UnexpectedAuthTokenForMechanism {
                    mechanism: metadata.auth_mechanism,
                });
            }
            (Some(_), None) => return Err(IpcDeclarationError::MissingAuthTokenForTokenFile),
            (None, None) => {}
            (Some(expected_token_form), Some(token)) => {
                let actual_token_form = token.form_descriptor();
                if actual_token_form != expected_token_form {
                    return Err(IpcDeclarationError::AuthTokenFormMismatch {
                        expected: expected_token_form,
                        actual: actual_token_form,
                    });
                }
            }
        }
        Ok(IpcControlPrincipalView {
            authority_tier: metadata.authority_tier,
            auth_mechanism: metadata.auth_mechanism,
            principal: metadata.principal,
            auth_token: self.auth_token.clone(),
        })
    }

    /// Untrusted wire-intake decoder returning secret-free [`IpcControlPrincipalMetadataView`] fail-closed without panics.
    pub fn decode_metadata_bytes(
        params: RawIpcControlPrincipalMetadataDecodeParams<'_>,
    ) -> IpcControlPrincipalMetadataDecodeReturn {
        let validated_form = params.accepted_form.validate()?;
        let Some(&version_tag) = params.raw_bytes.first() else {
            return Err(IpcDeclarationError::EmptyEncodedBytes);
        };
        let version = IpcEncodingVersion::try_from_wire_code(version_tag)
            .map_err(|_| IpcDeclarationError::UnsupportedEncodingVersion { version_tag })?;
        match version {
            IpcEncodingVersion::V1 => {}
        }
        if params.raw_bytes.len() < 5 {
            return Err(IpcDeclarationError::TruncatedEncoding {
                expected_min_bytes: 5,
                actual_bytes: params.raw_bytes.len(),
            });
        }
        let form_code = read_byte_at(params.raw_bytes, 1)?;
        if !(1_u8..=3_u8).contains(&form_code) {
            return Err(IpcDeclarationError::UnknownWireCode {
                domain: IpcDeclarationDomain::ControlPrincipalForm,
                wire_code: form_code,
            });
        }
        if form_code != validated_form.wire_code() {
            return Err(IpcDeclarationError::ReceiptFormMismatch {
                domain: IpcDeclarationDomain::ControlPrincipalForm,
            });
        }
        let mech_code = read_byte_at(params.raw_bytes, 2)?;
        let auth_mechanism = IpcPrincipalAuthMechanism::try_from_wire_code(mech_code)?;
        if auth_mechanism != validated_form.auth_mechanism() {
            return Err(IpcDeclarationError::AuthMechanismMismatch {
                expected: validated_form.auth_mechanism(),
                actual: auth_mechanism,
            });
        }
        let tier_code = read_byte_at(params.raw_bytes, 3)?;
        let authority_tier = IpcCallerAuthorityTier::try_from_wire_code(tier_code)?;
        if !auth_mechanism.admits_authority_tier(authority_tier) {
            return Err(IpcDeclarationError::AuthMechanismRefusesAuthorityTier {
                mechanism: auth_mechanism,
                tier: authority_tier,
            });
        }
        let max_tier = validated_form.max_authority_tier();
        if !max_tier.satisfies_required_tier(authority_tier) {
            return Err(IpcDeclarationError::AuthorityTierExceedsFormMaximum {
                requested_tier: authority_tier,
                max_tier,
            });
        }
        let has_principal = parse_bool_flag(read_byte_at(params.raw_bytes, 4)?)?;
        let (principal, after_principal) = match (validated_form.principal_form(), has_principal) {
            (None, true) => return Err(IpcDeclarationError::UnexpectedPrincipalForPackageCaller),
            (Some(_), false) => return Err(IpcDeclarationError::MissingPrincipalForControlCaller),
            (None, false) => (None, 5_usize),
            (Some(expected_pf), true) => {
                let decoded_principal =
                    decode_principal_canonical(params.raw_bytes, 5, expected_pf)?;
                (
                    Some(decoded_principal.principal),
                    decoded_principal.next_offset,
                )
            }
        };
        let has_token_flag = read_byte_at(params.raw_bytes, after_principal)?;
        let expected_total = after_principal
            .checked_add(1)
            .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
        if params.raw_bytes.len() > expected_total {
            return Err(IpcDeclarationError::TrailingBytes {
                expected_bytes: expected_total,
                actual_bytes: params.raw_bytes.len(),
            });
        }
        let has_secret_auth_token = parse_bool_flag(has_token_flag)?;
        let requires_token = validated_form.auth_mechanism().requires_secret_token();
        if has_secret_auth_token != requires_token {
            if requires_token {
                return Err(IpcDeclarationError::MissingAuthTokenForTokenFile);
            }
            return Err(IpcDeclarationError::UnexpectedAuthTokenForMechanism {
                mechanism: auth_mechanism,
            });
        }
        Ok(IpcControlPrincipalMetadataView {
            authority_tier,
            auth_mechanism,
            principal,
            has_secret_auth_token,
        })
    }

    /// Computes a domain-separated `64`-byte `KMAC256` digest (product tag `3_u8`), incorporating `auth_token.keyed_digest` when present without copying raw secret bytes.
    pub fn keyed_digest(&self, params: IpcProductKeyedDigestParams<'_>) -> IpcKeyedDigestReturn {
        if params.context.len() > MAX_IPC_DIGEST_CONTEXT_BYTES {
            return Err(IpcDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: params.context.len(),
                max_bytes: MAX_IPC_DIGEST_CONTEXT_BYTES,
            });
        }
        let token_digest = match &self.auth_token {
            Some(token) => {
                let token_ctx = [
                    PRODUCT_TAG_CONTROL_PRINCIPAL,
                    self.form_descriptor.wire_code(),
                ];
                let digest = token
                    .keyed_digest(KeyedDigestParams {
                        digest_key: params.digest_key,
                        customization: IPC_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
                        context: &token_ctx,
                    })
                    .map_err(IpcDeclarationError::SecretWrapper)?;
                Some(digest)
            }
            None => None,
        };
        let tail_len = if token_digest.is_some() {
            1_usize
                .checked_add(KEYED_DIGEST_BYTE_LENGTH)
                .ok_or(IpcDeclarationError::ArithmeticOverflow)?
        } else {
            1_usize
        };
        let dims = checked_digest_dimensions(params.context.len(), self.encoding.len(), tail_len)?;
        let mut transcript = Vec::with_capacity(dims.capacity);
        transcript.push(PRODUCT_TAG_CONTROL_PRINCIPAL);
        transcript.push(self.form_descriptor.wire_code());
        transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
        transcript.extend_from_slice(params.context);
        transcript.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
        transcript.extend_from_slice(&self.encoding);
        if let Some(digest) = token_digest {
            transcript.push(1_u8);
            transcript.extend_from_slice(&digest.bytes);
        } else {
            transcript.push(0_u8);
        }
        params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: IPC_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
                context: &transcript,
            })
            .map_err(IpcDeclarationError::SecretWrapper)
    }
}

impl Debug for IpcControlPrincipalProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcControlPrincipalProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for IpcControlPrincipalProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "IpcControlPrincipalProduct(form={})",
            self.form_descriptor.name()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for IpcControlPrincipalProduct {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        let same_form = u8::from(self.form_descriptor == other.form_descriptor);
        let same_enc = self.encoding.as_slice().ct_eq(other.encoding.as_slice());
        let same_tok = match (&self.auth_token, &other.auth_token) {
            (None, None) => subtle::Choice::from(1_u8),
            (Some(a), Some(b)) => a.ct_eq(b),
            (None, Some(_)) | (Some(_), None) => subtle::Choice::from(0_u8),
        };
        same_form.ct_eq(&1_u8) & same_enc & same_tok
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for IpcControlPrincipalProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for IpcControlPrincipalProduct {}
