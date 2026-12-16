//! Implementations of [`SigningKeyView`] diagnostics, [`SigningKeyProduct`], [`SingleUseSigningMaterial`], [`SingleUseSigningMaterialCommitError`], and [`SigningMaterialSlot`] (`CR-03`, `S40`, `X33`).

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretWrapper, SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    ReceiptInspectionParams, SingleUseCommitParams, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::codec::{
    PRODUCT_TAG_SIGNING_KEY, PRODUCT_TAG_SINGLE_USE_SIGNING_KEY, checked_frame_u32,
    components_encoded_len, ensure_no_trailing_bytes, frame_signing_digest_context, is_all_zero,
    push_components, read_components, read_fixed_64, read_length_prefixed_slice, read_u8,
    read_u16_be, read_version_v1, validate_component_commitments,
};
use super::interface::{
    SIGNATURE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION, SignatureEncodingVersion,
    SignatureKeyUsageIsolation, SigningKeyFormDescriptor,
};
use super::interface_error::SignatureDeclarationError;
use super::interface_products::{
    SignatureProductKeyedDigestReturn, SigningKeyConstructorParams, SigningKeyDecodeReceiptReturn,
    SigningKeyDigestParams, SigningKeyProduct, SigningKeyProductTryNewReturn,
    SigningKeyReceiptParams, SigningKeyView, SigningMaterialSlot, SingleUseSigningMaterial,
    SingleUseSigningMaterialCommitError, SingleUseSigningMaterialCommitReturn,
    SingleUseSigningMaterialTryNewReturn,
};

fn encode_validated_signing_key_custody(
    params: SigningKeyConstructorParams,
) -> SigningKeyProductTryNewReturn {
    let expected_scheme = params.form_descriptor.scheme_id();
    if params.view.scheme_id != expected_scheme {
        return Err(SignatureDeclarationError::SchemeMismatch {
            expected_scheme,
            actual_scheme: params.view.scheme_id,
        });
    }
    let expected_isolation = params.form_descriptor.usage_isolation();
    if params.view.usage_isolation != expected_isolation {
        return Err(SignatureDeclarationError::KeyUsageIsolationMismatch {
            expected_isolation,
            actual_isolation: params.view.usage_isolation,
        });
    }
    let expected_kind = params.form_descriptor.material_kind();
    let actual_kind = params
        .view
        .signing_key_material
        .form_descriptor()
        .material_kind();
    if actual_kind != expected_kind {
        return Err(SignatureDeclarationError::SecretMaterialKindMismatch {
            expected_kind,
            actual_kind,
        });
    }
    let raw_key_bytes = params.view.signing_key_material.expose_secret_bytes();
    if raw_key_bytes.len() != params.form_descriptor.key_byte_length() {
        return Err(SignatureDeclarationError::SigningKeyLengthInvalid {
            scheme_id: expected_scheme,
            actual_bytes: raw_key_bytes.len(),
        });
    }
    if is_all_zero(raw_key_bytes) {
        return Err(SignatureDeclarationError::ZeroSigningKeyBytes {
            scheme_id: expected_scheme,
        });
    }
    validate_component_commitments(
        expected_scheme,
        expected_isolation,
        params.view.public_key_commitment,
        params.view.composite_component_commitments,
    )?;

    let key_len_u32 = checked_frame_u32(raw_key_bytes.len())?;
    let comp_len = components_encoded_len(params.view.composite_component_commitments);
    let capacity = ENCODING_VERSION_TAG_BYTES
        .checked_add(2)
        .and_then(|n| n.checked_add(1))
        .and_then(|n| n.checked_add(BYTES64_IDENTIFIER_BYTES))
        .and_then(|n| n.checked_add(comp_len))
        .and_then(|n| n.checked_add(4))
        .and_then(|n| n.checked_add(raw_key_bytes.len()))
        .ok_or(SignatureDeclarationError::ProductFrameLengthOverflow)?;
    let mut frame = Vec::with_capacity(capacity);
    frame.push(SignatureEncodingVersion::V1.wire_code());
    frame.extend_from_slice(&expected_scheme.wire_code().to_be_bytes());
    frame.push(expected_isolation.wire_code());
    frame.extend_from_slice(&params.view.public_key_commitment);
    push_components(&mut frame, params.view.composite_component_commitments);
    frame.extend_from_slice(&key_len_u32.to_be_bytes());
    frame.extend_from_slice(raw_key_bytes);

    if frame.len() != params.form_descriptor.encoded_byte_length() {
        frame.fill(0_u8);
        return Err(SignatureDeclarationError::ProductFrameLengthOverflow);
    }

    let custody = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: params.form_descriptor.secret_form_descriptor(),
        secret_bytes: frame,
    })
    .map_err(SignatureDeclarationError::SecretWrapper)?;
    Ok(SigningKeyProduct {
        form_descriptor: params.form_descriptor,
        custody,
    })
}

fn decode_signing_key_frame_bytes(
    form_descriptor: SigningKeyFormDescriptor,
    frame_bytes: &[u8],
) -> SigningKeyDecodeReceiptReturn {
    let cursor_after_ver = read_version_v1(frame_bytes)?;
    let expected_total = form_descriptor.encoded_byte_length();
    if frame_bytes.len() < expected_total {
        return Err(SignatureDeclarationError::TruncatedProductFrame {
            expected_min_bytes: expected_total,
            actual_bytes: frame_bytes.len(),
        });
    }
    if frame_bytes.len() > expected_total {
        return Err(SignatureDeclarationError::TrailingUnconsumedBytes {
            expected_bytes: expected_total,
            actual_bytes: frame_bytes.len(),
        });
    }

    let scheme_field = read_u16_be(frame_bytes, cursor_after_ver)?;
    let scheme_id = SignatureSchemeId::try_from_wire_code(scheme_field.value)
        .map_err(SignatureDeclarationError::KeyCommitment)?;
    let expected_scheme = form_descriptor.scheme_id();
    if scheme_id != expected_scheme {
        return Err(SignatureDeclarationError::SchemeMismatch {
            expected_scheme,
            actual_scheme: scheme_id,
        });
    }

    let isolation_field = read_u8(frame_bytes, scheme_field.next_cursor)?;
    let usage_isolation = SignatureKeyUsageIsolation::try_from_wire_code(isolation_field.value)?;
    let expected_isolation = form_descriptor.usage_isolation();
    if usage_isolation != expected_isolation {
        return Err(SignatureDeclarationError::KeyUsageIsolationMismatch {
            expected_isolation,
            actual_isolation: usage_isolation,
        });
    }

    let commitment_field = read_fixed_64(frame_bytes, isolation_field.next_cursor)?;
    let components_field = read_components(frame_bytes, commitment_field.next_cursor)?;
    validate_component_commitments(
        expected_scheme,
        expected_isolation,
        commitment_field.bytes,
        components_field.components,
    )?;

    let key_field = read_length_prefixed_slice(frame_bytes, components_field.next_cursor)?;
    ensure_no_trailing_bytes(frame_bytes, key_field.next_cursor)?;
    if key_field.slice.len() != form_descriptor.key_byte_length() {
        return Err(SignatureDeclarationError::SigningKeyLengthInvalid {
            scheme_id: expected_scheme,
            actual_bytes: key_field.slice.len(),
        });
    }
    if is_all_zero(key_field.slice) {
        return Err(SignatureDeclarationError::ZeroSigningKeyBytes {
            scheme_id: expected_scheme,
        });
    }

    let copied_secret = key_field.slice.to_vec();
    let signing_key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: form_descriptor.raw_key_secret_form_descriptor(),
        secret_bytes: copied_secret,
    })
    .map_err(SignatureDeclarationError::SecretWrapper)?;

    Ok(SigningKeyView {
        scheme_id: expected_scheme,
        usage_isolation: expected_isolation,
        public_key_commitment: commitment_field.bytes,
        composite_component_commitments: components_field.components,
        signing_key_material,
    })
}

impl Debug for SigningKeyView {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKeyView")
            .field("scheme_id", &self.scheme_id)
            .field("usage_isolation", &self.usage_isolation)
            .field(
                "has_composite_component_commitments",
                &self.composite_component_commitments.is_some(),
            )
            .field("signing_key_material", &self.signing_key_material)
            .finish()
    }
}

impl SigningKeyProduct {
    /// Validates all scheme, usage-isolation, secret-material-kind, exact key-length, non-zero, and `S40` invariants and wraps the `V1` signing-key frame inside [`SecretWrapper`].
    pub fn try_new(params: SigningKeyConstructorParams) -> SigningKeyProductTryNewReturn {
        encode_validated_signing_key_custody(params)
    }

    /// Reads the closed [`SigningKeyFormDescriptor`] without touching secret bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> SigningKeyFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`SigningKeyView`] with secret material wrapped under `form_descriptor.raw_key_secret_form_descriptor()`.
    pub fn decode_receipt(&self, params: SigningKeyReceiptParams) -> SigningKeyDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(SignatureDeclarationError::SigningKeyFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let expected_kind = self.form_descriptor.material_kind();
        let actual_kind = self.custody.form_descriptor().material_kind();
        if actual_kind != expected_kind {
            return Err(SignatureDeclarationError::SecretMaterialKindMismatch {
                expected_kind,
                actual_kind,
            });
        }
        decode_signing_key_frame_bytes(self.form_descriptor, self.custody.expose_secret_bytes())
    }

    /// Computes a domain-separated `64`-byte `NIST SP 800-185` `KMAC256` digest using per-product tag `1_u8`.
    pub fn keyed_digest(
        &self,
        params: SigningKeyDigestParams<'_>,
    ) -> SignatureProductKeyedDigestReturn {
        let framed_context = frame_signing_digest_context(
            PRODUCT_TAG_SIGNING_KEY,
            self.form_descriptor.wire_code(),
            params.context,
        )?;
        self.custody
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: SIGNATURE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
                context: &framed_context,
            })
            .map_err(SignatureDeclarationError::SecretWrapper)
    }
}

impl Debug for SigningKeyProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKeyProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for SigningKeyProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "SigningKeyProduct({})", self.form_descriptor.name())
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SigningKeyProduct {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code())
            & self.custody.ct_eq(&other.custody)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SigningKeyProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SigningKeyProduct {}

impl SingleUseSigningMaterial {
    /// Validates all signing-key and `S40` invariants and wraps the `V1` signing-key frame inside move-only [`SingleUseWrapper`] custody.
    pub fn try_new(params: SigningKeyConstructorParams) -> SingleUseSigningMaterialTryNewReturn {
        let form_descriptor = params.form_descriptor;
        let persistent = encode_validated_signing_key_custody(params)?;
        let custody = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: form_descriptor.single_use_form_descriptor(),
            material: SingleUseMaterial::Secret(persistent.custody),
        })
        .map_err(SignatureDeclarationError::SingleUseWrapper)?;
        Ok(Self {
            form_descriptor,
            custody,
        })
    }

    /// Reads the closed [`SigningKeyFormDescriptor`] without consuming `self` or touching secret bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> SigningKeyFormDescriptor {
        self.form_descriptor
    }

    /// Projects `self.form_descriptor.single_use_form_descriptor()` without consuming `self` or touching secret bytes.
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> SingleUseFormDescriptor {
        self.form_descriptor.single_use_form_descriptor()
    }

    /// Non-consuming borrow-only receipt-decoder conformance check returning [`SigningKeyView`].
    pub fn decode_receipt(&self, params: SigningKeyReceiptParams) -> SigningKeyDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(SignatureDeclarationError::SigningKeyFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let borrowed_bytes = self
            .custody
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: self.form_descriptor.single_use_form_descriptor(),
            })
            .map_err(SignatureDeclarationError::SingleUseWrapper)?;
        decode_signing_key_frame_bytes(self.form_descriptor, borrowed_bytes)
    }

    /// Non-consuming borrow-only domain-separated `64`-byte `KMAC256` fingerprinter using per-product tag `2_u8`.
    pub fn keyed_digest(
        &self,
        params: SigningKeyDigestParams<'_>,
    ) -> SignatureProductKeyedDigestReturn {
        let framed_context = frame_signing_digest_context(
            PRODUCT_TAG_SINGLE_USE_SIGNING_KEY,
            self.form_descriptor.wire_code(),
            params.context,
        )?;
        self.custody
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: SIGNATURE_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
                context: &framed_context,
            })
            .map_err(SignatureDeclarationError::SingleUseWrapper)
    }

    /// Consumes `self` once under `params.mode`, or returns [`SingleUseSigningMaterialCommitError`] preserving unconsumed `self` on refusal.
    pub fn commit(self, params: SingleUseCommitParams) -> SingleUseSigningMaterialCommitReturn {
        let Self {
            form_descriptor,
            custody,
        } = self;
        custody.commit(params).map_err(|commit_error| {
            let reason = SignatureDeclarationError::SingleUseWrapper(commit_error.reason);
            let unconsumed_custody = commit_error.into_unconsumed();
            SingleUseSigningMaterialCommitError {
                reason,
                unconsumed: Box::new(Self {
                    form_descriptor,
                    custody: unconsumed_custody,
                }),
            }
        })
    }
}

impl Debug for SingleUseSigningMaterial {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseSigningMaterial")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for SingleUseSigningMaterial {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SingleUseSigningMaterial({})",
            self.form_descriptor.name()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SingleUseSigningMaterial {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.form_descriptor
            .wire_code()
            .ct_eq(&other.form_descriptor.wire_code())
            & self.custody.ct_eq(&other.custody)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseSigningMaterial {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseSigningMaterial {}

impl SingleUseSigningMaterialCommitError {
    /// Borrows the secret-free [`SignatureDeclarationError`] explaining why [`SingleUseSigningMaterial::commit`] refused consumption.
    #[must_use]
    pub const fn reason(&self) -> &SignatureDeclarationError {
        &self.reason
    }

    /// Recovers the intact unconsumed move-only [`SingleUseSigningMaterial`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseSigningMaterial {
        *self.unconsumed
    }
}

impl Debug for SingleUseSigningMaterialCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseSigningMaterialCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl Display for SingleUseSigningMaterialCommitError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use signing material commit refused ({}): {}",
            self.unconsumed, self.reason
        )
    }
}

impl Error for SingleUseSigningMaterialCommitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseSigningMaterialCommitError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseSigningMaterialCommitError {}

impl SigningMaterialSlot {
    /// Projects the closed [`SigningKeyFormDescriptor`] of the persistent or single-use slot without exposing secret bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> SigningKeyFormDescriptor {
        match self {
            Self::Persistent(product) => product.form_descriptor(),
            Self::SingleUse(material) => material.form_descriptor(),
        }
    }

    /// Non-consuming borrow-only receipt-decoder conformance check across persistent and single-use signing material.
    pub fn decode_receipt(&self, params: SigningKeyReceiptParams) -> SigningKeyDecodeReceiptReturn {
        match self {
            Self::Persistent(product) => product.decode_receipt(params),
            Self::SingleUse(material) => material.decode_receipt(params),
        }
    }

    /// Extracts unconsumed move-only [`SingleUseSigningMaterial`] for pre-effect refusal recovery (`None` on [`Self::Persistent`]).
    #[must_use]
    pub fn into_single_use(self) -> Option<SingleUseSigningMaterial> {
        match self {
            Self::Persistent(_) => None,
            Self::SingleUse(material) => Some(material),
        }
    }
}
