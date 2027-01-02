//! Secret-free `Debug`/`Display` rendering, `Drop`/`ZeroizeOnDrop` scrubbing, `std::error::Error` chains, and `test-support` constant-time equality for [`super`].

use zeroize::Zeroize;

use super::interface::{
    MIN_SINGLE_USE_BYTE_LENGTH, SingleUseCommitError, SingleUseMaterial, SingleUseWrapper,
    SingleUseWrapperError,
};

impl std::fmt::Debug for SingleUseWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseWrapper")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl std::fmt::Display for SingleUseWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SingleUseWrapper({})", self.form_descriptor)
    }
}

impl Drop for SingleUseWrapper {
    fn drop(&mut self) {
        match &mut self.material {
            SingleUseMaterial::Secret(_) => {}
            SingleUseMaterial::Public(bytes) => {
                bytes.as_mut_slice().zeroize();
                #[cfg(test)]
                super::test_commit_digest_and_lifecycle::observe_scrubbed_public_slice(bytes);
                bytes.zeroize();
            }
        }
        #[cfg(test)]
        super::test_commit_digest_and_lifecycle::record_wrapper_drop(self.form_descriptor);
    }
}

impl zeroize::ZeroizeOnDrop for SingleUseWrapper {}

impl std::fmt::Display for SingleUseWrapperError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PayloadKindMismatch {
                expected_kind,
                actual_kind,
            } => write!(
                f,
                "single-use form descriptor payload kind {} does not match supplied material payload kind {}",
                expected_kind.name(),
                actual_kind.name()
            ),
            Self::SecretFormMismatch {
                declared_secret_form,
                actual_secret_form,
            } => write!(
                f,
                "single-use form descriptor secret form {declared_secret_form} does not match wrapped secret form {actual_secret_form}"
            ),
            Self::ZeroDeclaredByteLength => write!(
                f,
                "single-use public form descriptor declared byte length must be at least {MIN_SINGLE_USE_BYTE_LENGTH}"
            ),
            Self::DeclaredByteLengthExceedsMaximum {
                declared_byte_length,
                max_byte_length,
            } => write!(
                f,
                "single-use public form descriptor declared byte length {declared_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::ByteLengthMismatch {
                declared_byte_length,
                actual_byte_length,
            } => write!(
                f,
                "single-use public byte length {actual_byte_length} does not match declared byte length {declared_byte_length}"
            ),
            Self::ReceiptFormMismatch {
                expected_form,
                actual_form,
            } => write!(
                f,
                "single-use receipt form {actual_form} does not match accepted form {expected_form}"
            ),
            Self::HolderAssistedGrantRefusedForScope { scope } => write!(
                f,
                "holder-assisted grant emission is refused for single-use scope {}",
                scope.name()
            ),
            Self::DigestContextExceedsMaximum {
                actual_byte_length,
                max_byte_length,
            } => write!(
                f,
                "single-use keyed digest context byte length {actual_byte_length} exceeds maximum {max_byte_length}"
            ),
            Self::SecretWrapper(inner) => write!(f, "{inner}"),
        }
    }
}

impl std::error::Error for SingleUseWrapperError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::SecretWrapper(inner) => Some(inner),
            Self::PayloadKindMismatch { .. }
            | Self::SecretFormMismatch { .. }
            | Self::ZeroDeclaredByteLength
            | Self::DeclaredByteLengthExceedsMaximum { .. }
            | Self::ByteLengthMismatch { .. }
            | Self::ReceiptFormMismatch { .. }
            | Self::HolderAssistedGrantRefusedForScope { .. }
            | Self::DigestContextExceedsMaximum { .. } => None,
        }
    }
}

impl SingleUseCommitError {
    /// Consumes this pre-effect refusal error and returns the intact unconsumed [`SingleUseWrapper`] by move.
    #[must_use]
    pub fn into_unconsumed(self) -> SingleUseWrapper {
        self.unconsumed
    }
}

impl std::fmt::Debug for SingleUseCommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SingleUseCommitError")
            .field("reason", &self.reason)
            .field("unconsumed", &self.unconsumed)
            .finish()
    }
}

impl std::fmt::Display for SingleUseCommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "single-use commit refused for {}: {}",
            self.unconsumed.form_descriptor(),
            self.reason
        )
    }
}

impl std::error::Error for SingleUseCommitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.reason)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl subtle::ConstantTimeEq for SingleUseWrapper {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        use super::interface::PublicSingleUseMaterialKind;

        let payload_kind_match = self
            .form_descriptor
            .payload_kind()
            .tag()
            .ct_eq(&other.form_descriptor.payload_kind().tag());
        let scope_match = self
            .form_descriptor
            .scope()
            .tag()
            .ct_eq(&other.form_descriptor.scope().tag());
        let content_match = match (&self.material, &other.material) {
            (SingleUseMaterial::Secret(left_secret), SingleUseMaterial::Secret(right_secret)) => {
                left_secret.ct_eq(right_secret)
            }
            (SingleUseMaterial::Public(left_bytes), SingleUseMaterial::Public(right_bytes)) => {
                let left_kind_tag = self
                    .form_descriptor
                    .public_material_kind()
                    .map_or(0_u8, PublicSingleUseMaterialKind::tag);
                let right_kind_tag = other
                    .form_descriptor
                    .public_material_kind()
                    .map_or(0_u8, PublicSingleUseMaterialKind::tag);
                let kind_match = left_kind_tag.ct_eq(&right_kind_tag);
                let length_match = self
                    .form_descriptor
                    .declared_byte_length()
                    .ct_eq(&other.form_descriptor.declared_byte_length());
                let bytes_match = left_bytes.as_slice().ct_eq(right_bytes.as_slice());
                kind_match & length_match & bytes_match
            }
            (SingleUseMaterial::Secret(left_secret), SingleUseMaterial::Public(right_bytes)) => {
                let bytes_match = left_secret
                    .expose_secret_bytes()
                    .ct_eq(right_bytes.as_slice());
                subtle::Choice::from(0_u8) & bytes_match
            }
            (SingleUseMaterial::Public(left_bytes), SingleUseMaterial::Secret(right_secret)) => {
                let bytes_match = left_bytes
                    .as_slice()
                    .ct_eq(right_secret.expose_secret_bytes());
                subtle::Choice::from(0_u8) & bytes_match
            }
        };
        payload_kind_match & scope_match & content_match
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseWrapper {
    fn eq(&self, other: &Self) -> bool {
        bool::from(subtle::ConstantTimeEq::ct_eq(self, other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseWrapper {}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SingleUseCommitError {
    fn eq(&self, other: &Self) -> bool {
        self.reason == other.reason && self.unconsumed == other.unconsumed
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SingleUseCommitError {}
