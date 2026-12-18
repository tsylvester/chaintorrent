//! Secret-free `Debug`, `Display`, `std::error::Error`, `PartialEq`/`Eq`, and single-use recovery implementations for [`DerivationTranscriptRequest`], [`DerivationHashingSource`], [`DeriveContextMaterialPayload`], [`DeriveContextMaterialSuccessReturn`], and [`DeriveContextMaterialError`].

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use hashing_port::error::{HashingDisposition, HashingRefusalDetail};

use super::interface::{
    DerivationHashingSource, DerivationTranscriptRequest, DeriveContextMaterialError,
    DeriveContextMaterialErrorConstructorParams, DeriveContextMaterialFailureReason,
    DeriveContextMaterialPayload, DeriveContextMaterialSuccessReturn,
};

impl DerivationTranscriptRequest {
    /// Reports whether this derivation request requires a confidential secret or single-use source.
    #[must_use]
    pub const fn requires_confidential_source(self) -> bool {
        match self {
            Self::PublicDigest64 | Self::PublicXofStream { .. } => false,
            Self::SecretDigest64 { .. } | Self::SecretXofMaterial { .. } => true,
        }
    }

    /// Projects the target `MemoryOnly` [`SecretFormDescriptor`] on secret derivation requests.
    #[must_use]
    pub const fn target_secret_form(self) -> Option<SecretFormDescriptor> {
        match self {
            Self::PublicDigest64 | Self::PublicXofStream { .. } => None,
            Self::SecretDigest64 { output_secret_form }
            | Self::SecretXofMaterial { output_secret_form } => Some(output_secret_form),
        }
    }
}

impl DerivationHashingSource {
    /// Extracts any unconsumed move-only [`SingleUseWrapper`] for pre-effect error recovery.
    #[must_use]
    pub fn into_unconsumed_single_use_wrappers(self) -> Vec<SingleUseWrapper> {
        match self {
            Self::TranscriptOnly | Self::ConfidentialSeed(_) => Vec::new(),
            Self::SingleUseInput(wrapper) => vec![wrapper],
        }
    }
}

impl Debug for DerivationHashingSource {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TranscriptOnly => f.write_str("DerivationHashingSource::TranscriptOnly"),
            Self::ConfidentialSeed(secret) => f
                .debug_tuple("DerivationHashingSource::ConfidentialSeed")
                .field(secret)
                .finish(),
            Self::SingleUseInput(wrapper) => f
                .debug_tuple("DerivationHashingSource::SingleUseInput")
                .field(wrapper)
                .finish(),
        }
    }
}

impl Display for DerivationHashingSource {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TranscriptOnly => f.write_str("DerivationHashingSource(transcript_only)"),
            Self::ConfidentialSeed(secret) => {
                write!(f, "DerivationHashingSource(confidential_seed={secret})")
            }
            Self::SingleUseInput(wrapper) => {
                write!(f, "DerivationHashingSource(single_use_input={wrapper})")
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for DerivationHashingSource {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::TranscriptOnly, Self::TranscriptOnly) => true,
            (Self::ConfidentialSeed(left), Self::ConfidentialSeed(right)) => left == right,
            (Self::SingleUseInput(left), Self::SingleUseInput(right)) => left == right,
            (
                Self::TranscriptOnly | Self::ConfidentialSeed(_) | Self::SingleUseInput(_),
                Self::TranscriptOnly | Self::ConfidentialSeed(_) | Self::SingleUseInput(_),
            ) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for DerivationHashingSource {}

impl DeriveContextMaterialPayload {
    /// Extracts any unconsumed move-only [`SingleUseWrapper`] from `self.source` for pre-effect error recovery.
    #[must_use]
    pub fn into_unconsumed_single_use_wrappers(self) -> Vec<SingleUseWrapper> {
        self.source.into_unconsumed_single_use_wrappers()
    }
}

impl Debug for DeriveContextMaterialPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeriveContextMaterialPayload")
            .field("idempotency_key", &self.idempotency_key)
            .field("context", &self.context)
            .field("source", &self.source)
            .finish()
    }
}

impl Display for DeriveContextMaterialPayload {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DeriveContextMaterialPayload(scope={}, role={}, source={})",
            self.idempotency_key.scope_kind().name(),
            self.context.role().name(),
            self.source
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for DeriveContextMaterialPayload {
    fn eq(&self, other: &Self) -> bool {
        self.idempotency_key == other.idempotency_key
            && self.context == other.context
            && self.source == other.source
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for DeriveContextMaterialPayload {}

impl Debug for DeriveContextMaterialSuccessReturn {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicDigest(bytes) => f
                .debug_struct("DeriveContextMaterialSuccessReturn::PublicDigest")
                .field("byte_length", &bytes.len())
                .finish(),
            Self::PublicStream(bytes) => f
                .debug_struct("DeriveContextMaterialSuccessReturn::PublicStream")
                .field("byte_length", &bytes.len())
                .finish(),
            Self::ConfidentialMaterial(secret) => f
                .debug_tuple("DeriveContextMaterialSuccessReturn::ConfidentialMaterial")
                .field(secret)
                .finish(),
        }
    }
}

impl Display for DeriveContextMaterialSuccessReturn {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicDigest(bytes) => write!(f, "PublicDigest({}B)", bytes.len()),
            Self::PublicStream(bytes) => write!(f, "PublicStream({}B)", bytes.len()),
            Self::ConfidentialMaterial(secret) => write!(f, "ConfidentialMaterial({secret})"),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for DeriveContextMaterialSuccessReturn {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::PublicDigest(left), Self::PublicDigest(right)) => left == right,
            (Self::PublicStream(left), Self::PublicStream(right)) => left == right,
            (Self::ConfidentialMaterial(left), Self::ConfidentialMaterial(right)) => left == right,
            (
                Self::PublicDigest(_) | Self::PublicStream(_) | Self::ConfidentialMaterial(_),
                Self::PublicDigest(_) | Self::PublicStream(_) | Self::ConfidentialMaterial(_),
            ) => false,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for DeriveContextMaterialSuccessReturn {}

impl DeriveContextMaterialError {
    /// Total constructor moving `params.reason` and `params.unconsumed_single_use_inputs` into private error custody without panicking or fallible recursion.
    #[must_use]
    pub fn new(params: DeriveContextMaterialErrorConstructorParams) -> Self {
        Self {
            reason: Box::new(params.reason),
            unconsumed_single_use_inputs: params.unconsumed_single_use_inputs,
        }
    }

    /// Borrows the secret-free [`DeriveContextMaterialFailureReason`].
    #[must_use]
    pub fn reason(&self) -> &DeriveContextMaterialFailureReason {
        &self.reason
    }

    /// Consumes this error and extracts [`DeriveContextMaterialFailureReason`] by move.
    #[must_use]
    pub fn into_reason(self) -> DeriveContextMaterialFailureReason {
        *self.reason
    }

    /// Projects [`HashingDisposition`] when `self.reason` is [`DeriveContextMaterialFailureReason::HashingCall`].
    #[must_use]
    pub fn hashing_disposition(&self) -> Option<HashingDisposition> {
        match self.reason.as_ref() {
            DeriveContextMaterialFailureReason::HashingCall(err) => Some(err.disposition()),
            DeriveContextMaterialFailureReason::ContextValidation(_)
            | DeriveContextMaterialFailureReason::ContextFormMismatch { .. }
            | DeriveContextMaterialFailureReason::PublicTranscriptCannotDeriveSecret
            | DeriveContextMaterialFailureReason::ConfidentialSourceRequiresSecretRequest
            | DeriveContextMaterialFailureReason::CustodyProtectedSecretOutputForbidden {
                ..
            }
            | DeriveContextMaterialFailureReason::SecretDigestWidthMismatch { .. }
            | DeriveContextMaterialFailureReason::XofOutputLengthOutOfBounds { .. }
            | DeriveContextMaterialFailureReason::UnselectedHashingMember { .. }
            | DeriveContextMaterialFailureReason::SecurityTierBelowContextRequirement { .. }
            | DeriveContextMaterialFailureReason::HashingAcceptance(_)
            | DeriveContextMaterialFailureReason::HashingDeclaration(_) => None,
        }
    }

    /// Borrows [`HashingRefusalDetail`] when `self.reason` is a family-refusal [`DeriveContextMaterialFailureReason::HashingCall`].
    #[must_use]
    pub fn hashing_refusal_detail(&self) -> Option<&HashingRefusalDetail> {
        match self.reason.as_ref() {
            DeriveContextMaterialFailureReason::HashingCall(err) => err.refusal_detail(),
            DeriveContextMaterialFailureReason::ContextValidation(_)
            | DeriveContextMaterialFailureReason::ContextFormMismatch { .. }
            | DeriveContextMaterialFailureReason::PublicTranscriptCannotDeriveSecret
            | DeriveContextMaterialFailureReason::ConfidentialSourceRequiresSecretRequest
            | DeriveContextMaterialFailureReason::CustodyProtectedSecretOutputForbidden {
                ..
            }
            | DeriveContextMaterialFailureReason::SecretDigestWidthMismatch { .. }
            | DeriveContextMaterialFailureReason::XofOutputLengthOutOfBounds { .. }
            | DeriveContextMaterialFailureReason::UnselectedHashingMember { .. }
            | DeriveContextMaterialFailureReason::SecurityTierBelowContextRequirement { .. }
            | DeriveContextMaterialFailureReason::HashingAcceptance(_)
            | DeriveContextMaterialFailureReason::HashingDeclaration(_) => None,
        }
    }

    /// Borrows unconsumed [`SingleUseWrapper`] inputs (delegating `HashingCall(err)` directly to [`hashing_port::error::HashingError::unconsumed_single_use_inputs`]).
    #[must_use]
    pub fn unconsumed_single_use_inputs(&self) -> &[SingleUseWrapper] {
        match self.reason.as_ref() {
            DeriveContextMaterialFailureReason::HashingCall(err)
                if self.unconsumed_single_use_inputs.is_empty() =>
            {
                err.unconsumed_single_use_inputs()
            }
            DeriveContextMaterialFailureReason::HashingCall(_)
            | DeriveContextMaterialFailureReason::ContextValidation(_)
            | DeriveContextMaterialFailureReason::ContextFormMismatch { .. }
            | DeriveContextMaterialFailureReason::PublicTranscriptCannotDeriveSecret
            | DeriveContextMaterialFailureReason::ConfidentialSourceRequiresSecretRequest
            | DeriveContextMaterialFailureReason::CustodyProtectedSecretOutputForbidden {
                ..
            }
            | DeriveContextMaterialFailureReason::SecretDigestWidthMismatch { .. }
            | DeriveContextMaterialFailureReason::XofOutputLengthOutOfBounds { .. }
            | DeriveContextMaterialFailureReason::UnselectedHashingMember { .. }
            | DeriveContextMaterialFailureReason::SecurityTierBelowContextRequirement { .. }
            | DeriveContextMaterialFailureReason::HashingAcceptance(_)
            | DeriveContextMaterialFailureReason::HashingDeclaration(_) => {
                &self.unconsumed_single_use_inputs
            }
        }
    }

    /// Consumes this error and returns all unconsumed [`SingleUseWrapper`] inputs by move (delegating `HashingCall(err)` to [`hashing_port::error::HashingError::into_unconsumed_single_use_inputs`]).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<SingleUseWrapper> {
        let Self {
            reason,
            mut unconsumed_single_use_inputs,
        } = self;
        match *reason {
            DeriveContextMaterialFailureReason::HashingCall(err) => {
                let mut recovered = err.into_unconsumed_single_use_inputs();
                recovered.append(&mut unconsumed_single_use_inputs);
                recovered
            }
            DeriveContextMaterialFailureReason::ContextValidation(_)
            | DeriveContextMaterialFailureReason::ContextFormMismatch { .. }
            | DeriveContextMaterialFailureReason::PublicTranscriptCannotDeriveSecret
            | DeriveContextMaterialFailureReason::ConfidentialSourceRequiresSecretRequest
            | DeriveContextMaterialFailureReason::CustodyProtectedSecretOutputForbidden {
                ..
            }
            | DeriveContextMaterialFailureReason::SecretDigestWidthMismatch { .. }
            | DeriveContextMaterialFailureReason::XofOutputLengthOutOfBounds { .. }
            | DeriveContextMaterialFailureReason::UnselectedHashingMember { .. }
            | DeriveContextMaterialFailureReason::SecurityTierBelowContextRequirement { .. }
            | DeriveContextMaterialFailureReason::HashingAcceptance(_)
            | DeriveContextMaterialFailureReason::HashingDeclaration(_) => {
                unconsumed_single_use_inputs
            }
        }
    }
}

impl Display for DeriveContextMaterialError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "derive_context_material failed ({}, unconsumed_single_use_inputs={})",
            self.reason,
            self.unconsumed_single_use_inputs().len()
        )
    }
}

impl Error for DeriveContextMaterialError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self.reason.as_ref() {
            DeriveContextMaterialFailureReason::ContextValidation(err) => Some(err),
            DeriveContextMaterialFailureReason::HashingAcceptance(err) => Some(err),
            DeriveContextMaterialFailureReason::HashingDeclaration(err) => Some(err),
            DeriveContextMaterialFailureReason::HashingCall(err) => Some(err),
            DeriveContextMaterialFailureReason::ContextFormMismatch { .. }
            | DeriveContextMaterialFailureReason::PublicTranscriptCannotDeriveSecret
            | DeriveContextMaterialFailureReason::ConfidentialSourceRequiresSecretRequest
            | DeriveContextMaterialFailureReason::CustodyProtectedSecretOutputForbidden {
                ..
            }
            | DeriveContextMaterialFailureReason::SecretDigestWidthMismatch { .. }
            | DeriveContextMaterialFailureReason::XofOutputLengthOutOfBounds { .. }
            | DeriveContextMaterialFailureReason::UnselectedHashingMember { .. }
            | DeriveContextMaterialFailureReason::SecurityTierBelowContextRequirement { .. } => {
                None
            }
        }
    }
}

impl PartialEq for DeriveContextMaterialError {
    fn eq(&self, other: &Self) -> bool {
        if self.reason != other.reason {
            return false;
        }
        #[cfg(any(test, feature = "test-support"))]
        {
            self.unconsumed_single_use_inputs == other.unconsumed_single_use_inputs
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            self.unconsumed_single_use_inputs.len() == other.unconsumed_single_use_inputs.len()
                && self
                    .unconsumed_single_use_inputs
                    .iter()
                    .zip(other.unconsumed_single_use_inputs.iter())
                    .all(|(left, right)| left.form_descriptor() == right.form_descriptor())
        }
    }
}

impl Eq for DeriveContextMaterialError {}
