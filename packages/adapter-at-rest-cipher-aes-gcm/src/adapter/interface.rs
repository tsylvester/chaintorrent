//! Public adapter framing, instrumentation, and custody-ledger bound constants, post-fold constructor parameters, named return alias, and uniquely owned construction refusal error for [`super`] (`CR-07`, `IW-05`).

use at_rest_cipher_port::declaration::{AT_REST_AES_256_KEY_BYTES, BYTES64_IDENTIFIER_BYTES};
use boundary_wrappers::secret_wrapper::{
    MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH, MAX_DIGEST_KEY_BYTE_LENGTH, SecretWrapper,
};
use clock_port::call::CallClockDeps;
use clock_port::declaration::ClockIdentifier;
use entropy_port::call::EntropyCallDeps;
use entropy_port::declaration::{EntropyDeclaration, EntropyIdentifier};
use zeroize::Zeroizing;

use crate::declaration::{Aes256GcmAtRestDeclaration, Aes256GcmAtRestDeclarationError};
use crate::error::Aes256GcmAtRestErrorCause;
use crate::settings::MAX_AES_256_GCM_MANAGED_KEY_SLOTS;

use super::cipher_adapter::Aes256GcmAtRestCipherAdapter;

/// Direct workspace `tracing` span name carrying secret-free `(run_key, stage_id, member_id, operation)` fields across [`Aes256GcmAtRestCipherAdapter`] invocations (`CR-07`).
pub const AES_256_GCM_ADAPTER_SPAN_NAME: &str = "adapter_at_rest_cipher_aes_gcm.invoke";

/// Hard upper bound (`65_536`, equal to [`MAX_AES_256_GCM_MANAGED_KEY_SLOTS`]) on total tracked ciphertext custody metadata and tombstone records across both `HolderManagedSlot` and `PairwiseSessionDerived` scopes (`CR-07`).
pub const MAX_AES_256_GCM_TRACKED_CUSTODY_RECORDS: usize = MAX_AES_256_GCM_MANAGED_KEY_SLOTS;

/// Non-empty `NIST SP 800-185` `KMAC256` key parameter committing `AT_REST_AAD_DOMAIN_TAG`-prefixed associated-data transcripts into `64`-byte `aad_commitment_digest` values (`CR-07`).
pub const AT_REST_AES_256_GCM_AAD_COMMITMENT_KEY: &[u8] =
    b"chaintorrent.adapter-aes-gcm.aad-key.v1";

/// Non-empty `NIST SP 800-185` `KMAC256` customization parameter distinct from [`AT_REST_AES_256_GCM_AAD_COMMITMENT_KEY`] for associated-data transcript commitment (`CR-07`).
pub const AT_REST_AES_256_GCM_AAD_COMMITMENT_CUSTOMIZATION: &[u8] =
    b"chaintorrent.adapter-aes-gcm.aad-commit.v1";

/// Fixed `32`-byte public domain-separation seed paired with [`AT_REST_AES_256_GCM_AAD_COMMITMENT_KEY`] and [`AT_REST_AES_256_GCM_AAD_COMMITMENT_CUSTOMIZATION`] through [`SecretWrapper::keyed_digest`] (`CR-07`).
pub const AT_REST_AES_256_GCM_AAD_COMMITMENT_SEED: [u8; AT_REST_AES_256_KEY_BYTES] =
    *b"CT-AES256GCM-AAD-COMMITMENT-V001";

const _: () = assert!(MAX_AES_256_GCM_TRACKED_CUSTODY_RECORDS == 65_536);
const _: () = assert!(
    !AT_REST_AES_256_GCM_AAD_COMMITMENT_KEY.is_empty()
        && AT_REST_AES_256_GCM_AAD_COMMITMENT_KEY.len() <= MAX_DIGEST_KEY_BYTE_LENGTH
);
const _: () = assert!(
    !AT_REST_AES_256_GCM_AAD_COMMITMENT_CUSTOMIZATION.is_empty()
        && AT_REST_AES_256_GCM_AAD_COMMITMENT_CUSTOMIZATION.len()
            <= MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH
);

/// Post-fold composition-root constructor parameters consumed by [`Aes256GcmAtRestCipherAdapter::try_new`] with zero production `Default` implementation (`CR-07`, `IW-05`).
#[derive(Debug)]
pub struct Aes256GcmAtRestCipherAdapterConstructorParams {
    /// Admitted holder-scoped adapter declaration governing settings, context forms, targets, and inner selections.
    pub declaration: Aes256GcmAtRestDeclaration,
    /// Inner `entropy-port` member declaration validated and narrowed to `[12, 64]`-byte least-authority bounds.
    pub entropy_declaration: EntropyDeclaration,
    /// Injected `entropy-port` family-call collaborator bindings carrying `EntropyIdentifier::Os`.
    pub entropy_call_deps: EntropyCallDeps,
    /// Injected `clock-port` family-call collaborator bindings carrying `ClockIdentifier::OsClock` (`MonotonicReadOnly`).
    pub clock_call_deps: CallClockDeps,
}

/// Direct two-arm constructor return alias for [`Aes256GcmAtRestCipherAdapter::try_new`] with zero per-function return wrapper.
pub type Aes256GcmAtRestCipherAdapterTryNewReturn =
    Result<Aes256GcmAtRestCipherAdapter, Aes256GcmAtRestCipherAdapterConstructorError>;

/// Uniquely owned secret-free construction refusal surfaced by [`Aes256GcmAtRestCipherAdapter::try_new`] (`CR-07`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v4, IW-05@v3, BRANCH-CONSTRUCTOR-ERROR-DISPLAY-AND-SOURCE
/// // Contract: Aes256GcmAtRestCipherAdapterConstructorError formats canonical identifier spellings or delegates to Aes256GcmAtRestDeclarationError in Display and exposes Error::source solely on DeclarationRefusal.
/// // Arrange: DeclarationRefusal, UnwiredEntropyMember, and AbsentClockBinding variants.
/// // Act: format all three via Display and inspect std::error::Error::source on each.
/// // Assert: Display renders canonical "os" and "os_clock" spellings without secrets, DeclarationRefusal exposes Aes256GcmAtRestDeclarationError as source, and unwired/absent variants return None.
/// use std::error::Error;
/// use adapter_at_rest_cipher_aes_gcm::adapter::Aes256GcmAtRestCipherAdapterConstructorError;
/// use adapter_at_rest_cipher_aes_gcm::declaration::Aes256GcmAtRestDeclarationError;
/// use at_rest_cipher_port::declaration::AtRestCipherOperation;
/// use clock_port::declaration::ClockIdentifier;
/// use entropy_port::declaration::EntropyIdentifier;
///
/// // Arrange
/// let decl_err = Aes256GcmAtRestCipherAdapterConstructorError::DeclarationRefusal(
///     Aes256GcmAtRestDeclarationError::OperationNotAdmittedByHolderScope {
///         operation: AtRestCipherOperation::Seal,
///     },
/// );
/// let unwired_entropy = Aes256GcmAtRestCipherAdapterConstructorError::UnwiredEntropyMember {
///     identifier: EntropyIdentifier::Os,
/// };
/// let absent_clock = Aes256GcmAtRestCipherAdapterConstructorError::AbsentClockBinding {
///     identifier: ClockIdentifier::OsClock,
/// };
///
/// // Act
/// let decl_rendered = decl_err.to_string();
/// let entropy_rendered = unwired_entropy.to_string();
/// let clock_rendered = absent_clock.to_string();
///
/// // Assert
/// assert!(decl_rendered.contains("seal"));
/// assert!(entropy_rendered.contains("os"));
/// assert!(clock_rendered.contains("os_clock"));
/// assert!(
///     decl_err
///         .source()
///         .and_then(|src| src.downcast_ref::<Aes256GcmAtRestDeclarationError>())
///         .is_some()
/// );
/// assert!(unwired_entropy.source().is_none());
/// assert!(absent_clock.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Aes256GcmAtRestCipherAdapterConstructorError {
    /// Inner `entropy-port` or `clock-port` declaration validation refused by [`crate::declaration`].
    DeclarationRefusal(Aes256GcmAtRestDeclarationError),
    /// Required inner [`EntropyIdentifier`] (`EntropyIdentifier::Os`) is absent from `entropy_call_deps.members`.
    UnwiredEntropyMember {
        /// Required inner entropy member identifier missing from `entropy_call_deps.members`.
        identifier: EntropyIdentifier,
    },
    /// Required inner [`ClockIdentifier`] (`ClockIdentifier::OsClock`) is absent from `clock_call_deps.members`.
    AbsentClockBinding {
        /// Required inner clock member identifier missing from `clock_call_deps.members`.
        identifier: ClockIdentifier,
    },
}

pub(super) type InternalAadCommitmentReturn =
    Result<[u8; BYTES64_IDENTIFIER_BYTES], Aes256GcmAtRestErrorCause>;

pub(super) type InternalMonotonicSampleReturn = Result<u64, Aes256GcmAtRestErrorCause>;

pub(super) type InternalEntropyBytesReturn<const N: usize> =
    Result<[u8; N], Aes256GcmAtRestErrorCause>;

pub(super) type InternalEntropySecretReturn = Result<SecretWrapper, Aes256GcmAtRestErrorCause>;

pub(super) type InternalBlockingEncryptReturn = Result<Vec<u8>, Aes256GcmAtRestErrorCause>;

pub(super) type InternalBlockingDecryptReturn =
    Result<Zeroizing<Vec<u8>>, Aes256GcmAtRestErrorCause>;

pub(super) type InternalTimedOutcome<T> = Result<T, Aes256GcmAtRestErrorCause>;
