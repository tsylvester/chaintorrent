//! Collaborator handles, deterministic member map, four-slot `call_cipher` parameter/payload/return types, and `test-support` related-sample and contract-runner types for [`super`].

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::declaration::{CipherIdentifier, CipherPlanParams};
use crate::port::{CipherPortPayload, CipherPortReturn, ICipherPort};

#[cfg(any(test, feature = "test-support"))]
pub use super::interface_contract::{
    CipherConsumerContractCheck, CipherConsumerContractDeps, CipherConsumerContractError,
    CipherConsumerContractFn, CipherConsumerContractParams, CipherConsumerContractPayload,
    CipherConsumerContractReturn, CipherConsumerContractSuccessReturn,
    CipherContractRegressionCase, CipherProducerContractCheck, CipherProducerContractDeps,
    CipherProducerContractError, CipherProducerContractFn, CipherProducerContractParams,
    CipherProducerContractPayload, CipherProducerContractReturn,
    CipherProducerContractSuccessReturn, RelatedCipherCallSample, RelatedCipherCallSampleSpec,
    RelatedCipherCallSampleSpecStrategy, RelatedCipherCallSampleStrategy,
};

/// Thread-safe dynamically dispatchable `ICipherPort` collaborator handle shared across stage and inner-call [`CipherCallDeps`] (`CR-01`).
pub type CipherPortHandle = Arc<dyn ICipherPort>;

/// Deterministically ordered map of constructed [`ICipherPort`] handles keyed by [`CipherIdentifier`] (`CR-01`).
pub type CipherMemberMap = BTreeMap<CipherIdentifier, CipherPortHandle>;

/// Move-only execution payload passed to [`super::call_cipher`], reusing [`CipherPortPayload`] (`CR-01`).
pub type CipherCallPayload = CipherPortPayload;

/// Direct synchronous two-arm return type for [`super::call_cipher`], reusing [`CipherPortReturn`] (`CR-01`).
pub type CipherCallReturn = CipherPortReturn;

/// Trusted four-slot standalone signature of [`super::call_cipher`] (`CR-01`).
pub type CipherCallFn =
    fn(&CipherCallDeps, CipherCallParams, CipherCallPayload) -> CipherCallReturn;

/// Collaborator dependencies passed to [`super::call_cipher`], holding only the constructed [`ICipherPort`] handles keyed by [`CipherIdentifier`] (`CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01@v2, BRANCH-CALL-DEPS-DEBUG-IDENTIFIERS, BRANCH-CALL-UNSELECTED-IDENTIFIER@v2
/// // Contract: CipherCallDeps formats registered CipherIdentifier::name spellings without requiring Debug on ICipherPort, and call_cipher refuses unselected identifiers fail-closed via CipherError::from_valid.
/// // Arrange: non-Debug ICipherPort concrete registered in CipherCallDeps under Aes256Ctr, an empty CipherCallDeps, and a ResumeByKey CipherPortPayload.
/// // Act: format both CipherCallDeps via Debug and invoke call_cipher against empty CipherCallDeps.
/// // Assert: populated Debug output lists ["aes_256_ctr"] and empty Debug output lists [], while call_cipher returns Err(CipherError) with ValueRefusal and UnselectedIdentifier.
/// use std::sync::Arc;
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use cipher_port::call::{
///     CipherCallDeps, CipherCallParams, CipherMemberMap, call_cipher,
/// };
/// use cipher_port::declaration::{
///     CipherIdentifier, CipherIvCustodyMode, CipherKeyCustodyMode, CipherOperation,
///     CipherPlanParams,
/// };
/// use cipher_port::error::{
///     CipherDisposition, CipherError, CipherRecoveredSingleUseInputs, CipherValidErrorParams,
///     CipherValueRefusalCause,
/// };
/// use cipher_port::port::{
///     CipherInvocationEnvelope, CipherPortParams, CipherPortPayload, CipherPortReturn,
///     ICipherPort,
/// };
/// use protocol_products::piece_geometry::CounterLayout;
///
/// struct NonDebugCipherPort;
///
/// impl ICipherPort for NonDebugCipherPort {
///     fn invoke(&self, _params: CipherPortParams, _payload: CipherPortPayload) -> CipherPortReturn {
///         Err(CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
///             cause: CipherValueRefusalCause::KeyPayloadMismatch,
///             unconsumed_inputs: CipherRecoveredSingleUseInputs {
///                 piece_group_key: None,
///                 initialization_vector: None,
///             },
///         }))
///     }
/// }
///
/// // Arrange
/// let mut members = CipherMemberMap::new();
/// members.insert(CipherIdentifier::Aes256Ctr, Arc::new(NonDebugCipherPort));
/// let registered_deps = CipherCallDeps { members };
/// let empty_deps = CipherCallDeps { members: CipherMemberMap::new() };
/// let params = CipherCallParams {
///     identifier: CipherIdentifier::Aes256Ctr,
///     plan_params: CipherPlanParams {
///         operation: CipherOperation::Encrypt,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
///         key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
///     },
/// };
/// let payload = CipherPortPayload {
///     idempotency_key: StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///         scope_kind: IdempotencyScopeKind::StageExecution,
///         correlation_id: [0x11_u8; CORRELATION_ID_BYTE_LENGTH],
///         stage_identity_digest: [0x22_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///         issued_at_unix_millis: 1_700_000_000_000,
///     })?,
///     envelope: CipherInvocationEnvelope::ResumeByKey,
/// };
///
/// // Act
/// let registered_debug = format!("{registered_deps:?}");
/// let empty_debug = format!("{empty_deps:?}");
/// let refusal = call_cipher(&empty_deps, params, payload);
///
/// // Assert
/// assert_eq!(registered_debug, "CipherCallDeps { members: [\"aes_256_ctr\"] }");
/// assert_eq!(empty_debug, "CipherCallDeps { members: [] }");
/// assert_eq!(
///     refusal,
///     Err(CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
///         cause: CipherValueRefusalCause::UnselectedIdentifier {
///             identifier: CipherIdentifier::Aes256Ctr,
///         },
///         unconsumed_inputs: CipherRecoveredSingleUseInputs {
///             piece_group_key: None,
///             initialization_vector: None,
///         },
///     }))
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct CipherCallDeps {
    /// Constructed [`ICipherPort`] member handles indexed in deterministic [`BTreeMap`] order.
    pub members: CipherMemberMap,
}

/// Selected [`CipherIdentifier`] and fold-admitted [`CipherPlanParams`] passed to [`super::call_cipher`] (`CR-01`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CipherCallParams {
    /// Selected `cipher-port` member identifier resolved against [`CipherCallDeps::members`].
    pub identifier: CipherIdentifier,
    /// Fold-admitted stage plan parameters forwarded as [`crate::port::CipherPortParams`] to [`ICipherPort::invoke`].
    pub plan_params: CipherPlanParams,
}
