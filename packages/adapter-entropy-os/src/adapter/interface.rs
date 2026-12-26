//! Public composition-root constructor parameters, holder-scoped [`OsEntropyAdapter`] process-boundary adapter struct, telemetry span constant, private CSPRNG source seam, and named return aliases for [`super`].

#[cfg(test)]
use std::sync::Mutex;

use entropy_port::error::EntropyError;
#[cfg(doc)]
use entropy_port::port::IEntropyPort;

use crate::declaration::{OsEntropyDeclaration, OsEntropyResolvedForms};
use crate::error::OsEntropyError;
use crate::settings::OsEntropySettings;

/// Canonical `tracing` span name entered across [`OsEntropyAdapter`] [`IEntropyPort::invoke`] executions (`"entropy_port.os.invoke"`).
pub const OS_ENTROPY_INVOKE_SPAN_NAME: &str = "entropy_port.os.invoke";

/// Composition-root constructor input pairing pre-fold admitted [`OsEntropySettings`] with pre-fold [`OsEntropyDeclaration`] for [`OsEntropyAdapter::try_new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OsEntropyAdapterConstructorParams {
    /// Pre-fold admitted zero-setting holder-scoped settings value object.
    pub settings: OsEntropySettings,
    /// Pre-fold operating-system member declaration enclosing `settings`'s holder draw-width authority.
    pub declaration: OsEntropyDeclaration,
}

/// Private operating-system CSPRNG source seam confining `getrandom` kernel calls in production and deterministic stream/fault seams under `#[cfg(test)]`.
pub(super) enum OsCsprngSource {
    /// Production zero-sized operating-system kernel CSPRNG source backed by `getrandom::fill` with `getrandom::SysRng` statically bound against `rand_core::TryCryptoRng`.
    OperatingSystemKernel,
    /// Test-only deterministic `KMAC256` stream keyed by `seed` and advancing `next_draw_sequence` synchronously without holding its lock across `.await`.
    #[cfg(test)]
    SeededStream {
        /// Deterministic `64`-bit stream seed.
        seed: u64,
        /// Zero-based monotonic draw sequence counter protected by a short-lived synchronous mutex.
        next_draw_sequence: Mutex<u64>,
    },
    /// Test-only deterministic pre-effect kernel failure seam surfacing a confined `getrandom::Error::new_custom` code.
    #[cfg(test)]
    InjectedFailure {
        /// Confined custom `getrandom::Error` returned on every CSPRNG draw attempt.
        vendor_error: getrandom::Error,
    },
}

/// Holder-scoped operating-system cryptographic randomness process-boundary [`IEntropyPort`] adapter.
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, BRANCH-ADAPTER-TRY-NEW-VALID, BRANCH-ADAPTER-TRY-NEW-SCOPE-EXCEEDS-DECLARATION, BRANCH-ADAPTER-INSPECT-IDENTIFIER, BRANCH-ADAPTER-INSPECT-DECLARATIONS, BRANCH-ADAPTER-INSPECT-BOUNDS-AND-SCOPE, BRANCH-ADAPTER-ADMITS-DRAW-WIDTH, BRANCH-ADAPTER-REJECTS-DRAW-WIDTH, BRANCH-ADAPTER-NARROW-VALID, BRANCH-ADAPTER-NARROW-WIDENING-REFUSED, BRANCH-ADAPTER-DEBUG-SECRET-FREE
/// // Contract: OsEntropyAdapter::try_new narrows a FullMemberDomain declaration to settings bounds while refusing settings wider than declaration, exposes monotonic inspection and handle-scope narrowing, and renders secret-free Debug diagnostics.
/// // Arrange: FullMemberDomain (1..=4096) and explicit 32..=64 declarations, 32..=64 and wider 16..=64 settings, narrower 40..=48 bounds, and widening 16..=48 bounds.
/// // Act: construct OsEntropyAdapter for 32..=64, attempt construction with 16..=64 settings over 32..=64 declaration, inspect accessors and Debug output, narrow to 40..=48, and attempt widening to 16..=48.
/// // Assert: valid construction preserves 1..=4096 member bounds with 32..=64 scoped bounds and EntropyIdentifier::Os, wider settings fail with DeclarationScope(PortDeclaration(HandleScopeExceedsBounds)), narrowed handle admits 44 and rejects 32, widening fails with HandleScopeExceedsBounds, and Debug omits internal draw_source fields.
/// use adapter_entropy_os::adapter::{OsEntropyAdapter, OsEntropyAdapterConstructorParams};
/// use adapter_entropy_os::declaration::{
///     OsEntropyDeclaration, OsEntropyDeclarationConstructorParams, OsEntropyDeclarationError,
///     OsEntropyDeclarationScope,
/// };
/// use adapter_entropy_os::error::OsEntropyError;
/// use adapter_entropy_os::settings::{OsEntropySettings, OsEntropySettingsConstructorParams};
/// use entropy_port::declaration::{
///     EntropyDeclarationError, EntropyDrawBounds, EntropyDrawBoundsConstructorParams,
///     EntropyIdentifier,
/// };
///
/// // Arrange
/// let full_declaration = OsEntropyDeclaration::try_new(OsEntropyDeclarationConstructorParams {
///     scope: OsEntropyDeclarationScope::FullMemberDomain,
/// })
/// .map_err(OsEntropyError::DeclarationScope)?;
/// let narrow_declaration = OsEntropyDeclaration::try_new(OsEntropyDeclarationConstructorParams {
///     scope: OsEntropyDeclarationScope::ExplicitDrawBounds {
///         min_draw_byte_length: 32,
///         max_draw_byte_length: 64,
///     },
/// })
/// .map_err(OsEntropyError::DeclarationScope)?;
/// let settings_32_64 = OsEntropySettings::try_new(OsEntropySettingsConstructorParams {
///     min_draw_byte_length: 32,
///     max_draw_byte_length: 64,
/// })
/// .expect("32..=64 settings bounds are valid");
/// let wider_settings = OsEntropySettings::try_new(OsEntropySettingsConstructorParams {
///     min_draw_byte_length: 16,
///     max_draw_byte_length: 64,
/// })
/// .expect("16..=64 settings bounds are valid");
/// let bounds_40_48 = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 40,
///     max_draw_byte_length: 48,
/// })
/// .expect("40..=48 draw bounds are valid");
/// let bounds_16_48 = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
///     min_draw_byte_length: 16,
///     max_draw_byte_length: 48,
/// })
/// .expect("16..=48 draw bounds are valid");
///
/// // Act
/// let adapter = OsEntropyAdapter::try_new(OsEntropyAdapterConstructorParams {
///     settings: settings_32_64,
///     declaration: full_declaration,
/// })?;
/// let construction_widening = OsEntropyAdapter::try_new(OsEntropyAdapterConstructorParams {
///     settings: wider_settings,
///     declaration: narrow_declaration,
/// });
/// let debug_text = format!("{adapter:?}");
/// let narrowed = adapter.try_narrow_handle_scope(bounds_40_48)?;
/// let handle_widening = narrowed.try_narrow_handle_scope(bounds_16_48);
///
/// // Assert
/// assert_eq!(adapter.identifier(), EntropyIdentifier::Os);
/// assert_eq!(adapter.member_declaration(), full_declaration.member_declaration());
/// assert_eq!(adapter.scoped_declaration().draw_bounds(), settings_32_64.allowed_draw_bounds());
/// assert_eq!(adapter.declaration().allowed_draw_bounds(), settings_32_64.allowed_draw_bounds());
/// assert_eq!(adapter.member_draw_bounds(), full_declaration.member_draw_bounds());
/// assert_eq!(adapter.handle_scope().allowed_draw_bounds(), settings_32_64.allowed_draw_bounds());
/// assert_eq!(adapter.allowed_draw_bounds(), settings_32_64.allowed_draw_bounds());
/// assert!(adapter.admits_draw_byte_length(32));
/// assert!(!adapter.admits_draw_byte_length(16));
/// assert_eq!(
///     construction_widening.unwrap_err(),
///     OsEntropyError::DeclarationScope(OsEntropyDeclarationError::PortDeclaration(
///         EntropyDeclarationError::HandleScopeExceedsBounds {
///             allowed_bounds: narrow_declaration.allowed_draw_bounds(),
///             requested_bounds: wider_settings.allowed_draw_bounds(),
///         }
///     ))
/// );
/// assert!(narrowed.admits_draw_byte_length(44));
/// assert!(!narrowed.admits_draw_byte_length(32));
/// assert_eq!(narrowed.member_draw_bounds(), full_declaration.member_draw_bounds());
/// assert_eq!(
///     handle_widening.unwrap_err(),
///     OsEntropyError::DeclarationScope(OsEntropyDeclarationError::PortDeclaration(
///         EntropyDeclarationError::HandleScopeExceedsBounds {
///             allowed_bounds: bounds_40_48,
///             requested_bounds: bounds_16_48,
///         }
///     ))
/// );
/// assert!(debug_text.contains("OsEntropyAdapter"));
/// assert!(!debug_text.contains("draw_source"));
/// Ok::<(), OsEntropyError>(())
/// ```
///
/// ```
/// // Covers: CR-05@v2, BRANCH-INVOKE-DRAW-SUCCESS@v2, BRANCH-INVOKE-RECEIPT-FORM-REFUSAL@v2
/// // Contract: OsEntropyAdapter dispatches dynamically as Arc<dyn IEntropyPort> through call_entropy, drawing memory-only SecretRandomBytes outputs for in-scope receipts and refusing out-of-scope receipts with ValueRefusal ReceiptFormRefusal(Request).
/// // Arrange: a 32..=64 OsEntropyAdapter registered in EntropyCallDeps under EntropyIdentifier::Os, a StageExecution StageIdempotencyKey, an accepted 32-byte request payload, and an out-of-scope 16-byte request payload.
/// // Act: poll call_entropy for the in-scope 32-byte draw and for the out-of-scope 16-byte draw.
/// // Assert: the 32-byte call resolves to SecretRandomBytes(32) under MemoryOnly custody decoding to 32 random bytes; the 16-byte call resolves to ValueRefusal over ReceiptFormRefusal { expected_slot: Request }.
/// use std::sync::Arc;
/// use std::task::{Context, Poll, Waker};
/// use adapter_entropy_os::adapter::{OsEntropyAdapter, OsEntropyAdapterConstructorParams};
/// use adapter_entropy_os::declaration::{
///     OsEntropyDeclaration, OsEntropyDeclarationConstructorParams, OsEntropyDeclarationScope,
/// };
/// use adapter_entropy_os::settings::{OsEntropySettings, OsEntropySettingsConstructorParams};
/// use boundary_wrappers::idempotency_primitives::{
///     CORRELATION_ID_BYTE_LENGTH, IdempotencyScopeKind, STAGE_IDENTITY_DIGEST_BYTE_LENGTH,
///     StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
/// };
/// use boundary_wrappers::secret_wrapper::SecretCustodyClass;
/// use entropy_port::call::{EntropyCallDeps, EntropyCallParams, EntropyMemberMap, call_entropy};
/// use entropy_port::declaration::{
///     EncodeEntropyRequestParams, EntropyDrawFormDescriptor, EntropyIdentifier, EntropyInput,
///     EntropyPlanParams, EntropyRequestFormDescriptor, EntropyRequestProduct, EntropyRequestView,
/// };
/// use entropy_port::error::{
///     EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParams, EntropySlot,
/// };
/// use entropy_port::port::{EntropyInvocationEnvelope, EntropyPortPayload, IEntropyPort};
///
/// // Arrange
/// let settings = OsEntropySettings::try_new(OsEntropySettingsConstructorParams {
///     min_draw_byte_length: 32,
///     max_draw_byte_length: 64,
/// })?;
/// let declaration = OsEntropyDeclaration::try_new(OsEntropyDeclarationConstructorParams {
///     scope: OsEntropyDeclarationScope::AdmittedSettings { settings },
/// })?;
/// let handle: Arc<dyn IEntropyPort> = Arc::new(OsEntropyAdapter::try_new(
///     OsEntropyAdapterConstructorParams {
///         settings,
///         declaration,
///     },
/// )?);
/// let mut members = EntropyMemberMap::new();
/// members.insert(EntropyIdentifier::Os, handle);
/// let deps = EntropyCallDeps { members };
/// let idempotency_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
///     scope_kind: IdempotencyScopeKind::StageExecution,
///     correlation_id: [0x21_u8; CORRELATION_ID_BYTE_LENGTH],
///     stage_identity_digest: [0x43_u8; STAGE_IDENTITY_DIGEST_BYTE_LENGTH],
///     issued_at_unix_millis: 1_700_000_010_000,
/// })?;
/// let request_32 = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
///     form_descriptor: EntropyRequestFormDescriptor::FreshDraw {
///         draw_byte_length: 32,
///     },
///     view: EntropyRequestView {
///         draw_byte_length: 32,
///     },
/// })?;
/// let request_16 = EntropyRequestProduct::encode(EncodeEntropyRequestParams {
///     form_descriptor: EntropyRequestFormDescriptor::FreshDraw {
///         draw_byte_length: 16,
///     },
///     view: EntropyRequestView {
///         draw_byte_length: 16,
///     },
/// })?;
///
/// // Act
/// let mut cx = Context::from_waker(Waker::noop());
/// let accepted_poll = call_entropy(
///     &deps,
///     EntropyCallParams {
///         identifier: EntropyIdentifier::Os,
///         plan_params: EntropyPlanParams {
///             draw_byte_length: 32,
///         },
///     },
///     EntropyPortPayload {
///         idempotency_key,
///         envelope: EntropyInvocationEnvelope::Fresh(EntropyInput {
///             request: request_32,
///         }),
///     },
/// )
/// .as_mut()
/// .poll(&mut cx);
/// let refused_poll = call_entropy(
///     &deps,
///     EntropyCallParams {
///         identifier: EntropyIdentifier::Os,
///         plan_params: EntropyPlanParams {
///             draw_byte_length: 16,
///         },
///     },
///     EntropyPortPayload {
///         idempotency_key,
///         envelope: EntropyInvocationEnvelope::Fresh(EntropyInput {
///             request: request_16,
///         }),
///     },
/// )
/// .as_mut()
/// .poll(&mut cx);
///
/// // Assert
/// assert!(matches!(accepted_poll, Poll::Ready(Ok(_))));
/// if let Poll::Ready(Ok(output)) = accepted_poll {
///     let expected_form = EntropyDrawFormDescriptor::SecretRandomBytes {
///         draw_byte_length: 32,
///     };
///     assert_eq!(output.output_forms().random_bytes, expected_form);
///     assert_eq!(expected_form.custody_class(), SecretCustodyClass::MemoryOnly);
///     let decoded = output.random_bytes.decode_receipt(expected_form)?;
///     assert_eq!(decoded.random_bytes.expose_secret_bytes().len(), 32);
/// }
/// assert_eq!(
///     refused_poll,
///     Poll::Ready(Err(EntropyError::from_refusal_detail(
///         EntropyRefusalParams {
///             disposition: EntropyDisposition::ValueRefusal,
///             detail: EntropyRefusalDetail::ReceiptFormRefusal {
///                 expected_slot: EntropySlot::Request,
///             },
///         }
///     )))
/// );
/// Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct OsEntropyAdapter {
    pub(super) declaration: OsEntropyDeclaration,
    pub(super) draw_source: OsCsprngSource,
}

/// Named two-arm outcome returned by [`OsEntropyAdapter::try_new`] and [`OsEntropyAdapter::try_narrow_handle_scope`].
pub type OsEntropyAdapterReturn = Result<OsEntropyAdapter, OsEntropyError>;

/// Package-private named outcome returned by operating-system CSPRNG byte fills prior to [`boundary_wrappers::secret_wrapper::SecretWrapper`] encapsulation.
pub(super) type OsKernelCsprngDrawReturn = Result<Vec<u8>, EntropyError>;

/// Package-private named outcome returned when projecting [`OsEntropyResolvedForms`] inside [`OsEntropyAdapter`].
pub(super) type OsAdapterResolvedFormsReturn = Result<OsEntropyResolvedForms, EntropyError>;
