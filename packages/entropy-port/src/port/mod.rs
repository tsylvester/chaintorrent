//! Dynamically dispatchable operating-system entropy port interface returning secret-wrapped random byte products over [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::idempotency_primitives`].
//!
//! This interface-only folder of `entropy-port` depends exclusively on [`crate::declaration`], [`crate::error`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::idempotency_primitives`] and owns the dynamically dispatchable `IEntropyPort` trait, its parameter, invocation-envelope, and payload types, and its direct return and sendable future aliases consumed by the `entropy-port` family call entrypoint, stateful test-support substitutes, OS entropy adapters, and composition roots (holding zero production functions, zero concrete or vendor types, and zero default trait method bodies):
//! - Port parameter struct `EntropyPortParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) carrying `pub plan_params: EntropyPlanParams` from [`crate::declaration`] so every `IEntropyPort` member receives the admitted stage `draw_byte_length` plan parameter for on-receipt slot-form acceptance checking without relaying any member-selection identifier.
//! - Closed invocation envelope `EntropyInvocationEnvelope` (`Clone`, `Debug`, `PartialEq`, `Eq`) declaring `EntropyInvocationEnvelope::Fresh(EntropyInput)` over `EntropyInput` from [`crate::declaration`] (declaring no `ResumeByKey` arm because `entropy-port` specifies `EntropyEffectProfile::NoIrreversibleEffect` and places zero single-use inputs into durable idempotency-store custody).
//! - Port and family-call payload struct `EntropyPortPayload` (`Clone`, `Debug`, `PartialEq`, `Eq`) pairing per-run execution context `pub idempotency_key: StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`] with `pub envelope: EntropyInvocationEnvelope`.
//! - Direct two-arm port return alias `EntropyPortReturn = Result<EntropyOutput, EntropyError>` (returning `EntropyOutput` from [`crate::declaration`], whose `EntropyDrawProduct` wraps random draw bytes inside `SecretWrapper` from [`boundary_wrappers::secret_wrapper`] under `SecretCustodyClass::MemoryOnly` with zeroization on drop and form-descriptor-only `Debug` and `Display` rendering, or uniquely owned thread-safe `EntropyError` from [`crate::error`], with zero per-function return wrapper structs) and family-named heap-allocated sendable future alias `EntropyCallFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = EntropyPortReturn> + Send + 'a>>`.
//! - Dynamically dispatchable family port trait `IEntropyPort: Send + Sync` declaring `fn invoke<'a>(&'a self, params: EntropyPortParams, payload: EntropyPortPayload) -> EntropyCallFuture<'a>`:
//!   - Preserves strict `dyn`-compatibility for `&dyn IEntropyPort`, `Box<dyn IEntropyPort>`, and `Arc<dyn IEntropyPort>` collaborator handles: requires no `Sized` bound on implementers or extended supertraits, declares no associated constants, no associated types, and no generic type or const parameters, takes `&'a self` by shared reference, names `Self` nowhere outside the receiver, and declares no `async fn`, no `impl Trait` return, and no default method body.
//!   - Requires every `IEntropyPort` implementer on receipt to check slot-form acceptance over its `EntropyDeclaration`, `params.plan_params`, and `EntropyInput::input_forms` before decoding (refusing unaccepted or mismatched request descriptors as `EntropyError` with `EntropyDisposition::ValueRefusal` and `EntropyRefusalDetail::ReceiptFormRefusal { expected_slot: EntropySlot::Request }`) and to decode `EntropyRequestProduct` via `EntropyRequestProduct::decode_receipt` (refusing malformed request encodings with `EntropyDisposition::ValueRefusal`).
//!   - Requires every `IEntropyPort` implementer after receipt validation to draw `draw_byte_length` cryptographic random bytes (surfacing pre-draw or operating-system entropy failures as `EntropyError` with `EntropyDisposition::PreEffectFailure` carrying the member's uniquely owned thread-safe error as an opaque member source) and to return `EntropyOutput` holding `EntropyDrawProduct` encoded over `SecretWrapper` (`SecretFormDescriptor::EntropyDraw { declared_byte_length: draw_byte_length }`).
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders `EntropyPortParamsOverrides`, `build_entropy_port_params`, `EntropyPortPayloadOverrides`, and `build_entropy_port_payload`, composing owned-object builders from [`crate::declaration`] and [`boundary_wrappers::idempotency_primitives`] (with zero invalidators on trusted in-process parameter and payload structs).
//!
//! Requirements:
//! - `CR-05`

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_error;

pub use self::interface::{
    EntropyCallFuture, EntropyInvocationEnvelope, EntropyPortParams, EntropyPortPayload,
    EntropyPortReturn, IEntropyPort,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EntropyPortParamsOverrides, EntropyPortPayloadOverrides, build_entropy_port_params,
    build_entropy_port_payload,
};
