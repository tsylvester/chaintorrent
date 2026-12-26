//! Uniquely owned secret-safe thread-safe `Kmac256Error` over customization and output-width refusals with zero vendor type leakage over [`crate::declaration`], [`kdf_port::declaration`], and [`kdf_port::error`].
//!
//! This concrete-package error folder sits directly above [`crate::declaration`], [`kdf_port::declaration`], and [`kdf_port::error`] with zero `tiny-keccak` vendor types, zero algebraic-capability dependencies, zero reference-shared `Arc` or `Rc` handles, zero process-boundary effects, and zero raw secret bytes.
//! It owns the member error surface for the selectable `KdfIdentifier::Kmac256` (`NIST SP 800-185` Option H1 `KMAC256`) concrete in `concrete-kdf-kmac256`: closed `Kmac256ErrorDomain` and `Kmac256RefusalKind` identifiers for secret-free structured refusal classification, boundary `Kmac256IdentifierAdmissionError` diagnostics, and uniquely owned `Kmac256Error` classifying domain-customization refusals, output-width and `right_encode(L)` bit-length refusals, decoded key-slot and derivation-context byte-width refusals, opaque boundary-product decode / dual-PRF transcript-framing / output-encode sources, and carried `Kmac256DeclarationError` refusals.
//! Rationale: `NIST SP 800-185` `KMAC256` is a stateless deterministic in-process sponge transform (`KdfFinalityDeclaration::NoIrreversibleEffect`, `KdfCrashRepetition::StatelessDeterministic`) with zero inner family calls; confining every `concrete-kdf-kmac256` refusal to pre-effect `KdfPreEffectDisposition::ValueRefusal` (`KdfDisposition::ValueRefusal`) while holding upstream receipt-decoder, canonical-framing, and product-encoder failures as uniquely owned `OpaqueKdfMemberError` sources from [`kdf_port::error`] lets sibling `concrete` surface every failure intact without leaking `tiny-keccak` state or coupling `error` to boundary-product and codec packages, and lets callers recover `&Kmac256Error` (and any nested boxed source) by reference from `KdfError`.
//!
//! Requirements:
//! - `CR-05@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Closed unit-variant error-domain and refusal-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (starting at `1_u8` with `0_u8` reserved and refused so zero-initialized or cleared memory never aliases a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (delegated by `TryFrom<u8>`) returning its named two-arm `Result<Self, Kmac256IdentifierAdmissionError>` alias:
//!   - `Kmac256ErrorDomain` (`Kmac256ErrorDomainAdmissionReturn`; `Domain`, `RefusalKind`, spellings `"domain"` and `"refusal_kind"`, wire codes `1_u8` and `2_u8`) typing unrecognized-name and invalid-wire-code refusals without holding closed-set domain names as text.
//!   - `Kmac256RefusalKind` (`Kmac256RefusalKindAdmissionReturn`; `EmptyCustomization`, `CustomizationExceedsMaximum`, `NonCanonicalCustomizationAscii`, `CustomizationPolicyMismatch`, `ReservedCustomizationLabel`, `OutputWidthBelowMinimum`, `OutputWidthExceedsMaximum`, `OutputBitLengthOverflow`, `OutputWidthFormMismatch`, `KeyLengthOutOfBounds`, `KeyLengthFormMismatch`, `EmptyRequiredContext`, `ContextLengthExceedsMaximum`, `InputDecode`, `TranscriptFraming`, `OutputEncode`, `Declaration`, snake-case spellings `"empty_customization"` through `"declaration"`, wire codes `1_u8..=17_u8`) classifying every `Kmac256Error` variant as a canonical identifier for secret-free structured classification without parsing `Debug` or `Display` text.
//! - Secret-free boundary identifier-admission error `Kmac256IdentifierAdmissionError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc` or `Rc` handles and zero secret bytes):
//!   - Variants: `UnrecognizedName { domain: Kmac256ErrorDomain, unrecognized_name: String }` and `InvalidWireCode { domain: Kmac256ErrorDomain, wire_code: u8 }`.
//! - Uniquely owned thread-safe secret-safe member error `Kmac256Error` (`!Clone`, `!Copy`, `Send + Sync + 'static`, `Debug`, `Display`, `PartialEq`, `Eq`, `std::error::Error`, zero `Arc` or `Rc`, zero `tiny-keccak` vendor types, zero raw secret bytes):
//!   - Domain-customization refusal variants (against `KMAC256_MIN_CUSTOMIZATION_BYTES` = `1_usize` and `KMAC256_MAX_CUSTOMIZATION_BYTES` = `256_usize` from [`crate::declaration`], plus `KdfDomainProfile`, `RESERVED_PROTOCOL_DOMAIN_PREFIX`, and `PLAINTEXT_ROOT_KEY_CUSTOMIZATION` from [`kdf_port::declaration`]):
//!     `EmptyCustomization { domain_profile: KdfDomainProfile }`, `CustomizationExceedsMaximum { domain_profile: KdfDomainProfile, actual_bytes: usize, max_bytes: usize }`, `NonCanonicalCustomizationAscii { domain_profile: KdfDomainProfile }`, `CustomizationPolicyMismatch { domain_profile: KdfDomainProfile }`, and `ReservedCustomizationLabel { domain_profile: KdfDomainProfile }`.
//!   - Output-width and `NIST SP 800-185` `right_encode(L)` bit-length refusal variants (against `KMAC256_MIN_OUTPUT_BYTES` = `32_usize`, `KMAC256_MAX_OUTPUT_BYTES` = `262_144_usize`, and `KMAC256_MAX_OUTPUT_BITS` = `2_097_152_usize` from [`crate::declaration`], plus `KdfDomainProfile`, `KdfOutputWidthDescriptor`, and `KdfOutputKind` from [`kdf_port::declaration`]):
//!     `OutputWidthBelowMinimum { actual_bytes: usize, min_bytes: usize }`, `OutputWidthExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, `OutputBitLengthOverflow { requested_bytes: usize, max_bits: usize }`, and `OutputWidthFormMismatch { domain_profile: KdfDomainProfile, requested_width: KdfOutputWidthDescriptor, output_kind: KdfOutputKind, declared_form_bytes: usize }`.
//!   - Input-key and derivation-context byte-width refusal variants (against `KMAC256_MIN_KEY_BYTES` = `16_usize`, `KMAC256_MAX_KEY_BYTES` = `1_024_usize`, and `KMAC256_MAX_CONTEXT_BYTES` = `262_144_usize` from [`crate::declaration`], plus `KdfInputSlot`, `KdfKeyInputKind`, `KdfDomainProfile`, and `KdfContextKind` from [`kdf_port::declaration`]):
//!     `KeyLengthOutOfBounds { slot: KdfInputSlot, key_kind: KdfKeyInputKind, actual_bytes: usize, min_bytes: usize, max_bytes: usize }`, `KeyLengthFormMismatch { slot: KdfInputSlot, key_kind: KdfKeyInputKind, declared_form_bytes: usize, actual_bytes: usize }`, `EmptyRequiredContext { domain_profile: KdfDomainProfile, context_kind: KdfContextKind }`, and `ContextLengthExceedsMaximum { context_kind: KdfContextKind, actual_bytes: usize, max_bytes: usize }`.
//!   - Opaque boundary-product decode, dual-PRF transcript-framing, output-product encode, and static-declaration refusal variants (over `OpaqueKdfMemberError` from [`kdf_port::error`] and `Kmac256DeclarationError` from [`crate::declaration`]):
//!     `InputDecode { slot: KdfInputSlot, source: OpaqueKdfMemberError }`, `TranscriptFraming { domain_profile: KdfDomainProfile, source: OpaqueKdfMemberError }`, `OutputEncode { output_kind: KdfOutputKind, source: OpaqueKdfMemberError }`, and `Declaration(Kmac256DeclarationError)`.
//!   - Classification, disposition, metadata, and inner-source inspection accessors:
//!     `const fn kind(&self) -> Kmac256RefusalKind`, `const fn member(&self) -> KdfIdentifier` (fixing `KMAC256_DECLARATION_MEMBER` = `KdfIdentifier::Kmac256` from [`crate::declaration`] and [`kdf_port::declaration`]), `const fn pre_effect_disposition(&self) -> KdfPreEffectDisposition` (fixing `KdfPreEffectDisposition::ValueRefusal` from [`kdf_port::error`]), `const fn disposition(&self) -> KdfDisposition` (fixing `KdfDisposition::ValueRefusal` from [`kdf_port::error`]), `const fn domain_profile(&self) -> Option<KdfDomainProfile>`, `const fn affected_slot(&self) -> Option<KdfInputSlot>`, `const fn declaration_error(&self) -> Option<&Kmac256DeclarationError>`, `opaque_inner_source(&self) -> Option<&(dyn std::error::Error + Send + Sync + 'static)>`, and `downcast_inner_source<E: std::error::Error + 'static>(&self) -> Option<&E>`.
//!   - Lossless declaration conversions, opaque `kdf-port` packaging, reference downcasting, and unconditional outer equality:
//!     `impl From<Kmac256DeclarationError> for Kmac256Error`, `impl From<KdfDeclarationError> for Kmac256Error`, `into_opaque_member_error(self) -> OpaqueKdfMemberError`, `into_kdf_error_cause(self) -> KdfErrorCause`, `downcast_from_kdf_error(error: &KdfError) -> Option<&Self>`, `downcast_from_cause(cause: &KdfErrorCause) -> Option<&Self>`, and `PartialEq` / `Eq` over all owned discriminants, identifiers, descriptors, bounds, and `Kmac256DeclarationError` payloads (omitting opaque boxed-source comparison while keeping boxed sources recoverable by reference via `downcast_inner_source::<E>()`).
//! - Test-support disposition: every owned symbol in `error` is an `enum` or named two-arm `Result` alias (`Kmac256ErrorDomain`, `Kmac256RefusalKind`, `Kmac256IdentifierAdmissionError`, `Kmac256ErrorDomainAdmissionReturn`, `Kmac256RefusalKindAdmissionReturn`, and `Kmac256Error`), so no `mock.rs` builders or function mocks apply.
//!
//! Branches (closed unit-variant identifier `name`, `wire_code`, `try_from_name`, and `try_from_wire_code` across `Kmac256ErrorDomain` and `Kmac256RefusalKind`):
//! - `BRANCH-ERROR-IDENTIFIER-SPELLING`: Condition: any closed variant of `Kmac256ErrorDomain` or `Kmac256RefusalKind` is queried via `name(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none.
//!   Outcome: returns the variant's distinct static spelling.
//! - `BRANCH-ERROR-IDENTIFIER-WIRE-CODE`: Condition: any closed variant of `Kmac256ErrorDomain` or `Kmac256RefusalKind` is queried via `wire_code(self)`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct nonzero `u8` wire code (`1_u8..=2_u8` on `Kmac256ErrorDomain` and `1_u8..=17_u8` on `Kmac256RefusalKind`, reserving `0_u8` outside `ALL` so zero-initialized bytes fail closed). Dependency: none.
//!   Outcome: returns the variant's nonzero `u8` wire code.
//! - `BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` passed to `try_from_name` or `TryFrom<&str>::try_from` matches one spelling in the target identifier's `ALL` slice.
//!   Decision: total spelling scan across `ALL` matches the unique variant owning `name`. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ERROR-IDENTIFIER-REFUSE-UNRECOGNIZED-NAME`: Condition: boundary `name` passed to `try_from_name` or `TryFrom<&str>::try_from` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed at the boundary. Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(Kmac256IdentifierAdmissionError::UnrecognizedName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`: Condition: boundary `wire_code` passed to `try_from_wire_code` or `TryFrom<u8>::try_from` equals the declared nonzero `u8` code of a variant in the target identifier's `ALL` slice.
//!   Decision: total wire-code scan across `ALL` matches the unique variant owning `wire_code`. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-ERROR-IDENTIFIER-REFUSE-INVALID-WIRE-CODE`: Condition: boundary `wire_code` passed to `try_from_wire_code` or `TryFrom<u8>::try_from` matches no variant in the target identifier's `ALL` slice (including `0_u8` and out-of-range codes).
//!   Decision: wire-code scan exhausts `ALL` without match and refuses zero or unrecognized codes. Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(Kmac256IdentifierAdmissionError::InvalidWireCode { domain, wire_code })`.
//!
//! Branches (`Kmac256IdentifierAdmissionError::fmt` for `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-IDENTIFIER-ADMISSION-ERROR-DISPLAY-AND-SOURCE`: Condition: any `Kmac256IdentifierAdmissionError` variant (`UnrecognizedName` or `InvalidWireCode`) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive two-arm `match` formats a secret-free diagnostic message from `domain.name()` and the rejected boundary spelling or numeric `wire_code` alone (never formatting `Debug` identifier text) and identifies zero wrapped error source.
//!   Dependency: `Kmac256ErrorDomain::name` and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic message (`std::fmt::Result`) and returns `None` from `Error::source`.
//!
//! Branches (canonical closed-set ordering across `Kmac256ErrorDomain` and `Kmac256RefusalKind`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: values of `Kmac256ErrorDomain` or `Kmac256RefusalKind` are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in declaration and ascending `wire_code` order matching its `ALL` slice. Dependency: none.
//!   Outcome: returns `std::cmp::Ordering` with every `ALL` slice strictly ascending and reproducible `BTreeSet` iteration order.
//!
//! Branches (`Kmac256Error::kind`, `member`, `pre_effect_disposition`, `disposition`, `domain_profile`, `affected_slot`, `declaration_error`, `opaque_inner_source`, and `downcast_inner_source`):
//! - `BRANCH-KMAC256-ERROR-KIND-MEMBER-AND-DISPOSITION`: Condition: any of the seventeen `Kmac256Error` variants is queried via `kind(&self)`, `member(&self)`, `pre_effect_disposition(&self)`, or `disposition(&self)`.
//!   Decision: exhaustive seventeen-arm `match` maps `self` bijectively onto its matching `Kmac256RefusalKind` variant, fixes `member` to `KMAC256_DECLARATION_MEMBER` (`KdfIdentifier::Kmac256` from [`crate::declaration`] and [`kdf_port::declaration`]), and fixes `pre_effect_disposition` to `KdfPreEffectDisposition::ValueRefusal` (`KdfDisposition::ValueRefusal` from [`kdf_port::error`]) so unconsumed single-use secret inputs remain eligible for pre-effect move recovery.
//!   Dependency: `KdfPreEffectDisposition::to_disposition` from [`kdf_port::error`].
//!   Outcome: returns the matching `Kmac256RefusalKind`, `KdfIdentifier::Kmac256`, `KdfPreEffectDisposition::ValueRefusal`, and `KdfDisposition::ValueRefusal`.
//! - `BRANCH-KMAC256-ERROR-DOMAIN-PROFILE-AND-SLOT-PROJECTIONS`: Condition: any `Kmac256Error` variant is queried via `domain_profile(&self)`, `affected_slot(&self)`, or `declaration_error(&self)`.
//!   Decision: exhaustive `match` (with zero wildcard arms across `Kmac256Error`, `Kmac256DeclarationError`, and `KdfDeclarationError`) projects `Some(domain_profile)` on `EmptyCustomization`, `CustomizationExceedsMaximum`, `NonCanonicalCustomizationAscii`, `CustomizationPolicyMismatch`, `ReservedCustomizationLabel`, `OutputWidthFormMismatch`, `EmptyRequiredContext`, `TranscriptFraming`, and `Declaration` carrying `UnexpectedSecondaryKeySlot`, `MissingSecondaryKeySlot`, `ContextKindMismatch`, or `PortDeclaration` (`OperationModeProfileMismatch`, `CustomizationPolicyProfileMismatch`, `ProfileOutputFormIncompatible`, `UnsupportedMemberDomainProfile`), and `None` otherwise.
//!   Projects `affected_slot` to `Some(slot)` on `KeyLengthOutOfBounds`, `KeyLengthFormMismatch`, and `InputDecode`, `Some(KdfInputSlot::DerivationContext)` on `EmptyRequiredContext`, `ContextLengthExceedsMaximum`, and `Declaration` (`ContextKindMismatch`, `CounterLayoutMismatch`), `Some(KdfInputSlot::PrimaryKey)` on `Declaration` (`SidecarCredentialFormMismatch`, `LatticeFoSeedWidthMismatch`, `InheritedIdentityScopeMismatch`), `Some(KdfInputSlot::SecondaryKey)` on `Declaration` (`UnexpectedSecondaryKeySlot`, `MissingSecondaryKeySlot`), and `None` otherwise; returns `Some(inner)` from `declaration_error` solely on `Declaration(inner)` (`None` on the remaining sixteen variants).
//!   Dependency: none.
//!   Outcome: returns deterministic `Option<KdfDomainProfile>`, `Option<KdfInputSlot>`, and `Option<&Kmac256DeclarationError>` metadata without touching secret bytes.
//! - `BRANCH-KMAC256-ERROR-INNER-SOURCE-DOWNCAST-HIT`: Condition: `self` is `Kmac256Error::InputDecode { source, .. }`, `Kmac256Error::TranscriptFraming { source, .. }`, or `Kmac256Error::OutputEncode { source, .. }` and is queried via `opaque_inner_source` or `downcast_inner_source::<E>()` where `E` matches the dynamic error type inside `source`.
//!   Decision: exhaustive `match` borrows `Some(source.as_ref())` for `opaque_inner_source` and recovers `source.downcast_ref::<E>()` via `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref` with zero `as` casts.
//!   Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref`.
//!   Outcome: returns `Some(source_ref)` from `opaque_inner_source` and `Some(&E)` from `downcast_inner_source::<E>()`.
//! - `BRANCH-KMAC256-ERROR-INNER-SOURCE-DOWNCAST-MISS-OR-ABSENT`: Condition: `self` is `InputDecode`, `TranscriptFraming`, or `OutputEncode` queried via `downcast_inner_source::<E>()` with `E` differing from the dynamic error type inside `source`, or `self` is one of the fourteen non-opaque `Kmac256Error` variants queried via `opaque_inner_source` or `downcast_inner_source::<E>()`.
//!   Decision: `source.downcast_ref::<E>()` rejects the mismatched target error type without panicking or altering the boxed source, and non-opaque variants return `None` for both `opaque_inner_source` and `downcast_inner_source::<E>()`.
//!   Dependency: `(dyn std::error::Error + Send + Sync + 'static)::downcast_ref`.
//!   Outcome: returns `None` from `downcast_inner_source::<E>()` (and `None` from `opaque_inner_source` on non-opaque variants).
//!
//! Branches (`From<Kmac256DeclarationError>`, `From<KdfDeclarationError>`, `into_opaque_member_error`, `into_kdf_error_cause`, `downcast_from_kdf_error`, and `downcast_from_cause`):
//! - `BRANCH-KMAC256-ERROR-FROM-DECLARATION-ERRORS`: Condition: a `Kmac256DeclarationError` from [`crate::declaration`] or a `KdfDeclarationError` from [`kdf_port::declaration`] is converted into `Kmac256Error` via `From::from`.
//!   Decision: carries `Kmac256DeclarationError` unchanged inside `Kmac256Error::Declaration(error)`, and carries `KdfDeclarationError` unchanged inside `Kmac256Error::Declaration(Kmac256DeclarationError::PortDeclaration(error))`.
//!   Dependency: none.
//!   Outcome: returns `Kmac256Error::Declaration` preserving every underlying declaration-refusal field intact.
//! - `BRANCH-KMAC256-ERROR-INTO-OPAQUE-KDF-MEMBER-AND-CAUSE`: Condition: a `Kmac256Error` value is consumed via `into_opaque_member_error(self)` or `into_kdf_error_cause(self)`.
//!   Decision: boxes `self` with unique ownership (`Box::new(self)` with zero `Arc` or `Rc`) into `OpaqueKdfMemberError` and wraps it inside `KdfErrorCause::OpaqueMemberSource` from [`kdf_port::error`].
//!   Dependency: `Kmac256Error::into_opaque_member_error`.
//!   Outcome: returns uniquely owned `OpaqueKdfMemberError` or `KdfErrorCause::OpaqueMemberSource` for `KdfError::pre_effect_member_source` in [`kdf_port::error`].
//! - `BRANCH-KMAC256-ERROR-DOWNCAST-FROM-KDF-ERROR-HIT`: Condition: `Kmac256Error::downcast_from_kdf_error(error)` is called on a `KdfError` whose `error.member()` is `Some(KdfIdentifier::Kmac256)` (`KMAC256_DECLARATION_MEMBER`) and whose `cause()` holds a boxed `Kmac256Error` (or `Kmac256Error::downcast_from_cause(cause)` is called on a `KdfErrorCause::OpaqueMemberSource` holding a boxed `Kmac256Error`).
//!   Decision: exhaustive `match` on `error.member()` confirms `Some(KdfIdentifier::Kmac256)` before delegating reference recovery to `KdfError::downcast_member_source::<Kmac256Error>` (and `KdfErrorCause::downcast_member_source::<Kmac256Error>` on `downcast_from_cause`).
//!   Dependency: `KdfError::{member, downcast_member_source}` and `KdfErrorCause::downcast_member_source` from [`kdf_port::error`].
//!   Outcome: returns `Some(&Kmac256Error)` borrowing the exact concrete member error unchanged.
//! - `BRANCH-KMAC256-ERROR-DOWNCAST-FROM-KDF-ERROR-MISS`: Condition: `Kmac256Error::downcast_from_kdf_error(error)` is called when `error.member()` is `None` or `Some(KdfIdentifier::Blake3Keyed)`, when `error.cause()` is `KdfErrorCause::FamilyRefusal(_)`, or when `OpaqueMemberSource` holds a non-`Kmac256Error` type (or `Kmac256Error::downcast_from_cause(cause)` is called on `FamilyRefusal` or a non-`Kmac256Error` `OpaqueMemberSource`).
//!   Decision: refuses cross-member attribution before downcasting on `KdfError`, and returns `None` on family-level refusals or foreign member-error types without panicking or cloning.
//!   Dependency: `KdfError::{member, downcast_member_source}` and `KdfErrorCause::downcast_member_source` from [`kdf_port::error`].
//!   Outcome: returns `None`.
//!
//! Branches (`Kmac256Error` `PartialEq::eq`, secret-free `std::fmt::Display`, and `std::error::Error::source`):
//! - `BRANCH-KMAC256-ERROR-OUTER-EQUALITY`: Condition: two `Kmac256Error` values are compared via `PartialEq::eq`.
//!   Decision: exhaustive variant matching compares every owned identifier, `KdfOutputWidthDescriptor`, and `usize` field across the thirteen direct customization, output-width, key-width, and context-width variants; delegates `(Declaration(lhs), Declaration(rhs))` to `Kmac256DeclarationError::eq`; compares `(InputDecode { slot: lhs_slot, .. }, InputDecode { slot: rhs_slot, .. })` by `lhs_slot == rhs_slot`, `(TranscriptFraming { domain_profile: lhs_profile, .. }, TranscriptFraming { domain_profile: rhs_profile, .. })` by `lhs_profile == rhs_profile`, and `(OutputEncode { output_kind: lhs_kind, .. }, OutputEncode { output_kind: rhs_kind, .. })` by `lhs_kind == rhs_kind` without comparing opaque boxed sources; and returns `false` across distinct variant discriminants.
//!   Dependency: `Kmac256DeclarationError::eq` from [`crate::declaration`] and `KdfOutputWidthDescriptor::eq` from [`kdf_port::declaration`].
//!   Outcome: returns `true` iff variant discriminants and all non-opaque fields match, and `false` otherwise.
//! - `BRANCH-KMAC256-ERROR-DISPLAY-SECRET-FREE`: Condition: any of the seventeen `Kmac256Error` variants is formatted via `std::fmt::Display`.
//!   Decision: exhaustive seventeen-arm `match` renders a deterministic secret-free diagnostic message strictly from canonical `<Identifier>::name()` spellings (`KdfDomainProfile::name`, `KdfOutputWidthKind::name`, `KdfOutputKind::name`, `KdfInputSlot::name`, `KdfKeyInputKind::name`, `KdfContextKind::name`), non-secret byte and bit counts (`KdfOutputWidthDescriptor::{byte_length, bit_length}` and `usize` bounds), or inner `Display` formatting (`source` or `Kmac256DeclarationError`), never formatting `Debug` identifier text or raw secret bytes.
//!   Dependency: `KdfDomainProfile::name`, `KdfOutputWidthDescriptor::{kind, byte_length, bit_length}`, `KdfOutputWidthKind::name`, `KdfOutputKind::name`, `KdfInputSlot::name`, `KdfKeyInputKind::name`, and `KdfContextKind::name` from [`kdf_port::declaration`], `Kmac256DeclarationError::fmt` from [`crate::declaration`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes the secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-KMAC256-ERROR-SOURCE-DELEGATE`: Condition: `self` is `Kmac256Error::InputDecode { source, .. }`, `Kmac256Error::TranscriptFraming { source, .. }`, `Kmac256Error::OutputEncode { source, .. }`, or `Kmac256Error::Declaration(inner)` queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` surfaces `Some(source.as_ref())` on opaque source variants and `Some(inner)` on `Declaration` via implicit trait-object coercion with zero `as` casts.
//!   Dependency: none.
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))` referencing the underlying error unchanged.
//! - `BRANCH-KMAC256-ERROR-SOURCE-NONE`: Condition: `self` is any of the thirteen direct `Kmac256Error` variants originating in `concrete-kdf-kmac256` (`EmptyCustomization` through `ContextLengthExceedsMaximum`) queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` identifies zero underlying callee error source.
//!   Dependency: none.
//!   Outcome: returns `None`.

mod error_fmt;
mod identifiers;
mod interface;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conversions_and_diagnostics;
#[cfg(test)]
mod test_diagnostics;
#[cfg(test)]
mod test_inner_sources;
#[cfg(test)]
mod test_projections_and_sources;

use std::error::Error;

use crate::declaration::{KMAC256_DECLARATION_MEMBER, Kmac256DeclarationError};
use kdf_port::declaration::{KdfDeclarationError, KdfDomainProfile, KdfIdentifier, KdfInputSlot};
use kdf_port::error::{
    KdfDisposition, KdfError, KdfErrorCause, KdfPreEffectDisposition, OpaqueKdfMemberError,
};

pub use self::interface::{
    Kmac256Error, Kmac256ErrorDomain, Kmac256ErrorDomainAdmissionReturn,
    Kmac256IdentifierAdmissionError, Kmac256RefusalKind, Kmac256RefusalKindAdmissionReturn,
};

const fn port_declaration_domain_profile(error: &KdfDeclarationError) -> Option<KdfDomainProfile> {
    match error {
        KdfDeclarationError::OperationModeProfileMismatch { domain_profile, .. }
        | KdfDeclarationError::CustomizationPolicyProfileMismatch { domain_profile }
        | KdfDeclarationError::ProfileOutputFormIncompatible { domain_profile, .. }
        | KdfDeclarationError::UnsupportedMemberDomainProfile { domain_profile, .. } => {
            Some(*domain_profile)
        }
        KdfDeclarationError::UnknownIdentifierName { .. }
        | KdfDeclarationError::UnknownWireCode { .. }
        | KdfDeclarationError::EmptyCustomDomainLabel
        | KdfDeclarationError::CustomDomainLabelExceedsMaximum { .. }
        | KdfDeclarationError::InvalidCustomDomainLabelAscii
        | KdfDeclarationError::ReservedProtocolDomainLabel { .. }
        | KdfDeclarationError::OutputWidthBelowMinimum { .. }
        | KdfDeclarationError::OutputWidthExceedsMaximum { .. }
        | KdfDeclarationError::OutputBitLengthOverflow { .. }
        | KdfDeclarationError::PublicSingleUseKeyMaterialForbidden { .. }
        | KdfDeclarationError::KeyLengthOutOfBounds { .. }
        | KdfDeclarationError::InvalidDualKemCapsuleForm { .. }
        | KdfDeclarationError::IncompatibleSidecarWrapSuite { .. }
        | KdfDeclarationError::PublicSingleUseOutputForbidden
        | KdfDeclarationError::DecryptedCredentialOutputForbidden
        | KdfDeclarationError::OutputFormByteLengthOutOfBounds { .. }
        | KdfDeclarationError::OutputWidthFormLengthMismatch { .. }
        | KdfDeclarationError::EmptyDeclarationCapabilitySet { .. }
        | KdfDeclarationError::UnsupportedMemberOperationMode { .. }
        | KdfDeclarationError::SecondaryKeySetInconsistentWithMode { .. }
        | KdfDeclarationError::InvalidDeclarationByteBounds { .. }
        | KdfDeclarationError::IrreversibleEffectForbiddenOnKdfPort { .. }
        | KdfDeclarationError::InvalidCrashRepetitionForPureKdf { .. }
        | KdfDeclarationError::InvalidPostAdmissionRefusalFlags { .. } => None,
    }
}

const fn declaration_domain_profile(error: &Kmac256DeclarationError) -> Option<KdfDomainProfile> {
    match error {
        Kmac256DeclarationError::UnexpectedSecondaryKeySlot { domain_profile, .. }
        | Kmac256DeclarationError::MissingSecondaryKeySlot { domain_profile }
        | Kmac256DeclarationError::ContextKindMismatch { domain_profile, .. } => {
            Some(*domain_profile)
        }
        Kmac256DeclarationError::PortDeclaration(inner) => port_declaration_domain_profile(inner),
        Kmac256DeclarationError::MemberMismatch { .. }
        | Kmac256DeclarationError::SuiteIdentifierMismatch { .. }
        | Kmac256DeclarationError::WrapSuiteMismatch { .. }
        | Kmac256DeclarationError::CounterLayoutMismatch { .. }
        | Kmac256DeclarationError::SidecarCredentialFormMismatch { .. }
        | Kmac256DeclarationError::LatticeFoSeedWidthMismatch { .. }
        | Kmac256DeclarationError::DualKemHalfFormMismatch { .. }
        | Kmac256DeclarationError::Q17gHybridHalfWidthMismatch { .. }
        | Kmac256DeclarationError::InheritedIdentityScopeMismatch { .. } => None,
    }
}

const fn declaration_affected_slot(error: &Kmac256DeclarationError) -> Option<KdfInputSlot> {
    match error {
        Kmac256DeclarationError::ContextKindMismatch { .. }
        | Kmac256DeclarationError::CounterLayoutMismatch { .. } => {
            Some(KdfInputSlot::DerivationContext)
        }
        Kmac256DeclarationError::SidecarCredentialFormMismatch { .. }
        | Kmac256DeclarationError::LatticeFoSeedWidthMismatch { .. }
        | Kmac256DeclarationError::InheritedIdentityScopeMismatch { .. } => {
            Some(KdfInputSlot::PrimaryKey)
        }
        Kmac256DeclarationError::UnexpectedSecondaryKeySlot { .. }
        | Kmac256DeclarationError::MissingSecondaryKeySlot { .. } => {
            Some(KdfInputSlot::SecondaryKey)
        }
        Kmac256DeclarationError::MemberMismatch { .. }
        | Kmac256DeclarationError::SuiteIdentifierMismatch { .. }
        | Kmac256DeclarationError::WrapSuiteMismatch { .. }
        | Kmac256DeclarationError::DualKemHalfFormMismatch { .. }
        | Kmac256DeclarationError::Q17gHybridHalfWidthMismatch { .. }
        | Kmac256DeclarationError::PortDeclaration(_) => None,
    }
}

impl Kmac256Error {
    /// Classifies this `KMAC256` member error bijectively onto [`Kmac256RefusalKind`].
    #[must_use]
    pub const fn kind(&self) -> Kmac256RefusalKind {
        match self {
            Self::EmptyCustomization { .. } => Kmac256RefusalKind::EmptyCustomization,
            Self::CustomizationExceedsMaximum { .. } => {
                Kmac256RefusalKind::CustomizationExceedsMaximum
            }
            Self::NonCanonicalCustomizationAscii { .. } => {
                Kmac256RefusalKind::NonCanonicalCustomizationAscii
            }
            Self::CustomizationPolicyMismatch { .. } => {
                Kmac256RefusalKind::CustomizationPolicyMismatch
            }
            Self::ReservedCustomizationLabel { .. } => {
                Kmac256RefusalKind::ReservedCustomizationLabel
            }
            Self::OutputWidthBelowMinimum { .. } => Kmac256RefusalKind::OutputWidthBelowMinimum,
            Self::OutputWidthExceedsMaximum { .. } => Kmac256RefusalKind::OutputWidthExceedsMaximum,
            Self::OutputBitLengthOverflow { .. } => Kmac256RefusalKind::OutputBitLengthOverflow,
            Self::OutputWidthFormMismatch { .. } => Kmac256RefusalKind::OutputWidthFormMismatch,
            Self::KeyLengthOutOfBounds { .. } => Kmac256RefusalKind::KeyLengthOutOfBounds,
            Self::KeyLengthFormMismatch { .. } => Kmac256RefusalKind::KeyLengthFormMismatch,
            Self::EmptyRequiredContext { .. } => Kmac256RefusalKind::EmptyRequiredContext,
            Self::ContextLengthExceedsMaximum { .. } => {
                Kmac256RefusalKind::ContextLengthExceedsMaximum
            }
            Self::InputDecode { .. } => Kmac256RefusalKind::InputDecode,
            Self::TranscriptFraming { .. } => Kmac256RefusalKind::TranscriptFraming,
            Self::OutputEncode { .. } => Kmac256RefusalKind::OutputEncode,
            Self::Declaration(_) => Kmac256RefusalKind::Declaration,
        }
    }

    /// Returns the owning `kdf-port` member identifier ([`KMAC256_DECLARATION_MEMBER`] = [`KdfIdentifier::Kmac256`]).
    #[must_use]
    pub const fn member(&self) -> KdfIdentifier {
        let _ = self.kind();
        KMAC256_DECLARATION_MEMBER
    }

    /// Returns the narrowed pre-effect failure disposition ([`KdfPreEffectDisposition::ValueRefusal`]) admitting unconsumed single-use input recovery.
    #[must_use]
    pub const fn pre_effect_disposition(&self) -> KdfPreEffectDisposition {
        let _ = self.kind();
        KdfPreEffectDisposition::ValueRefusal
    }

    /// Returns the concrete-independent `kdf-port` failure disposition ([`KdfDisposition::ValueRefusal`]).
    #[must_use]
    pub const fn disposition(&self) -> KdfDisposition {
        self.pre_effect_disposition().to_disposition()
    }

    /// Projects the [`KdfDomainProfile`] context associated with this refusal when present.
    #[must_use]
    pub const fn domain_profile(&self) -> Option<KdfDomainProfile> {
        match self {
            Self::EmptyCustomization { domain_profile }
            | Self::CustomizationExceedsMaximum { domain_profile, .. }
            | Self::NonCanonicalCustomizationAscii { domain_profile }
            | Self::CustomizationPolicyMismatch { domain_profile }
            | Self::ReservedCustomizationLabel { domain_profile }
            | Self::OutputWidthFormMismatch { domain_profile, .. }
            | Self::EmptyRequiredContext { domain_profile, .. }
            | Self::TranscriptFraming { domain_profile, .. } => Some(*domain_profile),
            Self::Declaration(inner) => declaration_domain_profile(inner),
            Self::OutputWidthBelowMinimum { .. }
            | Self::OutputWidthExceedsMaximum { .. }
            | Self::OutputBitLengthOverflow { .. }
            | Self::KeyLengthOutOfBounds { .. }
            | Self::KeyLengthFormMismatch { .. }
            | Self::ContextLengthExceedsMaximum { .. }
            | Self::InputDecode { .. }
            | Self::OutputEncode { .. } => None,
        }
    }

    /// Projects the single affected [`KdfInputSlot`] when this refusal localizes to one input slot.
    #[must_use]
    pub const fn affected_slot(&self) -> Option<KdfInputSlot> {
        match self {
            Self::KeyLengthOutOfBounds { slot, .. }
            | Self::KeyLengthFormMismatch { slot, .. }
            | Self::InputDecode { slot, .. } => Some(*slot),
            Self::EmptyRequiredContext { .. } | Self::ContextLengthExceedsMaximum { .. } => {
                Some(KdfInputSlot::DerivationContext)
            }
            Self::Declaration(inner) => declaration_affected_slot(inner),
            Self::EmptyCustomization { .. }
            | Self::CustomizationExceedsMaximum { .. }
            | Self::NonCanonicalCustomizationAscii { .. }
            | Self::CustomizationPolicyMismatch { .. }
            | Self::ReservedCustomizationLabel { .. }
            | Self::OutputWidthBelowMinimum { .. }
            | Self::OutputWidthExceedsMaximum { .. }
            | Self::OutputBitLengthOverflow { .. }
            | Self::OutputWidthFormMismatch { .. }
            | Self::TranscriptFraming { .. }
            | Self::OutputEncode { .. } => None,
        }
    }

    /// Borrows the carried [`Kmac256DeclarationError`] when `self` is [`Self::Declaration`].
    #[must_use]
    pub const fn declaration_error(&self) -> Option<&Kmac256DeclarationError> {
        match self {
            Self::Declaration(inner) => Some(inner),
            Self::EmptyCustomization { .. }
            | Self::CustomizationExceedsMaximum { .. }
            | Self::NonCanonicalCustomizationAscii { .. }
            | Self::CustomizationPolicyMismatch { .. }
            | Self::ReservedCustomizationLabel { .. }
            | Self::OutputWidthBelowMinimum { .. }
            | Self::OutputWidthExceedsMaximum { .. }
            | Self::OutputBitLengthOverflow { .. }
            | Self::OutputWidthFormMismatch { .. }
            | Self::KeyLengthOutOfBounds { .. }
            | Self::KeyLengthFormMismatch { .. }
            | Self::EmptyRequiredContext { .. }
            | Self::ContextLengthExceedsMaximum { .. }
            | Self::InputDecode { .. }
            | Self::TranscriptFraming { .. }
            | Self::OutputEncode { .. } => None,
        }
    }

    /// Borrows the uniquely owned opaque inner error source on [`Self::InputDecode`], [`Self::TranscriptFraming`], or [`Self::OutputEncode`].
    #[must_use]
    pub fn opaque_inner_source(&self) -> Option<&(dyn Error + Send + Sync + 'static)> {
        match self {
            Self::InputDecode { source, .. }
            | Self::TranscriptFraming { source, .. }
            | Self::OutputEncode { source, .. } => Some(source.as_ref()),
            Self::EmptyCustomization { .. }
            | Self::CustomizationExceedsMaximum { .. }
            | Self::NonCanonicalCustomizationAscii { .. }
            | Self::CustomizationPolicyMismatch { .. }
            | Self::ReservedCustomizationLabel { .. }
            | Self::OutputWidthBelowMinimum { .. }
            | Self::OutputWidthExceedsMaximum { .. }
            | Self::OutputBitLengthOverflow { .. }
            | Self::OutputWidthFormMismatch { .. }
            | Self::KeyLengthOutOfBounds { .. }
            | Self::KeyLengthFormMismatch { .. }
            | Self::EmptyRequiredContext { .. }
            | Self::ContextLengthExceedsMaximum { .. }
            | Self::Declaration(_) => None,
        }
    }

    /// Downcasts the opaque inner error source by shared reference to `E` when `E` matches the dynamic error type inside [`Self::InputDecode`], [`Self::TranscriptFraming`], or [`Self::OutputEncode`].
    #[must_use]
    pub fn downcast_inner_source<E: Error + 'static>(&self) -> Option<&E> {
        match self {
            Self::InputDecode { source, .. }
            | Self::TranscriptFraming { source, .. }
            | Self::OutputEncode { source, .. } => source.downcast_ref::<E>(),
            Self::EmptyCustomization { .. }
            | Self::CustomizationExceedsMaximum { .. }
            | Self::NonCanonicalCustomizationAscii { .. }
            | Self::CustomizationPolicyMismatch { .. }
            | Self::ReservedCustomizationLabel { .. }
            | Self::OutputWidthBelowMinimum { .. }
            | Self::OutputWidthExceedsMaximum { .. }
            | Self::OutputBitLengthOverflow { .. }
            | Self::OutputWidthFormMismatch { .. }
            | Self::KeyLengthOutOfBounds { .. }
            | Self::KeyLengthFormMismatch { .. }
            | Self::EmptyRequiredContext { .. }
            | Self::ContextLengthExceedsMaximum { .. }
            | Self::Declaration(_) => None,
        }
    }

    /// Boxes `self` with unique ownership into [`OpaqueKdfMemberError`] (`Box<dyn std::error::Error + Send + Sync + 'static>`).
    #[must_use]
    pub fn into_opaque_member_error(self) -> OpaqueKdfMemberError {
        Box::new(self)
    }

    /// Consumes `self` with unique ownership into [`KdfErrorCause::OpaqueMemberSource`].
    #[must_use]
    pub fn into_kdf_error_cause(self) -> KdfErrorCause {
        KdfErrorCause::OpaqueMemberSource(self.into_opaque_member_error())
    }

    /// Recovers `&Kmac256Error` by shared reference from `error` when `error.member()` equals `Some(KdfIdentifier::Kmac256)` and `error.cause()` holds a boxed [`Kmac256Error`].
    #[must_use]
    pub fn downcast_from_kdf_error(error: &KdfError) -> Option<&Self> {
        match error.member() {
            Some(KdfIdentifier::Kmac256) => error.downcast_member_source::<Self>(),
            Some(KdfIdentifier::Blake3Keyed) | None => None,
        }
    }

    /// Recovers `&Kmac256Error` by shared reference from `cause` when `cause` is [`KdfErrorCause::OpaqueMemberSource`] holding a boxed [`Kmac256Error`].
    #[must_use]
    pub fn downcast_from_cause(cause: &KdfErrorCause) -> Option<&Self> {
        cause.downcast_member_source::<Self>()
    }
}

impl From<Kmac256DeclarationError> for Kmac256Error {
    fn from(error: Kmac256DeclarationError) -> Self {
        Self::Declaration(error)
    }
}

impl From<KdfDeclarationError> for Kmac256Error {
    fn from(error: KdfDeclarationError) -> Self {
        Self::Declaration(Kmac256DeclarationError::PortDeclaration(error))
    }
}
