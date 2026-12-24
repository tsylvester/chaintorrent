//! Uniquely owned secret-free thread-safe member error over counter-window overflow and alignment refusals with single-use key and initialization-vector move recovery over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`cipher_port::declaration`], and [`cipher_port::error`].
//!
//! This folder of `concrete-cipher-aes-256-ctr` owns the concrete member error surface for `CipherIdentifier::Aes256Ctr` (`AES-256-CTR` over disjoint `64`-bit IV ‖ `64`-bit checked-overflow block counters, `2^68` addressable-byte extent) with zero sibling-concrete, vendor-cipher, algebraic-capability, or process-boundary dependencies.
//! Because `AES_256_CTR_EFFECT_POSTURE` in [`crate::declaration`] is `CipherEffectPosture::PureInProcessTransform` with `CipherInnerSelectionPolicy::None`, every failure originating inside `concrete-cipher-aes-256-ctr` is a pre-effect `CipherDisposition::ValueRefusal` carrying zero inner family errors, zero numeric error codes, zero raw secret or payload bytes, and zero private RustCrypto `aes` or `ctr` vendor error handles.
//! Every `Aes256CtrError` is uniquely owned (`Send + Sync + 'static`, move-only `!Clone`, `!Copy`, zero `Arc` or `Rc`), stores its payload behind a uniquely owned `Box<Aes256CtrErrorInner>` so `std::mem::size_of::<Aes256CtrError>() == std::mem::size_of::<usize>() <= AES_256_CTR_ERROR_MAX_STACK_BYTES` (`64` bytes, keeping `Result<T, Aes256CtrError>` compact and preventing `clippy::result_large_err`), carries unconsumed move-only single-use piece-group key and initialization-vector wrappers by move (`CR-07`), and lifts losslessly into `CipherError` from [`cipher_port::error`] for opaque `CipherError::downcast_member_source_ref::<Aes256CtrError>()` and `std::error::Error::source()` reference recovery.
//!
//! Requirements:
//! - `CR-01`
//! - `CR-07`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Stack-size ceiling constant:
//!   - `AES_256_CTR_ERROR_MAX_STACK_BYTES: usize = 64`: explicit upper bound on `std::mem::size_of::<Aes256CtrError>()` satisfied by pointer-sized uniquely owned `Box<Aes256CtrErrorInner>` storage (`std::mem::size_of::<Aes256CtrError>() == std::mem::size_of::<usize>()`), preventing `clippy::result_large_err` across every `Result<T, Aes256CtrError>` signature while holding large counter-window, declaration-error, and move-only single-use recovery payloads off the stack without `Arc` or `Rc` sharing.
//! - Closed-set member error classifier `Aes256CtrErrorKind` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`):
//!   - Variants in strictly ascending derived `Ord` order: `CounterOverflow`, `AlignmentRefusal`, `ReceiptRefusal`, `CipherDeclaration`, `SecretWrapper`, `SingleUseWrapper`, `KeyLengthMismatch`, `IvLengthMismatch`, and `KeystreamExhausted`.
//!   - Exposes `Aes256CtrErrorKind::ALL` (`[Self; 9]`), total lowercase snake-case `const fn name(self) -> &'static str` (`"counter_overflow"`, `"alignment_refusal"`, `"receipt_refusal"`, `"cipher_declaration"`, `"secret_wrapper"`, `"single_use_wrapper"`, `"key_length_mismatch"`, `"iv_length_mismatch"`, `"keystream_exhausted"`), and `std::fmt::Display` writing `self.name()`, declaring zero numeric error codes so direct workspace instrumentation renders typed identifiers without text parsing or `Debug` formatting.
//! - Secret-free, vendor-free member error reason enum `Aes256CtrErrorReason` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`, holding zero `Arc`/`Rc`, zero vendor error handles, and zero raw secret or payload bytes):
//!   - `CounterOverflow(CipherCounterOverflowReason)`: checked `64`-bit block-counter wraparound, `2^68` addressable-byte extent overflow, out-of-window block offset, or checked arithmetic overflow (`CR-01`), carrying `CipherCounterOverflowReason` from [`cipher_port::error`] unchanged.
//!   - `AlignmentRefusal(CipherAlignmentRefusalReason)`: `16`-byte block-alignment violation, single-key piece-group boundary overrun, `CounterLayout::NinetySixIvThirtyTwo` refusal, empty or `> 4 MiB` slice refusal, or counter-window disagreement (`CR-01`), carrying `CipherAlignmentRefusalReason` from [`cipher_port::error`] unchanged.
//!   - `ReceiptRefusal { slot: CipherInputSlot, reason: CipherReceiptRefusalReason }`: slot form-descriptor, operation/custody, suite, cross-slot, key-custody metadata, single-use IV form, or upstream receipt-decoder refusal (`CR-01`, `CR-07`), carrying `CipherInputSlot` from [`cipher_port::declaration`] and `CipherReceiptRefusalReason` from [`cipher_port::error`] unchanged.
//!   - `CipherDeclaration(CipherDeclarationError)`: intact upstream `CipherDeclarationError` from [`cipher_port::declaration`] raised outside a classified counter-overflow or alignment check (such as versioned framing, counter-block assembly, single-use IV commit, or output slice encoding), surfaced unchanged via `std::error::Error::source` (`CR-01`).
//!   - `SecretWrapper(SecretWrapperError)`: intact upstream `SecretWrapperError` from [`boundary_wrappers::secret_wrapper`] raised during memory-only piece-group key custody or digest operations, surfaced unchanged via `std::error::Error::source` (`CR-07`).
//!   - `SingleUseWrapper(SingleUseWrapperError)`: intact upstream `SingleUseWrapperError` from [`boundary_wrappers::single_use_wrapper`] raised during move-only single-use piece-group key or `PayloadCipherIv` inspection or commit, surfaced unchanged via `std::error::Error::source` (`CR-07`).
//!   - `KeyLengthMismatch { expected_bytes: usize, actual_bytes: usize }`: decoded `MemoryOnly` `PieceGroupKey` byte length differs from `AES_256_CTR_KEY_BYTES` (`32` bytes) from [`crate::declaration`], confining key-schedule admission with zero vendor error leakage and zero raw key bytes (`CR-01`, `CR-07`).
//!   - `IvLengthMismatch { expected_bytes: usize, actual_bytes: usize }`: decoded deployment initialization-vector byte length differs from `AES_256_CTR_IV_BYTES` (`8` bytes) from [`crate::declaration`], confining disjoint `64/64` counter-block assembly with zero vendor error leakage (`CR-01`).
//!   - `KeystreamExhausted { operation: CipherOperation, starting_block_index: u64, slice_byte_length: u32 }`: private `AES-256-CTR` keystream application refused because the `64`-bit block counter stream reached exhaustion, confining the private RustCrypto `ctr` stream-cipher error locally into owned, secret-free, thread-safe facts (`CipherOperation` from [`cipher_port::declaration`] plus non-secret window bounds) with zero vendor type leakage (`CR-01`, `CR-07`).
//!   - Exposes `const fn kind(&self) -> Aes256CtrErrorKind`, `fn source(&self) -> Option<CipherStdErrorSourceRef<'_>>` (reusing `CipherStdErrorSourceRef<'_>` from [`cipher_port::error`] to avoid inline trait-object signatures), and secret-free `std::fmt::Display`.
//! - Constructor parameter and move-decomposition structs (`interface.rs`, all move-only `!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, form-descriptor-only `Debug` delegating single-use wrapper formatting to `CipherRecoveredSingleUseInputs` from [`cipher_port::error`]):
//!   - `Aes256CtrErrorConstructorParams { pub reason: Aes256CtrErrorReason, pub unconsumed_inputs: CipherRecoveredSingleUseInputs }`: direct input bundle for `Aes256CtrError::new`.
//!   - `Aes256CtrDeclarationErrorParams { pub error: CipherDeclarationError, pub unconsumed_inputs: CipherRecoveredSingleUseInputs }`: direct input bundle for total declaration-error classification via `Aes256CtrError::from_declaration_error`.
//!   - `Aes256CtrErrorParts { pub reason: Aes256CtrErrorReason, pub unconsumed_inputs: CipherRecoveredSingleUseInputs }`: owned decomposition returned by `Aes256CtrError::into_parts`, deriving `#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]` so tests assert exact wrapped key and IV contents in constant time alongside `reason`.
//! - Pointer-sized uniquely owned concrete member error `Aes256CtrError` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero `Default`, holding private `inner: Box<Aes256CtrErrorInner>` where private `Aes256CtrErrorInner` stores `reason: Aes256CtrErrorReason` and `unconsumed_inputs: CipherRecoveredSingleUseInputs`):
//!   - Total infallible constructors: `fn new(params: Aes256CtrErrorConstructorParams) -> Self`, `fn from_reason(reason: Aes256CtrErrorReason) -> Self` (and `From<Aes256CtrErrorReason> for Aes256CtrError`, pairing `reason` with empty `CipherRecoveredSingleUseInputs { piece_group_key: None, initialization_vector: None }`), and `fn from_declaration_error(params: Aes256CtrDeclarationErrorParams) -> Self`.
//!   - Read-only accessors (zero wrapper consumption, zero secret copies): `const fn member(&self) -> CipherIdentifier` (`AES_256_CTR_MEMBER_IDENTIFIER` = `CipherIdentifier::Aes256Ctr` from [`crate::declaration`]), `const fn disposition(&self) -> CipherDisposition` (`CipherDisposition::ValueRefusal` from [`cipher_port::error`]), `fn kind(&self) -> Aes256CtrErrorKind`, `fn reason(&self) -> &Aes256CtrErrorReason`, `fn unconsumed_inputs(&self) -> &CipherRecoveredSingleUseInputs`, `fn has_unconsumed_single_use_inputs(&self) -> bool`, `fn has_unconsumed_piece_group_key(&self) -> bool`, `fn has_unconsumed_initialization_vector(&self) -> bool`, and `fn unconsumed_initialization_vector_form(&self) -> Option<CipherIvFormDescriptor>`.
//!   - Consuming recovery, decomposition, and family-error lifting: `fn into_unconsumed_single_use_inputs(self) -> CipherRecoveredSingleUseInputs`, `fn into_parts(self) -> Aes256CtrErrorParts`, and `fn into_cipher_error(self) -> CipherError` (and `From<Aes256CtrError> for CipherError`), which moves `unconsumed_inputs` once into `CipherValidErrorParams::ValueRefusal { cause: CipherValueRefusalCause::MemberSource { member_identifier: AES_256_CTR_MEMBER_IDENTIFIER, source: Box::new(Self::from_reason(reason)) }, unconsumed_inputs }` and constructs `CipherError` via total infallible `CipherError::from_valid` so single-use wrappers are never duplicated and `CipherError::downcast_member_source_ref::<Aes256CtrError>()` recovers `&Aes256CtrError` carrying the exact `reason` unchanged.
//!   - Standard trait implementations: form-descriptor-only secret-free `std::fmt::Debug` and `std::fmt::Display`; `std::error::Error` whose `source(&self)` delegates to `self.reason().source()`; and unconditional `PartialEq` and `Eq` comparing `self.reason() == other.reason()`, `self.unconsumed_inputs().piece_group_key_form() == other.unconsumed_inputs().piece_group_key_form()`, and `self.unconsumed_inputs().initialization_vector_form() == other.unconsumed_inputs().initialization_vector_form()`.
//!   - Comparing `unconsumed_inputs` by slot presence and closed form descriptors on `Aes256CtrError` keeps member-error equality available in production builds and invariant across feature flags without reading raw secret bytes outside tests, while tests assert exact wrapped key and IV contents in constant time after consuming `into_unconsumed_single_use_inputs` or `into_parts`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders for every owned struct and error struct: `Aes256CtrErrorConstructorParamsOverrides` / `build_aes_256_ctr_error_constructor_params`, `Aes256CtrDeclarationErrorParamsOverrides` / `build_aes_256_ctr_declaration_error_params`, `Aes256CtrErrorPartsOverrides` / `build_aes_256_ctr_error_parts`, and `Aes256CtrErrorOverrides` / `build_aes_256_ctr_error`.
//!   - Declares zero builders for closed enums (`Aes256CtrErrorKind` and `Aes256CtrErrorReason`) and zero function mocks because this folder owns error types and associated methods rather than standalone collaborator function types.
//!
//! Branches (`Aes256CtrErrorKind::name`, `Display`, and canonical `Ord` / `ALL`):
//! - `BRANCH-ERROR-KIND-ORDER-AND-SPELLING`: Condition: any closed `Aes256CtrErrorKind` variant (`CounterOverflow`..=`KeystreamExhausted`) is queried via `name(self)`, formatted via `std::fmt::Display`, or compared across `Aes256CtrErrorKind::ALL` via derived `Ord` and `BTreeSet` collection.
//!   Decision: exhaustive `match` maps each of the nine closed variants to its distinct lowercase snake-case `&'static str` spelling with zero wildcard arms and zero numeric error codes, `Display::fmt` writes `self.name()`, and derived `Ord` ranks `ALL` in strictly ascending declaration order.
//!   Dependency: `std::fmt::Formatter::write_str`.
//!   Outcome: returns the exact distinct `&'static str` spelling, writes secret-free `std::fmt::Result`, and yields strictly ascending `Ord` across `ALL` matching `BTreeSet` iteration order.
//!
//! Branches (`Aes256CtrErrorReason::kind`, `source`, and `Display`):
//! - `BRANCH-REASON-KIND-PROJECTION`: Condition: any of the nine `Aes256CtrErrorReason` variants is queried via `kind(&self)`.
//!   Decision: exhaustive `match` maps each `Aes256CtrErrorReason` variant 1:1 onto its corresponding `Aes256CtrErrorKind` identifier with zero wildcard arms.
//!   Dependency: none.
//!   Outcome: returns the exact matching `Aes256CtrErrorKind`.
//! - `BRANCH-REASON-SOURCE-UPSTREAM`: Condition: `self` is `ReceiptRefusal { slot: _, reason }`, `CipherDeclaration(err)`, `SecretWrapper(err)`, or `SingleUseWrapper(err)` and is queried via `source(&self)`.
//!   Decision: exhaustive `match` delegates `ReceiptRefusal` to `CipherReceiptRefusalReason::source` and borrows `Some(err)` on `CipherDeclaration`, `SecretWrapper`, and `SingleUseWrapper` without copying or altering the upstream error.
//!   Dependency: `CipherReceiptRefusalReason::source` from [`cipher_port::error`].
//!   Outcome: returns `Some(CipherStdErrorSourceRef<'_>)` pointing to the intact upstream error (or `None` when `ReceiptRefusal` holds one of the direct non-callee `CipherReceiptRefusalReason` variants).
//! - `BRANCH-REASON-SOURCE-DIRECT-NONE`: Condition: `self` is `CounterOverflow(_)`, `AlignmentRefusal(_)`, `KeyLengthMismatch { .. }`, `IvLengthMismatch { .. }`, or `KeystreamExhausted { .. }` and is queried via `source(&self)`.
//!   Decision: exhaustive `match` confirms the failure originated as a typed value refusal with zero inner `std::error::Error` source handle and zero vendor error leakage.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-REASON-DISPLAY-SECRET-FREE`: Condition: any `Aes256CtrErrorReason` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders only closed identifier spellings (`CipherInputSlot::name`, `CipherOperation::name`), carried secret-free refusal displays (`CipherCounterOverflowReason`, `CipherAlignmentRefusalReason`, `CipherReceiptRefusalReason`, `CipherDeclarationError`, `SecretWrapperError`, `SingleUseWrapperError`), expected/actual byte widths, and non-secret counter-window bounds, never formatting raw secret key or payload bytes.
//!   Dependency: `CipherInputSlot::name` and `CipherOperation::name` from [`cipher_port::declaration`], upstream `Display` implementations from [`cipher_port::error`], [`boundary_wrappers::secret_wrapper`], and [`boundary_wrappers::single_use_wrapper`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic description and returns `std::fmt::Result`.
//!
//! Branches (`Aes256CtrError::new`, `Aes256CtrError::from_reason`, and `From<Aes256CtrErrorReason> for Aes256CtrError`):
//! - `BRANCH-ERROR-CONSTRUCT-WITH-RECOVERY`: Condition: `Aes256CtrError::new(params)` receives any `Aes256CtrErrorReason` paired with any of the four `(Option<SingleUsePieceGroupKeyProduct>, Option<SingleUseCipherIvProduct>)` presence combinations in `params.unconsumed_inputs`.
//!   Decision: moves `params.reason` and `params.unconsumed_inputs` into a uniquely owned `Box<Aes256CtrErrorInner>` (`std::mem::size_of::<Aes256CtrError>() == std::mem::size_of::<usize>() <= AES_256_CTR_ERROR_MAX_STACK_BYTES`) with zero cloning, zero `Arc`/`Rc` sharing, and zero secret byte copies.
//!   Dependency: none.
//!   Outcome: returns `Aes256CtrError` holding `params.reason` and moving `params.unconsumed_inputs` intact for later pre-effect recovery.
//! - `BRANCH-ERROR-CONSTRUCT-FROM-REASON`: Condition: `Aes256CtrError::from_reason(reason)` or `Aes256CtrError::from(reason)` is invoked with any `Aes256CtrErrorReason` when no move-only single-use wrappers require recovery (including when boxing the member source inside `into_cipher_error`).
//!   Decision: delegates to `Aes256CtrError::new` pairing `reason` with empty `CipherRecoveredSingleUseInputs { piece_group_key: None, initialization_vector: None }`.
//!   Dependency: `Aes256CtrError::new`.
//!   Outcome: returns `Aes256CtrError` with `has_unconsumed_single_use_inputs() == false` and `reason() == &reason`.
//!
//! Branches (`Aes256CtrError::from_declaration_error`):
//! - `BRANCH-CLASSIFY-DECLARATION-COUNTER-OVERFLOW`: Condition: `params.error` is `CipherDeclarationError::CounterBlockOverflow`, `ExtentExceedsMaxAddressableBytes`, `BlockOffsetOutOfRange`, or `ArithmeticOverflow` paired with `params.unconsumed_inputs`.
//!   Decision: exhaustive `match` over `CipherDeclarationError` maps checked `64`-bit and `32`-bit counter wraparound, `2^68` and `2^36` addressable-extent ceiling breaches, out-of-window block offsets, and checked arithmetic overflows onto `Aes256CtrErrorReason::CounterOverflow` carrying the matching `CipherCounterOverflowReason` from [`cipher_port::error`] and boxes `(reason, params.unconsumed_inputs)` via `Aes256CtrError::new`.
//!   Dependency: `Aes256CtrError::new`.
//!   Outcome: returns `Aes256CtrError` with `kind() == Aes256CtrErrorKind::CounterOverflow`, exact `CipherCounterOverflowReason` fields preserved, and `params.unconsumed_inputs` intact by move.
//! - `BRANCH-CLASSIFY-DECLARATION-ALIGNMENT-REFUSAL`: Condition: `params.error` is `CipherDeclarationError::CounterLayoutMismatch`, `EmptySlicePayload`, `SliceLengthExceedsMaximum`, `GroupIndexOutOfRange`, `GroupOffsetNotBlockAligned`, `NonTerminalSliceNotBlockAligned`, `GroupCounterOffsetMismatch`, `SliceExceedsGroupBounds`, or `SliceWindowMismatch` paired with `params.unconsumed_inputs`.
//!   Decision: exhaustive `match` over `CipherDeclarationError` maps `16`-byte block-alignment violations, single-key piece-group boundary overruns, `96/32` counter-layout disagreements, slice byte-bound violations, and counter-window disagreements onto `Aes256CtrErrorReason::AlignmentRefusal` carrying the matching `CipherAlignmentRefusalReason` from [`cipher_port::error`] and boxes `(reason, params.unconsumed_inputs)` via `Aes256CtrError::new`.
//!   Dependency: `Aes256CtrError::new`.
//!   Outcome: returns `Aes256CtrError` with `kind() == Aes256CtrErrorKind::AlignmentRefusal`, exact `CipherAlignmentRefusalReason` fields preserved, and `params.unconsumed_inputs` intact by move.
//! - `BRANCH-CLASSIFY-DECLARATION-WRAPPER-CALLEES`: Condition: `params.error` is `CipherDeclarationError::SecretWrapper(source)` or `CipherDeclarationError::SingleUseWrapper(source)` paired with `params.unconsumed_inputs`.
//!   Decision: exhaustive `match` over `CipherDeclarationError` preserves `SecretWrapperError` from [`boundary_wrappers::secret_wrapper`] under `Aes256CtrErrorReason::SecretWrapper` and `SingleUseWrapperError` from [`boundary_wrappers::single_use_wrapper`] under `Aes256CtrErrorReason::SingleUseWrapper` unchanged, boxing `(reason, params.unconsumed_inputs)` via `Aes256CtrError::new`.
//!   Dependency: `Aes256CtrError::new`.
//!   Outcome: returns `Aes256CtrError` with `kind()` equal to `SecretWrapper` or `SingleUseWrapper`, intact `std::error::Error::source` pointing to the wrapper error, and `params.unconsumed_inputs` intact by move.
//! - `BRANCH-CLASSIFY-DECLARATION-INTACT-UPSTREAM`: Condition: `params.error` is any of the remaining twenty-three explicitly matched `CipherDeclarationError` variants (`DeploymentIdentity`, `PieceGeometry`, `CapsuleAndKeyForms`, `CompatibilitySuite`, `UnknownIdentifierName`, `UnknownWireCode`, `EmptyProductEncoding`, `UnsupportedEncodingVersion`, `TruncatedProductEncoding`, `ProductEncodingExceedsMaximum`, `InvalidProductEncodingLength`, `NonCanonicalBooleanFlag`, `IvFormMismatch`, `IvSlotFormMismatch`, `KeySlotFormMismatch`, `SliceFormMismatch`, `SlicePayloadKindMismatch`, `IvCustodyModeMismatch`, `OperationDisallowsIvCustodyMode`, `KeyCustodyModeMismatch`, `InvalidMemberDeclaration`, `DigestContextExceedsMaximum`, or `DigestTranscriptLengthOverflow`) paired with `params.unconsumed_inputs`.
//!   Decision: exhaustive `match` with zero wildcard arms preserves `params.error` unchanged inside `Aes256CtrErrorReason::CipherDeclaration` and boxes `(reason, params.unconsumed_inputs)` via `Aes256CtrError::new`.
//!   Dependency: `Aes256CtrError::new`.
//!   Outcome: returns `Aes256CtrError` with `kind() == Aes256CtrErrorKind::CipherDeclaration`, intact `std::error::Error::source` pointing to the carried `CipherDeclarationError`, and `params.unconsumed_inputs` intact by move.
//!
//! Branches (`Aes256CtrError` accessors: `member`, `disposition`, `kind`, `reason`, `unconsumed_inputs`, `has_unconsumed_single_use_inputs`, `has_unconsumed_piece_group_key`, `has_unconsumed_initialization_vector`, and `unconsumed_initialization_vector_form`):
//! - `BRANCH-ERROR-INSPECT-ACCESSORS`: Condition: an `Aes256CtrError` is borrowed through any read-only scalar, reason, or recovery-presence accessor.
//!   Decision: returns fixed `AES_256_CTR_MEMBER_IDENTIFIER` (`CipherIdentifier::Aes256Ctr`) and `CipherDisposition::ValueRefusal` without dereferencing the heap box, or reads `self.inner.reason` and delegates single-use recovery presence/form inspection to `CipherRecoveredSingleUseInputs` (`is_empty`, `has_piece_group_key`, `has_initialization_vector`, `initialization_vector_form`) without consuming wrappers or reading raw secret bytes.
//!   Dependency: `AES_256_CTR_MEMBER_IDENTIFIER` from [`crate::declaration`], `Aes256CtrErrorReason::kind`, and `CipherRecoveredSingleUseInputs` accessors from [`cipher_port::error`].
//!   Outcome: returns `CipherIdentifier::Aes256Ctr`, `CipherDisposition::ValueRefusal`, `Aes256CtrErrorKind`, `&Aes256CtrErrorReason`, `&CipherRecoveredSingleUseInputs`, `bool` presence flags, or `Option<CipherIvFormDescriptor>`.
//!
//! Branches (`Aes256CtrError::into_unconsumed_single_use_inputs` and `Aes256CtrError::into_parts`):
//! - `BRANCH-ERROR-RECOVER-UNCONSUMED-INPUTS`: Condition: `Aes256CtrError` is consumed by value via `into_unconsumed_single_use_inputs(self)`.
//!   Decision: unboxes `self.inner`, moves `unconsumed_inputs` (`Option<SingleUsePieceGroupKeyProduct>` and `Option<SingleUseCipherIvProduct>`) out by value, and drops `reason` with zero secret byte copies.
//!   Dependency: none.
//!   Outcome: returns `CipherRecoveredSingleUseInputs` transferring all unconsumed move-only single-use wrappers intact to the caller.
//! - `BRANCH-ERROR-DECOMPOSE-INTO-PARTS`: Condition: `Aes256CtrError` is consumed by value via `into_parts(self)`.
//!   Decision: unboxes `self.inner` and moves both `reason` and `unconsumed_inputs` out by value into `Aes256CtrErrorParts` with zero secret byte copies.
//!   Dependency: none.
//!   Outcome: returns `Aes256CtrErrorParts { reason, unconsumed_inputs }`.
//!
//! Branches (`Aes256CtrError::into_cipher_error` and `From<Aes256CtrError> for CipherError`):
//! - `BRANCH-LIFT-INTO-CIPHER-ERROR`: Condition: `Aes256CtrError` (carrying any `Aes256CtrErrorReason` and any of the four single-use recovery presence combinations) is converted into `CipherError` via `into_cipher_error(self)` or `CipherError::from(error)`.
//!   Decision: unboxes `self.inner` into `(reason, unconsumed_inputs)`, boxes `Aes256CtrError::from_reason(reason)` as `CipherValueRefusalCause::MemberSource { member_identifier: AES_256_CTR_MEMBER_IDENTIFIER, source }` so single-use wrappers are never duplicated while the exact concrete `Aes256CtrError` type and `reason` stay downcastable by reference, moves `unconsumed_inputs` once into `CipherValidErrorParams::ValueRefusal { cause, unconsumed_inputs }`, and constructs the family error through total infallible `CipherError::from_valid` with zero `unwrap`/`expect`/`panic`.
//!   Dependency: `AES_256_CTR_MEMBER_IDENTIFIER` from [`crate::declaration`], `Aes256CtrError::from_reason`, and `CipherError::from_valid` from [`cipher_port::error`].
//!   Outcome: returns `CipherError` with `disposition() == CipherDisposition::ValueRefusal`, `member_identifier() == Some(CipherIdentifier::Aes256Ctr)`, `downcast_member_source_ref::<Aes256CtrError>()` yielding `Some(&Aes256CtrError::from_reason(reason))`, `std::error::Error::source()` downcasting identically to `&Aes256CtrError`, and `into_unconsumed_single_use_inputs()` returning the exact original `CipherRecoveredSingleUseInputs` by move.
//!
//! Branches (`Aes256CtrError` standard traits: `PartialEq`/`Eq`, `std::error::Error::source`, `Debug`, `Display`, and pointer-sized layout):
//! - `BRANCH-ERROR-EQUALITY-DESCRIPTOR-ONLY`: Condition: two `Aes256CtrError` values are compared via `PartialEq::eq` in any build configuration (or two `Aes256CtrErrorParts` values under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: `Aes256CtrError::eq` compares `self.reason() == other.reason()`, `self.unconsumed_inputs().piece_group_key_form() == other.unconsumed_inputs().piece_group_key_form()`, and `self.unconsumed_inputs().initialization_vector_form() == other.unconsumed_inputs().initialization_vector_form()` without reading raw secret bytes (keeping equality identical across production and test builds), while `Aes256CtrErrorParts::eq` under `#[cfg(any(test, feature = "test-support"))]` compares `reason` plus constant-time `unconsumed_inputs`.
//!   Dependency: `Aes256CtrErrorReason::eq`, `CipherRecoveredSingleUseInputs::piece_group_key_form`, and `CipherRecoveredSingleUseInputs::initialization_vector_form` from [`cipher_port::error`].
//!   Outcome: returns `true` iff `reason` and unconsumed single-use slot presence and closed form descriptors (or constant-time wrapped bytes on `Aes256CtrErrorParts` in tests) all match, and `false` otherwise.
//! - `BRANCH-ERROR-SOURCE-AND-SECRET-FREE-DIAGNOSTICS`: Condition: `Aes256CtrError` is inspected via `std::error::Error::source`, formatted via `std::fmt::Debug` or `std::fmt::Display`, or checked for stack layout (`std::mem::size_of::<Aes256CtrError>()`).
//!   Decision: `Error::source` delegates directly to `self.reason().source()`, `Debug` and `Display` render `AES_256_CTR_MEMBER_IDENTIFIER.name()`, `self.reason()`, and form-descriptor-only `self.unconsumed_inputs()` with zero raw secret key or payload bytes, and private `Box<Aes256CtrErrorInner>` keeps `size_of::<Aes256CtrError>() == size_of::<usize>() <= AES_256_CTR_ERROR_MAX_STACK_BYTES` (`64` bytes).
//!   Dependency: `AES_256_CTR_MEMBER_IDENTIFIER` from [`crate::declaration`], `CipherIdentifier::name` from [`cipher_port::declaration`], `Aes256CtrErrorReason::source`, `Aes256CtrErrorReason::fmt`, and `CipherRecoveredSingleUseInputs` formatting from [`cipher_port::error`].
//!   Outcome: returns `Option<CipherStdErrorSourceRef<'_>>`, writes secret-free form-descriptor-only `std::fmt::Result`, and satisfies `std::mem::size_of::<Aes256CtrError>() <= 64`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod reason;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declaration_classification;
#[cfg(test)]
mod test_lift_and_traits;

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use cipher_port::declaration::{CipherDeclarationError, CipherIdentifier, CipherIvFormDescriptor};
use cipher_port::error::{
    CipherAlignmentRefusalReason, CipherCounterOverflowReason, CipherDisposition, CipherError,
    CipherRecoveredSingleUseInputs, CipherStdErrorSourceRef, CipherValidErrorParams,
    CipherValueRefusalCause,
};

use crate::declaration::AES_256_CTR_MEMBER_IDENTIFIER;

use self::interface::Aes256CtrErrorInner;
pub use self::interface::{
    AES_256_CTR_ERROR_MAX_STACK_BYTES, Aes256CtrDeclarationErrorParams, Aes256CtrError,
    Aes256CtrErrorConstructorParams, Aes256CtrErrorKind, Aes256CtrErrorParts, Aes256CtrErrorReason,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Aes256CtrDeclarationErrorParamsOverrides, Aes256CtrErrorConstructorParamsOverrides,
    Aes256CtrErrorOverrides, Aes256CtrErrorPartsOverrides,
    build_aes_256_ctr_declaration_error_params, build_aes_256_ctr_error,
    build_aes_256_ctr_error_constructor_params, build_aes_256_ctr_error_parts,
};

const _: () = assert!(std::mem::size_of::<Aes256CtrError>() <= AES_256_CTR_ERROR_MAX_STACK_BYTES);

impl Aes256CtrError {
    /// Constructs a uniquely owned pointer-sized [`Aes256CtrError`] carrying `params.reason` and
    /// moving `params.unconsumed_inputs` intact for pre-effect single-use recovery.
    #[must_use]
    pub fn new(params: Aes256CtrErrorConstructorParams) -> Self {
        Self {
            inner: Box::new(Aes256CtrErrorInner {
                reason: params.reason,
                unconsumed_inputs: params.unconsumed_inputs,
            }),
        }
    }

    /// Constructs a uniquely owned [`Aes256CtrError`] carrying `reason` with empty unconsumed
    /// single-use inputs.
    #[must_use]
    pub fn from_reason(reason: Aes256CtrErrorReason) -> Self {
        Self::new(Aes256CtrErrorConstructorParams {
            reason,
            unconsumed_inputs: CipherRecoveredSingleUseInputs {
                piece_group_key: None,
                initialization_vector: None,
            },
        })
    }

    /// Exhaustively classifies an upstream [`CipherDeclarationError`] onto
    /// [`Aes256CtrErrorReason`] with zero wildcard arms while preserving `params.unconsumed_inputs`
    /// intact by move.
    #[must_use]
    pub fn from_declaration_error(params: Aes256CtrDeclarationErrorParams) -> Self {
        let reason = match params.error {
            CipherDeclarationError::CounterBlockOverflow {
                counter_layout,
                starting_block_index,
                block_count,
            } => Aes256CtrErrorReason::CounterOverflow(
                CipherCounterOverflowReason::BlockCounterWraparound {
                    counter_layout,
                    starting_block_index,
                    block_count,
                },
            ),
            CipherDeclarationError::ExtentExceedsMaxAddressableBytes {
                counter_layout,
                max_addressable_bytes,
                actual_end_byte,
            } => Aes256CtrErrorReason::CounterOverflow(
                CipherCounterOverflowReason::AddressableExtentExceeded {
                    counter_layout,
                    max_addressable_bytes,
                    actual_end_byte,
                },
            ),
            CipherDeclarationError::BlockOffsetOutOfRange {
                block_offset,
                block_count,
            } => Aes256CtrErrorReason::CounterOverflow(
                CipherCounterOverflowReason::BlockOffsetOutOfWindow {
                    block_offset,
                    block_count,
                },
            ),
            CipherDeclarationError::ArithmeticOverflow => Aes256CtrErrorReason::CounterOverflow(
                CipherCounterOverflowReason::CheckedArithmeticOverflow,
            ),
            CipherDeclarationError::CounterLayoutMismatch {
                expected_layout,
                actual_layout,
            } => Aes256CtrErrorReason::AlignmentRefusal(
                CipherAlignmentRefusalReason::CounterLayoutDisagreement {
                    expected_layout,
                    actual_layout,
                },
            ),
            CipherDeclarationError::EmptySlicePayload => Aes256CtrErrorReason::AlignmentRefusal(
                CipherAlignmentRefusalReason::EmptySlicePayload,
            ),
            CipherDeclarationError::SliceLengthExceedsMaximum {
                max_bytes,
                actual_bytes,
            } => Aes256CtrErrorReason::AlignmentRefusal(
                CipherAlignmentRefusalReason::SliceExceedsMaxBytes {
                    max_bytes,
                    actual_bytes,
                },
            ),
            CipherDeclarationError::GroupIndexOutOfRange {
                group_index,
                group_count,
            } => Aes256CtrErrorReason::AlignmentRefusal(
                CipherAlignmentRefusalReason::GroupIndexOutOfBounds {
                    group_index,
                    group_count,
                },
            ),
            CipherDeclarationError::GroupOffsetNotBlockAligned {
                block_bytes,
                group_byte_offset,
            } => Aes256CtrErrorReason::AlignmentRefusal(
                CipherAlignmentRefusalReason::UnalignedGroupByteOffset {
                    block_bytes,
                    group_byte_offset,
                },
            ),
            CipherDeclarationError::NonTerminalSliceNotBlockAligned {
                block_bytes,
                slice_byte_length,
            } => Aes256CtrErrorReason::AlignmentRefusal(
                CipherAlignmentRefusalReason::UnalignedNonTerminalSlice {
                    block_bytes,
                    slice_byte_length,
                },
            ),
            CipherDeclarationError::GroupCounterOffsetMismatch {
                group_index,
                group_byte_offset,
                starting_block_index,
            } => Aes256CtrErrorReason::AlignmentRefusal(
                CipherAlignmentRefusalReason::StartingBlockOffsetMismatch {
                    group_index,
                    group_byte_offset,
                    starting_block_index,
                },
            ),
            CipherDeclarationError::SliceExceedsGroupBounds {
                group_index,
                group_byte_length,
                group_byte_offset,
                slice_byte_length,
            } => Aes256CtrErrorReason::AlignmentRefusal(
                CipherAlignmentRefusalReason::SliceStraddlesGroupBoundary {
                    group_index,
                    group_byte_length,
                    group_byte_offset,
                    slice_byte_length,
                },
            ),
            CipherDeclarationError::SliceWindowMismatch {
                expected_starting_block_index,
                actual_starting_block_index,
                expected_byte_length,
                actual_byte_length,
                expected_is_final,
                actual_is_final,
            } => Aes256CtrErrorReason::AlignmentRefusal(
                CipherAlignmentRefusalReason::WindowDescriptorDisagreement {
                    expected_starting_block_index,
                    actual_starting_block_index,
                    expected_byte_length,
                    actual_byte_length,
                    expected_is_final,
                    actual_is_final,
                },
            ),
            CipherDeclarationError::SecretWrapper(source) => {
                Aes256CtrErrorReason::SecretWrapper(source)
            }
            CipherDeclarationError::SingleUseWrapper(source) => {
                Aes256CtrErrorReason::SingleUseWrapper(source)
            }
            err @ (CipherDeclarationError::DeploymentIdentity(_)
            | CipherDeclarationError::PieceGeometry(_)
            | CipherDeclarationError::CapsuleAndKeyForms(_)
            | CipherDeclarationError::CompatibilitySuite(_)
            | CipherDeclarationError::UnknownIdentifierName { .. }
            | CipherDeclarationError::UnknownWireCode { .. }
            | CipherDeclarationError::EmptyProductEncoding
            | CipherDeclarationError::UnsupportedEncodingVersion { .. }
            | CipherDeclarationError::TruncatedProductEncoding { .. }
            | CipherDeclarationError::ProductEncodingExceedsMaximum { .. }
            | CipherDeclarationError::InvalidProductEncodingLength { .. }
            | CipherDeclarationError::NonCanonicalBooleanFlag { .. }
            | CipherDeclarationError::IvFormMismatch { .. }
            | CipherDeclarationError::IvSlotFormMismatch { .. }
            | CipherDeclarationError::KeySlotFormMismatch { .. }
            | CipherDeclarationError::SliceFormMismatch { .. }
            | CipherDeclarationError::SlicePayloadKindMismatch { .. }
            | CipherDeclarationError::IvCustodyModeMismatch { .. }
            | CipherDeclarationError::OperationDisallowsIvCustodyMode { .. }
            | CipherDeclarationError::KeyCustodyModeMismatch { .. }
            | CipherDeclarationError::InvalidMemberDeclaration { .. }
            | CipherDeclarationError::DigestContextExceedsMaximum { .. }
            | CipherDeclarationError::DigestTranscriptLengthOverflow { .. }) => {
                Aes256CtrErrorReason::CipherDeclaration(err)
            }
        };
        Self::new(Aes256CtrErrorConstructorParams {
            reason,
            unconsumed_inputs: params.unconsumed_inputs,
        })
    }

    /// Returns the fixed concrete payload-cipher member identifier ([`CipherIdentifier::Aes256Ctr`]).
    #[must_use]
    pub const fn member(&self) -> CipherIdentifier {
        AES_256_CTR_MEMBER_IDENTIFIER
    }

    /// Returns the fixed pre-effect failure disposition ([`CipherDisposition::ValueRefusal`]).
    #[must_use]
    pub const fn disposition(&self) -> CipherDisposition {
        CipherDisposition::ValueRefusal
    }

    /// Projects the closed [`Aes256CtrErrorKind`] classifier without consuming `self`.
    #[must_use]
    pub fn kind(&self) -> Aes256CtrErrorKind {
        self.inner.reason.kind()
    }

    /// Borrows the secret-free [`Aes256CtrErrorReason`] without consuming `self`.
    #[must_use]
    pub fn reason(&self) -> &Aes256CtrErrorReason {
        &self.inner.reason
    }

    /// Borrows the unconsumed [`CipherRecoveredSingleUseInputs`] without consuming wrappers.
    #[must_use]
    pub fn unconsumed_inputs(&self) -> &CipherRecoveredSingleUseInputs {
        &self.inner.unconsumed_inputs
    }

    /// Returns `true` when at least one unconsumed single-use wrapper is carried for recovery.
    #[must_use]
    pub fn has_unconsumed_single_use_inputs(&self) -> bool {
        !self.inner.unconsumed_inputs.is_empty()
    }

    /// Returns `true` when an unconsumed single-use piece-group key is carried for recovery.
    #[must_use]
    pub fn has_unconsumed_piece_group_key(&self) -> bool {
        self.inner.unconsumed_inputs.has_piece_group_key()
    }

    /// Returns `true` when an unconsumed single-use initialization vector is carried for recovery.
    #[must_use]
    pub fn has_unconsumed_initialization_vector(&self) -> bool {
        self.inner.unconsumed_inputs.has_initialization_vector()
    }

    /// Projects the closed [`CipherIvFormDescriptor`] of any unconsumed single-use initialization
    /// vector without consuming wrappers or reading bytes.
    #[must_use]
    pub fn unconsumed_initialization_vector_form(&self) -> Option<CipherIvFormDescriptor> {
        self.inner.unconsumed_inputs.initialization_vector_form()
    }

    /// Consumes `self` and moves out [`CipherRecoveredSingleUseInputs`] intact with zero secret
    /// byte copies.
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> CipherRecoveredSingleUseInputs {
        self.inner.unconsumed_inputs
    }

    /// Consumes `self` and moves both `reason` and `unconsumed_inputs` into
    /// [`Aes256CtrErrorParts`].
    #[must_use]
    pub fn into_parts(self) -> Aes256CtrErrorParts {
        let Aes256CtrErrorInner {
            reason,
            unconsumed_inputs,
        } = *self.inner;
        Aes256CtrErrorParts {
            reason,
            unconsumed_inputs,
        }
    }

    /// Lifts `self` losslessly into a pre-effect [`CipherDisposition::ValueRefusal`]
    /// [`CipherError`], moving `unconsumed_inputs` once into `CipherError` and boxing
    /// `Aes256CtrError::from_reason(reason)` as the downcastable opaque member source.
    #[must_use]
    pub fn into_cipher_error(self) -> CipherError {
        let Aes256CtrErrorInner {
            reason,
            unconsumed_inputs,
        } = *self.inner;
        CipherError::from_valid(CipherValidErrorParams::ValueRefusal {
            cause: CipherValueRefusalCause::MemberSource {
                member_identifier: AES_256_CTR_MEMBER_IDENTIFIER,
                source: Box::new(Self::from_reason(reason)),
            },
            unconsumed_inputs,
        })
    }
}

impl From<Aes256CtrErrorReason> for Aes256CtrError {
    fn from(reason: Aes256CtrErrorReason) -> Self {
        Self::from_reason(reason)
    }
}

impl From<Aes256CtrError> for CipherError {
    fn from(error: Aes256CtrError) -> Self {
        error.into_cipher_error()
    }
}

impl Debug for Aes256CtrError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aes256CtrError")
            .field("member", &AES_256_CTR_MEMBER_IDENTIFIER.name())
            .field("reason", &self.inner.reason)
            .field("unconsumed_inputs", &self.inner.unconsumed_inputs)
            .finish()
    }
}

impl Display for Aes256CtrError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "cipher member {} error: {} (unconsumed_inputs={})",
            AES_256_CTR_MEMBER_IDENTIFIER.name(),
            self.inner.reason,
            self.inner.unconsumed_inputs
        )
    }
}

impl Error for Aes256CtrError {
    fn source(&self) -> Option<CipherStdErrorSourceRef<'_>> {
        self.reason().source()
    }
}

impl PartialEq for Aes256CtrError {
    fn eq(&self, other: &Self) -> bool {
        self.reason() == other.reason()
            && self.unconsumed_inputs().piece_group_key_form()
                == other.unconsumed_inputs().piece_group_key_form()
            && self.unconsumed_inputs().initialization_vector_form()
                == other.unconsumed_inputs().initialization_vector_form()
    }
}

impl Eq for Aes256CtrError {}
