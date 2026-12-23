//! Uniquely owned, secret-free, thread-safe `EvmChainFormsError` preserving unconsumed single-use deployment-allocation, signed-intent, and claim-voucher wrappers by move and confining private EVM ABI and EIP-712 framing failures with zero vendor type leakage over [`crate::declaration`], [`boundary_wrappers::idempotency_primitives`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], and [`chain_forms_port::acceptance`].
//!
//! This concrete error folder owns the typed member error surface for Stage-1 `Base` EVM chain-forms transforms (`ChainFormsIdentifier::Evm`, `256`-bit `EvmWords256` word alignment, `20`-byte `EvmBytes20` principals, `32`-byte `EvmUint256` entitlements, and `CAIP-2` `eip155:<chain_id>` explicit-`IntentNonce` intents), carrying zero inner family collaborator errors (matching `ChainFormsInnerSelections::None`), zero `Arc` or `Rc` reference sharing, zero vendor types on the public surface, and zero raw secret or single-use payload bytes in `Debug` or `Display` output.
//! Pairing `ChainFormsDisposition` with typed `EvmChainFormsErrorDetail` variants preserves upstream [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`chain_forms_port::declaration`], and [`chain_forms_port::acceptance`] errors intact through `std::error::Error::source`, while compile-time classification over `ChainFormsPreEffectDisposition` restricts move-only `ChainFormsSingleUseInput` recovery exclusively to `ValueRefusal` and `PreEffectFailure` outcomes (`X33`) and converts losslessly into [`chain_forms_port::error`] `ChainFormsError` with intact `downcast_member_source::<EvmChainFormsError>()` recovery.
//!
//! Requirements:
//! - `CR-09`
//! - `LC-13`
//! - `BS33`
//! - `X33`
//!
//! Architectural surface and owned types (with zero production `Default` derives and zero shared prefix or suffix across every closed enum's variants):
//! - Closed Stage-1 `Base` EVM error-classification and recovery-slot enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` order and exhaustive total `const fn name(self) -> &'static str` with distinct lowercase snake-case spellings (so structured `tracing` events and programmatic checks never inspect `Debug` or `Display` text):
//!   - `EvmChainFormsErrorKind` (`ALL` of length `12`): `DeclarationRefusal` (`"declaration_refusal"`), `PortDeclarationFailure` (`"port_declaration_failure"`), `ReceiptAcceptanceRefusal` (`"receipt_acceptance_refusal"`), `SingleUseCustodyFailure` (`"single_use_custody_failure"`), `SecretDigestFailure` (`"secret_digest_failure"`), `WordAlignmentViolation` (`"word_alignment_violation"`), `WireLengthViolation` (`"wire_length_violation"`), `PrincipalDerivationViolation` (`"principal_derivation_violation"`), `StatementTranscriptViolation` (`"statement_transcript_violation"`), `Eip712IntentViolation` (`"eip712_intent_violation"`), `SignerAuthorityViolation` (`"signer_authority_violation"`), and `PrivateCodecRefusal` (`"private_codec_refusal"`).
//!   - `EvmCanonicalFramingDefect` (`ALL` of length `4`): `UnalignedWordBoundary` (`"unaligned_word_boundary"`), `NonCanonicalPadding` (`"non_canonical_padding"`), `TrailingBytesPresent` (`"trailing_bytes_present"`), and `MalformedDynamicOffset` (`"malformed_dynamic_offset"`), classifying `BS33` `256`-bit `EvmWords256` canonical wire-framing defects as closed typed identifiers rather than text.
//!   - `EvmCodecStage` (`ALL` of length `5`): `PrincipalAddressEncoding` (`"principal_address_encoding"`), `DeliveryTranscriptEncoding` (`"delivery_transcript_encoding"`), `PopTranscriptEncoding` (`"pop_transcript_encoding"`), `Eip712StructDigest` (`"eip712_struct_digest"`), and `SignedIntentAssembly` (`"signed_intent_assembly"`), locating confined private EVM ABI and EIP-712 codec refusals without exposing vendor types.
//!   - `EvmIntentFieldDefect` (`ALL` of length `6`): `InvalidCaip2ChainReference` (`"invalid_caip2_chain_reference"`), `ZeroOrInvalidIntentNonce` (`"zero_or_invalid_intent_nonce"`), `InvalidExpiryTimestamp` (`"invalid_expiry_timestamp"`), `SignatureDependentTxidAttempt` (`"signature_dependent_txid_attempt"`), `TranscriptBindingMismatch` (`"transcript_binding_mismatch"`), and `UnauthorizedRotationSigner` (`"unauthorized_rotation_signer"`), typing `LC-13` and `X33` explicit-`IntentNonce` and `ML-DSA-87`-only rotation-guard refusals.
//!   - `EvmSingleUseRecoverySlot` (`ALL` of length `3`): `DeploymentAllocation` (`"deployment_allocation"`), `SignedIntent` (`"signed_intent"`), and `ClaimVoucher` (`"claim_voucher"`), exposing exhaustive `const fn public_material_kind(self) -> PublicSingleUseMaterialKind` (`DeploymentId`, `SignedIntent`, `ClaimVoucher` from [`boundary_wrappers::single_use_wrapper`]), exhaustive `const fn input_slot(self) -> ChainFormsInputSlot` (`DeploymentAllocation`, `SignedIntent`, `ClaimVoucher` from [`chain_forms_port::error`]), and non-consuming classifier `fn from_single_use_input(input: &ChainFormsSingleUseInput) -> Option<Self>` mapping admitted public single-use deployment-allocation, signed-intent, and claim-voucher inputs while returning `None` for secret-backed or unrelated single-use wrappers (`CR-09`, `LC-13`, `X33`).
//! - Operation and stage-key attribution `EvmChainFormsErrorContext` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - Holds `pub operation: ChainFormsOperationKind` from [`chain_forms_port::declaration`] and `pub stage_key: ChainFormsStageKeyContext` from [`chain_forms_port::error`] (closed `Absent | Bound(StageIdempotencyKey)` over [`boundary_wrappers::idempotency_primitives`], avoiding nested `Option<Option<T>>` builder states).
//!   - Exposes `const fn to_port_context(self) -> ChainFormsErrorContext`, fixing `member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)` so non-`Evm` member attribution is unrepresentable.
//! - Secret-free, uniquely owned typed failure detail `EvmChainFormsErrorDetail` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles, zero vendor types, and zero raw secret bytes):
//!   - Upstream error-wrapping variants preserving callee errors intact via `std::error::Error::source`: `Declaration(EvmChainFormsDeclarationError)` from [`crate::declaration`], `PortDeclaration(ChainFormsDeclarationError)` from [`chain_forms_port::declaration`], `ReceiptAcceptance { slot: ChainFormsAcceptanceSlot, source: ChainFormsCompositionRefusal }` from [`chain_forms_port::acceptance`], `SingleUseCustody { slot: ChainFormsInputSlot, source: SingleUseWrapperError }` from [`boundary_wrappers::single_use_wrapper`], and `SecretDigest { slot: ChainFormsInputSlot, source: SecretWrapperError }` from [`boundary_wrappers::secret_wrapper`].
//!   - Member-local wire, principal, and statement-transcript refusal variants carrying strictly closed identifiers and scalar bounds: `WordAlignment { slot: ChainFormsInputSlot, defect: EvmCanonicalFramingDefect, actual_byte_length: usize, word_bytes: usize }` (`EVM_WORD_BYTES = 32` from [`chain_forms_port::declaration`], `BS33`), `WireLengthOutOfBounds { slot: ChainFormsInputSlot, actual_byte_length: usize, min_byte_length: usize, max_byte_length: usize }` (`CR-09`, `BS33`), `PrincipalDerivation { slot: ChainFormsInputSlot, expected_byte_length: usize, actual_byte_length: usize }` (`LC-13`, `X33`), `DeliveryTranscript { family: EvmDeliveryTranscriptFamily, slot: ChainFormsInputSlot, defect: EvmCanonicalFramingDefect }` (`CR-09`, `BS33`), and `PopTranscript { family: EvmPopTranscriptFamily, slot: ChainFormsInputSlot, defect: EvmCanonicalFramingDefect }` (`CR-09`, `BS33`).
//!   - Member-local EIP-712 intent, signer-authority, and private-codec refusal variants carrying strictly closed identifiers: `Eip712Intent { slot: ChainFormsInputSlot, defect: EvmIntentFieldDefect }` (`LC-13`, `BS33`, `X33`), `SignerAuthority { authority_class: EvmIntentSignerAuthorityClass, slot: ChainFormsInputSlot, defect: EvmIntentFieldDefect }` (`LC-13`, `X33`), and `PrivateCodec { stage: EvmCodecStage, slot: ChainFormsInputSlot, defect: EvmCanonicalFramingDefect }` (confining private EVM ABI and EIP-712 codec refusals with zero vendor type leakage).
//!   - Exposes `const fn kind(&self) -> EvmChainFormsErrorKind`, `const fn input_slot(&self) -> Option<ChainFormsInputSlot>`, `const fn acceptance_slot(&self) -> Option<ChainFormsAcceptanceSlot>`, and `fn upstream_source(&self) -> Option<&(dyn std::error::Error + 'static)>`.
//! - Compile-time pre-effect recovery classification and move-only error containers (omitting `Clone` and `Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`, form-descriptor-only `Debug` delegating single-use summaries to `ChainFormsSingleUseInput` from [`chain_forms_port::error`]):
//!   - `EvmChainFormsFailureClassification` enumerating `WithoutInputRecovery { disposition: ChainFormsDisposition, detail: EvmChainFormsErrorDetail }` (zero unconsumed single-use inputs across all `ChainFormsDisposition` values) and `PreEffectRecovered { disposition: ChainFormsPreEffectDisposition, detail: EvmChainFormsErrorDetail, unconsumed_inputs: Vec<ChainFormsSingleUseInput> }` (restricting single-use input attachment by type to `ValueRefusal` and `PreEffectFailure` so post-effect or ambiguous in-flight failures carrying unconsumed wrappers are unrepresentable at compile time and `EvmChainFormsError::new` stays total without dropping moved inputs), exposing `const fn disposition(&self) -> ChainFormsDisposition`, `const fn detail(&self) -> &EvmChainFormsErrorDetail`, and `fn unconsumed_inputs(&self) -> &[ChainFormsSingleUseInput]`.
//!   - `EvmChainFormsErrorParams { pub context: EvmChainFormsErrorContext, pub classification: EvmChainFormsFailureClassification }` and `EvmChainFormsErrorParts { pub disposition: ChainFormsDisposition, pub context: EvmChainFormsErrorContext, pub detail: EvmChainFormsErrorDetail, pub unconsumed_inputs: Vec<ChainFormsSingleUseInput> }`.
//! - Uniquely owned, pointer-sized, secret-free member error `EvmChainFormsError` (omitting `Clone` and `Copy`, zero `Arc` or `Rc`, `Debug`, `Display`, `std::error::Error`, `Send + Sync + 'static`):
//!   - Boxes private `EvmChainFormsErrorInner { context: EvmChainFormsErrorContext, classification: EvmChainFormsFailureClassification }` inside `inner: Box<EvmChainFormsErrorInner>` (`std::mem::size_of::<EvmChainFormsError>() == std::mem::size_of::<usize>()`, strictly `< 128` bytes, satisfying `-D clippy::result-large-err` while preserving compile-time single-use recovery invariants inside the boxed state with zero unreachable branches).
//!   - Constructed exclusively via `EvmChainFormsError::new(params: EvmChainFormsErrorParams) -> Self`.
//!   - Non-consuming inspection: `const fn member_identifier(&self) -> ChainFormsIdentifier` (`ChainFormsIdentifier::Evm`), `fn kind(&self) -> EvmChainFormsErrorKind`, `fn disposition(&self) -> ChainFormsDisposition`, `fn context(&self) -> EvmChainFormsErrorContext`, `fn operation(&self) -> ChainFormsOperationKind`, `fn stage_key(&self) -> ChainFormsStageKeyContext`, `fn detail(&self) -> &EvmChainFormsErrorDetail`, `fn input_slot(&self) -> Option<ChainFormsInputSlot>`, `fn acceptance_slot(&self) -> Option<ChainFormsAcceptanceSlot>`, and `fn unconsumed_single_use_inputs(&self) -> &[ChainFormsSingleUseInput]`.
//!   - Consuming by-value extraction and family-error conversion: `fn into_unconsumed_single_use_inputs(self) -> Vec<ChainFormsSingleUseInput>`, `fn into_parts(self) -> EvmChainFormsErrorParts`, `fn into_family_error(self) -> ChainFormsError`, and `From<EvmChainFormsError> for ChainFormsError` moving any unconsumed `ChainFormsSingleUseInput` wrappers onto the enclosing `ChainFormsError` while preserving the boxed `EvmChainFormsError` intact for `ChainFormsError::downcast_member_source::<EvmChainFormsError>()` (`X33`).
//! - Test-support surface behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - `PartialEq` and `Eq` on `EvmChainFormsFailureClassification`, `EvmChainFormsErrorParams`, `EvmChainFormsErrorParts`, and `EvmChainFormsError` comparing disposition, context, `EvmChainFormsErrorDetail`, and element-wise `unconsumed_inputs` via `ChainFormsSingleUseInput`'s test-configuration constant-time equality from [`chain_forms_port::error`].
//!   - `#[derive(Default)]` `Option`-override builders for every owned struct (`EvmChainFormsErrorContextOverrides` / `build_evm_chain_forms_error_context`, `EvmChainFormsErrorParamsOverrides` / `build_evm_chain_forms_error_params`, `build_evm_chain_forms_error`, and `EvmChainFormsErrorPartsOverrides` / `build_evm_chain_forms_error_parts`).
//!
//! Branches (canonical closed-set ordering across closed enums and `EvmChainFormsErrorContext`):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members of `EvmChainFormsErrorKind`, `EvmCanonicalFramingDefect`, `EvmCodecStage`, `EvmIntentFieldDefect`, and `EvmSingleUseRecoverySlot`, plus `EvmChainFormsErrorContext` values, are compared via `PartialOrd`/`Ord` or inserted into `BTreeSet`.
//!   Decision: derived `Ord` ranks every parameterless closed enum strictly in ascending `ALL` order with zero repeated members and ranks `EvmChainFormsErrorContext` deterministically by `operation` then `stage_key`.
//!   Dependency: `Ord::cmp`, `ChainFormsOperationKind` from [`chain_forms_port::declaration`], and `ChainFormsStageKeyContext` from [`chain_forms_port::error`].
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.
//!
//! Branches (`name`, `public_material_kind`, `input_slot`, `EvmSingleUseRecoverySlot::from_single_use_input`, and `EvmChainFormsErrorContext::to_port_context`):
//! - `BRANCH-CLOSED-ENUM-NAME-AND-SLOT-PROJECTION`:
//!   Condition: any closed variant of `EvmChainFormsErrorKind`, `EvmCanonicalFramingDefect`, `EvmCodecStage`, `EvmIntentFieldDefect`, or `EvmSingleUseRecoverySlot` is queried via `name(self)`, or `EvmSingleUseRecoverySlot` is queried via `public_material_kind(self)` or `input_slot(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling and bijectively maps `EvmSingleUseRecoverySlot` onto `PublicSingleUseMaterialKind::{DeploymentId, SignedIntent, ClaimVoucher}` and `ChainFormsInputSlot::{DeploymentAllocation, SignedIntent, ClaimVoucher}` (`CR-09`, `LC-13`, `X33`).
//!   Dependency: `PublicSingleUseMaterialKind` from [`boundary_wrappers::single_use_wrapper`] and `ChainFormsInputSlot` from [`chain_forms_port::error`].
//!   Outcome: returns the variant's exact `&'static str` spelling, `PublicSingleUseMaterialKind`, or `ChainFormsInputSlot`.
//! - `BRANCH-RECOVERY-SLOT-ADMIT-BOUNDARY-PUBLIC-WRAPPER`:
//!   Condition: `EvmSingleUseRecoverySlot::from_single_use_input(input)` is called on a `ChainFormsSingleUseInput` with `input.kind() == ChainFormsSingleUseInputKind::BoundaryWrapper` and `input.single_use_form_descriptor()` equal to `Some(SingleUseFormDescriptor::PublicUnscoped { material_kind, .. })` where `material_kind` is `DeploymentId`, `SignedIntent`, or `ClaimVoucher`.
//!   Decision: non-consuming exhaustive `match` over `ChainFormsSingleUseInputKind`, `SingleUseFormDescriptor`, and `PublicSingleUseMaterialKind` classifies the public single-use wrapper into its Stage-1 `Base` EVM recovery slot without reading private payload bytes (`CR-09`, `LC-13`, `X33`).
//!   Dependency: `ChainFormsSingleUseInput::kind` and `ChainFormsSingleUseInput::single_use_form_descriptor` from [`chain_forms_port::error`], and `SingleUseFormDescriptor` and `PublicSingleUseMaterialKind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Some(EvmSingleUseRecoverySlot::DeploymentAllocation)`, `Some(EvmSingleUseRecoverySlot::SignedIntent)`, or `Some(EvmSingleUseRecoverySlot::ClaimVoucher)`.
//! - `BRANCH-RECOVERY-SLOT-ADMIT-SIGNED-INTENT-AND-VOUCHER`:
//!   Condition: `EvmSingleUseRecoverySlot::from_single_use_input(input)` is called on a `ChainFormsSingleUseInput` with `input.kind()` equal to `ChainFormsSingleUseInputKind::SignedIntent` or `ChainFormsSingleUseInputKind::ClaimVoucher`.
//!   Decision: non-consuming exhaustive `match` over `ChainFormsSingleUseInputKind` maps signed-intent and claim-voucher single-use inputs directly to their Stage-1 `Base` EVM recovery slots without reading private payload bytes (`LC-13`, `X33`).
//!   Dependency: `ChainFormsSingleUseInput::kind` and `ChainFormsSingleUseInputKind` from [`chain_forms_port::error`].
//!   Outcome: returns `Some(EvmSingleUseRecoverySlot::SignedIntent)` or `Some(EvmSingleUseRecoverySlot::ClaimVoucher)`.
//! - `BRANCH-RECOVERY-SLOT-REJECT-SECRET-OR-UNRELATED-WRAPPER`:
//!   Condition: `EvmSingleUseRecoverySlot::from_single_use_input(input)` is called on a `ChainFormsSingleUseInput` with `input.kind() == ChainFormsSingleUseInputKind::BoundaryWrapper` whose `SingleUseFormDescriptor` is secret-backed (`Unscoped`, `AssetScoped`, or `EntitlementScoped`) or carries an unrelated public material kind (`PayloadCipherIv` or `PresenceConfirmationNonce`), or yields `None`.
//!   Decision: non-consuming exhaustive `match` refuses to classify secret-backed or non-chain-forms wrappers as admitted EVM single-use slots without touching secret bytes (`CR-09`, `LC-13`).
//!   Dependency: `ChainFormsSingleUseInput::kind` and `ChainFormsSingleUseInput::single_use_form_descriptor` from [`chain_forms_port::error`], and `SingleUseFormDescriptor` and `PublicSingleUseMaterialKind` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `None`.
//! - `BRANCH-CONTEXT-TO-PORT-CONTEXT`:
//!   Condition: `EvmChainFormsErrorContext::to_port_context(self)` is called with any `operation` and `stage_key` (`Absent` or `Bound(StageIdempotencyKey)`).
//!   Decision: pairs fixed `ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)` with `self.operation` and `self.stage_key` so non-`Evm` member attribution is unrepresentable (`CR-09`, `LC-13`).
//!   Dependency: `ChainFormsIdentifier` and `ChainFormsOperationKind` from [`chain_forms_port::declaration`], `StageIdempotencyKey` from [`boundary_wrappers::idempotency_primitives`], and `ChainFormsMemberContext`, `ChainFormsStageKeyContext`, and `ChainFormsErrorContext` from [`chain_forms_port::error`].
//!   Outcome: returns `ChainFormsErrorContext { member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm), operation: self.operation, stage_key: self.stage_key }`.
//!
//! Branches (`EvmChainFormsErrorDetail::kind`, `input_slot`, `acceptance_slot`, `upstream_source`, and `Display`):
//! - `BRANCH-DETAIL-KIND-AND-SLOT-PROJECTION`:
//!   Condition: any of the `13` variants of `EvmChainFormsErrorDetail` is queried via `kind(&self)`, `input_slot(&self)`, or `acceptance_slot(&self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps `DeliveryTranscript` and `PopTranscript` to `EvmChainFormsErrorKind::StatementTranscriptViolation` and each of the other `11` variants to its matching `EvmChainFormsErrorKind`, extracts `Some(slot)` from `input_slot` on the `10` variants carrying `ChainFormsInputSlot` (`None` on `Declaration`, `PortDeclaration`, and `ReceiptAcceptance`), and extracts `Some(slot)` from `acceptance_slot` solely on `ReceiptAcceptance` (`None` on the remaining `12` variants) (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `ChainFormsInputSlot` from [`chain_forms_port::error`] and `ChainFormsAcceptanceSlot` from [`chain_forms_port::acceptance`].
//!   Outcome: returns `EvmChainFormsErrorKind`, `Option<ChainFormsInputSlot>`, or `Option<ChainFormsAcceptanceSlot>`.
//! - `BRANCH-DETAIL-UPSTREAM-SOURCE-PRESENT`:
//!   Condition: `EvmChainFormsErrorDetail::upstream_source(&self)` is called on `Declaration(error)`, `PortDeclaration(error)`, `ReceiptAcceptance { source, .. }`, `SingleUseCustody { source, .. }`, or `SecretDigest { source, .. }`.
//!   Decision: exhaustive `match` surfaces the wrapped upstream `EvmChainFormsDeclarationError`, `ChainFormsDeclarationError`, `ChainFormsCompositionRefusal`, `SingleUseWrapperError`, or `SecretWrapperError` reference intact without erasing error-chain type recovery.
//!   Dependency: `EvmChainFormsDeclarationError` from [`crate::declaration`], `ChainFormsDeclarationError` from [`chain_forms_port::declaration`], `ChainFormsCompositionRefusal` from [`chain_forms_port::acceptance`], `SingleUseWrapperError` from [`boundary_wrappers::single_use_wrapper`], and `SecretWrapperError` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Some(&(dyn std::error::Error + 'static))` referencing the intact upstream error.
//! - `BRANCH-DETAIL-UPSTREAM-SOURCE-NONE`:
//!   Condition: `EvmChainFormsErrorDetail::upstream_source(&self)` is called on any member-local variant (`WordAlignment`, `WireLengthOutOfBounds`, `PrincipalDerivation`, `DeliveryTranscript`, `PopTranscript`, `Eip712Intent`, `SignerAuthority`, or `PrivateCodec`).
//!   Decision: exhaustive `match` identifies member-local EVM refusals carrying no wrapped upstream error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//! - `BRANCH-DETAIL-SECRET-FREE-DISPLAY`:
//!   Condition: any of the `13` variants of `EvmChainFormsErrorDetail` is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` writes secret-free diagnostic text strictly from closed enum `name()` spellings, `ChainFormsInputSlot::name`, `ChainFormsAcceptanceSlot::name`, `EvmDeliveryTranscriptFamily::name`, `EvmPopTranscriptFamily::name`, `EvmIntentSignerAuthorityClass::name`, scalar byte bounds, and wrapped upstream secret-free `Display` implementations with zero vendor types or raw payload bytes (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: closed enum `name()` methods, upstream `Display` implementations across [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`chain_forms_port::declaration`], [`chain_forms_port::error`], and [`chain_forms_port::acceptance`], and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//!
//! Branches (`EvmChainFormsFailureClassification::disposition`, `detail`, and `unconsumed_inputs`):
//! - `BRANCH-CLASSIFICATION-WITHOUT-INPUT-RECOVERY`:
//!   Condition: `EvmChainFormsFailureClassification::WithoutInputRecovery { disposition, detail }` is queried via `disposition(&self)`, `detail(&self)`, or `unconsumed_inputs(&self)`.
//!   Decision: exhaustive `match` returns `disposition` directly, borrows `&detail`, and returns an empty slice `&[]` (`X33`).
//!   Dependency: `ChainFormsDisposition` from [`chain_forms_port::error`].
//!   Outcome: returns `ChainFormsDisposition`, `&EvmChainFormsErrorDetail`, or `&[]`.
//! - `BRANCH-CLASSIFICATION-PRE-EFFECT-RECOVERED`:
//!   Condition: `EvmChainFormsFailureClassification::PreEffectRecovered { disposition, detail, unconsumed_inputs }` is queried via `disposition(&self)`, `detail(&self)`, or `unconsumed_inputs(&self)`.
//!   Decision: exhaustive `match` embeds `disposition` via `ChainFormsPreEffectDisposition::into_disposition`, borrows `&detail`, and borrows `unconsumed_inputs.as_slice()` without cloning or consuming any single-use input (`X33`).
//!   Dependency: `ChainFormsPreEffectDisposition::into_disposition` and `ChainFormsSingleUseInput` from [`chain_forms_port::error`].
//!   Outcome: returns `ChainFormsDisposition::ValueRefusal` or `ChainFormsDisposition::PreEffectFailure`, `&EvmChainFormsErrorDetail`, or `&[ChainFormsSingleUseInput]`.
//!
//! Branches (`EvmChainFormsError::new`, non-consuming inspection, `into_unconsumed_single_use_inputs`, `into_parts`, `into_family_error`, and `From<EvmChainFormsError> for ChainFormsError`):
//! - `BRANCH-ERROR-NEW-WITHOUT-INPUT-RECOVERY`:
//!   Condition: `EvmChainFormsError::new(params)` is called with `params.classification` set to `EvmChainFormsFailureClassification::WithoutInputRecovery { disposition, detail }`.
//!   Decision: boxes `EvmChainFormsErrorInner { context: params.context, classification }` inside `inner: Box<EvmChainFormsErrorInner>` (`std::mem::size_of::<EvmChainFormsError>() == std::mem::size_of::<usize>()`) with zero unconsumed single-use inputs.
//!   Dependency: `Box::new`.
//!   Outcome: returns pointer-sized `EvmChainFormsError` holding `params.context`, `disposition`, `detail`, and zero unconsumed inputs.
//! - `BRANCH-ERROR-NEW-PRE-EFFECT-RECOVERED`:
//!   Condition: `EvmChainFormsError::new(params)` is called with `params.classification` set to `EvmChainFormsFailureClassification::PreEffectRecovered { disposition, detail, unconsumed_inputs }`.
//!   Decision: boxes `EvmChainFormsErrorInner { context: params.context, classification }` inside `inner: Box<EvmChainFormsErrorInner>` (`std::mem::size_of::<EvmChainFormsError>() == std::mem::size_of::<usize>()`) owning all moved deployment-allocation, signed-intent, and claim-voucher `ChainFormsSingleUseInput` wrappers intact without cloning or dropping them (`X33`).
//!   Dependency: `Box::new` and `ChainFormsSingleUseInput` from [`chain_forms_port::error`].
//!   Outcome: returns pointer-sized `EvmChainFormsError` holding `params.context`, the pre-effect `ChainFormsDisposition`, `detail`, and moved `unconsumed_inputs`.
//! - `BRANCH-ERROR-INSPECT-CONTEXT-DETAIL-AND-INPUTS`:
//!   Condition: `EvmChainFormsError` is borrowed by shared reference and queried via `member_identifier`, `kind`, `disposition`, `context`, `operation`, `stage_key`, `detail`, `input_slot`, `acceptance_slot`, or `unconsumed_single_use_inputs`.
//!   Decision: returns fixed `ChainFormsIdentifier::Evm` from `member_identifier` and reads or borrows fields through `Box<EvmChainFormsErrorInner>` delegating to `EvmChainFormsFailureClassification` and `EvmChainFormsErrorDetail` without consuming or cloning any single-use input (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `ChainFormsIdentifier` from [`chain_forms_port::declaration`], `EvmChainFormsFailureClassification`, and `EvmChainFormsErrorDetail`.
//!   Outcome: returns `ChainFormsIdentifier::Evm`, `EvmChainFormsErrorKind`, `ChainFormsDisposition`, `EvmChainFormsErrorContext`, `ChainFormsOperationKind`, `ChainFormsStageKeyContext`, `&EvmChainFormsErrorDetail`, `Option<ChainFormsInputSlot>`, `Option<ChainFormsAcceptanceSlot>`, or `&[ChainFormsSingleUseInput]`.
//! - `BRANCH-ERROR-EXTRACT-UNCONSUMED-INPUTS-EMPTY`:
//!   Condition: `EvmChainFormsError::into_unconsumed_single_use_inputs(self)` is called by value when `self.inner.classification` is `EvmChainFormsFailureClassification::WithoutInputRecovery { .. }`.
//!   Decision: unboxes `*self.inner` by move, drops the non-single-use fields cleanly, and returns an empty `Vec::new()`.
//!   Dependency: `Vec::new`.
//!   Outcome: returns an empty `Vec<ChainFormsSingleUseInput>`.
//! - `BRANCH-ERROR-EXTRACT-UNCONSUMED-INPUTS-RECOVERED`:
//!   Condition: `EvmChainFormsError::into_unconsumed_single_use_inputs(self)` is called by value when `self.inner.classification` is `EvmChainFormsFailureClassification::PreEffectRecovered { unconsumed_inputs, .. }`.
//!   Decision: unboxes `*self.inner` by move and returns `unconsumed_inputs` directly to the caller while dropping the remaining non-single-use fields cleanly (`X33`).
//!   Dependency: `ChainFormsSingleUseInput` from [`chain_forms_port::error`].
//!   Outcome: returns `Vec<ChainFormsSingleUseInput>` by move preserving every unconsumed deployment-allocation, signed-intent, and claim-voucher wrapper unchanged.
//! - `BRANCH-ERROR-INTO-PARTS-BY-MOVE`:
//!   Condition: `EvmChainFormsError::into_parts(self)` is called by value across either `WithoutInputRecovery` or `PreEffectRecovered`.
//!   Decision: unboxes `*self.inner` exhaustively over `EvmChainFormsFailureClassification` into `EvmChainFormsErrorParts`, preserving `disposition`, `context`, `detail`, and `unconsumed_inputs` (`Vec::new()` on `WithoutInputRecovery`, moved `unconsumed_inputs` on `PreEffectRecovered`) together (`X33`).
//!   Dependency: `ChainFormsPreEffectDisposition::into_disposition` from [`chain_forms_port::error`].
//!   Outcome: returns `EvmChainFormsErrorParts` owning all moved error components.
//! - `BRANCH-ERROR-INTO-FAMILY-WITHOUT-INPUT-RECOVERY`:
//!   Condition: `EvmChainFormsError::into_family_error(self)` or `ChainFormsError::from(error)` is called when `self.inner.classification` is `EvmChainFormsFailureClassification::WithoutInputRecovery { disposition, detail }`.
//!   Decision: builds `port_context = context.to_port_context()` (`ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)`), reconstructs the uniquely owned `EvmChainFormsError` holding `WithoutInputRecovery { disposition, detail }`, wraps it via `ChainFormsErrorCause::from_member_error`, and constructs `ChainFormsError::new` under `ChainFormsFailureClassification::WithoutInputRecovery` (`CR-09`, `LC-13`, `BS33`).
//!   Dependency: `EvmChainFormsErrorContext::to_port_context`, `ChainFormsErrorCause::from_member_error`, `ChainFormsFailureClassification::WithoutInputRecovery`, `ChainFormsErrorParams`, and `ChainFormsError::new` from [`chain_forms_port::error`].
//!   Outcome: returns `ChainFormsError` with `ChainFormsMemberContext::Selected(ChainFormsIdentifier::Evm)`, zero unconsumed inputs, and intact `downcast_member_source::<EvmChainFormsError>()` recovery.
//! - `BRANCH-ERROR-INTO-FAMILY-PRE-EFFECT-RECOVERED`:
//!   Condition: `EvmChainFormsError::into_family_error(self)` or `ChainFormsError::from(error)` is called when `self.inner.classification` is `EvmChainFormsFailureClassification::PreEffectRecovered { disposition, detail, unconsumed_inputs }`.
//!   Decision: builds `port_context = context.to_port_context()`, moves `unconsumed_inputs` onto `ChainFormsFailureClassification::PreEffectRecovered`, reconstructs the boxed `EvmChainFormsError` member source holding `WithoutInputRecovery { disposition: disposition.into_disposition(), detail }` so move-only wrappers are never duplicated or dropped, and constructs `ChainFormsError::new` via `ChainFormsPreEffectCause::from_member_error` (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `EvmChainFormsErrorContext::to_port_context`, `ChainFormsPreEffectDisposition::into_disposition`, `ChainFormsPreEffectCause::from_member_error`, `ChainFormsFailureClassification::PreEffectRecovered`, `ChainFormsErrorParams`, and `ChainFormsError::new` from [`chain_forms_port::error`].
//!   Outcome: returns `ChainFormsError` preserving all moved `unconsumed_inputs` for `ChainFormsError::into_unconsumed_single_use_inputs` while retaining intact `downcast_member_source::<EvmChainFormsError>()` recovery over `disposition`, `context`, and `detail`.
//!
//! Branches (`Debug`, `Display`, and `std::error::Error::source` on `EvmChainFormsError`):
//! - `BRANCH-ERROR-SECRET-FREE-DEBUG-AND-DISPLAY`:
//!   Condition: `EvmChainFormsError` is formatted via `std::fmt::Debug` or `std::fmt::Display`.
//!   Decision: formats `ChainFormsIdentifier::Evm.name()`, `ChainFormsDisposition::name`, `ChainFormsOperationKind::name`, `EvmChainFormsErrorKind::name`, `EvmChainFormsErrorDetail` `Display`/`Debug`, and `ChainFormsSingleUseInput` form-descriptor-only summaries without reading or emitting any private secret or single-use payload byte (`CR-09`, `LC-13`, `BS33`, `X33`).
//!   Dependency: `ChainFormsIdentifier::name` and `ChainFormsOperationKind::name` from [`chain_forms_port::declaration`], `ChainFormsDisposition::name` and `ChainFormsSingleUseInput` `Debug`/`Display` from [`chain_forms_port::error`], `EvmChainFormsErrorDetail`, and `std::fmt::Formatter`.
//!   Outcome: writes secret-free diagnostic text and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-TRAIT-SOURCE-UPSTREAM`:
//!   Condition: `std::error::Error::source(&self)` is called on `EvmChainFormsError` whose `detail` wraps an upstream error (`Declaration`, `PortDeclaration`, `ReceiptAcceptance`, `SingleUseCustody`, or `SecretDigest`).
//!   Decision: delegates to `EvmChainFormsErrorDetail::upstream_source` so standard Rust error-chain traversal and downcasting reach the wrapped upstream error intact.
//!   Dependency: `EvmChainFormsErrorDetail::upstream_source`.
//!   Outcome: returns `Some(source)` referencing the underlying upstream error.
//! - `BRANCH-ERROR-TRAIT-SOURCE-NONE`:
//!   Condition: `std::error::Error::source(&self)` is called on `EvmChainFormsError` whose `detail` is a member-local refusal (`WordAlignment`, `WireLengthOutOfBounds`, `PrincipalDerivation`, `DeliveryTranscript`, `PopTranscript`, `Eip712Intent`, `SignerAuthority`, or `PrivateCodec`).
//!   Decision: delegates to `EvmChainFormsErrorDetail::upstream_source`, reporting no underlying `std::error::Error` source for member-local refusals.
//!   Dependency: `EvmChainFormsErrorDetail::upstream_source`.
//!   Outcome: returns `None`.
//!
//! Branches (`PartialEq::eq` across `EvmChainFormsFailureClassification`, `EvmChainFormsErrorParams`, `EvmChainFormsErrorParts`, and `EvmChainFormsError`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-ERROR-TEST-EQ-MATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` carry matching classification arm (where applicable), equal `disposition`, equal `context`, equal `detail`, and element-wise equal `unconsumed_inputs` under `ChainFormsSingleUseInput`'s constant-time equality.
//!   Decision: compares every owned field while delegating `unconsumed_inputs` comparison to `ChainFormsSingleUseInput::eq`.
//!   Dependency: `EvmChainFormsErrorContext::eq`, `EvmChainFormsErrorDetail::eq`, and `ChainFormsSingleUseInput::eq` from [`chain_forms_port::error`].
//!   Outcome: returns `true`.
//! - `BRANCH-ERROR-TEST-EQ-MISMATCH`:
//!   Condition: under `#[cfg(any(test, feature = "test-support"))]`, `self` and `other` differ in classification arm (where applicable), `disposition`, `context`, `detail`, `unconsumed_inputs` length, or any element of `unconsumed_inputs`.
//!   Decision: detects the mismatch across non-opaque fields or `unconsumed_inputs` constant-time wrapper equality.
//!   Dependency: `EvmChainFormsErrorContext::eq`, `EvmChainFormsErrorDetail::eq`, and `ChainFormsSingleUseInput::eq` from [`chain_forms_port::error`].
//!   Outcome: returns `false`.

mod closed_enums;
mod diagnostics_and_equality;
mod interface;
mod interface_enums;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_detail;
#[cfg(test)]
mod test_diagnostics_and_equality;
#[cfg(test)]
mod test_error_and_conversion;
#[cfg(test)]
mod test_family_conversion;

use std::error::Error;

use chain_forms_port::acceptance::ChainFormsAcceptanceSlot;
use chain_forms_port::declaration::{ChainFormsIdentifier, ChainFormsOperationKind};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorParams,
    ChainFormsFailureClassification, ChainFormsInputSlot, ChainFormsPreEffectCause,
    ChainFormsSingleUseInput, ChainFormsStageKeyContext,
};

use self::interface::EvmChainFormsErrorInner;
pub use self::interface::{
    EvmCanonicalFramingDefect, EvmChainFormsError, EvmChainFormsErrorContext,
    EvmChainFormsErrorDetail, EvmChainFormsErrorKind, EvmChainFormsErrorParams,
    EvmChainFormsErrorParts, EvmChainFormsFailureClassification, EvmCodecStage,
    EvmIntentFieldDefect, EvmSingleUseRecoverySlot,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    EvmChainFormsErrorContextOverrides, EvmChainFormsErrorParamsOverrides,
    EvmChainFormsErrorPartsOverrides, build_evm_chain_forms_error,
    build_evm_chain_forms_error_context, build_evm_chain_forms_error_params,
    build_evm_chain_forms_error_parts,
};

impl EvmChainFormsErrorDetail {
    /// Classifies this failure detail into its closed [`EvmChainFormsErrorKind`] (`CR-09`, `LC-13`, `BS33`, `X33`).
    #[must_use]
    pub const fn kind(&self) -> EvmChainFormsErrorKind {
        match self {
            Self::Declaration(_) => EvmChainFormsErrorKind::DeclarationRefusal,
            Self::PortDeclaration(_) => EvmChainFormsErrorKind::PortDeclarationFailure,
            Self::ReceiptAcceptance { .. } => EvmChainFormsErrorKind::ReceiptAcceptanceRefusal,
            Self::SingleUseCustody { .. } => EvmChainFormsErrorKind::SingleUseCustodyFailure,
            Self::SecretDigest { .. } => EvmChainFormsErrorKind::SecretDigestFailure,
            Self::WordAlignment { .. } => EvmChainFormsErrorKind::WordAlignmentViolation,
            Self::WireLengthOutOfBounds { .. } => EvmChainFormsErrorKind::WireLengthViolation,
            Self::PrincipalDerivation { .. } => {
                EvmChainFormsErrorKind::PrincipalDerivationViolation
            }
            Self::DeliveryTranscript { .. } | Self::PopTranscript { .. } => {
                EvmChainFormsErrorKind::StatementTranscriptViolation
            }
            Self::Eip712Intent { .. } => EvmChainFormsErrorKind::Eip712IntentViolation,
            Self::SignerAuthority { .. } => EvmChainFormsErrorKind::SignerAuthorityViolation,
            Self::PrivateCodec { .. } => EvmChainFormsErrorKind::PrivateCodecRefusal,
        }
    }

    /// Projects the failing [`ChainFormsInputSlot`] when carried by this detail variant, or `None` for declaration and acceptance variants.
    #[must_use]
    pub const fn input_slot(&self) -> Option<ChainFormsInputSlot> {
        match self {
            Self::Declaration(_) | Self::PortDeclaration(_) | Self::ReceiptAcceptance { .. } => {
                None
            }
            Self::SingleUseCustody { slot, .. }
            | Self::SecretDigest { slot, .. }
            | Self::WordAlignment { slot, .. }
            | Self::WireLengthOutOfBounds { slot, .. }
            | Self::PrincipalDerivation { slot, .. }
            | Self::DeliveryTranscript { slot, .. }
            | Self::PopTranscript { slot, .. }
            | Self::Eip712Intent { slot, .. }
            | Self::SignerAuthority { slot, .. }
            | Self::PrivateCodec { slot, .. } => Some(*slot),
        }
    }

    /// Projects the failing [`ChainFormsAcceptanceSlot`] on [`Self::ReceiptAcceptance`], or `None` on all other variants.
    #[must_use]
    pub const fn acceptance_slot(&self) -> Option<ChainFormsAcceptanceSlot> {
        match self {
            Self::ReceiptAcceptance { slot, .. } => Some(*slot),
            Self::Declaration(_)
            | Self::PortDeclaration(_)
            | Self::SingleUseCustody { .. }
            | Self::SecretDigest { .. }
            | Self::WordAlignment { .. }
            | Self::WireLengthOutOfBounds { .. }
            | Self::PrincipalDerivation { .. }
            | Self::DeliveryTranscript { .. }
            | Self::PopTranscript { .. }
            | Self::Eip712Intent { .. }
            | Self::SignerAuthority { .. }
            | Self::PrivateCodec { .. } => None,
        }
    }

    /// Borrows the intact upstream [`std::error::Error`] source on upstream-wrapping variants, or `None` on member-local refusals.
    #[must_use]
    pub fn upstream_source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Declaration(error) => Some(error),
            Self::PortDeclaration(error) => Some(error),
            Self::ReceiptAcceptance { source, .. } => Some(source),
            Self::SingleUseCustody { source, .. } => Some(source),
            Self::SecretDigest { source, .. } => Some(source),
            Self::WordAlignment { .. }
            | Self::WireLengthOutOfBounds { .. }
            | Self::PrincipalDerivation { .. }
            | Self::DeliveryTranscript { .. }
            | Self::PopTranscript { .. }
            | Self::Eip712Intent { .. }
            | Self::SignerAuthority { .. }
            | Self::PrivateCodec { .. } => None,
        }
    }
}

impl EvmChainFormsFailureClassification {
    /// Projects the concrete-independent [`ChainFormsDisposition`] for this failure classification (`X33`).
    #[must_use]
    pub const fn disposition(&self) -> ChainFormsDisposition {
        match self {
            Self::WithoutInputRecovery { disposition, .. } => *disposition,
            Self::PreEffectRecovered { disposition, .. } => disposition.into_disposition(),
        }
    }

    /// Borrows the typed [`EvmChainFormsErrorDetail`] carried by this classification.
    #[must_use]
    pub const fn detail(&self) -> &EvmChainFormsErrorDetail {
        match self {
            Self::WithoutInputRecovery { detail, .. } | Self::PreEffectRecovered { detail, .. } => {
                detail
            }
        }
    }

    /// Borrows all unconsumed move-only single-use inputs preserved by this classification (`&[]` on `WithoutInputRecovery`; `X33`).
    #[must_use]
    pub fn unconsumed_inputs(&self) -> &[ChainFormsSingleUseInput] {
        match self {
            Self::WithoutInputRecovery { .. } => &[],
            Self::PreEffectRecovered {
                unconsumed_inputs, ..
            } => unconsumed_inputs.as_slice(),
        }
    }
}

impl EvmChainFormsError {
    /// Constructs a pointer-sized, uniquely owned [`EvmChainFormsError`] totally from compile-time partitioned [`EvmChainFormsErrorParams`] (`X33`).
    #[must_use]
    pub fn new(params: EvmChainFormsErrorParams) -> Self {
        Self {
            inner: Box::new(EvmChainFormsErrorInner {
                context: params.context,
                classification: params.classification,
            }),
        }
    }

    /// Returns fixed [`ChainFormsIdentifier::Evm`] member attribution (`CR-09`, `LC-13`).
    #[must_use]
    pub const fn member_identifier(&self) -> ChainFormsIdentifier {
        ChainFormsIdentifier::Evm
    }

    /// Returns the closed [`EvmChainFormsErrorKind`] classifying this error (`CR-09`, `LC-13`, `BS33`, `X33`).
    #[must_use]
    pub fn kind(&self) -> EvmChainFormsErrorKind {
        self.inner.classification.detail().kind()
    }

    /// Returns the concrete-independent [`ChainFormsDisposition`] classifying this failure.
    #[must_use]
    pub fn disposition(&self) -> ChainFormsDisposition {
        self.inner.classification.disposition()
    }

    /// Returns the [`EvmChainFormsErrorContext`] attributing operation and stage key.
    #[must_use]
    pub fn context(&self) -> EvmChainFormsErrorContext {
        self.inner.context
    }

    /// Returns the [`ChainFormsOperationKind`] during which this failure occurred.
    #[must_use]
    pub fn operation(&self) -> ChainFormsOperationKind {
        self.inner.context.operation
    }

    /// Returns the [`ChainFormsStageKeyContext`] (`Absent` or `Bound`) attached to this failure.
    #[must_use]
    pub fn stage_key(&self) -> ChainFormsStageKeyContext {
        self.inner.context.stage_key
    }

    /// Borrows the secret-free typed [`EvmChainFormsErrorDetail`] carried by this error.
    #[must_use]
    pub fn detail(&self) -> &EvmChainFormsErrorDetail {
        self.inner.classification.detail()
    }

    /// Projects the failing [`ChainFormsInputSlot`] when carried by `self.detail()`, or `None`.
    #[must_use]
    pub fn input_slot(&self) -> Option<ChainFormsInputSlot> {
        self.inner.classification.detail().input_slot()
    }

    /// Projects the failing [`ChainFormsAcceptanceSlot`] on receipt-acceptance failures, or `None`.
    #[must_use]
    pub fn acceptance_slot(&self) -> Option<ChainFormsAcceptanceSlot> {
        self.inner.classification.detail().acceptance_slot()
    }

    /// Borrows all unconsumed move-only single-use inputs preserved across pre-effect refusals without consuming them (`X33`).
    #[must_use]
    pub fn unconsumed_single_use_inputs(&self) -> &[ChainFormsSingleUseInput] {
        self.inner.classification.unconsumed_inputs()
    }

    /// Consumes `self` by value and returns all unconsumed move-only single-use inputs intact (`X33`).
    #[must_use]
    pub fn into_unconsumed_single_use_inputs(self) -> Vec<ChainFormsSingleUseInput> {
        let inner = *self.inner;
        match inner.classification {
            EvmChainFormsFailureClassification::WithoutInputRecovery { .. } => Vec::new(),
            EvmChainFormsFailureClassification::PreEffectRecovered {
                unconsumed_inputs, ..
            } => unconsumed_inputs,
        }
    }

    /// Decomposes `self` by value into [`EvmChainFormsErrorParts`] preserving disposition, context, detail, and unconsumed single-use inputs together (`X33`).
    #[must_use]
    pub fn into_parts(self) -> EvmChainFormsErrorParts {
        let inner = *self.inner;
        match inner.classification {
            EvmChainFormsFailureClassification::WithoutInputRecovery {
                disposition,
                detail,
            } => EvmChainFormsErrorParts {
                disposition,
                context: inner.context,
                detail,
                unconsumed_inputs: Vec::new(),
            },
            EvmChainFormsFailureClassification::PreEffectRecovered {
                disposition,
                detail,
                unconsumed_inputs,
            } => EvmChainFormsErrorParts {
                disposition: disposition.into_disposition(),
                context: inner.context,
                detail,
                unconsumed_inputs,
            },
        }
    }

    /// Converts `self` losslessly into [`ChainFormsError`], moving any unconsumed single-use inputs onto the family error while preserving the boxed `EvmChainFormsError` intact for `downcast_member_source::<EvmChainFormsError>()` (`CR-09`, `LC-13`, `BS33`, `X33`).
    #[must_use]
    pub fn into_family_error(self) -> ChainFormsError {
        let inner = *self.inner;
        let port_context = inner.context.to_port_context();
        match inner.classification {
            EvmChainFormsFailureClassification::WithoutInputRecovery {
                disposition,
                detail,
            } => {
                let member_error = Self::new(EvmChainFormsErrorParams {
                    context: inner.context,
                    classification: EvmChainFormsFailureClassification::WithoutInputRecovery {
                        disposition,
                        detail,
                    },
                });
                ChainFormsError::new(ChainFormsErrorParams {
                    context: port_context,
                    classification: ChainFormsFailureClassification::WithoutInputRecovery {
                        disposition,
                        cause: ChainFormsErrorCause::from_member_error(member_error),
                    },
                })
            }
            EvmChainFormsFailureClassification::PreEffectRecovered {
                disposition,
                detail,
                unconsumed_inputs,
            } => {
                let member_error = Self::new(EvmChainFormsErrorParams {
                    context: inner.context,
                    classification: EvmChainFormsFailureClassification::WithoutInputRecovery {
                        disposition: disposition.into_disposition(),
                        detail,
                    },
                });
                ChainFormsError::new(ChainFormsErrorParams {
                    context: port_context,
                    classification: ChainFormsFailureClassification::PreEffectRecovered {
                        disposition,
                        cause: ChainFormsPreEffectCause::from_member_error(member_error),
                        unconsumed_inputs,
                    },
                })
            }
        }
    }
}

impl From<EvmChainFormsError> for ChainFormsError {
    fn from(error: EvmChainFormsError) -> Self {
        error.into_family_error()
    }
}
