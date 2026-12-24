//! Static payload-cipher member declaration for checked-overflow `AES-256-CTR` (`64`-bit IV ‖ `64`-bit block counter, `2^68` addressable-byte extent) over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::piece_geometry`], [`protocol_products::capsule_and_key_forms`], [`protocol_products::compatibility_suite`], and [`cipher_port::declaration`].
//!
//! This folder of `concrete-cipher-aes-256-ctr` binds admitted pre-fold `Aes256CtrSettings` from [`crate::settings`] to the validated static `CipherMemberDeclaration` for `CipherIdentifier::Aes256Ctr` from [`cipher_port::declaration`] with zero sibling-concrete, vendor-cipher, algebraic-capability, or process-boundary dependencies.
//! Because `CR-01` and [`cipher_port::declaration`] fix `CipherIdentifier::Aes256Ctr` to the disjoint `64`-bit IV ‖ `64`-bit block-counter layout (`CounterLayout::SixtyFourIvSixtyFour`, `AES_CTR_64_64_MAX_ADDRESSABLE_BYTES` = `2^68` bytes = `256 EiB`) — avoiding the `64 GiB` deployment cap of a `32`-bit counter (`CounterLayout::NinetySixIvThirtyTwo`) while fresh per-piece-group `256`-bit keys keep one `64`-bit IV per deployment collision-safe — this declaration admits exclusively `CounterLayout::SixtyFourIvSixtyFour` forms and refuses every `CounterLayout::NinetySixIvThirtyTwo` form, every `96`-bit IV form, and every single-use IV allocation on read-path decryption.
//!
//! Requirements:
//! - `CR-01`
//!
//! Architectural surface and owned types:
//! - Fixed `CR-01` identity, layout, extent, custody, and posture constants binding upstream shared-product and port constants without duplicating magic widths:
//!   - Identity and layout constants: `AES_256_CTR_MEMBER_IDENTIFIER` (`CipherIdentifier::Aes256Ctr` from [`cipher_port::declaration`]), `AES_256_CTR_SUITE_PAYLOAD_CIPHER` (`SuitePayloadCipherIdentifier::Aes256Ctr` from [`protocol_products::compatibility_suite`]), and `AES_256_CTR_COUNTER_LAYOUT` (`CounterLayout::SixtyFourIvSixtyFour` from [`protocol_products::piece_geometry`]).
//!   - Key, IV, block, counter, extent, and slice bounds: `AES_256_CTR_KEY_BYTES` (`AES_256_PIECE_GROUP_KEY_BYTES` = `32_usize` from [`protocol_products::capsule_and_key_forms`], equal to `AES_256_KEY_BYTES`), `AES_256_CTR_IV_BYTES` (`AES_CTR_64_IV_BYTES` = `8_usize` from [`protocol_products::compatibility_suite`]), `AES_256_CTR_COUNTER_BLOCK_BYTES` (`AES_CTR_COUNTER_BLOCK_BYTES` = `16_usize` from [`cipher_port::declaration`]), `AES_256_CTR_BLOCK_BYTES` (`AES_CTR_BLOCK_BYTES` = `16_u32` from [`protocol_products::piece_geometry`], equal to `CIPHER_BLOCK_BYTES`), `AES_256_CTR_MAX_BLOCKS` (`AES_CTR_64_64_MAX_BLOCKS` = `1_u128 << 64`), `AES_256_CTR_MAX_COUNTER_VALUE` (`AES_CTR_64_64_MAX_COUNTER_VALUE` = `u64::MAX`), `AES_256_CTR_MAX_ADDRESSABLE_BYTES` (`AES_CTR_64_64_MAX_ADDRESSABLE_BYTES` = `1_u128 << 68`, `256 EiB`), `AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES` (`MAX_CIPHER_SLICE_BYTES` = `4_194_304_u32`, `4 MiB`), and `AES_256_CTR_IV_ENCODED_BYTES` (`CIPHER_IV_64_ENCODED_BYTES` = `75_usize`).
//!   - Secret and single-use custody constants: `AES_256_CTR_KEY_MATERIAL_KIND` (`SecretMaterialKind::PieceGroupKey` from [`boundary_wrappers::secret_wrapper`]), `AES_256_CTR_KEY_CUSTODY_CLASS` (`SecretCustodyClass::MemoryOnly` from [`boundary_wrappers::secret_wrapper`]), `AES_256_CTR_SINGLE_USE_IV_MATERIAL_KIND` (`PublicSingleUseMaterialKind::PayloadCipherIv` from [`boundary_wrappers::single_use_wrapper`]), `AES_256_CTR_SINGLE_USE_IV_SCOPE` (`SingleUseScope::Unscoped` from [`boundary_wrappers::single_use_wrapper`]), and `AES_256_CTR_SINGLE_USE_IV_FORM` (`SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PayloadCipherIv, declared_byte_length: CIPHER_IV_64_ENCODED_BYTES }` from [`boundary_wrappers::single_use_wrapper`]).
//!   - Inner-selection, effect, and crash-repetition posture constants: `AES_256_CTR_INNER_SELECTION_POLICY` (`CipherInnerSelectionPolicy::None`), `AES_256_CTR_EFFECT_POSTURE` (`CipherEffectPosture::PureInProcessTransform`), and `AES_256_CTR_CRASH_REPETITION` (`CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation`).
//! - Bound static concrete declaration value object `Aes256CtrDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero `Default` implementation, and zero public constructors outside `declare_aes_256_ctr`):
//!   - Holds private `settings: Aes256CtrSettings` from [`crate::settings`] alongside private `member_declaration: CipherMemberDeclaration` from [`cipher_port::declaration`] (equal to `CipherIdentifier::Aes256Ctr.declaration()`), so downstream `error`, `concrete`, and composition roots can obtain an `Aes256CtrDeclaration` only after pre-fold `admit_settings` and `CipherMemberDeclaration::try_new` validation succeed and cannot substitute a mismatched `CounterLayout::NinetySixIvThirtyTwo` declaration.
//!   - Read-only accessors: `const fn settings(&self) -> Aes256CtrSettings`, `const fn member(&self) -> CipherIdentifier`, `fn suite_payload_cipher(&self) -> SuitePayloadCipherIdentifier`, `fn member_declaration(&self) -> &CipherMemberDeclaration`, `fn into_member_declaration(self) -> CipherMemberDeclaration`, `fn counter_layout(&self) -> CounterLayout`, `const fn key_material_kind(&self) -> SecretMaterialKind`, `const fn key_custody_class(&self) -> SecretCustodyClass`, `const fn single_use_iv_form(&self) -> SingleUseFormDescriptor`, `fn inner_selection_policy(&self) -> CipherInnerSelectionPolicy`, `fn effect_posture(&self) -> CipherEffectPosture`, and `fn crash_repetition(&self) -> CipherCrashRepetitionBehavior`.
//!   - Capability admission predicates: `fn admits_counter_layout(&self, counter_layout: CounterLayout) -> bool`, `fn admits_piece_geometry_form(&self, form: PieceGeometryForm) -> bool`, `fn admits_iv_form(&self, form: CipherIvFormDescriptor) -> bool`, `fn admits_iv_slot_form(&self, operation: CipherOperation, form: CipherIvSlotFormDescriptor) -> bool`, `fn admits_single_use_iv_form(&self, operation: CipherOperation, form: SingleUseFormDescriptor) -> bool`, `fn admits_piece_group_key_form(&self, form: PieceGroupKeyFormDescriptor) -> bool`, `fn admits_key_slot_form(&self, form: CipherKeySlotFormDescriptor) -> bool`, `fn admits_key_custody(&self, material_kind: SecretMaterialKind, custody_class: SecretCustodyClass) -> bool`, and `fn admits_input_slice_form(&self, operation: CipherOperation, form: CipherSliceFormDescriptor) -> bool`.
//! - Four-slot trusted standalone declaration signature and owned types (`interface.rs`):
//!   - `DeclareAes256CtrDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): fieldless collaborator struct because constructing the static `AES-256-CTR` `CipherMemberDeclaration` is a pure synchronous in-memory operation calling zero ports, OS services, or inner families (`CipherInnerSelectionPolicy::None`).
//!   - `DeclareAes256CtrParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): fieldless params struct; this folder binds `CipherIdentifier::Aes256Ctr`, `SuitePayloadCipherIdentifier::Aes256Ctr`, and `CounterLayout::SixtyFourIvSixtyFour` directly rather than branching on a caller-supplied `CipherIdentifier` or `CounterLayout`, so adding further payload-cipher concrete packages requires zero edits to this package.
//!   - `DeclareAes256CtrPayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `{ pub settings: Aes256CtrSettings }` carrying the pre-fold admitted zero-setting value object from [`crate::settings`].
//!   - `DeclareAes256CtrSuccessReturn` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`): named success arm `{ pub declaration: Aes256CtrDeclaration }`.
//!   - `DeclareAes256CtrErrorReturn`: named alias `CipherDeclarationError` from [`cipher_port::declaration`], propagating any `CipherMemberDeclaration::try_new` invariant error unchanged without `unwrap`/`expect`/`panic` or single-variant wrapper indirection.
//!   - `DeclareAes256CtrReturn`: named two-arm outcome `Result<DeclareAes256CtrSuccessReturn, DeclareAes256CtrErrorReturn>`.
//!   - `DeclareAes256CtrFn`: named trusted function alias `fn(&DeclareAes256CtrDeps, DeclareAes256CtrParams, DeclareAes256CtrPayload) -> DeclareAes256CtrReturn`.
//!   - Primary exported function `declare_aes_256_ctr(deps: &DeclareAes256CtrDeps, params: DeclareAes256CtrParams, payload: DeclareAes256CtrPayload) -> DeclareAes256CtrReturn`: constructs `CipherMemberDeclarationConstructorParams` from this concrete's `CR-01` `64/64` constants and `BTreeSet` capability sets, validates through `CipherMemberDeclaration::try_new`, and returns `Ok(DeclareAes256CtrSuccessReturn { declaration })` (or propagates `CipherDeclarationError` intact).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `*Overrides` (`#[derive(Default)]`) and `build_*` builders for every owned struct: `DeclareAes256CtrDepsOverrides` / `build_declare_aes_256_ctr_deps`, `DeclareAes256CtrParamsOverrides` / `build_declare_aes_256_ctr_params`, `DeclareAes256CtrPayloadOverrides` / `build_declare_aes_256_ctr_payload` (defaulting `settings` via `build_aes_256_ctr_settings` from [`crate::settings`]), `Aes256CtrDeclarationOverrides` / `build_aes_256_ctr_declaration` (producing a valid `Aes256CtrDeclaration` through `declare_aes_256_ctr`), and `DeclareAes256CtrSuccessReturnOverrides` / `build_declare_aes_256_ctr_success_return`.
//!   - Function mock `mock_declare_aes_256_ctr` implementing `DeclareAes256CtrFn` with identical signature and zero extra parameters, returning `Ok(build_declare_aes_256_ctr_success_return(Default::default()))`.
//!
//! Branches (`declare_aes_256_ctr`):
//! - `BRANCH-DECLARE-AES-256-CTR-VALID`: Condition: `payload.settings` is an admitted `Aes256CtrSettings` value (`settings.member() == CipherIdentifier::Aes256Ctr`) supplied with `deps: &DeclareAes256CtrDeps` and `params: DeclareAes256CtrParams`.
//!   Decision: assembles `CipherMemberDeclarationConstructorParams` from this concrete's `CR-01` `AES-256-CTR` `64/64` constants and `BTreeSet` capability sets (`CipherIdentifier::Aes256Ctr`, `SuitePayloadCipherIdentifier::Aes256Ctr`, `AES_256_CTR_KEY_BYTES` `32`, `AES_256_CTR_BLOCK_BYTES` `16`, `CounterLayout::SixtyFourIvSixtyFour`, `AES_256_CTR_MAX_BLOCKS` `2^64`, `AES_256_CTR_MAX_COUNTER_VALUE` `u64::MAX`, `AES_256_CTR_MAX_ADDRESSABLE_BYTES` `2^68`, `AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES` `4 MiB`, all four `CounterLayout::SixtyFourIvSixtyFour` `PieceGeometryForm` variants, `{CipherIvFormDescriptor::SixtyFourBit}`, `Encrypt` `{MultiUseSixtyFourIvSixtyFour, SingleUseSixtyFourIvSixtyFour}` and `Decrypt` `{MultiUseSixtyFourIvSixtyFour}` IV slot forms, `{MultiUseSixtyFourIvSixtyFour, SingleUseSixtyFourIvSixtyFour}` `MemoryOnly` `PieceGroupKey` slot forms, and `Encrypt` `{PlaintextSixtyFourIvSixtyFour}` / `Decrypt` `{CiphertextSixtyFourIvSixtyFour}` input slice forms).
//!   Also binds all seven `CipherCrossSlotRelation::ALL` relations, all five canonical `CipherOutputInheritanceRule` mappings, `CipherInnerSelectionPolicy::None`, `CipherEffectPosture::PureInProcessTransform`, `CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation`, and `can_raise_post_admission_refusal: true`, validates through `CipherMemberDeclaration::try_new` (propagating `CipherDeclarationError` unchanged without `unwrap`/`expect`/`panic`), and pairs `(payload.settings, member_declaration)` into `Aes256CtrDeclaration`.
//!   Dependency: `Aes256CtrSettings::member` from [`crate::settings`], `CipherIdentifier::suite_payload_cipher` and `CipherMemberDeclaration::try_new` from [`cipher_port::declaration`].
//!   Outcome: returns `Ok(DeclareAes256CtrSuccessReturn { declaration })` where `declaration.settings() == payload.settings`, `declaration.member() == CipherIdentifier::Aes256Ctr`, `declaration.counter_layout() == CounterLayout::SixtyFourIvSixtyFour`, and `declaration.member_declaration() == &CipherIdentifier::Aes256Ctr.declaration()`.
//!
//! Branches (`Aes256CtrDeclaration` accessors: `settings`, `member`, `suite_payload_cipher`, `member_declaration`, `into_member_declaration`, `counter_layout`, `key_material_kind`, `key_custody_class`, `single_use_iv_form`, `inner_selection_policy`, `effect_posture`, and `crash_repetition`):
//! - `BRANCH-DECLARATION-ACCESSORS`: Condition: a bound `Aes256CtrDeclaration` is queried through any read-only scalar, custody, posture, or declaration accessor (`settings`, `member`, `suite_payload_cipher`, `member_declaration`, `into_member_declaration`, `counter_layout`, `key_material_kind`, `key_custody_class`, `single_use_iv_form`, `inner_selection_policy`, `effect_posture`, or `crash_repetition`).
//!   Decision: reads the private bound `Aes256CtrSettings`, `CipherMemberDeclaration`, or fixed `CR-01` custody constants directly without mutating state or exposing vendor or algebraic-capability types.
//!   Dependency: `Aes256CtrSettings::member` from [`crate::settings`] and `CipherMemberDeclaration` accessors from [`cipher_port::declaration`].
//!   Outcome: returns the exact bound `Aes256CtrSettings`, `CipherIdentifier::Aes256Ctr`, `SuitePayloadCipherIdentifier::Aes256Ctr`, `&CipherMemberDeclaration` or owned `CipherMemberDeclaration`, `CounterLayout::SixtyFourIvSixtyFour`, `SecretMaterialKind::PieceGroupKey`, `SecretCustodyClass::MemoryOnly`, `AES_256_CTR_SINGLE_USE_IV_FORM`, `CipherInnerSelectionPolicy::None`, `CipherEffectPosture::PureInProcessTransform`, or `CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation`.
//!
//! Branches (`Aes256CtrDeclaration::admits_counter_layout`):
//! - `BRANCH-ADMITS-COUNTER-LAYOUT-64-64`: Condition: `counter_layout == CounterLayout::SixtyFourIvSixtyFour`.
//!   Decision: delegates to `self.member_declaration.admits_counter_layout(counter_layout)`, admitting the `CR-01` disjoint `64`-bit IV ‖ `64`-bit block-counter layout (`2^68` addressable bytes, `256 EiB`).
//!   Dependency: `CipherMemberDeclaration::admits_counter_layout` from [`cipher_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSES-COUNTER-LAYOUT-96-32`: Condition: `counter_layout == CounterLayout::NinetySixIvThirtyTwo`.
//!   Decision: delegates to `self.member_declaration.admits_counter_layout(counter_layout)`, failing closed on the `64 GiB`-capped `96/32` layout because `CR-01` and `CipherIdentifier::Aes256Ctr.declaration()` fix this concrete to `CounterLayout::SixtyFourIvSixtyFour`.
//!   Dependency: `CipherMemberDeclaration::admits_counter_layout` from [`cipher_port::declaration`].
//!   Outcome: returns `false`.
//!
//! Branches (`Aes256CtrDeclaration::admits_piece_geometry_form`):
//! - `BRANCH-ADMITS-PIECE-GEOMETRY-FORM-64-64`: Condition: `form` is any of the four `CounterLayout::SixtyFourIvSixtyFour` variants of `PieceGeometryForm` (`FieldFrame` or `EvmAbi` across `ExtentWireWidth::{SixtyFour, TwoFiftySix}`).
//!   Decision: delegates to `self.member_declaration.admits_piece_geometry_form(form)` over the declaration's `BTreeSet<PieceGeometryForm>`.
//!   Dependency: `CipherMemberDeclaration::admits_piece_geometry_form` from [`cipher_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSES-PIECE-GEOMETRY-FORM-96-32`: Condition: `form` is any of the four `CounterLayout::NinetySixIvThirtyTwo` variants of `PieceGeometryForm`.
//!   Decision: delegates to `self.member_declaration.admits_piece_geometry_form(form)`, failing closed on `96/32` geometry forms.
//!   Dependency: `CipherMemberDeclaration::admits_piece_geometry_form` from [`cipher_port::declaration`].
//!   Outcome: returns `false`.
//!
//! Branches (`Aes256CtrDeclaration::admits_iv_form`):
//! - `BRANCH-ADMITS-IV-FORM-64-BIT`: Condition: `form == CipherIvFormDescriptor::SixtyFourBit` (`AES_256_CTR_IV_BYTES` `8`-byte IV, `AES_256_CTR_IV_ENCODED_BYTES` `75`-byte `V1` product).
//!   Decision: delegates to `self.member_declaration.admits_iv_form(form)`.
//!   Dependency: `CipherMemberDeclaration::admits_iv_form` from [`cipher_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSES-IV-FORM-96-BIT`: Condition: `form == CipherIvFormDescriptor::NinetySixBit` (`12`-byte IV, `79`-byte `V1` product).
//!   Decision: delegates to `self.member_declaration.admits_iv_form(form)`, failing closed on `96`-bit IV forms.
//!   Dependency: `CipherMemberDeclaration::admits_iv_form` from [`cipher_port::declaration`].
//!   Outcome: returns `false`.
//!
//! Branches (`Aes256CtrDeclaration::admits_iv_slot_form`):
//! - `BRANCH-ADMITS-IV-SLOT-FORM-ENCRYPT`: Condition: `operation == CipherOperation::Encrypt` and `form` is `CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour` or `CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour`.
//!   Decision: delegates to `self.member_declaration.admits_iv_slot_form(operation, form)`, admitting both multi-use deployment-stream IV reuse across slices and move-only single-use initial encryption IV allocation under `64/64`.
//!   Dependency: `CipherMemberDeclaration::admits_iv_slot_form` from [`cipher_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-ADMITS-IV-SLOT-FORM-DECRYPT`: Condition: `operation == CipherOperation::Decrypt` and `form == CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour`.
//!   Decision: delegates to `self.member_declaration.admits_iv_slot_form(operation, form)`, admitting solely reusable published deployment IV custody on read-path decryption under `64/64`.
//!   Dependency: `CipherMemberDeclaration::admits_iv_slot_form` from [`cipher_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSES-IV-SLOT-FORM`: Condition: `(operation == CipherOperation::Decrypt && form == CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour)` or `form` carries `CounterLayout::NinetySixIvThirtyTwo` (`MultiUseNinetySixIvThirtyTwo` or `SingleUseNinetySixIvThirtyTwo`) under either `CipherOperation`.
//!   Decision: delegates to `self.member_declaration.admits_iv_slot_form(operation, form)`, refusing single-use IV allocation on read-path decryption and refusing every `96/32` IV slot form.
//!   Dependency: `CipherMemberDeclaration::admits_iv_slot_form` from [`cipher_port::declaration`].
//!   Outcome: returns `false`.
//!
//! Branches (`Aes256CtrDeclaration::admits_single_use_iv_form`):
//! - `BRANCH-ADMITS-SINGLE-USE-IV-FORM-ENCRYPT`: Condition: `operation == CipherOperation::Encrypt` and `form == AES_256_CTR_SINGLE_USE_IV_FORM` (`SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PayloadCipherIv, declared_byte_length: CIPHER_IV_64_ENCODED_BYTES }`).
//!   Decision: exhaustive `match` on `operation` admits `Encrypt` and verifies exact equality with `AES_256_CTR_SINGLE_USE_IV_FORM` (`SingleUseScope::Unscoped`, `PublicSingleUseMaterialKind::PayloadCipherIv`, `75` bytes).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSES-SINGLE-USE-IV-FORM`: Condition: `operation == CipherOperation::Decrypt`, or `form != AES_256_CTR_SINGLE_USE_IV_FORM` (including `79`-byte `96/32` `PayloadCipherIv`, wrong `PublicSingleUseMaterialKind`, wrong byte length, or any secret-backed `SingleUseFormDescriptor`).
//!   Decision: exhaustive `match` on `operation` refuses single-use IV allocation on decryption and fails closed on any non-matching `SingleUseFormDescriptor`.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`Aes256CtrDeclaration::admits_piece_group_key_form`, `Aes256CtrDeclaration::admits_key_slot_form`, and `Aes256CtrDeclaration::admits_key_custody`):
//! - `BRANCH-ADMITS-KEY-FORM-AND-CUSTODY-64-64`: Condition: `admits_piece_group_key_form` receives `PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour`, `admits_key_slot_form` receives `CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour` or `CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour`, or `admits_key_custody` receives `(SecretMaterialKind::PieceGroupKey, SecretCustodyClass::MemoryOnly)`.
//!   Decision: exhaustively matches `PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour`, delegates `admits_key_slot_form` to `self.member_declaration.admits_key_slot_form(form)`, or verifies `(SecretMaterialKind::PieceGroupKey, SecretCustodyClass::MemoryOnly)` enforcing memory-only `256`-bit piece-group key custody.
//!   Dependency: `CipherMemberDeclaration::admits_key_slot_form` from [`cipher_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSES-KEY-FORM-OR-CUSTODY`: Condition: `admits_piece_group_key_form` receives `PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo`, `admits_key_slot_form` receives `CipherKeySlotFormDescriptor::MultiUseNinetySixIvThirtyTwo` or `CipherKeySlotFormDescriptor::SingleUseNinetySixIvThirtyTwo`, or `admits_key_custody` receives `SecretCustodyClass::CustodyProtected` or any `SecretMaterialKind` other than `SecretMaterialKind::PieceGroupKey`.
//!   Decision: fails closed on `96/32` piece-group key forms and on persistent or non-piece-group secret custody classifications.
//!   Dependency: `CipherMemberDeclaration::admits_key_slot_form` from [`cipher_port::declaration`].
//!   Outcome: returns `false`.
//!
//! Branches (`Aes256CtrDeclaration::admits_input_slice_form`):
//! - `BRANCH-ADMITS-INPUT-SLICE-FORM-MATCHING-OPERATION`: Condition: `(operation == CipherOperation::Encrypt && form == CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour)` or `(operation == CipherOperation::Decrypt && form == CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour)`.
//!   Decision: delegates to `self.member_declaration.admits_input_slice_form(operation, form)`, admitting plaintext slices on `Encrypt` and ciphertext slices on `Decrypt` under `64/64`.
//!   Dependency: `CipherMemberDeclaration::admits_input_slice_form` from [`cipher_port::declaration`].
//!   Outcome: returns `true`.
//! - `BRANCH-REFUSES-INPUT-SLICE-FORM-MISMATCH`: Condition: swapped payload kind (`CiphertextSixtyFourIvSixtyFour` on `Encrypt`, `PlaintextSixtyFourIvSixtyFour` on `Decrypt`) or any `CounterLayout::NinetySixIvThirtyTwo` slice form (`PlaintextNinetySixIvThirtyTwo`, `CiphertextNinetySixIvThirtyTwo`) under either `CipherOperation`.
//!   Decision: delegates to `self.member_declaration.admits_input_slice_form(operation, form)`, failing closed on mismatched payload kinds and `96/32` slice forms.
//!   Dependency: `CipherMemberDeclaration::admits_input_slice_form` from [`cipher_port::declaration`].
//!   Outcome: returns `false`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_predicates;

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use cipher_port::declaration::{
    CipherCrashRepetitionBehavior, CipherCrossSlotRelation, CipherEffectPosture, CipherIdentifier,
    CipherInheritedProperty, CipherInnerSelectionPolicy, CipherInputSlot, CipherIvFormDescriptor,
    CipherIvSlotFormDescriptor, CipherKeySlotFormDescriptor, CipherMemberDeclaration,
    CipherMemberDeclarationConstructorParams, CipherOperation, CipherOutputInheritanceRule,
    CipherOutputSlot, CipherSliceFormDescriptor,
};
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::compatibility_suite::SuitePayloadCipherIdentifier;
use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};

use crate::settings::Aes256CtrSettings;

pub use self::interface::{
    AES_256_CTR_BLOCK_BYTES, AES_256_CTR_COUNTER_BLOCK_BYTES, AES_256_CTR_COUNTER_LAYOUT,
    AES_256_CTR_CRASH_REPETITION, AES_256_CTR_EFFECT_POSTURE, AES_256_CTR_INNER_SELECTION_POLICY,
    AES_256_CTR_IV_BYTES, AES_256_CTR_IV_ENCODED_BYTES, AES_256_CTR_KEY_BYTES,
    AES_256_CTR_KEY_CUSTODY_CLASS, AES_256_CTR_KEY_MATERIAL_KIND,
    AES_256_CTR_MAX_ADDRESSABLE_BYTES, AES_256_CTR_MAX_BLOCKS, AES_256_CTR_MAX_COUNTER_VALUE,
    AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES, AES_256_CTR_MEMBER_IDENTIFIER,
    AES_256_CTR_SINGLE_USE_IV_FORM, AES_256_CTR_SINGLE_USE_IV_MATERIAL_KIND,
    AES_256_CTR_SINGLE_USE_IV_SCOPE, AES_256_CTR_SUITE_PAYLOAD_CIPHER, Aes256CtrDeclaration,
    DeclareAes256CtrDeps, DeclareAes256CtrErrorReturn, DeclareAes256CtrFn, DeclareAes256CtrParams,
    DeclareAes256CtrPayload, DeclareAes256CtrReturn, DeclareAes256CtrSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    Aes256CtrDeclarationOverrides, DeclareAes256CtrDepsOverrides, DeclareAes256CtrParamsOverrides,
    DeclareAes256CtrPayloadOverrides, DeclareAes256CtrSuccessReturnOverrides,
    build_aes_256_ctr_declaration, build_declare_aes_256_ctr_deps,
    build_declare_aes_256_ctr_params, build_declare_aes_256_ctr_payload,
    build_declare_aes_256_ctr_success_return, mock_declare_aes_256_ctr,
};

impl Aes256CtrDeclaration {
    /// Returns the bound pre-fold admitted [`Aes256CtrSettings`] (`CR-01`).
    #[must_use]
    pub const fn settings(&self) -> Aes256CtrSettings {
        self.settings
    }

    /// Returns the bound [`CipherIdentifier::Aes256Ctr`] member identifier (`CR-01`).
    #[must_use]
    pub const fn member(&self) -> CipherIdentifier {
        self.settings.member()
    }

    /// Returns the bound [`SuitePayloadCipherIdentifier::Aes256Ctr`] (`CR-01`).
    #[must_use]
    pub fn suite_payload_cipher(&self) -> SuitePayloadCipherIdentifier {
        self.member_declaration.suite_payload_cipher()
    }

    /// Borrows the validated static [`CipherMemberDeclaration`] (`CR-01`).
    #[must_use]
    pub fn member_declaration(&self) -> &CipherMemberDeclaration {
        &self.member_declaration
    }

    /// Consumes this concrete declaration and returns its validated [`CipherMemberDeclaration`]
    /// (`CR-01`).
    #[must_use]
    pub fn into_member_declaration(self) -> CipherMemberDeclaration {
        self.member_declaration
    }

    /// Returns the governing `64/64` [`CounterLayout`] (`CR-01`).
    #[must_use]
    pub fn counter_layout(&self) -> CounterLayout {
        self.member_declaration.counter_layout()
    }

    /// Returns the fixed [`SecretMaterialKind::PieceGroupKey`] classification (`CR-01`).
    #[must_use]
    pub const fn key_material_kind(&self) -> SecretMaterialKind {
        AES_256_CTR_KEY_MATERIAL_KIND
    }

    /// Returns the fixed [`SecretCustodyClass::MemoryOnly`] custody classification (`CR-01`).
    #[must_use]
    pub const fn key_custody_class(&self) -> SecretCustodyClass {
        AES_256_CTR_KEY_CUSTODY_CLASS
    }

    /// Returns the fixed `64`-bit [`SingleUseFormDescriptor`] admitted for initial encryption IV
    /// allocation (`CR-01`).
    #[must_use]
    pub const fn single_use_iv_form(&self) -> SingleUseFormDescriptor {
        AES_256_CTR_SINGLE_USE_IV_FORM
    }

    /// Returns the fixed [`CipherInnerSelectionPolicy::None`] inner-selection policy (`CR-01`).
    #[must_use]
    pub fn inner_selection_policy(&self) -> CipherInnerSelectionPolicy {
        self.member_declaration.inner_selection_policy()
    }

    /// Returns the fixed [`CipherEffectPosture::PureInProcessTransform`] effect posture (`CR-01`).
    #[must_use]
    pub fn effect_posture(&self) -> CipherEffectPosture {
        self.member_declaration.effect_posture()
    }

    /// Returns the fixed [`CipherCrashRepetitionBehavior::DeterministicIdempotentRecomputation`]
    /// crash-repetition posture (`CR-01`).
    #[must_use]
    pub fn crash_repetition(&self) -> CipherCrashRepetitionBehavior {
        self.member_declaration.crash_repetition_behavior()
    }

    /// Returns `true` exclusively for [`CounterLayout::SixtyFourIvSixtyFour`] (`CR-01`).
    #[must_use]
    pub fn admits_counter_layout(&self, counter_layout: CounterLayout) -> bool {
        self.member_declaration
            .admits_counter_layout(counter_layout)
    }

    /// Returns `true` exclusively for the four `64/64` [`PieceGeometryForm`] variants (`CR-01`).
    #[must_use]
    pub fn admits_piece_geometry_form(&self, form: PieceGeometryForm) -> bool {
        self.member_declaration.admits_piece_geometry_form(form)
    }

    /// Returns `true` exclusively for [`CipherIvFormDescriptor::SixtyFourBit`] (`CR-01`).
    #[must_use]
    pub fn admits_iv_form(&self, form: CipherIvFormDescriptor) -> bool {
        self.member_declaration.admits_iv_form(form)
    }

    /// Returns `true` when `form` is admitted for `operation` under the `64/64` counter layout
    /// (`CR-01`).
    #[must_use]
    pub fn admits_iv_slot_form(
        &self,
        operation: CipherOperation,
        form: CipherIvSlotFormDescriptor,
    ) -> bool {
        self.member_declaration.admits_iv_slot_form(operation, form)
    }

    /// Returns `true` exclusively on [`CipherOperation::Encrypt`] with
    /// [`AES_256_CTR_SINGLE_USE_IV_FORM`] (`CR-01`).
    #[must_use]
    pub fn admits_single_use_iv_form(
        &self,
        operation: CipherOperation,
        form: SingleUseFormDescriptor,
    ) -> bool {
        match operation {
            CipherOperation::Encrypt => form == AES_256_CTR_SINGLE_USE_IV_FORM,
            CipherOperation::Decrypt => false,
        }
    }

    /// Returns `true` exclusively for [`PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour`]
    /// (`CR-01`).
    #[must_use]
    pub fn admits_piece_group_key_form(&self, form: PieceGroupKeyFormDescriptor) -> bool {
        match form {
            PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour => true,
            PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo => false,
        }
    }

    /// Returns `true` exclusively for `64/64` [`CipherKeySlotFormDescriptor`] variants (`CR-01`).
    #[must_use]
    pub fn admits_key_slot_form(&self, form: CipherKeySlotFormDescriptor) -> bool {
        self.member_declaration.admits_key_slot_form(form)
    }

    /// Returns `true` exclusively for `(SecretMaterialKind::PieceGroupKey, SecretCustodyClass::MemoryOnly)`
    /// (`CR-01`).
    #[must_use]
    pub fn admits_key_custody(
        &self,
        material_kind: SecretMaterialKind,
        custody_class: SecretCustodyClass,
    ) -> bool {
        material_kind == AES_256_CTR_KEY_MATERIAL_KIND
            && custody_class == AES_256_CTR_KEY_CUSTODY_CLASS
    }

    /// Returns `true` exclusively for `PlaintextSixtyFourIvSixtyFour` on
    /// [`CipherOperation::Encrypt`] and `CiphertextSixtyFourIvSixtyFour` on
    /// [`CipherOperation::Decrypt`] (`CR-01`).
    #[must_use]
    pub fn admits_input_slice_form(
        &self,
        operation: CipherOperation,
        form: CipherSliceFormDescriptor,
    ) -> bool {
        self.member_declaration
            .admits_input_slice_form(operation, form)
    }
}

/// Constructs and validates the static `CR-01` `AES-256-CTR` `64/64` [`Aes256CtrDeclaration`] from
/// pre-fold admitted [`Aes256CtrSettings`], delegating full declaration invariant validation to
/// [`CipherMemberDeclaration::try_new`] (`CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: CR-01, BRANCH-DECLARE-AES-256-CTR-VALID, BRANCH-ADMITS-COUNTER-LAYOUT-64-64, BRANCH-REFUSES-COUNTER-LAYOUT-96-32, BRANCH-ADMITS-PIECE-GEOMETRY-FORM-64-64, BRANCH-REFUSES-PIECE-GEOMETRY-FORM-96-32, BRANCH-ADMITS-IV-FORM-64-BIT, BRANCH-REFUSES-IV-FORM-96-BIT, BRANCH-ADMITS-IV-SLOT-FORM-ENCRYPT, BRANCH-ADMITS-IV-SLOT-FORM-DECRYPT, BRANCH-REFUSES-IV-SLOT-FORM, BRANCH-ADMITS-SINGLE-USE-IV-FORM-ENCRYPT, BRANCH-REFUSES-SINGLE-USE-IV-FORM, BRANCH-ADMITS-KEY-FORM-AND-CUSTODY-64-64, BRANCH-REFUSES-KEY-FORM-OR-CUSTODY, BRANCH-ADMITS-INPUT-SLICE-FORM-MATCHING-OPERATION, BRANCH-REFUSES-INPUT-SLICE-FORM-MISMATCH
/// // Contract: declare_aes_256_ctr returns an Aes256CtrDeclaration admitting exclusively 64/64 layout, piece-geometry, IV, IV-slot, Encrypt single-use IV, MemoryOnly piece-group key, and operation-matched slice forms while failing closed on 96/32 and mismatched forms.
/// // Arrange: admit empty JSON {} settings and call declare_aes_256_ctr.
/// // Act: evaluate every capability admission predicate across admitted 64/64 inputs and refused 96/32 or mismatched inputs.
/// // Assert: every admitted 64/64 form returns true and every refused 96/32, Decrypt single-use IV, persistent-custody, or swapped slice form returns false.
/// use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretMaterialKind};
/// use cipher_port::declaration::{
///     CipherIvFormDescriptor, CipherIvSlotFormDescriptor, CipherKeySlotFormDescriptor,
///     CipherOperation, CipherSliceFormDescriptor,
/// };
/// use concrete_cipher_aes_256_ctr::declaration::{
///     AES_256_CTR_SINGLE_USE_IV_FORM, DeclareAes256CtrDeps, DeclareAes256CtrParams,
///     DeclareAes256CtrPayload, declare_aes_256_ctr,
/// };
/// use concrete_cipher_aes_256_ctr::settings::{
///     AdmitSettingsDeps, AdmitSettingsParams, admit_settings,
/// };
/// use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
/// use protocol_products::piece_geometry::{CounterLayout, ExtentWireWidth, PieceGeometryForm};
///
/// // Arrange
/// let settings = admit_settings(
///     &AdmitSettingsDeps {},
///     AdmitSettingsParams {},
///     serde_json::json!({}),
/// )?
/// .settings;
/// let declaration = declare_aes_256_ctr(
///     &DeclareAes256CtrDeps {},
///     DeclareAes256CtrParams {},
///     DeclareAes256CtrPayload { settings },
/// )?
/// .declaration;
///
/// // Act
/// let layout_64_admitted = declaration.admits_counter_layout(CounterLayout::SixtyFourIvSixtyFour);
/// let layout_96_admitted = declaration.admits_counter_layout(CounterLayout::NinetySixIvThirtyTwo);
/// let geom_64_admitted = declaration.admits_piece_geometry_form(PieceGeometryForm::FieldFrame {
///     counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///     extent_width: ExtentWireWidth::SixtyFour,
/// });
/// let geom_96_admitted = declaration.admits_piece_geometry_form(PieceGeometryForm::FieldFrame {
///     counter_layout: CounterLayout::NinetySixIvThirtyTwo,
///     extent_width: ExtentWireWidth::SixtyFour,
/// });
/// let iv_64_admitted = declaration.admits_iv_form(CipherIvFormDescriptor::SixtyFourBit);
/// let iv_96_admitted = declaration.admits_iv_form(CipherIvFormDescriptor::NinetySixBit);
/// let encrypt_single_use_slot = declaration.admits_iv_slot_form(
///     CipherOperation::Encrypt,
///     CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
/// );
/// let decrypt_multi_use_slot = declaration.admits_iv_slot_form(
///     CipherOperation::Decrypt,
///     CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
/// );
/// let decrypt_single_use_slot = declaration.admits_iv_slot_form(
///     CipherOperation::Decrypt,
///     CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
/// );
/// let encrypt_single_use_iv = declaration.admits_single_use_iv_form(
///     CipherOperation::Encrypt,
///     AES_256_CTR_SINGLE_USE_IV_FORM,
/// );
/// let decrypt_single_use_iv = declaration.admits_single_use_iv_form(
///     CipherOperation::Decrypt,
///     AES_256_CTR_SINGLE_USE_IV_FORM,
/// );
/// let key_64_admitted =
///     declaration.admits_piece_group_key_form(PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour);
/// let key_96_admitted =
///     declaration.admits_piece_group_key_form(PieceGroupKeyFormDescriptor::NinetySixIvThirtyTwo);
/// let key_slot_64_admitted =
///     declaration.admits_key_slot_form(CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour);
/// let key_slot_96_admitted =
///     declaration.admits_key_slot_form(CipherKeySlotFormDescriptor::MultiUseNinetySixIvThirtyTwo);
/// let key_custody_memory_only = declaration.admits_key_custody(
///     SecretMaterialKind::PieceGroupKey,
///     SecretCustodyClass::MemoryOnly,
/// );
/// let key_custody_protected = declaration.admits_key_custody(
///     SecretMaterialKind::PieceGroupKey,
///     SecretCustodyClass::CustodyProtected,
/// );
/// let encrypt_plaintext_slice = declaration.admits_input_slice_form(
///     CipherOperation::Encrypt,
///     CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
/// );
/// let decrypt_ciphertext_slice = declaration.admits_input_slice_form(
///     CipherOperation::Decrypt,
///     CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
/// );
/// let encrypt_ciphertext_slice = declaration.admits_input_slice_form(
///     CipherOperation::Encrypt,
///     CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
/// );
///
/// // Assert
/// assert!(layout_64_admitted);
/// assert!(!layout_96_admitted);
/// assert!(geom_64_admitted);
/// assert!(!geom_96_admitted);
/// assert!(iv_64_admitted);
/// assert!(!iv_96_admitted);
/// assert!(encrypt_single_use_slot);
/// assert!(decrypt_multi_use_slot);
/// assert!(!decrypt_single_use_slot);
/// assert!(encrypt_single_use_iv);
/// assert!(!decrypt_single_use_iv);
/// assert!(key_64_admitted);
/// assert!(!key_96_admitted);
/// assert!(key_slot_64_admitted);
/// assert!(!key_slot_96_admitted);
/// assert!(key_custody_memory_only);
/// assert!(!key_custody_protected);
/// assert!(encrypt_plaintext_slice);
/// assert!(decrypt_ciphertext_slice);
/// assert!(!encrypt_ciphertext_slice);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn declare_aes_256_ctr(
    deps: &DeclareAes256CtrDeps,
    params: DeclareAes256CtrParams,
    payload: DeclareAes256CtrPayload,
) -> DeclareAes256CtrReturn {
    let DeclareAes256CtrDeps {} = *deps;
    let DeclareAes256CtrParams {} = params;

    let identifier = payload.settings.member();
    let suite_payload_cipher = identifier.suite_payload_cipher();

    let member_declaration =
        CipherMemberDeclaration::try_new(CipherMemberDeclarationConstructorParams {
            identifier,
            suite_payload_cipher,
            key_byte_length: AES_256_CTR_KEY_BYTES,
            block_byte_length: AES_256_CTR_BLOCK_BYTES,
            counter_layout: AES_256_CTR_COUNTER_LAYOUT,
            max_blocks: AES_256_CTR_MAX_BLOCKS,
            max_counter_value: AES_256_CTR_MAX_COUNTER_VALUE,
            max_addressable_bytes: AES_256_CTR_MAX_ADDRESSABLE_BYTES,
            max_slice_payload_bytes: AES_256_CTR_MAX_SLICE_PAYLOAD_BYTES,
            accepted_piece_geometry_forms: BTreeSet::from([
                PieceGeometryForm::FieldFrame {
                    counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                    extent_width: ExtentWireWidth::SixtyFour,
                },
                PieceGeometryForm::FieldFrame {
                    counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                    extent_width: ExtentWireWidth::TwoFiftySix,
                },
                PieceGeometryForm::EvmAbi {
                    counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                    extent_width: ExtentWireWidth::SixtyFour,
                },
                PieceGeometryForm::EvmAbi {
                    counter_layout: AES_256_CTR_COUNTER_LAYOUT,
                    extent_width: ExtentWireWidth::TwoFiftySix,
                },
            ]),
            accepted_iv_forms: BTreeSet::from([CipherIvFormDescriptor::SixtyFourBit]),
            accepted_encrypt_iv_slot_forms: BTreeSet::from([
                CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
            ]),
            accepted_decrypt_iv_slot_forms: BTreeSet::from([
                CipherIvSlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
            ]),
            accepted_key_slot_forms: BTreeSet::from([
                CipherKeySlotFormDescriptor::MultiUseSixtyFourIvSixtyFour,
                CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
            ]),
            accepted_encrypt_input_slice_forms: BTreeSet::from([
                CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
            ]),
            accepted_decrypt_input_slice_forms: BTreeSet::from([
                CipherSliceFormDescriptor::CiphertextSixtyFourIvSixtyFour,
            ]),
            required_cross_slot_relations: CipherCrossSlotRelation::ALL.into_iter().collect(),
            output_inheritance_rules: BTreeSet::from([
                CipherOutputInheritanceRule {
                    output_slot: CipherOutputSlot::OutputSlice,
                    property: CipherInheritedProperty::CounterLayout,
                    source_input_slot: CipherInputSlot::InputSlice,
                },
                CipherOutputInheritanceRule {
                    output_slot: CipherOutputSlot::OutputSlice,
                    property: CipherInheritedProperty::DeploymentIdentity,
                    source_input_slot: CipherInputSlot::InputSlice,
                },
                CipherOutputInheritanceRule {
                    output_slot: CipherOutputSlot::OutputSlice,
                    property: CipherInheritedProperty::GroupSliceSpan,
                    source_input_slot: CipherInputSlot::InputSlice,
                },
                CipherOutputInheritanceRule {
                    output_slot: CipherOutputSlot::CommittedInitializationVector,
                    property: CipherInheritedProperty::CounterLayout,
                    source_input_slot: CipherInputSlot::InitializationVector,
                },
                CipherOutputInheritanceRule {
                    output_slot: CipherOutputSlot::CommittedInitializationVector,
                    property: CipherInheritedProperty::DeploymentIdentity,
                    source_input_slot: CipherInputSlot::InitializationVector,
                },
            ]),
            inner_selection_policy: AES_256_CTR_INNER_SELECTION_POLICY,
            effect_posture: AES_256_CTR_EFFECT_POSTURE,
            crash_repetition_behavior: AES_256_CTR_CRASH_REPETITION,
            can_raise_post_admission_refusal: true,
        })?;

    Ok(DeclareAes256CtrSuccessReturn {
        declaration: Aes256CtrDeclaration {
            settings: payload.settings,
            member_declaration,
        },
    })
}

const _: DeclareAes256CtrFn = declare_aes_256_ctr;
