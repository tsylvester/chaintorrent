//! Pre-run DAG fold and on-receipt payload-cipher counter-layout, geometry-alignment, addressable-extent, initialization-vector custody, and piece-group key-form acceptance function over [`crate::declaration`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This folder owns the single `cipher-port` family acceptance function (`accept_cipher_forms`) and distinct pre-run composition-refusal surface (`CipherCompositionRefusal`), with zero process-boundary, concrete, algebraic-capability, or vendor dependencies and zero dependency on `cipher-port/error` or `cipher-port/port`.
//! Pre-run composition refusals stay a separate type from runtime family `CipherError` values so `plan-orchestrator/fold` rejects incompatible member declarations, compatibility-statement geometry bindings, counter layouts, initialization-vector and key custody modes, single-use wrapper scopes, and cross-slot DAG provenance before constructing non-service-reading collaborators or performing any side effect, while `cipher-port/call` and `concrete-cipher-aes-256-ctr` invoke `accept_cipher_forms` on received slot form descriptors ahead of `decode_receipt` and map any receipt form mismatch into a runtime `ValueRefusal` (`ReceiptFormRefusal`) returning unconsumed move-only single-use piece-group key and initialization-vector wrappers by move.
//! Every decision and computed output form in `accept_cipher_forms` is derived strictly from `CipherMemberDeclaration`, `CipherPlanParams`, closed input slot form descriptors, optional compatibility-statement suite expectations, and optional DAG provenance tokens — never reading runtime payload bytes — enforcing `CounterLayout::SixtyFourIvSixtyFour` (`64`-bit deployment IV concatenated as disjoint fields with a `64`-bit checked-overflow block counter addressing `2^64` `16`-byte blocks `0..=u64::MAX`, `2^68` bytes `256 EiB`, selected over `96/32` whose `64 GiB` ceiling truncates large deployments while fresh `256`-bit per-piece-group keys keep one `64`-bit IV per deployment stream collision-safe).
//! It binds member declarations, plan parameters, operation-gated `CipherIvCustodyMode` (`MultiUseDeployment` across `Encrypt`/`Decrypt` versus `SingleUseAllocation` solely on `Encrypt`), `CipherKeyCustodyMode`, input and output slots, cross-slot relations, output-inheritance rules, and IV, IV-slot, key-slot, and slice form descriptors from [`crate::declaration`], memory-only `SecretMaterialKind::PieceGroupKey` `SecretFormDescriptor` invariants from [`boundary_wrappers::secret_wrapper`], and move-only `SingleUseScope::Unscoped` key custody plus `PublicSingleUseMaterialKind::PayloadCipherIv` single-use encryption IV custody from [`boundary_wrappers::single_use_wrapper`].
//! It further binds `DeploymentIdFormDescriptor` DAG lineage from [`protocol_products::deployment_identity`], `CounterLayout`, `PieceGeometryForm`, `GroupIndexForm`, and `16`-byte block / `2^68`-byte extent bounds from [`protocol_products::piece_geometry`], `32`-byte `PieceGroupKeyFormDescriptor` (`161`-byte versioned wrapper width) from [`protocol_products::capsule_and_key_forms`], and `SuitePayloadCipherIdentifier`, `SuiteCanonicalCodecIdentifier`, `SuiteExtentWireWidthIdentifier`, and `64`/`96`-bit IV byte-width constants from [`protocol_products::compatibility_suite`].
//!
//! Requirements:
//! - `IC-05`
//! - `CR-01`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Non-zero DAG provenance token and cross-slot lineage value objects (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `CipherProvenanceId` (private `id: std::num::NonZeroU64`, constructed exclusively via `CipherProvenanceId::try_new(params: CipherProvenanceIdConstructorParams) -> CipherProvenanceIdTryNewReturn` where `CipherProvenanceIdTryNewReturn = Result<CipherProvenanceId, CipherCompositionRefusal>` over `CipherProvenanceIdConstructorParams { pub raw_id: u64 }`, refusing `0_u64` so zero-initialized or cleared provenance fields fail closed rather than falsely equating unrelated upstream DAG stages, and exposing `const fn get(self) -> u64`).
//!   - `CipherDagProvenance` (`pub deployment_id_form: DeploymentIdFormDescriptor`, `pub group_index_form: GroupIndexForm`, `pub piece_geometry_source: CipherProvenanceId`, `pub iv_deployment_source: CipherProvenanceId`, `pub key_deployment_source: CipherProvenanceId`, `pub slice_deployment_source: CipherProvenanceId`, `pub key_group_index_source: CipherProvenanceId`, `pub slice_group_index_source: CipherProvenanceId`, `pub slice_geometry_window_source: CipherProvenanceId`), supplied as `Some` by `plan-orchestrator/fold` to check cross-slot `DeploymentId`, `GroupIndex`, and `PieceGeometry` window provenance before execution and as `None` on pre-decode runtime receipt validation where decoded value agreement is enforced post-decode as a `ValueRefusal`.
//!   - `CipherOutputSliceProvenance` (`pub output_slot: CipherOutputSlot`, `pub deployment_id_form: DeploymentIdFormDescriptor`, `pub group_index_form: GroupIndexForm`, `pub deployment_source: CipherProvenanceId`, `pub group_index_source: CipherProvenanceId`, `pub geometry_window_source: CipherProvenanceId`), propagating inherited `CipherInputSlot::InputSlice` lineage onto `CipherOutputSlot::OutputSlice` whenever `dag_provenance` is `Some`.
//!   - `CipherCommittedIvProvenance` (`pub output_slot: CipherOutputSlot`, `pub deployment_id_form: DeploymentIdFormDescriptor`, `pub deployment_source: CipherProvenanceId`), propagating inherited `CipherInputSlot::InitializationVector` `DeploymentId` lineage onto `CipherOutputSlot::CommittedInitializationVector` whenever `iv_custody_mode == CipherIvCustodyMode::SingleUseAllocation` (on `CipherOperation::Encrypt`) and `dag_provenance` is `Some`.
//! - Compatibility-statement and hash-card geometry expectation record (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`):
//!   - `CipherSuiteExpectations` (`pub payload_cipher: SuitePayloadCipherIdentifier`, `pub geometry_codec: SuiteCanonicalCodecIdentifier`, `pub geometry_extent_width: SuiteExtentWireWidthIdentifier` over [`protocol_products::compatibility_suite`]), supplied as `Some` during pre-run compatibility-statement and hash-card fold admission (`IC-05`) to bind `SuitePayloadCipherIdentifier` and verify `PieceGeometryForm` wire-codec (`FieldFrame` vs `EvmAbi`) and extent-width (`SixtyFour` vs `TwoFiftySix`) agreement, and as `None` on standalone stage receipt validation governed by `CipherMemberDeclaration` and `CipherPlanParams` alone.
//! - Four-slot family acceptance signature, input/output records, and direct two-arm return alias (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, plus `Copy` on `AcceptCipherFormsDeps`, `AcceptCipherFormsPayload`, and `CipherAcceptedOutputForms`, returning `Result<CipherAcceptedOutputForms, CipherCompositionRefusal>` directly with no per-function return wrapper):
//!   - `AcceptCipherFormsDeps` (also `Default`; fieldless `pub struct AcceptCipherFormsDeps {}` holding zero collaborator handles because acceptance is a pure deterministic synchronous descriptor check invoking zero ports).
//!   - `AcceptCipherFormsParams` (`pub declaration: CipherMemberDeclaration`, `pub plan_params: CipherPlanParams`, `pub suite_expectations: Option<CipherSuiteExpectations>`).
//!   - `AcceptCipherFormsPayload` (`pub piece_geometry_form: PieceGeometryForm`, `pub iv_slot_form: CipherIvSlotFormDescriptor`, `pub iv_form: CipherIvFormDescriptor`, `pub declared_iv_single_use_form: Option<SingleUseFormDescriptor>`, `pub key_slot_form: CipherKeySlotFormDescriptor`, `pub piece_group_key_form: PieceGroupKeyFormDescriptor`, `pub declared_key_secret_form: Option<SecretFormDescriptor>`, `pub declared_key_single_use_form: Option<SingleUseFormDescriptor>`, `pub input_slice_form: CipherSliceFormDescriptor`, `pub dag_provenance: Option<CipherDagProvenance>`):
//!     - `iv_slot_form` and `declared_iv_single_use_form` are governed by `params.plan_params.operation` and `params.plan_params.iv_custody_mode`: `CipherIvCustodyMode::SingleUseAllocation` is admitted solely on `CipherOperation::Encrypt` (refused on `CipherOperation::Decrypt`, where read-path decryption consumes the published deployment IV), requiring `declared_iv_single_use_form` to equal `Some(payload.iv_form.single_use_form_descriptor())` (`SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PayloadCipherIv, declared_byte_length }`) so single-consumer deployment IV allocation commits once and emits its reusable `CipherIvProduct` successor, whereas `CipherIvCustodyMode::MultiUseDeployment` requires `declared_iv_single_use_form == None` across multi-slice encryption and read-path decryption.
//!     - `declared_key_secret_form` and `declared_key_single_use_form` are optional (`None` on receipt of `PieceGroupKeyProduct` or `SingleUsePieceGroupKeyProduct` whose inner `SecretWrapper` and `SingleUseWrapper` remain private behind `PieceGroupKeyFormDescriptor`; `Some` when upstream DAG declarations expose wrapper descriptors) and fail closed against non-`PieceGroupKey`, non-`MemoryOnly`, wrong-width (`!= PIECE_GROUP_KEY_ENCODED_BYTES` `161`), unexpected single-use under `MultiUseInMemory`, or mis-scoped (`!= SingleUseScope::Unscoped`) wrappers.
//!   - `CipherAcceptedOutputForms`:
//!     - Admitted member, suite, plan, geometry, and IV forms: `pub member: CipherIdentifier`, `pub suite_payload_cipher: SuitePayloadCipherIdentifier`, `pub operation: CipherOperation`, `pub counter_layout: CounterLayout`, `pub iv_custody_mode: CipherIvCustodyMode`, `pub key_custody_mode: CipherKeyCustodyMode`, `pub accepted_piece_geometry_form: PieceGeometryForm`, `pub accepted_iv_slot_form: CipherIvSlotFormDescriptor`, `pub accepted_iv_form: CipherIvFormDescriptor`, `pub accepted_iv_byte_length: usize` (`AES_CTR_64_IV_BYTES` `8` or `AES_CTR_96_IV_BYTES` `12`), `pub accepted_iv_single_use_form: Option<SingleUseFormDescriptor>`, and `pub consumes_single_use_initialization_vector: bool`.
//!     - Admitted piece-group key and input-slice receipt-decoder forms: `pub accepted_key_slot_form: CipherKeySlotFormDescriptor`, `pub accepted_piece_group_key_form: PieceGroupKeyFormDescriptor`, `pub accepted_key_byte_length: usize` (`AES_256_KEY_BYTES` `32`), `pub accepted_key_wrapper_secret_form: SecretFormDescriptor` (`SecretFormDescriptor::PieceGroupKey { declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES }`), `pub accepted_key_view_secret_form: SecretFormDescriptor` (`SecretFormDescriptor::PieceGroupKey { declared_byte_length: AES_256_KEY_BYTES }`), `pub accepted_key_single_use_form: Option<SingleUseFormDescriptor>`, `pub consumes_single_use_piece_group_key: bool`, and `pub accepted_input_slice_form: CipherSliceFormDescriptor`.
//!     - Computed output-slice form and inheritance rules: `pub emitted_output_slice_form: CipherSliceFormDescriptor` and `pub output_inheritance_rules: [CipherOutputInheritanceRule; 3]` (fixed 3-slot table ordered strictly by ascending `CipherInheritedProperty::ALL` — `[CounterLayout, DeploymentIdentity, GroupSliceSpan]` — with zero repeated properties, inherited by `CipherOutputSlot::OutputSlice` from `CipherInputSlot::InputSlice`).
//!     - Computed committed-IV form and inheritance rules: `pub emitted_committed_iv_form: Option<CipherIvFormDescriptor>` (`Some(accepted_iv_form)` under `CipherOperation::Encrypt` with `CipherIvCustodyMode::SingleUseAllocation`; `None` under `CipherIvCustodyMode::MultiUseDeployment`) and `pub committed_iv_inheritance_rules: Option<[CipherOutputInheritanceRule; 2]>` (`Some` fixed 2-slot table ordered strictly by ascending `CipherInheritedProperty` — `[CounterLayout, DeploymentIdentity]` — inherited by `CipherOutputSlot::CommittedInitializationVector` from `CipherInputSlot::InitializationVector` when `SingleUseAllocation`; `None` when `MultiUseDeployment`).
//!     - Checked-overflow counter/extent ceilings and inherited DAG lineage: `pub block_byte_length: u32` (`CIPHER_BLOCK_BYTES` / `AES_CTR_BLOCK_BYTES` `16`), `pub max_blocks: u128` (`AES_CTR_64_64_MAX_BLOCKS` `1_u128 << 64` on `SixtyFourIvSixtyFour`), `pub max_counter_value: u64` (`AES_CTR_64_64_MAX_COUNTER_VALUE` `u64::MAX` on `SixtyFourIvSixtyFour`), `pub max_addressable_bytes: u128` (`AES_CTR_64_64_MAX_ADDRESSABLE_BYTES` `1_u128 << 68` `256 EiB` on `SixtyFourIvSixtyFour`), `pub max_slice_payload_bytes: u32` (`<= MAX_CIPHER_SLICE_BYTES` `4 MiB`), `pub emitted_output_provenance: Option<CipherOutputSliceProvenance>`, and `pub emitted_committed_iv_provenance: Option<CipherCommittedIvProvenance>`.
//!   - Return alias, function signature alias, and acceptance entrypoint: `pub type AcceptCipherFormsReturn = Result<CipherAcceptedOutputForms, CipherCompositionRefusal>;`, `pub type AcceptCipherFormsFn = fn(&AcceptCipherFormsDeps, AcceptCipherFormsParams, AcceptCipherFormsPayload) -> AcceptCipherFormsReturn;`, and `pub fn accept_cipher_forms(deps: &AcceptCipherFormsDeps, params: AcceptCipherFormsParams, payload: AcceptCipherFormsPayload) -> AcceptCipherFormsReturn`.
//! - Uniquely owned secret-free thread-safe composition refusal `CipherCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `std::fmt::Display`, `std::error::Error`, `Send + Sync + 'static`, holding typed closed identifiers and form descriptors with zero `String`/`&str` slot names, zero `Arc`/`Rc` handles, and zero raw secret bytes):
//!   - Provenance-token, member-layout, and compatibility-suite geometry refusal variants: `ZeroProvenanceIdentifier`, `PlanCounterLayoutUnsupportedByMember { member: CipherIdentifier, declared_layout: CounterLayout, planned_layout: CounterLayout }`, `SuiteGeometryCodecConflict { expected_codec: SuiteCanonicalCodecIdentifier, actual_geometry_form: PieceGeometryForm }`, and `SuiteGeometryExtentWidthConflict { expected_extent_width: SuiteExtentWireWidthIdentifier, actual_geometry_form: PieceGeometryForm }`.
//!   - Slot counter-layout, geometry, and initialization-vector descriptor/custody refusal variants: `SlotCounterLayoutConflict { slot: CipherInputSlot, relation: CipherCrossSlotRelation, expected_layout: CounterLayout, actual_layout: CounterLayout }`, `UnacceptedPieceGeometryForm { member: CipherIdentifier, slot: CipherInputSlot, actual_form: PieceGeometryForm }`, `IvCustodyUnsupportedForOperation { operation: CipherOperation, slot: CipherInputSlot, relation: CipherCrossSlotRelation, custody_mode: CipherIvCustodyMode }`, `IvSlotDescriptorDisagreement { slot: CipherInputSlot, iv_slot_form: CipherIvSlotFormDescriptor, iv_form: CipherIvFormDescriptor }`, `IvCustodyConflict { slot: CipherInputSlot, relation: CipherCrossSlotRelation, expected_custody: CipherIvCustodyMode, actual_custody: CipherIvCustodyMode }`, and `UnacceptedIvSlotForm { member: CipherIdentifier, operation: CipherOperation, slot: CipherInputSlot, actual_form: CipherIvSlotFormDescriptor }`.
//!   - Initialization-vector single-use wrapper refusal variants: `UnexpectedSingleUseIvWrapper { slot: CipherInputSlot, custody_mode: CipherIvCustodyMode, actual_single_use_form: SingleUseFormDescriptor }`, `MissingSingleUseIvWrapper { slot: CipherInputSlot, custody_mode: CipherIvCustodyMode, expected_single_use_form: SingleUseFormDescriptor }`, and `IvSingleUseWrapperFormMismatch { slot: CipherInputSlot, expected_single_use_form: SingleUseFormDescriptor, actual_single_use_form: SingleUseFormDescriptor }`.
//!   - Piece-group key descriptor, custody, and member-admission refusal variants: `KeySlotDescriptorDisagreement { slot: CipherInputSlot, key_slot_form: CipherKeySlotFormDescriptor, piece_group_key_form: PieceGroupKeyFormDescriptor }`, `KeyCustodyConflict { slot: CipherInputSlot, relation: CipherCrossSlotRelation, expected_custody: CipherKeyCustodyMode, actual_custody: CipherKeyCustodyMode }`, and `UnacceptedKeySlotForm { member: CipherIdentifier, slot: CipherInputSlot, actual_form: CipherKeySlotFormDescriptor }`.
//!   - Key wrapper and input-slice payload-kind refusal variants: `KeySecretWrapperFormMismatch { slot: CipherInputSlot, expected_secret_form: SecretFormDescriptor, actual_secret_form: SecretFormDescriptor }`, `UnexpectedSingleUseKeyWrapper { slot: CipherInputSlot, custody_mode: CipherKeyCustodyMode, actual_single_use_form: SingleUseFormDescriptor }`, `KeySingleUseWrapperFormMismatch { slot: CipherInputSlot, expected_single_use_form: SingleUseFormDescriptor, actual_single_use_form: SingleUseFormDescriptor }`, and `InputSlicePayloadKindConflict { operation: CipherOperation, slot: CipherInputSlot, relation: CipherCrossSlotRelation, expected_kind: CipherSlicePayloadKind, actual_kind: CipherSlicePayloadKind, actual_form: CipherSliceFormDescriptor }`.
//!   - Cross-slot DAG provenance refusal variants: `DeploymentProvenanceConflict { relation: CipherCrossSlotRelation, deployment_id_form: DeploymentIdFormDescriptor, iv_source: CipherProvenanceId, key_source: CipherProvenanceId, slice_source: CipherProvenanceId }`, `GroupIndexProvenanceConflict { relation: CipherCrossSlotRelation, group_index_form: GroupIndexForm, key_group_source: CipherProvenanceId, slice_group_source: CipherProvenanceId }`, and `GeometryWindowProvenanceConflict { relation: CipherCrossSlotRelation, piece_geometry_form: PieceGeometryForm, geometry_slot_source: CipherProvenanceId, slice_window_source: CipherProvenanceId }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `*Overrides` and `build_*` builders for `CipherProvenanceIdConstructorParams`, `CipherProvenanceId`, `CipherDagProvenance`, `CipherOutputSliceProvenance`, `CipherCommittedIvProvenance`, `CipherSuiteExpectations`, `AcceptCipherFormsDeps`, `AcceptCipherFormsParams`, `AcceptCipherFormsPayload`, and `CipherAcceptedOutputForms` (defaulting to valid `CipherIdentifier::Aes256Ctr.declaration()` `CounterLayout::SixtyFourIvSixtyFour` `CipherIvCustodyMode::MultiUseDeployment` `CipherKeyCustodyMode::MultiUseInMemory` forms), plus standalone function mock `mock_accept_cipher_forms` implementing `AcceptCipherFormsFn`.
//!
//! Branches (`CipherProvenanceId::try_new` and `CipherProvenanceId::get`):
//! - `BRANCH-PROVENANCE-ID-ZERO-REFUSED`: Condition: `CipherProvenanceId::try_new(params)` receives `params.raw_id == 0_u64` (`std::num::NonZeroU64::new(params.raw_id)` yields `None`).
//!   Decision: non-zero provenance-token guard refuses `0_u64` so zero-initialized or cleared DAG provenance fields fail closed rather than equating unrelated upstream producers.
//!   Dependency: `std::num::NonZeroU64::new`.
//!   Outcome: returns `Err(CipherCompositionRefusal::ZeroProvenanceIdentifier)`.
//! - `BRANCH-PROVENANCE-ID-VALID`: Condition: `CipherProvenanceId::try_new(params)` receives `params.raw_id >= 1_u64` (`std::num::NonZeroU64::new(params.raw_id)` yields `Some(id)`), or an admitted `CipherProvenanceId` is queried via `get(self)`.
//!   Decision: constructs `CipherProvenanceId` holding `id` on `try_new` and projects `self.id.get()` on `get`.
//!   Dependency: `std::num::NonZeroU64::new` and `std::num::NonZeroU64::get`.
//!   Outcome: returns `Ok(CipherProvenanceId)` from `try_new` or the exact non-zero `u64` from `get`.
//!
//! Branches (`CipherCompositionRefusal::fmt` and `CipherCompositionRefusal::source`):
//! - `BRANCH-REFUSAL-DISPLAY-AND-SOURCE`: Condition: any closed variant of `CipherCompositionRefusal` is formatted via `std::fmt::Display::fmt` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats canonical identifier `name()` spellings, form-descriptor diagnostics, and non-zero `CipherProvenanceId::get()` values with zero raw secret bytes, and returns `None` from `Error::source` because every composition refusal originates directly in `cipher-port/acceptance`.
//!   Dependency: identifier and descriptor `name()` methods from [`crate::declaration`], [`protocol_products::deployment_identity`], [`protocol_products::piece_geometry`], [`protocol_products::capsule_and_key_forms`], and [`protocol_products::compatibility_suite`], `SecretFormDescriptor::fmt` from [`boundary_wrappers::secret_wrapper`], `SingleUseFormDescriptor::fmt` from [`boundary_wrappers::single_use_wrapper`], and `CipherProvenanceId::get`.
//!   Outcome: writes a secret-free diagnostic string returning `std::fmt::Result` on `Display::fmt` and returns `None` on `Error::source`.
//!
//! Branches (`accept_cipher_forms`):
//! - `BRANCH-ACCEPT-PLAN-LAYOUT-UNSUPPORTED`: Condition: `!params.declaration.admits_counter_layout(params.plan_params.counter_layout)` (for example `CipherIdentifier::Aes256Ctr.declaration()` declaring `CounterLayout::SixtyFourIvSixtyFour` while `params.plan_params.counter_layout` requests `CounterLayout::NinetySixIvThirtyTwo`).
//!   Decision: member counter-layout admission check refuses stage plans whose `CounterLayout` disagrees with the selected member declaration before inspecting input slot descriptors (`Aes256Ctr` admits solely `64`-bit IV ‖ `64`-bit checked-overflow block counter addressing `2^68` bytes).
//!   Dependency: `CipherMemberDeclaration::admits_counter_layout`, `CipherMemberDeclaration::identifier`, and `CipherMemberDeclaration::counter_layout` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::PlanCounterLayoutUnsupportedByMember { member: params.declaration.identifier(), declared_layout: params.declaration.counter_layout(), planned_layout: params.plan_params.counter_layout })`.
//! - `BRANCH-ACCEPT-SUITE-GEOMETRY-CODEC-CONFLICT`: Condition: `params.declaration` admits `params.plan_params.counter_layout`, `params.suite_expectations` is `Some(suite)` (matching `suite.payload_cipher` exhaustively against `SuitePayloadCipherIdentifier::Aes256Ctr` and `params.declaration.suite_payload_cipher()`), and `suite.geometry_codec.to_piece_geometry_wire_encoding() != payload.piece_geometry_form.wire_encoding()`.
//!   Decision: compatibility-statement canonical-codec check refuses `PieceGeometryForm` wire encodings (`FieldFrame` vs `EvmAbi`) that disagree with `suite.geometry_codec` ahead of collaborator construction (`IC-05`).
//!   Dependency: `SuiteCanonicalCodecIdentifier::to_piece_geometry_wire_encoding` from [`protocol_products::compatibility_suite`] and `PieceGeometryForm::wire_encoding` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(CipherCompositionRefusal::SuiteGeometryCodecConflict { expected_codec: suite.geometry_codec, actual_geometry_form: payload.piece_geometry_form })`.
//! - `BRANCH-ACCEPT-SUITE-GEOMETRY-EXTENT-WIDTH-CONFLICT`: Condition: member counter layout and any `suite.geometry_codec` match, `params.suite_expectations` is `Some(suite)`, and `suite.geometry_extent_width.to_extent_wire_width() != payload.piece_geometry_form.extent_width()`.
//!   Decision: deployment hash-card extent wire-width check refuses `PieceGeometryForm` extent widths (`SixtyFour` vs `TwoFiftySix`) that disagree with `suite.geometry_extent_width` (`IC-05`).
//!   Dependency: `SuiteExtentWireWidthIdentifier::to_extent_wire_width` from [`protocol_products::compatibility_suite`] and `PieceGeometryForm::extent_width` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(CipherCompositionRefusal::SuiteGeometryExtentWidthConflict { expected_extent_width: suite.geometry_extent_width, actual_geometry_form: payload.piece_geometry_form })`.
//! - `BRANCH-ACCEPT-GEOMETRY-COUNTER-LAYOUT-CONFLICT`: Condition: member counter layout and any `suite_expectations` pass, and `payload.piece_geometry_form.counter_layout() != params.plan_params.counter_layout`.
//!   Decision: cross-slot counter-layout uniformity check (`CipherCrossSlotRelation::UniformCounterLayout`) refuses `CipherInputSlot::PieceGeometry` descriptors whose `CounterLayout` disagrees with `params.plan_params.counter_layout`.
//!   Dependency: `PieceGeometryForm::counter_layout` from [`protocol_products::piece_geometry`].
//!   Outcome: returns `Err(CipherCompositionRefusal::SlotCounterLayoutConflict { slot: CipherInputSlot::PieceGeometry, relation: CipherCrossSlotRelation::UniformCounterLayout, expected_layout: params.plan_params.counter_layout, actual_layout: payload.piece_geometry_form.counter_layout() })`.
//! - `BRANCH-ACCEPT-GEOMETRY-FORM-UNACCEPTED`: Condition: `payload.piece_geometry_form.counter_layout() == params.plan_params.counter_layout` (with any `suite_expectations` satisfied), and `!params.declaration.admits_piece_geometry_form(payload.piece_geometry_form)`.
//!   Decision: member slot-admission check refuses `PieceGeometryForm` variants excluded from `params.declaration`'s accepted geometry forms.
//!   Dependency: `CipherMemberDeclaration::admits_piece_geometry_form` and `CipherMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::UnacceptedPieceGeometryForm { member: params.declaration.identifier(), slot: CipherInputSlot::PieceGeometry, actual_form: payload.piece_geometry_form })`.
//! - `BRANCH-ACCEPT-IV-CUSTODY-OPERATION-DISALLOWED`: Condition: `CipherInputSlot::PieceGeometry` passes, and `!params.plan_params.operation.admits_iv_custody_mode(params.plan_params.iv_custody_mode)` (`params.plan_params.operation == CipherOperation::Decrypt` with `params.plan_params.iv_custody_mode == CipherIvCustodyMode::SingleUseAllocation`).
//!   Decision: operation IV-custody guard (`CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation`) refuses `CipherIvCustodyMode::SingleUseAllocation` on `CipherOperation::Decrypt` because read-path decryption consumes the published deployment IV (`MultiUseDeployment`) rather than allocating or committing a single-use encryption nonce.
//!   Dependency: `CipherOperation::admits_iv_custody_mode` and `CipherIvCustodyMode::is_admitted_for_operation` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::IvCustodyUnsupportedForOperation { operation: params.plan_params.operation, slot: CipherInputSlot::InitializationVector, relation: CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation, custody_mode: params.plan_params.iv_custody_mode })`.
//! - `BRANCH-ACCEPT-IV-SLOT-DESCRIPTOR-DISAGREEMENT`: Condition: `PieceGeometry` and operation IV-custody checks pass, and `payload.iv_slot_form.iv_form() != payload.iv_form`.
//!   Decision: IV-slot descriptor consistency check refuses mismatched `CipherIvSlotFormDescriptor` and `CipherIvFormDescriptor` pairings ahead of counter-layout and custody checks.
//!   Dependency: `CipherIvSlotFormDescriptor::iv_form` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::IvSlotDescriptorDisagreement { slot: CipherInputSlot::InitializationVector, iv_slot_form: payload.iv_slot_form, iv_form: payload.iv_form })`.
//! - `BRANCH-ACCEPT-IV-COUNTER-LAYOUT-CONFLICT`: Condition: `payload.iv_slot_form.iv_form() == payload.iv_form`, and `payload.iv_form.counter_layout() != params.plan_params.counter_layout` (equivalently `payload.iv_slot_form.counter_layout() != params.plan_params.counter_layout` or `!params.declaration.admits_iv_form(payload.iv_form)` across `8`-byte `AES_CTR_64_IV_BYTES` `SixtyFourBit` vs `12`-byte `AES_CTR_96_IV_BYTES` `NinetySixBit`).
//!   Decision: cross-slot counter-layout uniformity check (`CipherCrossSlotRelation::UniformCounterLayout`) refuses `CipherInputSlot::InitializationVector` descriptors whose `CounterLayout` and IV byte width disagree with `params.plan_params.counter_layout`.
//!   Dependency: `CipherIvFormDescriptor::counter_layout`, `CipherIvSlotFormDescriptor::counter_layout`, `CipherPlanParams::expected_iv_form`, and `CipherMemberDeclaration::admits_iv_form` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::SlotCounterLayoutConflict { slot: CipherInputSlot::InitializationVector, relation: CipherCrossSlotRelation::UniformCounterLayout, expected_layout: params.plan_params.counter_layout, actual_layout: payload.iv_form.counter_layout() })`.
//! - `BRANCH-ACCEPT-IV-CUSTODY-CONFLICT`: Condition: `payload.iv_slot_form` and `payload.iv_form` match `params.plan_params.counter_layout`, and `payload.iv_slot_form.custody_mode() != params.plan_params.iv_custody_mode`.
//!   Decision: IV-custody plan-agreement check (`CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation`) refuses `MultiUseDeployment` IV forms on `SingleUseAllocation` plans and `SingleUseAllocation` IV forms on `MultiUseDeployment` plans.
//!   Dependency: `CipherIvSlotFormDescriptor::custody_mode` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::IvCustodyConflict { slot: CipherInputSlot::InitializationVector, relation: CipherCrossSlotRelation::IvCustodyMatchesPlanAndOperation, expected_custody: params.plan_params.iv_custody_mode, actual_custody: payload.iv_slot_form.custody_mode() })`.
//! - `BRANCH-ACCEPT-IV-SLOT-FORM-UNACCEPTED`: Condition: `payload.iv_slot_form` matches `params.plan_params.expected_iv_slot_form()`, and `!params.declaration.admits_iv_slot_form(params.plan_params.operation, payload.iv_slot_form)`.
//!   Decision: member slot-admission check refuses `CipherIvSlotFormDescriptor` variants excluded from `params.declaration`'s accepted IV-slot forms for `params.plan_params.operation`.
//!   Dependency: `CipherMemberDeclaration::admits_iv_slot_form` and `CipherMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::UnacceptedIvSlotForm { member: params.declaration.identifier(), operation: params.plan_params.operation, slot: CipherInputSlot::InitializationVector, actual_form: payload.iv_slot_form })`.
//! - `BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-IV-WRAPPER`: Condition: `payload.iv_slot_form` is admitted by `params.declaration` under `params.plan_params.iv_custody_mode == CipherIvCustodyMode::MultiUseDeployment`, and `payload.declared_iv_single_use_form` is `Some(actual_single_use_form)`.
//!   Decision: multi-use deployment IV custody guard refuses uncommitted move-only `SingleUseFormDescriptor` wrappers when the stage plan declares `CipherIvCustodyMode::MultiUseDeployment` across multi-slice encryption or read-path decryption.
//!   Dependency: `CipherIvCustodyMode::is_single_use` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::UnexpectedSingleUseIvWrapper { slot: CipherInputSlot::InitializationVector, custody_mode: CipherIvCustodyMode::MultiUseDeployment, actual_single_use_form })`.
//! - `BRANCH-ACCEPT-MISSING-SINGLE-USE-IV-WRAPPER`: Condition: `payload.iv_slot_form` is admitted by `params.declaration` under `params.plan_params.iv_custody_mode == CipherIvCustodyMode::SingleUseAllocation` (on `CipherOperation::Encrypt`), and `payload.declared_iv_single_use_form` is `None`.
//!   Decision: single-use IV allocation guard refuses absent `SingleUseFormDescriptor` metadata when `params.plan_params.iv_custody_mode` declares `CipherIvCustodyMode::SingleUseAllocation`.
//!   Dependency: `CipherIvCustodyMode::is_single_use` and `CipherIvFormDescriptor::single_use_form_descriptor` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::MissingSingleUseIvWrapper { slot: CipherInputSlot::InitializationVector, custody_mode: CipherIvCustodyMode::SingleUseAllocation, expected_single_use_form: payload.iv_form.single_use_form_descriptor() })`.
//! - `BRANCH-ACCEPT-IV-SINGLE-USE-FORM-MISMATCH`: Condition: `payload.iv_slot_form` is admitted by `params.declaration` under `params.plan_params.iv_custody_mode == CipherIvCustodyMode::SingleUseAllocation` (on `CipherOperation::Encrypt`), `payload.declared_iv_single_use_form` is `Some(actual_single_use_form)`, and `actual_single_use_form != payload.iv_form.single_use_form_descriptor()` (`SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::PayloadCipherIv, declared_byte_length: payload.iv_form.encoded_byte_length() }`).
//!   Decision: single-use IV scope, material, and width guard refuses secret-backed, scoped, non-`PayloadCipherIv`, or wrong-width (`!= CIPHER_IV_64_ENCODED_BYTES` `75` / `CIPHER_IV_96_ENCODED_BYTES` `79`) single-use wrappers ahead of receipt decoding.
//!   Dependency: `CipherIvFormDescriptor::single_use_form_descriptor` and `CipherIvFormDescriptor::encoded_byte_length` from [`crate::declaration`] and `SingleUseFormDescriptor` projections from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(CipherCompositionRefusal::IvSingleUseWrapperFormMismatch { slot: CipherInputSlot::InitializationVector, expected_single_use_form: payload.iv_form.single_use_form_descriptor(), actual_single_use_form })`.
//! - `BRANCH-ACCEPT-KEY-SLOT-DESCRIPTOR-DISAGREEMENT`: Condition: `PieceGeometry` and `InitializationVector` slots pass, and `payload.key_slot_form.piece_group_key_form() != payload.piece_group_key_form`.
//!   Decision: key-slot descriptor consistency check refuses mismatched `CipherKeySlotFormDescriptor` and `PieceGroupKeyFormDescriptor` pairings ahead of counter-layout and custody checks.
//!   Dependency: `CipherKeySlotFormDescriptor::piece_group_key_form` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::KeySlotDescriptorDisagreement { slot: CipherInputSlot::PieceGroupKey, key_slot_form: payload.key_slot_form, piece_group_key_form: payload.piece_group_key_form })`.
//! - `BRANCH-ACCEPT-KEY-COUNTER-LAYOUT-CONFLICT`: Condition: `payload.key_slot_form.piece_group_key_form() == payload.piece_group_key_form`, and `payload.key_slot_form.counter_layout() != params.plan_params.counter_layout` (equivalently `payload.piece_group_key_form.counter_layout() != params.plan_params.counter_layout`).
//!   Decision: cross-slot counter-layout uniformity check (`CipherCrossSlotRelation::UniformCounterLayout`) refuses `CipherInputSlot::PieceGroupKey` forms whose `CounterLayout` disagrees with `params.plan_params.counter_layout`.
//!   Dependency: `CipherKeySlotFormDescriptor::counter_layout` from [`crate::declaration`] and `PieceGroupKeyFormDescriptor::counter_layout` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(CipherCompositionRefusal::SlotCounterLayoutConflict { slot: CipherInputSlot::PieceGroupKey, relation: CipherCrossSlotRelation::UniformCounterLayout, expected_layout: params.plan_params.counter_layout, actual_layout: payload.key_slot_form.counter_layout() })`.
//! - `BRANCH-ACCEPT-KEY-CUSTODY-CONFLICT`: Condition: `payload.key_slot_form` and `payload.piece_group_key_form` match `params.plan_params.counter_layout`, and `payload.key_slot_form.custody_mode() != params.plan_params.key_custody_mode`.
//!   Decision: key-custody plan-agreement check (`CipherCrossSlotRelation::KeyCustodyMatchesPlan`) refuses `MultiUseInMemory` key forms on `SingleUseMoveOnly` plans and `SingleUseMoveOnly` key forms on `MultiUseInMemory` plans.
//!   Dependency: `CipherKeySlotFormDescriptor::custody_mode` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::KeyCustodyConflict { slot: CipherInputSlot::PieceGroupKey, relation: CipherCrossSlotRelation::KeyCustodyMatchesPlan, expected_custody: params.plan_params.key_custody_mode, actual_custody: payload.key_slot_form.custody_mode() })`.
//! - `BRANCH-ACCEPT-KEY-SLOT-FORM-UNACCEPTED`: Condition: `payload.key_slot_form` matches `params.plan_params.expected_key_slot_form()`, and `!params.declaration.admits_key_slot_form(payload.key_slot_form)`.
//!   Decision: member slot-admission check refuses `CipherKeySlotFormDescriptor` variants excluded from `params.declaration`'s accepted key-slot forms.
//!   Dependency: `CipherMemberDeclaration::admits_key_slot_form` and `CipherMemberDeclaration::identifier` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::UnacceptedKeySlotForm { member: params.declaration.identifier(), slot: CipherInputSlot::PieceGroupKey, actual_form: payload.key_slot_form })`.
//! - `BRANCH-ACCEPT-KEY-SECRET-FORM-MISMATCH`: Condition: `payload.key_slot_form` is admitted by `params.declaration`, `payload.declared_key_secret_form` is `Some(actual_secret_form)`, and `actual_secret_form != SecretFormDescriptor::PieceGroupKey { declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES }` (`SecretMaterialKind::PieceGroupKey`, `SecretCustodyClass::MemoryOnly`, `161`-byte versioned wrapper width).
//!   Decision: secret-wrapper custody guard refuses custody-protected secrets, non-`PieceGroupKey` material kinds (such as raw `DerivedKeyMaterial` or `DecryptedCredential`), and mismatched wrapper byte lengths ahead of key decoding.
//!   Dependency: `SecretFormDescriptor::material_kind`, `SecretFormDescriptor::custody_class`, and `SecretFormDescriptor::declared_byte_length` from [`boundary_wrappers::secret_wrapper`] and `PIECE_GROUP_KEY_ENCODED_BYTES` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Err(CipherCompositionRefusal::KeySecretWrapperFormMismatch { slot: CipherInputSlot::PieceGroupKey, expected_secret_form: SecretFormDescriptor::PieceGroupKey { declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES }, actual_secret_form })`.
//! - `BRANCH-ACCEPT-UNEXPECTED-SINGLE-USE-KEY-WRAPPER`: Condition: key-slot and secret-wrapper checks pass, `params.plan_params.key_custody_mode == CipherKeyCustodyMode::MultiUseInMemory`, and `payload.declared_key_single_use_form` is `Some(actual_single_use_form)`.
//!   Decision: multi-use key custody check refuses move-only `SingleUseFormDescriptor` wrappers when the stage plan declares multi-use in-memory `PieceGroupKeyProduct` reuse across coexisting parameter sets.
//!   Dependency: `CipherKeyCustodyMode::is_single_use` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::UnexpectedSingleUseKeyWrapper { slot: CipherInputSlot::PieceGroupKey, custody_mode: CipherKeyCustodyMode::MultiUseInMemory, actual_single_use_form })`.
//! - `BRANCH-ACCEPT-KEY-SINGLE-USE-FORM-MISMATCH`: Condition: key-slot and secret-wrapper checks pass, `params.plan_params.key_custody_mode == CipherKeyCustodyMode::SingleUseMoveOnly`, `payload.declared_key_single_use_form` is `Some(actual_single_use_form)`, and `actual_single_use_form != SingleUseFormDescriptor::Unscoped { secret_form: SecretFormDescriptor::PieceGroupKey { declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES } }`.
//!   Decision: single-use key scope and material guard refuses `AssetScoped`, `EntitlementScoped`, or `PublicUnscoped` single-use wrappers and any inner `SecretFormDescriptor` other than `161`-byte `MemoryOnly` `PieceGroupKey`.
//!   Dependency: `SingleUseFormDescriptor::scope`, `SingleUseFormDescriptor::payload_kind`, and `SingleUseFormDescriptor::secret_form` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Err(CipherCompositionRefusal::KeySingleUseWrapperFormMismatch { slot: CipherInputSlot::PieceGroupKey, expected_single_use_form: SingleUseFormDescriptor::Unscoped { secret_form: SecretFormDescriptor::PieceGroupKey { declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES } }, actual_single_use_form })`.
//! - `BRANCH-ACCEPT-SLICE-COUNTER-LAYOUT-CONFLICT`: Condition: `PieceGeometry`, `InitializationVector`, and `PieceGroupKey` slots pass, and `payload.input_slice_form.counter_layout() != params.plan_params.counter_layout`.
//!   Decision: cross-slot counter-layout uniformity check (`CipherCrossSlotRelation::UniformCounterLayout`) refuses `CipherInputSlot::InputSlice` descriptors whose `CounterLayout` disagrees with `params.plan_params.counter_layout`.
//!   Dependency: `CipherSliceFormDescriptor::counter_layout` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::SlotCounterLayoutConflict { slot: CipherInputSlot::InputSlice, relation: CipherCrossSlotRelation::UniformCounterLayout, expected_layout: params.plan_params.counter_layout, actual_layout: payload.input_slice_form.counter_layout() })`.
//! - `BRANCH-ACCEPT-SLICE-PAYLOAD-KIND-CONFLICT`: Condition: `payload.input_slice_form.counter_layout() == params.plan_params.counter_layout`, and `payload.input_slice_form.payload_kind() != params.plan_params.operation.input_slice_kind()` (equivalently `payload.input_slice_form != params.plan_params.expected_input_slice_form()` or `!params.declaration.admits_input_slice_form(params.plan_params.operation, payload.input_slice_form)`).
//!   Decision: operation payload-kind check (`CipherCrossSlotRelation::InputSliceKindMatchesOperation`) refuses `Ciphertext` slice forms on `CipherOperation::Encrypt` and `Plaintext` slice forms on `CipherOperation::Decrypt`.
//!   Dependency: `CipherSliceFormDescriptor::payload_kind`, `CipherOperation::input_slice_kind`, `CipherPlanParams::expected_input_slice_form`, and `CipherMemberDeclaration::admits_input_slice_form` from [`crate::declaration`].
//!   Outcome: returns `Err(CipherCompositionRefusal::InputSlicePayloadKindConflict { operation: params.plan_params.operation, slot: CipherInputSlot::InputSlice, relation: CipherCrossSlotRelation::InputSliceKindMatchesOperation, expected_kind: params.plan_params.operation.input_slice_kind(), actual_kind: payload.input_slice_form.payload_kind(), actual_form: payload.input_slice_form })`.
//! - `BRANCH-ACCEPT-DEPLOYMENT-PROVENANCE-CONFLICT`: Condition: all four input slot descriptors pass, `payload.dag_provenance` is `Some(provenance)` (matching `provenance.deployment_id_form` exhaustively over `DeploymentIdFormDescriptor::CanonicalBytes64`), and `provenance.iv_deployment_source != provenance.key_deployment_source` or `provenance.key_deployment_source != provenance.slice_deployment_source`.
//!   Decision: DAG fold cross-slot deployment-identity provenance check (`CipherCrossSlotRelation::MatchingDeploymentIdentity`) refuses plans wiring an initialization vector, piece-group key, and input slice from distinct upstream `DeploymentId` lineages (`IC-05`).
//!   Dependency: `CipherProvenanceId::eq` and exhaustive `match` over `DeploymentIdFormDescriptor` from [`protocol_products::deployment_identity`].
//!   Outcome: returns `Err(CipherCompositionRefusal::DeploymentProvenanceConflict { relation: CipherCrossSlotRelation::MatchingDeploymentIdentity, deployment_id_form: provenance.deployment_id_form, iv_source: provenance.iv_deployment_source, key_source: provenance.key_deployment_source, slice_source: provenance.slice_deployment_source })`.
//! - `BRANCH-ACCEPT-GROUP-INDEX-PROVENANCE-CONFLICT`: Condition: all four input slot descriptors pass, `payload.dag_provenance` is `Some(provenance)` with uniform `DeploymentId` provenance across `InitializationVector`, `PieceGroupKey`, and `InputSlice`, and `provenance.key_group_index_source != provenance.slice_group_index_source`.
//!   Decision: DAG fold cross-slot group-index provenance check (`CipherCrossSlotRelation::MatchingPieceGroupIndex`) refuses plans wiring a `PieceGroupKey` and an `InputSlice` from distinct upstream `GroupIndex` lineages (`IC-05`, `CR-01`).
//!   Dependency: `CipherProvenanceId::eq`.
//!   Outcome: returns `Err(CipherCompositionRefusal::GroupIndexProvenanceConflict { relation: CipherCrossSlotRelation::MatchingPieceGroupIndex, group_index_form: provenance.group_index_form, key_group_source: provenance.key_group_index_source, slice_group_source: provenance.slice_group_index_source })`.
//! - `BRANCH-ACCEPT-GEOMETRY-WINDOW-PROVENANCE-CONFLICT`: Condition: all four input slot descriptors pass, `payload.dag_provenance` is `Some(provenance)` with uniform `DeploymentId` and `GroupIndex` provenance, and `provenance.slice_geometry_window_source != provenance.piece_geometry_source`.
//!   Decision: DAG fold cross-slot geometry-window provenance check (`CipherCrossSlotRelation::SliceWithinGroupAndExtentBounds`) refuses plans wiring an `InputSlice` resolved against an upstream `PieceGeometry` source other than `CipherInputSlot::PieceGeometry` (`IC-05`, `CR-01`).
//!   Dependency: `CipherProvenanceId::eq`.
//!   Outcome: returns `Err(CipherCompositionRefusal::GeometryWindowProvenanceConflict { relation: CipherCrossSlotRelation::SliceWithinGroupAndExtentBounds, piece_geometry_form: payload.piece_geometry_form, geometry_slot_source: provenance.piece_geometry_source, slice_window_source: provenance.slice_geometry_window_source })`.
//! - `BRANCH-ACCEPT-MULTI-USE-IV-MULTI-USE-KEY-SUCCESS`: Condition: all member, suite-expectation, slot-descriptor, wrapper-descriptor, and optional DAG-provenance checks pass under `params.plan_params.iv_custody_mode == CipherIvCustodyMode::MultiUseDeployment` and `params.plan_params.key_custody_mode == CipherKeyCustodyMode::MultiUseInMemory` (`Encrypt` or `Decrypt`, with `dag_provenance` either `None` on receipt or `Some` in the DAG fold).
//!   Decision: computes `emitted_output_slice_form = params.plan_params.emitted_output_slice_form()`, `accepted_iv_single_use_form = None`, `consumes_single_use_initialization_vector = false`, `emitted_committed_iv_form = None`, `committed_iv_inheritance_rules = None`, `emitted_committed_iv_provenance = None`, `accepted_key_wrapper_secret_form = SecretFormDescriptor::PieceGroupKey { declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES }`, `accepted_key_view_secret_form = SecretFormDescriptor::PieceGroupKey { declared_byte_length: params.declaration.key_byte_length() }`, `accepted_key_single_use_form = None`, and `consumes_single_use_piece_group_key = false`.
//!   Projects the three `CipherOutputInheritanceRule` mappings from `CipherInputSlot::InputSlice` to `CipherOutputSlot::OutputSlice`, the member's `16`-byte block, `2^64`-block / `u64::MAX`-counter / `2^68`-byte extent (`SixtyFourIvSixtyFour`), and `max_slice_payload_bytes` bounds, and `emitted_output_provenance` (`Some(CipherOutputSliceProvenance)` inheriting `InputSlice` lineage when `dag_provenance` is `Some`; `None` when `None`).
//!   Dependency: `CipherPlanParams::emitted_output_slice_form`, `CipherIvFormDescriptor::iv_byte_length`, `CipherSliceFormDescriptor::max_slice_payload_bytes`, and `CipherMemberDeclaration` accessors from [`crate::declaration`], `PIECE_GROUP_KEY_ENCODED_BYTES` from [`protocol_products::capsule_and_key_forms`], and `SecretFormDescriptor::PieceGroupKey` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Ok(CipherAcceptedOutputForms)` with `accepted_iv_single_use_form == None`, `consumes_single_use_initialization_vector == false`, `emitted_committed_iv_form == None`, `accepted_key_single_use_form == None`, and `consumes_single_use_piece_group_key == false`.
//! - `BRANCH-ACCEPT-MULTI-USE-IV-SINGLE-USE-KEY-SUCCESS`: Condition: all member, suite-expectation, slot-descriptor, wrapper-descriptor, and optional DAG-provenance checks pass under `params.plan_params.iv_custody_mode == CipherIvCustodyMode::MultiUseDeployment` and `params.plan_params.key_custody_mode == CipherKeyCustodyMode::SingleUseMoveOnly` (`Encrypt` or `Decrypt`, with `dag_provenance` either `None` on receipt or `Some` in the DAG fold).
//!   Decision: computes `emitted_output_slice_form = params.plan_params.emitted_output_slice_form()`, `accepted_iv_single_use_form = None`, `consumes_single_use_initialization_vector = false`, `emitted_committed_iv_form = None`, `committed_iv_inheritance_rules = None`, `emitted_committed_iv_provenance = None`, `accepted_key_wrapper_secret_form = SecretFormDescriptor::PieceGroupKey { declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES }`, `accepted_key_view_secret_form = SecretFormDescriptor::PieceGroupKey { declared_byte_length: params.declaration.key_byte_length() }`, `accepted_key_single_use_form = Some(SingleUseFormDescriptor::Unscoped { secret_form: SecretFormDescriptor::PieceGroupKey { declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES } })`, and `consumes_single_use_piece_group_key = true`.
//!   Signals single-consumer key custody to `plan-orchestrator/fold` and pre-effect move recovery on receipt, and projects the three `OutputSlice` `CipherOutputInheritanceRule` mappings, checked-overflow counter/extent/slice bounds, and `emitted_output_provenance`.
//!   Dependency: `CipherPlanParams::emitted_output_slice_form`, `CipherIvFormDescriptor::iv_byte_length`, `CipherSliceFormDescriptor::max_slice_payload_bytes`, and `CipherMemberDeclaration` accessors from [`crate::declaration`], `PIECE_GROUP_KEY_ENCODED_BYTES` from [`protocol_products::capsule_and_key_forms`], `SecretFormDescriptor::PieceGroupKey` from [`boundary_wrappers::secret_wrapper`], and `SingleUseFormDescriptor::Unscoped` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(CipherAcceptedOutputForms)` with `consumes_single_use_initialization_vector == false`, `emitted_committed_iv_form == None`, `accepted_key_single_use_form == Some(SingleUseFormDescriptor::Unscoped { secret_form: SecretFormDescriptor::PieceGroupKey { declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES } })`, and `consumes_single_use_piece_group_key == true`.
//! - `BRANCH-ACCEPT-SINGLE-USE-IV-ENCRYPT-SUCCESS`: Condition: all member, suite-expectation, slot-descriptor, wrapper-descriptor, and optional DAG-provenance checks pass under `params.plan_params.operation == CipherOperation::Encrypt` and `params.plan_params.iv_custody_mode == CipherIvCustodyMode::SingleUseAllocation` across either `CipherKeyCustodyMode::MultiUseInMemory` or `CipherKeyCustodyMode::SingleUseMoveOnly` (with `dag_provenance` either `None` on receipt or `Some` in the DAG fold).
//!   Decision: computes `accepted_iv_single_use_form = Some(payload.iv_form.single_use_form_descriptor())`, `consumes_single_use_initialization_vector = true`, `emitted_committed_iv_form = Some(payload.iv_form)`, `committed_iv_inheritance_rules = Some([CounterLayout, DeploymentIdentity])` from `CipherInputSlot::InitializationVector` onto `CipherOutputSlot::CommittedInitializationVector`, and `emitted_committed_iv_provenance` (`Some(CipherCommittedIvProvenance)` when `dag_provenance` is `Some`; `None` when `None`), while computing `accepted_key_single_use_form` and `consumes_single_use_piece_group_key` from `params.plan_params.key_custody_mode` alongside `emitted_output_slice_form`, `output_inheritance_rules`, checked-overflow counter/extent/slice bounds, and `emitted_output_provenance`.
//!   Dependency: `CipherPlanParams::emitted_output_slice_form`, `CipherPlanParams::emitted_committed_iv_form`, `CipherIvFormDescriptor::single_use_form_descriptor`, `CipherIvFormDescriptor::iv_byte_length`, `CipherSliceFormDescriptor::max_slice_payload_bytes`, and `CipherMemberDeclaration` accessors from [`crate::declaration`], `PIECE_GROUP_KEY_ENCODED_BYTES` from [`protocol_products::capsule_and_key_forms`], `SecretFormDescriptor::PieceGroupKey` from [`boundary_wrappers::secret_wrapper`], and `SingleUseFormDescriptor` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(CipherAcceptedOutputForms)` with `consumes_single_use_initialization_vector == true`, `accepted_iv_single_use_form == Some(payload.iv_form.single_use_form_descriptor())`, `emitted_committed_iv_form == Some(payload.iv_form)`, `committed_iv_inheritance_rules.is_some()`, and key-custody fields matching `params.plan_params.key_custody_mode`.

mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod refusal_fmt;
mod slot_validation;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_key_slice_and_provenance_refusals;
#[cfg(test)]
mod test_provenance_and_refusal_diagnostics;
#[cfg(test)]
mod test_refusals;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use protocol_products::capsule_and_key_forms::PIECE_GROUP_KEY_ENCODED_BYTES;

use crate::declaration::{
    CipherInheritedProperty, CipherInputSlot, CipherIvCustodyMode, CipherOutputInheritanceRule,
    CipherOutputSlot,
};

pub use self::interface::{
    AcceptCipherFormsDeps, AcceptCipherFormsFn, AcceptCipherFormsParams, AcceptCipherFormsPayload,
    AcceptCipherFormsReturn, CipherAcceptedOutputForms, CipherCommittedIvProvenance,
    CipherCompositionRefusal, CipherDagProvenance, CipherOutputSliceProvenance, CipherProvenanceId,
    CipherProvenanceIdConstructorParams, CipherProvenanceIdTryNewReturn, CipherSuiteExpectations,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AcceptCipherFormsDepsOverrides, AcceptCipherFormsParamsOverrides,
    AcceptCipherFormsPayloadOverrides, CipherAcceptedOutputFormsOverrides,
    CipherCommittedIvProvenanceOverrides, CipherDagProvenanceOverrides,
    CipherOutputSliceProvenanceOverrides, CipherProvenanceIdConstructorParamsOverrides,
    CipherProvenanceIdOverrides, CipherSuiteExpectationsOverrides, build_accept_cipher_forms_deps,
    build_accept_cipher_forms_params, build_accept_cipher_forms_payload,
    build_cipher_accepted_output_forms, build_cipher_committed_iv_provenance,
    build_cipher_dag_provenance, build_cipher_output_slice_provenance, build_cipher_provenance_id,
    build_cipher_provenance_id_constructor_params, build_cipher_suite_expectations,
    mock_accept_cipher_forms,
};
use self::slot_validation::{
    validate_input_slice_and_dag_provenance, validate_iv_slot_and_single_use_wrapper,
    validate_key_slot_and_wrappers, validate_plan_suite_and_geometry_slot,
};

/// Validates payload-cipher counter layout, compatibility-suite geometry bindings, initialization-vector and piece-group key custody modes, wrapper descriptors, and optional cross-slot DAG provenance without reading runtime payload bytes (`IC-05`, `CR-01`).
///
/// # Examples
///
/// ```
/// // Covers: IC-05, CR-01, BRANCH-ACCEPT-SINGLE-USE-IV-ENCRYPT-SUCCESS, BRANCH-ACCEPT-PLAN-LAYOUT-UNSUPPORTED
/// // Contract: accept_cipher_forms admits Encrypt SingleUseAllocation under SixtyFourIvSixtyFour projecting 2^68-byte ceilings and committed-IV lineage, and refuses NinetySixIvThirtyTwo against Aes256Ctr.
/// // Arrange: canonical Aes256Ctr declaration, Encrypt SingleUseAllocation SingleUseMoveOnly 64/64 plan with suite expectations and DAG provenance, and a conflicting 96/32 plan.
/// // Act: invoke accept_cipher_forms on the aligned 64/64 plan and on the unsupported 96/32 plan.
/// // Assert: 64/64 returns Ok(CipherAcceptedOutputForms) with single-use IV and key flags, committed-IV form, and 2^68-byte extent; 96/32 returns Err(PlanCounterLayoutUnsupportedByMember).
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
/// use cipher_port::acceptance::{
///     AcceptCipherFormsDeps, AcceptCipherFormsParams, AcceptCipherFormsPayload,
///     CipherCompositionRefusal, CipherDagProvenance, CipherProvenanceId,
///     CipherProvenanceIdConstructorParams, CipherSuiteExpectations, accept_cipher_forms,
/// };
/// use cipher_port::declaration::{
///     CipherIdentifier, CipherIvCustodyMode, CipherIvFormDescriptor, CipherIvSlotFormDescriptor,
///     CipherKeyCustodyMode, CipherKeySlotFormDescriptor, CipherOperation, CipherOutputSlot,
///     CipherPlanParams, CipherSliceFormDescriptor,
/// };
/// use protocol_products::capsule_and_key_forms::{
///     PIECE_GROUP_KEY_ENCODED_BYTES, PieceGroupKeyFormDescriptor,
/// };
/// use protocol_products::compatibility_suite::{
///     SuiteCanonicalCodecIdentifier, SuiteExtentWireWidthIdentifier,
///     SuitePayloadCipherIdentifier,
/// };
/// use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
/// use protocol_products::piece_geometry::{
///     AES_CTR_64_64_MAX_ADDRESSABLE_BYTES, CounterLayout, ExtentWireWidth, GroupIndexForm,
///     PieceGeometryForm,
/// };
///
/// // Arrange
/// let deps = AcceptCipherFormsDeps::default();
/// let declaration = CipherIdentifier::Aes256Ctr.declaration();
/// let source = CipherProvenanceId::try_new(CipherProvenanceIdConstructorParams { raw_id: 11 })?;
/// let iv_form = CipherIvFormDescriptor::SixtyFourBit;
/// let key_secret_form = SecretFormDescriptor::PieceGroupKey {
///     declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
/// };
/// let key_single_use_form = SingleUseFormDescriptor::Unscoped {
///     secret_form: key_secret_form,
/// };
/// let payload = AcceptCipherFormsPayload {
///     piece_geometry_form: PieceGeometryForm::FieldFrame {
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         extent_width: ExtentWireWidth::SixtyFour,
///     },
///     iv_slot_form: CipherIvSlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
///     iv_form,
///     declared_iv_single_use_form: Some(iv_form.single_use_form_descriptor()),
///     key_slot_form: CipherKeySlotFormDescriptor::SingleUseSixtyFourIvSixtyFour,
///     piece_group_key_form: PieceGroupKeyFormDescriptor::SixtyFourIvSixtyFour,
///     declared_key_secret_form: Some(key_secret_form),
///     declared_key_single_use_form: Some(key_single_use_form),
///     input_slice_form: CipherSliceFormDescriptor::PlaintextSixtyFourIvSixtyFour,
///     dag_provenance: Some(CipherDagProvenance {
///         deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
///         group_index_form: GroupIndexForm::FieldFrame,
///         piece_geometry_source: source,
///         iv_deployment_source: source,
///         key_deployment_source: source,
///         slice_deployment_source: source,
///         key_group_index_source: source,
///         slice_group_index_source: source,
///         slice_geometry_window_source: source,
///     }),
/// };
/// let valid_params = AcceptCipherFormsParams {
///     declaration: declaration.clone(),
///     plan_params: CipherPlanParams {
///         operation: CipherOperation::Encrypt,
///         counter_layout: CounterLayout::SixtyFourIvSixtyFour,
///         iv_custody_mode: CipherIvCustodyMode::SingleUseAllocation,
///         key_custody_mode: CipherKeyCustodyMode::SingleUseMoveOnly,
///     },
///     suite_expectations: Some(CipherSuiteExpectations {
///         payload_cipher: SuitePayloadCipherIdentifier::Aes256Ctr,
///         geometry_codec: SuiteCanonicalCodecIdentifier::FieldFrame,
///         geometry_extent_width: SuiteExtentWireWidthIdentifier::SixtyFour,
///     }),
/// };
/// let unsupported_params = AcceptCipherFormsParams {
///     declaration,
///     plan_params: CipherPlanParams {
///         operation: CipherOperation::Encrypt,
///         counter_layout: CounterLayout::NinetySixIvThirtyTwo,
///         iv_custody_mode: CipherIvCustodyMode::MultiUseDeployment,
///         key_custody_mode: CipherKeyCustodyMode::MultiUseInMemory,
///     },
///     suite_expectations: None,
/// };
///
/// // Act
/// let accepted = accept_cipher_forms(&deps, valid_params, payload)?;
/// let refused = accept_cipher_forms(&deps, unsupported_params, payload);
///
/// // Assert
/// assert!(accepted.consumes_single_use_initialization_vector);
/// assert!(accepted.consumes_single_use_piece_group_key);
/// assert_eq!(accepted.emitted_committed_iv_form, Some(CipherIvFormDescriptor::SixtyFourBit));
/// assert_eq!(accepted.max_addressable_bytes, AES_CTR_64_64_MAX_ADDRESSABLE_BYTES);
/// assert_eq!(
///     accepted.emitted_committed_iv_provenance.map(|p| p.output_slot),
///     Some(CipherOutputSlot::CommittedInitializationVector)
/// );
/// assert_eq!(
///     refused,
///     Err(CipherCompositionRefusal::PlanCounterLayoutUnsupportedByMember {
///         member: CipherIdentifier::Aes256Ctr,
///         declared_layout: CounterLayout::SixtyFourIvSixtyFour,
///         planned_layout: CounterLayout::NinetySixIvThirtyTwo,
///     })
/// );
/// # Ok::<(), CipherCompositionRefusal>(())
/// ```
pub fn accept_cipher_forms(
    _deps: &AcceptCipherFormsDeps,
    params: AcceptCipherFormsParams,
    payload: AcceptCipherFormsPayload,
) -> AcceptCipherFormsReturn {
    let suite_payload_cipher = validate_plan_suite_and_geometry_slot(&params, &payload)?;
    let accepted_iv_single_use_form = validate_iv_slot_and_single_use_wrapper(&params, &payload)?;
    let accepted_key_single_use_form = validate_key_slot_and_wrappers(&params, &payload)?;
    validate_input_slice_and_dag_provenance(&params, &payload)?;

    let output_inheritance_rules =
        CipherInheritedProperty::ALL.map(|property| CipherOutputInheritanceRule {
            output_slot: CipherOutputSlot::OutputSlice,
            property,
            source_input_slot: CipherInputSlot::InputSlice,
        });

    let emitted_committed_iv_form = params.plan_params.emitted_committed_iv_form();
    let committed_iv_inheritance_rules = match params.plan_params.iv_custody_mode {
        CipherIvCustodyMode::MultiUseDeployment => None,
        CipherIvCustodyMode::SingleUseAllocation => Some([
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
    };

    let emitted_output_provenance =
        payload
            .dag_provenance
            .map(|provenance| CipherOutputSliceProvenance {
                output_slot: CipherOutputSlot::OutputSlice,
                deployment_id_form: provenance.deployment_id_form,
                group_index_form: provenance.group_index_form,
                deployment_source: provenance.slice_deployment_source,
                group_index_source: provenance.slice_group_index_source,
                geometry_window_source: provenance.slice_geometry_window_source,
            });
    let emitted_committed_iv_provenance =
        match (params.plan_params.iv_custody_mode, payload.dag_provenance) {
            (CipherIvCustodyMode::SingleUseAllocation, Some(provenance)) => {
                Some(CipherCommittedIvProvenance {
                    output_slot: CipherOutputSlot::CommittedInitializationVector,
                    deployment_id_form: provenance.deployment_id_form,
                    deployment_source: provenance.iv_deployment_source,
                })
            }
            (CipherIvCustodyMode::MultiUseDeployment, Some(_) | None)
            | (CipherIvCustodyMode::SingleUseAllocation, None) => None,
        };

    Ok(CipherAcceptedOutputForms {
        member: params.declaration.identifier(),
        suite_payload_cipher,
        operation: params.plan_params.operation,
        counter_layout: params.plan_params.counter_layout,
        iv_custody_mode: params.plan_params.iv_custody_mode,
        key_custody_mode: params.plan_params.key_custody_mode,
        accepted_piece_geometry_form: payload.piece_geometry_form,
        accepted_iv_slot_form: payload.iv_slot_form,
        accepted_iv_form: payload.iv_form,
        accepted_iv_byte_length: payload.iv_form.iv_byte_length(),
        accepted_iv_single_use_form,
        consumes_single_use_initialization_vector: params
            .plan_params
            .iv_custody_mode
            .is_single_use(),
        accepted_key_slot_form: payload.key_slot_form,
        accepted_piece_group_key_form: payload.piece_group_key_form,
        accepted_key_byte_length: params.declaration.key_byte_length(),
        accepted_key_wrapper_secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: PIECE_GROUP_KEY_ENCODED_BYTES,
        },
        accepted_key_view_secret_form: SecretFormDescriptor::PieceGroupKey {
            declared_byte_length: params.declaration.key_byte_length(),
        },
        accepted_key_single_use_form,
        consumes_single_use_piece_group_key: params.plan_params.key_custody_mode.is_single_use(),
        accepted_input_slice_form: payload.input_slice_form,
        emitted_output_slice_form: params.plan_params.emitted_output_slice_form(),
        output_inheritance_rules,
        emitted_committed_iv_form,
        committed_iv_inheritance_rules,
        block_byte_length: params.declaration.block_byte_length(),
        max_blocks: params.declaration.max_blocks(),
        max_counter_value: params.declaration.max_counter_value(),
        max_addressable_bytes: params.declaration.max_addressable_bytes(),
        max_slice_payload_bytes: params
            .declaration
            .max_slice_payload_bytes()
            .min(payload.input_slice_form.max_slice_payload_bytes()),
        emitted_output_provenance,
        emitted_committed_iv_provenance,
    })
}
