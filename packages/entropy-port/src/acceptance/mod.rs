//! Operating-system entropy slot form acceptance computing output form descriptors or composition refusals directly over [`crate::declaration`] and [`boundary_wrappers::secret_wrapper`].
//!
//! This pure pre-construction and pre-decode folder of `entropy-port` depends exclusively on [`crate::declaration`] and [`boundary_wrappers::secret_wrapper`] and owns the single family acceptance contract invoked by DAG fold admission ahead of collaborator construction and by entropy port members on receipt ahead of request product decoding:
//! - Fieldless collaborator slot `EntropyAcceptanceDeps` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`) preserving the standalone four-slot signature with zero runtime port collaborators so fold admission executes over declarations, stage plan parameters, and form descriptors alone.
//! - Typed stage parameter slot `EntropyAcceptanceParams` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`) binding `declaration: EntropyDeclaration` and `plan_params: EntropyPlanParams`, paired with input-descriptor payload slot `EntropyAcceptancePayload` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`) carrying `input_forms: EntropyInputForms` (`request: EntropyRequestFormDescriptor`).
//! - Distinct pre-run and receipt-admission refusal enum `EntropyCompositionRefusal` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, with zero `Arc` or `Rc` sharing, zero text member fields, and zero secret bytes), separate from runtime family errors, configuration refusals, and service-declaration refusals:
//!   - Plan-width refusal variants `ZeroPlanDrawByteLength { identifier: EntropyIdentifier }`, `PlanDrawByteLengthExceedsFamilyCeiling { identifier: EntropyIdentifier, plan_draw_byte_length: usize, ceiling_byte_length: usize }`, and `PlanDrawByteLengthOutsideDeclaredBounds { identifier: EntropyIdentifier, plan_draw_byte_length: usize, declared_bounds: EntropyDrawBounds }`.
//!   - Request-slot and cross-slot relation refusal variants `ZeroRequestDrawByteLength { identifier: EntropyIdentifier }`, `RequestDrawByteLengthExceedsFamilyCeiling { identifier: EntropyIdentifier, request_draw_byte_length: usize, ceiling_byte_length: usize }`, `RequestDrawByteLengthOutsideDeclaredBounds { identifier: EntropyIdentifier, request_form: EntropyRequestFormDescriptor, declared_bounds: EntropyDrawBounds }`, and `RequestWidthMismatchesPlanDrawWidth { identifier: EntropyIdentifier, slot_relation: EntropySlotRelation, plan_draw_byte_length: usize, request_form: EntropyRequestFormDescriptor }`.
//! - Direct two-arm acceptance outcome `EntropyAcceptanceReturn` (`Result<EntropyOutputForms, EntropyCompositionRefusal>`, with zero per-function return wrapper), function-pointer alias `EntropyAcceptanceFn` (`fn(&EntropyAcceptanceDeps, EntropyAcceptanceParams, EntropyAcceptancePayload) -> EntropyAcceptanceReturn`), and primary acceptance entrypoint `accept_entropy(deps: &EntropyAcceptanceDeps, params: EntropyAcceptanceParams, payload: EntropyAcceptancePayload) -> EntropyAcceptanceReturn` returning `EntropyOutputForms` (`random_bytes: EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length }` mapping deterministically to `SecretFormDescriptor::EntropyDraw` under `SecretCustodyClass::MemoryOnly`) or `EntropyCompositionRefusal` directly.
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders and function mock (`EntropyAcceptanceDepsOverrides`, `build_entropy_acceptance_deps`, `EntropyAcceptanceParamsOverrides`, `build_entropy_acceptance_params`, `EntropyAcceptancePayloadOverrides`, `build_entropy_acceptance_payload`, and `mock_accept_entropy`).
//!
//! Requirements:
//! - `CR-05`
//!
//! Branches (`accept_entropy`):
//! - `BRANCH-ACCEPT-ZERO-PLAN-DRAW-WIDTH`:
//!   Condition: `params.plan_params.draw_byte_length < MIN_ENTROPY_DRAW_BYTE_LENGTH` (`0`, below `MIN_SECRET_BYTE_LENGTH`).
//!   Decision: rejects zero-width stage plan parameter below `MIN_ENTROPY_DRAW_BYTE_LENGTH` (`1`) and `MIN_SECRET_BYTE_LENGTH` (`1`) prior to slot-relation evaluation or output-form computation.
//!   Dependency: `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::ZeroPlanDrawByteLength { identifier: params.declaration.identifier() })`.
//! - `BRANCH-ACCEPT-PLAN-DRAW-WIDTH-EXCEEDS-CEILING`:
//!   Condition: `params.plan_params.draw_byte_length > MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`).
//!   Decision: rejects stage plan parameter exceeding the entropy family draw-width ceiling `MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`).
//!   Dependency: `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::PlanDrawByteLengthExceedsFamilyCeiling { identifier: params.declaration.identifier(), plan_draw_byte_length: params.plan_params.draw_byte_length, ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH })`.
//! - `BRANCH-ACCEPT-PLAN-DRAW-WIDTH-OUTSIDE-DECLARED-BOUNDS`:
//!   Condition: `params.plan_params.draw_byte_length` lies within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]` and `!params.declaration.draw_bounds().admits_draw_byte_length(params.plan_params.draw_byte_length)`.
//!   Decision: refuses stage plan parameter lying outside the member declaration's inclusive `EntropyDrawBounds` interval.
//!   Dependency: `EntropyDeclaration::draw_bounds`, `EntropyDrawBounds::admits_draw_byte_length`, and `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::PlanDrawByteLengthOutsideDeclaredBounds { identifier: params.declaration.identifier(), plan_draw_byte_length: params.plan_params.draw_byte_length, declared_bounds: params.declaration.draw_bounds() })`.
//! - `BRANCH-ACCEPT-ZERO-REQUEST-DRAW-WIDTH`:
//!   Condition: `params.plan_params.draw_byte_length` is admitted by `params.declaration.draw_bounds()`, and `payload.input_forms.request.draw_byte_length() < MIN_ENTROPY_DRAW_BYTE_LENGTH` (`0`, below `MIN_SECRET_BYTE_LENGTH`).
//!   Decision: rejects zero-width `request` slot form descriptor below `MIN_ENTROPY_DRAW_BYTE_LENGTH` (`1`) and `MIN_SECRET_BYTE_LENGTH` (`1`).
//!   Dependency: `EntropyRequestFormDescriptor::draw_byte_length` and `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::ZeroRequestDrawByteLength { identifier: params.declaration.identifier() })`.
//! - `BRANCH-ACCEPT-REQUEST-DRAW-WIDTH-EXCEEDS-CEILING`:
//!   Condition: `params.plan_params.draw_byte_length` is admitted by `params.declaration.draw_bounds()`, and `payload.input_forms.request.draw_byte_length() > MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`).
//!   Decision: rejects `request` slot form descriptor exceeding the entropy family draw-width ceiling `MAX_ENTROPY_DRAW_BYTE_LENGTH` (`4096`).
//!   Dependency: `EntropyRequestFormDescriptor::draw_byte_length` and `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::RequestDrawByteLengthExceedsFamilyCeiling { identifier: params.declaration.identifier(), request_draw_byte_length: payload.input_forms.request.draw_byte_length(), ceiling_byte_length: MAX_ENTROPY_DRAW_BYTE_LENGTH })`.
//! - `BRANCH-ACCEPT-REQUEST-DRAW-WIDTH-OUTSIDE-DECLARED-BOUNDS`:
//!   Condition: `params.plan_params.draw_byte_length` is admitted by `params.declaration.draw_bounds()`, `payload.input_forms.request.draw_byte_length()` lies within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]`, and `!params.declaration.draw_bounds().admits_draw_byte_length(payload.input_forms.request.draw_byte_length())`.
//!   Decision: refuses `request` slot form descriptor lying outside the member declaration's inclusive `EntropyDrawBounds` interval.
//!   Dependency: `EntropyRequestFormDescriptor::draw_byte_length`, `EntropyDeclaration::draw_bounds`, `EntropyDrawBounds::admits_draw_byte_length`, and `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::RequestDrawByteLengthOutsideDeclaredBounds { identifier: params.declaration.identifier(), request_form: payload.input_forms.request, declared_bounds: params.declaration.draw_bounds() })`.
//! - `BRANCH-ACCEPT-REQUEST-PLAN-WIDTH-MISMATCH`:
//!   Condition: both `params.plan_params.draw_byte_length` and `payload.input_forms.request.draw_byte_length()` are admitted by `params.declaration.draw_bounds()`, and under `EntropySlotRelation::RequestWidthMatchesPlanDrawWidth` (`params.declaration.slot_relation()`), `payload.input_forms.request.draw_byte_length() != params.plan_params.draw_byte_length`.
//!   Decision: exhaustive `match` on `params.declaration.slot_relation()` enforces equality between `payload.input_forms.request.draw_byte_length()` and `params.plan_params.draw_byte_length`, refusing mismatched request-slot and stage-plan widths.
//!   Dependency: `EntropyDeclaration::slot_relation`, `EntropyRequestFormDescriptor::draw_byte_length`, and `EntropyDeclaration::identifier`.
//!   Outcome: returns `Err(EntropyCompositionRefusal::RequestWidthMismatchesPlanDrawWidth { identifier: params.declaration.identifier(), slot_relation: params.declaration.slot_relation(), plan_draw_byte_length: params.plan_params.draw_byte_length, request_form: payload.input_forms.request })`.
//! - `BRANCH-ACCEPT-COMPUTE-OUTPUT-FORMS`:
//!   Condition: both `params.plan_params.draw_byte_length` and `payload.input_forms.request.draw_byte_length()` lie within `[MIN_ENTROPY_DRAW_BYTE_LENGTH, MAX_ENTROPY_DRAW_BYTE_LENGTH]` (and `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`), both are admitted by `params.declaration.draw_bounds()`, and `payload.input_forms.request.draw_byte_length() == params.plan_params.draw_byte_length` under `params.declaration.slot_relation()`.
//!   Decision: exhaustive `match` on `params.declaration.output_inheritance()` (`EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams`) computes `EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length: params.plan_params.draw_byte_length }` whose `secret_form_descriptor()` carries `SecretMaterialKind::EntropyDraw`, `SecretCustodyClass::MemoryOnly`, and `declared_byte_length` equal to `params.plan_params.draw_byte_length` within `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`, without reading runtime payload bytes.
//!   Dependency: `EntropyDeclaration::slot_relation`, `EntropyDeclaration::output_inheritance`, `EntropyDrawFormDescriptor::secret_form_descriptor`, `SecretFormDescriptor::material_kind`, `SecretFormDescriptor::custody_class`, and `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Ok(EntropyOutputForms { random_bytes: EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length: params.plan_params.draw_byte_length } })`.
//!
//! Branches (`EntropyCompositionRefusal::fmt` for `std::fmt::Display`):
//! - `BRANCH-COMPOSITION-REFUSAL-DISPLAY-SECRET-FREE`:
//!   Condition: any `EntropyCompositionRefusal` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` formats non-secret member identifier spelling (`EntropyIdentifier::name`), `REQUEST_SLOT_NAME`, declared `EntropyDrawBounds` endpoints (`min_draw_byte_length`, `max_draw_byte_length`), `EntropyRequestFormDescriptor`, and draw-width bounds without reading or emitting any secret byte.
//!   Dependency: `EntropyIdentifier::name`, `EntropyDrawBounds::min_draw_byte_length`, `EntropyDrawBounds::max_draw_byte_length`, `EntropyRequestFormDescriptor::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
