//! Static operating-system cryptographic randomness member declaration, holder-scoped handle-scope narrowing, and draw-form projection over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], and [`entropy_port::declaration`].
//!
//! This folder of `adapter-entropy-os` depends exclusively on [`crate::settings`], [`boundary_wrappers::secret_wrapper`], and [`entropy_port::declaration`] and owns the static member declaration and holder-scoped declaration narrowing surface for `EntropyIdentifier::Os` consumed by pre-fold declaration-graph collection, `adapter-entropy-os` error and port modules, and composition roots:
//! - Canonical static member metadata constants `OS_ENTROPY_EMITTED_MATERIAL_KIND: SecretMaterialKind = SecretMaterialKind::EntropyDraw`, `OS_ENTROPY_EMITTED_CUSTODY_CLASS: SecretCustodyClass = SecretCustodyClass::MemoryOnly`, and `OS_ENTROPY_DECLARATION_PARAMS: EntropyDeclarationConstructorParams` binding `EntropyIdentifier::Os`, `OS_ENTROPY_MIN_DRAW_BYTE_LENGTH` (`MIN_ENTROPY_DRAW_BYTE_LENGTH`, `1`), `OS_ENTROPY_MAX_DRAW_BYTE_LENGTH` (`MAX_ENTROPY_DRAW_BYTE_LENGTH`, `4096`), `EntropySlotRelation::RequestWidthMatchesPlanDrawWidth`, `EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams`, `EntropyInnerSelections::None`, `EntropyEffectProfile::NoIrreversibleEffect`, `EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt`, and `EntropyDeclarationOrigin::Static`;
//!   rationale: `EntropyIdentifier::Os` wraps the process-boundary operating-system CSPRNG (`getrandom`) whose `1..=4096`-byte draw capability is fixed without pre-fold outside-service probing and performs zero durable or external irreversible domain effects requiring saga reconciliation, while reserving pre-effect runtime failure (`PreEffectFailure`) for kernel entropy failures and receipt form refusal (`ValueRefusal`) for post-admission form or handle-scope violations, and constraining every emitted random byte buffer to memory-only `SecretMaterialKind::EntropyDraw` custody (`SecretCustodyClass::MemoryOnly`) so ephemeral draws never enter persistent at-rest custody.
//! - Closed declaration scope-selection enum `OsEntropyDeclarationScope` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, with no shared variant prefix or suffix) declaring `FullMemberDomain`, `AdmittedSettings { settings: OsEntropySettings }`, and `ExplicitDrawBounds { min_draw_byte_length: usize, max_draw_byte_length: usize }`;
//!   rationale: modeling pre-fold full-domain inspection, admitted `OsEntropySettings` integration, and explicit sub-interval validation as variants of one closed `OsEntropyDeclarationScope` keeps `OsEntropyDeclaration::try_new` as the single fallible producer of `OsEntropyDeclaration` without secondary constructors or panicking `const` initializers.
//! - Secret-free typed declaration error `OsEntropyDeclarationError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, uniquely owned with zero `Arc` or `Rc` sharing, zero raw secrets, and no shared variant prefix or suffix) declaring `PortDeclaration(EntropyDeclarationError)` carrying `EntropyDeclarationError` intact, `ZeroRequestedDrawWidth`, `DrawByteLengthExceedsCeiling { draw_byte_length: usize, ceiling_byte_length: usize }`, and `DrawByteLengthOutsideHandleScope { draw_byte_length: usize, allowed_bounds: EntropyDrawBounds }`;
//!   rationale: keeping `OsEntropyDeclarationError` separate from `OsEntropyConfigurationRefusal` and runtime `EntropyError` distinguishes pre-fold/handle-scope declaration violations and pre-draw form-projection refusals while preserving `Error::source` reference recovery of `EntropyDeclarationError`.
//! - Pre-validated draw-form projection record `OsEntropyResolvedForms` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) binding `plan_params: EntropyPlanParams`, `request_form: EntropyRequestFormDescriptor` (`FreshDraw { draw_byte_length }`), `draw_form: EntropyDrawFormDescriptor` (`SecretRandomBytes { draw_byte_length }`), `payload_secret_form: SecretFormDescriptor` (`SecretFormDescriptor::EntropyDraw { declared_byte_length: draw_byte_length }`), `framed_encoding_secret_form: SecretFormDescriptor` (`SecretFormDescriptor::EntropyDraw { declared_byte_length: framed_draw_encoding_byte_length }`), `request_encoding_byte_length: usize` (`ENTROPY_REQUEST_ENCODING_BYTE_LENGTH`, `6`), and `framed_draw_encoding_byte_length: usize` (computed via `ENTROPY_DRAW_HEADER_BYTE_LENGTH.checked_add(draw_byte_length)` within `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]`).
//! - Static and holder-scoped declaration value object `OsEntropyDeclaration` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private `member_declaration: EntropyDeclaration` (`1..=4096`), private `scoped_declaration: EntropyDeclaration` (narrowed to `handle_scope`), and private `handle_scope: EntropyHandleScope`, constructed solely through `OsEntropyDeclaration::try_new(params: OsEntropyDeclarationConstructorParams) -> OsEntropyDeclarationReturn` (`Result<OsEntropyDeclaration, OsEntropyDeclarationError>` over `OsEntropyDeclarationConstructorParams { pub scope: OsEntropyDeclarationScope }`),
//!   inspected via `identifier` (`EntropyIdentifier::Os`), `member_declaration`, `scoped_declaration`, `member_draw_bounds` (`1..=4096`), `handle_scope`, `allowed_draw_bounds`, `emitted_material_kind` (`SecretMaterialKind::EntropyDraw`), `emitted_custody_class` (`SecretCustodyClass::MemoryOnly`), and `admits_draw_byte_length`, monotonically narrowed without widening via `try_narrow_to_settings(&self, settings: OsEntropySettings) -> OsEntropyDeclarationReturn` and `try_narrow_draw_bounds(&self, narrower_draw_bounds: EntropyDrawBounds) -> OsEntropyDeclarationReturn`, and projecting validated slot and secret-wrapper forms via `resolve_draw_forms(&self, draw_byte_length: usize) -> OsEntropyResolvedFormsReturn` (`Result<OsEntropyResolvedForms, OsEntropyDeclarationError>`);
//!   rationale: retaining both the full `1..=4096` `member_declaration` and the holder-narrowed `scoped_declaration` lets pre-fold member discovery inspect the adapter's static family capability while `IEntropyPort` receipt acceptance passes `scoped_declaration()` to `entropy-port` acceptance so requests outside the holder's `EntropyHandleScope` fail closed before receipt decoding.
//! - Standalone four-slot trusted declaration entrypoint `declare_os_entropy(deps: &DeclareOsEntropyDeps, params: DeclareOsEntropyParams, payload: DeclareOsEntropyPayload) -> DeclareOsEntropyReturn` (`DeclareOsEntropyFn`, returning `Result<DeclareOsEntropySuccessReturn, OsEntropyDeclarationError>` with fieldless `DeclareOsEntropyDeps {}`, `DeclareOsEntropyParams { pub scope: OsEntropyDeclarationScope }`, fieldless `DeclareOsEntropyPayload {}`, and `DeclareOsEntropySuccessReturn { pub declaration: OsEntropyDeclaration }`, with every parameter and return type named in `interface.rs`, zero bare integer arithmetic operators, and zero numeric `as` casts);
//!   rationale: `EntropyIdentifier::Os` carries `EntropyDeclarationOrigin::Static` and computes forms without reading runtime payload bytes, so `DeclareOsEntropyDeps` and `DeclareOsEntropyPayload` remain fieldless while preserving the uniform four-slot standalone call signature.
//! - `#[cfg(any(test, feature = "test-support"))]` owned-object builders and function mock (`OsEntropyDeclarationConstructorParamsOverrides` + `build_os_entropy_declaration_constructor_params` + `build_os_entropy_declaration` defaulting `scope` to `OsEntropyDeclarationScope::AdmittedSettings` over `build_os_entropy_settings(Default::default())` from [`crate::settings`] (`32..=64`), `OsEntropyResolvedFormsOverrides` + `build_os_entropy_resolved_forms` defaulting to `DEFAULT_HOLDER_MIN_DRAW_BYTE_LENGTH` (`32`), `DeclareOsEntropyDepsOverrides` + `build_declare_os_entropy_deps`, `DeclareOsEntropyParamsOverrides` + `build_declare_os_entropy_params`, `DeclareOsEntropyPayloadOverrides` + `build_declare_os_entropy_payload`, `DeclareOsEntropySuccessReturnOverrides` + `build_declare_os_entropy_success_return`, and `mock_declare_os_entropy`);
//!   rationale: defaulting `build_os_entropy_declaration` to the `32..=64` interior holder scope from [`crate::settings`] leaves draw widths both below `32` and above `64` inside `1..=4096` so narrowing, widening-refusal, and out-of-scope form-projection tests discriminate both boundaries without saturating at the family domain endpoints.
//!
//! Requirements:
//! - `CR-05`
//!
//! Branches (`OsEntropyDeclaration::try_new`):
//! - `BRANCH-DECLARATION-NEW-FULL-DOMAIN`: Condition: `params.scope` is `OsEntropyDeclarationScope::FullMemberDomain`.
//!   Decision: exhaustive `match` with no wildcard arm constructs the static full-domain `member_declaration` (`1..=4096`) from `OS_ENTROPY_DECLARATION_PARAMS` via `EntropyDeclaration::try_new` and binds full-domain `handle_scope` (`EntropyHandleScopeConstructorParams { member_draw_bounds: member_declaration.draw_bounds(), holder_draw_bounds: member_declaration.draw_bounds() }`) via `EntropyHandleScope::try_new` (propagating any `EntropyDeclarationError` intact via `OsEntropyDeclarationError::PortDeclaration` without panicking), setting `scoped_declaration` equal to `member_declaration`.
//!   Dependency: `EntropyDeclaration::try_new`, `EntropyDeclaration::draw_bounds`, and `EntropyHandleScope::try_new`. Outcome: returns `Ok(OsEntropyDeclaration)` storing `member_declaration` (`1..=4096`), `scoped_declaration` (`1..=4096`), and full-domain `handle_scope` (`1..=4096`).
//! - `BRANCH-DECLARATION-NEW-ADMITTED-SETTINGS`: Condition: `params.scope` is `OsEntropyDeclarationScope::AdmittedSettings { settings }`.
//!   Decision: exhaustive `match` constructs the static `1..=4096` `member_declaration` from `OS_ENTROPY_DECLARATION_PARAMS` via `EntropyDeclaration::try_new`, extracts `handle_scope` via `settings.handle_scope()`, and narrows `member_declaration` into `scoped_declaration` via `EntropyDeclaration::try_with_handle_scope(handle_scope)` (propagating any `EntropyDeclarationError` intact via `OsEntropyDeclarationError::PortDeclaration`); rationale: deriving `scoped_declaration` directly from `OsEntropySettings::handle_scope` binds receipt-acceptance bounds to the exact holder draw-width authority admitted at configuration intake.
//!   Dependency: `EntropyDeclaration::try_new`, `OsEntropySettings::handle_scope`, and `EntropyDeclaration::try_with_handle_scope`. Outcome: returns `Ok(OsEntropyDeclaration)` storing `member_declaration` (`1..=4096`), holder-narrowed `scoped_declaration` (`settings.allowed_draw_bounds()`), and `handle_scope` (`settings.handle_scope()`).
//! - `BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-INVALID`: Condition: `params.scope` is `OsEntropyDeclarationScope::ExplicitDrawBounds { min_draw_byte_length, max_draw_byte_length }` and `min_draw_byte_length..=max_draw_byte_length` violates `OS_ENTROPY_MIN_DRAW_BYTE_LENGTH <= min_draw_byte_length <= max_draw_byte_length <= OS_ENTROPY_MAX_DRAW_BYTE_LENGTH` (`min_draw_byte_length < 1`, `max_draw_byte_length > 4096`, or `min_draw_byte_length > max_draw_byte_length`).
//!   Decision: constructs `member_declaration` via `EntropyDeclaration::try_new`, delegates candidate interval validation to `EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams { min_draw_byte_length, max_draw_byte_length })`, and surfaces the resulting `EntropyDeclarationError` unchanged inside `OsEntropyDeclarationError::PortDeclaration`.
//!   Dependency: `EntropyDeclaration::try_new` and `EntropyDrawBounds::try_new`. Outcome: returns `Err(OsEntropyDeclarationError::PortDeclaration(error))` carrying `ZeroMinDrawByteLength`, `MaxDrawByteLengthExceedsFamilyCeiling`, or `InvertedDrawBounds` intact.
//! - `BRANCH-DECLARATION-NEW-EXPLICIT-BOUNDS-VALID`: Condition: `params.scope` is `OsEntropyDeclarationScope::ExplicitDrawBounds { min_draw_byte_length, max_draw_byte_length }` and `OS_ENTROPY_MIN_DRAW_BYTE_LENGTH <= min_draw_byte_length <= max_draw_byte_length <= OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`.
//!   Decision: constructs `member_declaration` (`1..=4096`) via `EntropyDeclaration::try_new`, validates `holder_draw_bounds` via `EntropyDrawBounds::try_new`, binds `handle_scope` against `member_declaration.draw_bounds()` via `EntropyHandleScope::try_new`, and narrows `member_declaration` into `scoped_declaration` via `EntropyDeclaration::try_with_handle_scope(handle_scope)` (propagating any `EntropyDeclarationError` via `OsEntropyDeclarationError::PortDeclaration`).
//!   Dependency: `EntropyDeclaration::try_new`, `EntropyDeclaration::draw_bounds`, `EntropyDrawBounds::try_new`, `EntropyHandleScope::try_new`, and `EntropyDeclaration::try_with_handle_scope`. Outcome: returns `Ok(OsEntropyDeclaration)` storing `member_declaration` (`1..=4096`), `scoped_declaration` (`min_draw_byte_length..=max_draw_byte_length`), and `handle_scope` (`min_draw_byte_length..=max_draw_byte_length`).
//!
//! Branches (`OsEntropyDeclaration` inspection accessors):
//! - `BRANCH-DECLARATION-INSPECT-IDENTIFIER`: Condition: validated `OsEntropyDeclaration` queried via `OsEntropyDeclaration::identifier`. Decision: delegates member identity inspection to `self.scoped_declaration.identifier()`. Dependency: `EntropyDeclaration::identifier`. Outcome: returns `EntropyIdentifier::Os`.
//! - `BRANCH-DECLARATION-INSPECT-MEMBER-DECLARATION`: Condition: validated `OsEntropyDeclaration` queried via `OsEntropyDeclaration::member_declaration`. Decision: reads `self.member_declaration` by value. Dependency: none. Outcome: returns the full-domain static `EntropyDeclaration` (`1..=4096`, `EntropyIdentifier::Os`, `EntropySlotRelation::RequestWidthMatchesPlanDrawWidth`, `EntropyOutputInheritance::DrawWidthFromRequestAndPlanParams`, `EntropyInnerSelections::None`, `EntropyEffectProfile::NoIrreversibleEffect`, `EntropyPostAdmissionFailureCapability::MayFailPreEffectOrRefuseReceipt`, `EntropyDeclarationOrigin::Static`).
//! - `BRANCH-DECLARATION-INSPECT-SCOPED-DECLARATION`: Condition: validated `OsEntropyDeclaration` queried via `OsEntropyDeclaration::scoped_declaration`. Decision: reads `self.scoped_declaration` by value. Dependency: none. Outcome: returns the active holder-scoped `EntropyDeclaration` bounded to `self.allowed_draw_bounds()`.
//! - `BRANCH-DECLARATION-INSPECT-BOUNDS-AND-SCOPE`: Condition: validated `OsEntropyDeclaration` queried via `member_draw_bounds`, `handle_scope`, or `allowed_draw_bounds`. Decision: `member_draw_bounds` returns `self.member_declaration.draw_bounds()` (`1..=4096`), `handle_scope` reads `self.handle_scope` by value, and `allowed_draw_bounds` delegates to `self.handle_scope.allowed_draw_bounds()`. Dependency: `EntropyDeclaration::draw_bounds` and `EntropyHandleScope::allowed_draw_bounds`. Outcome: returns the full `1..=4096` `EntropyDrawBounds`, the bound `EntropyHandleScope`, or the holder's narrowed `EntropyDrawBounds` by value.
//! - `BRANCH-DECLARATION-INSPECT-EMITTED-CUSTODY`: Condition: validated `OsEntropyDeclaration` queried via `emitted_material_kind` or `emitted_custody_class`. Decision: `emitted_material_kind` returns `OS_ENTROPY_EMITTED_MATERIAL_KIND` (`SecretMaterialKind::EntropyDraw`) and `emitted_custody_class` delegates to `OS_ENTROPY_EMITTED_MATERIAL_KIND.custody_class()` matching `OS_ENTROPY_EMITTED_CUSTODY_CLASS` (`SecretCustodyClass::MemoryOnly`); rationale: delegating custody classification to `SecretMaterialKind::custody_class` keeps `boundary_wrappers::secret_wrapper` as the single source of truth that OS entropy draws remain memory-only. Dependency: `SecretMaterialKind::custody_class`. Outcome: `emitted_material_kind` returns `SecretMaterialKind::EntropyDraw` and `emitted_custody_class` returns `SecretCustodyClass::MemoryOnly`.
//!
//! Branches (`OsEntropyDeclaration::admits_draw_byte_length`):
//! - `BRANCH-DECLARATION-ADMITS-DRAW-WIDTH`: Condition: `self.handle_scope.admits_draw_byte_length(draw_byte_length)` is `true`. Decision: delegates draw-width membership checking to `EntropyHandleScope::admits_draw_byte_length`. Dependency: `EntropyHandleScope::admits_draw_byte_length`. Outcome: returns `true`.
//! - `BRANCH-DECLARATION-REJECTS-DRAW-WIDTH`: Condition: `self.handle_scope.admits_draw_byte_length(draw_byte_length)` is `false`. Decision: rejects `draw_byte_length` outside `self.allowed_draw_bounds()` even when `draw_byte_length` lies inside the wider `1..=4096` operating-system adapter domain. Dependency: `EntropyHandleScope::admits_draw_byte_length`. Outcome: returns `false`.
//!
//! Branches (`OsEntropyDeclaration::try_narrow_to_settings` and `OsEntropyDeclaration::try_narrow_draw_bounds`):
//! - `BRANCH-DECLARATION-NARROW-SETTINGS-WIDENING-REFUSED`: Condition: `!self.allowed_draw_bounds().encloses(settings.allowed_draw_bounds())` (`settings.allowed_draw_bounds()` lowers the minimum below `self.allowed_draw_bounds().min_draw_byte_length()` or raises the maximum above `self.allowed_draw_bounds().max_draw_byte_length()`).
//!   Decision: delegates monotonic handle-scope narrowing to `self.handle_scope.try_narrow(settings.allowed_draw_bounds())` and surfaces the widening refusal intact inside `OsEntropyDeclarationError::PortDeclaration`; rationale: holder-scoped declarations represent monotonic least-authority capabilities that may be narrowed for an inner collaborator with stricter draw-width needs and never widened beyond the draw-width authority already bound on `self`.
//!   Dependency: `OsEntropySettings::allowed_draw_bounds` and `EntropyHandleScope::try_narrow`. Outcome: returns `Err(OsEntropyDeclarationError::PortDeclaration(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds: self.allowed_draw_bounds(), requested_bounds: settings.allowed_draw_bounds() }))`.
//! - `BRANCH-DECLARATION-NARROW-SETTINGS-VALID`: Condition: `self.allowed_draw_bounds().encloses(settings.allowed_draw_bounds())`.
//!   Decision: narrows `self.handle_scope` via `self.handle_scope.try_narrow(settings.allowed_draw_bounds())` and narrows `self.scoped_declaration` via `self.scoped_declaration.try_with_handle_scope(narrowed_scope)` while preserving `self.member_declaration` (`1..=4096`).
//!   Dependency: `OsEntropySettings::allowed_draw_bounds`, `EntropyHandleScope::try_narrow`, and `EntropyDeclaration::try_with_handle_scope`. Outcome: returns `Ok(OsEntropyDeclaration)` preserving `member_declaration` (`1..=4096`) with `scoped_declaration` and `handle_scope` narrowed to `settings.allowed_draw_bounds()`.
//! - `BRANCH-DECLARATION-NARROW-BOUNDS-WIDENING-REFUSED`: Condition: `!self.allowed_draw_bounds().encloses(narrower_draw_bounds)`.
//!   Decision: delegates monotonic handle-scope narrowing to `self.handle_scope.try_narrow(narrower_draw_bounds)` and surfaces the resulting `EntropyDeclarationError::HandleScopeExceedsBounds` intact inside `OsEntropyDeclarationError::PortDeclaration`.
//!   Dependency: `EntropyHandleScope::try_narrow`. Outcome: returns `Err(OsEntropyDeclarationError::PortDeclaration(EntropyDeclarationError::HandleScopeExceedsBounds { allowed_bounds: self.allowed_draw_bounds(), requested_bounds: narrower_draw_bounds }))`.
//! - `BRANCH-DECLARATION-NARROW-BOUNDS-VALID`: Condition: `self.allowed_draw_bounds().encloses(narrower_draw_bounds)`.
//!   Decision: narrows `self.handle_scope` via `self.handle_scope.try_narrow(narrower_draw_bounds)` and narrows `self.scoped_declaration` via `self.scoped_declaration.try_with_handle_scope(narrowed_scope)` while preserving `self.member_declaration` (`1..=4096`).
//!   Dependency: `EntropyHandleScope::try_narrow` and `EntropyDeclaration::try_with_handle_scope`. Outcome: returns `Ok(OsEntropyDeclaration)` preserving `member_declaration` (`1..=4096`) with `scoped_declaration` and `handle_scope` narrowed to `narrower_draw_bounds`.
//!
//! Branches (`OsEntropyDeclaration::resolve_draw_forms`):
//! - `BRANCH-RESOLVE-FORMS-ZERO-WIDTH`: Condition: `draw_byte_length < OS_ENTROPY_MIN_DRAW_BYTE_LENGTH` (`0`, below `MIN_SECRET_BYTE_LENGTH`).
//!   Decision: refuses zero-width draw request below `OS_ENTROPY_MIN_DRAW_BYTE_LENGTH` (`1`) and `MIN_SECRET_BYTE_LENGTH` (`1`) prior to handle-scope or form-descriptor projection; rationale: refusing zero-byte draws before descriptor projection prevents empty `0`-byte secret buffers from reaching `SecretWrapper` or `EntropyDrawProduct` construction.
//!   Dependency: none. Outcome: returns `Err(OsEntropyDeclarationError::ZeroRequestedDrawWidth)`.
//! - `BRANCH-RESOLVE-FORMS-EXCEEDS-CEILING`: Condition: `draw_byte_length > OS_ENTROPY_MAX_DRAW_BYTE_LENGTH` (`4096`).
//!   Decision: refuses draw request exceeding the `4 KiB` operating-system CSPRNG per-call ceiling `OS_ENTROPY_MAX_DRAW_BYTE_LENGTH` (`4096`) prior to handle-scope evaluation.
//!   Dependency: none. Outcome: returns `Err(OsEntropyDeclarationError::DrawByteLengthExceedsCeiling { draw_byte_length, ceiling_byte_length: OS_ENTROPY_MAX_DRAW_BYTE_LENGTH })`.
//! - `BRANCH-RESOLVE-FORMS-OUTSIDE-HANDLE-SCOPE`: Condition: `draw_byte_length` lies within `[OS_ENTROPY_MIN_DRAW_BYTE_LENGTH, OS_ENTROPY_MAX_DRAW_BYTE_LENGTH]` (`1..=4096`) and `!self.admits_draw_byte_length(draw_byte_length)`.
//!   Decision: refuses draw request lying outside this declaration's holder-scoped `EntropyHandleScope` (`self.allowed_draw_bounds()`).
//!   Dependency: `OsEntropyDeclaration::admits_draw_byte_length` and `OsEntropyDeclaration::allowed_draw_bounds`. Outcome: returns `Err(OsEntropyDeclarationError::DrawByteLengthOutsideHandleScope { draw_byte_length, allowed_bounds: self.allowed_draw_bounds() })`.
//! - `BRANCH-RESOLVE-FORMS-VALID`: Condition: `draw_byte_length` lies within `[OS_ENTROPY_MIN_DRAW_BYTE_LENGTH, OS_ENTROPY_MAX_DRAW_BYTE_LENGTH]` (`1..=4096`) and `self.admits_draw_byte_length(draw_byte_length)` is `true`.
//!   Decision: computes `framed_draw_encoding_byte_length` via checked addition `ENTROPY_DRAW_HEADER_BYTE_LENGTH.checked_add(draw_byte_length)` (returning `Err(OsEntropyDeclarationError::DrawByteLengthExceedsCeiling { draw_byte_length, ceiling_byte_length: OS_ENTROPY_MAX_DRAW_BYTE_LENGTH })` on overflow or if `framed_draw_encoding_byte_length < MIN_SECRET_BYTE_LENGTH` or `framed_draw_encoding_byte_length > MAX_SECRET_BYTE_LENGTH`), projects `draw_form` (`EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length }`) and `payload_secret_form` (`draw_form.secret_form_descriptor()`, carrying `SecretMaterialKind::EntropyDraw` and `SecretCustodyClass::MemoryOnly`), and constructs `framed_encoding_secret_form` (`SecretFormDescriptor::EntropyDraw { declared_byte_length: framed_draw_encoding_byte_length }`) alongside `EntropyPlanParams { draw_byte_length }`, `EntropyRequestFormDescriptor::FreshDraw { draw_byte_length }`, and `ENTROPY_REQUEST_ENCODING_BYTE_LENGTH`;
//!   rationale: computing `framed_draw_encoding_byte_length` via `usize::checked_add` and verifying `[MIN_SECRET_BYTE_LENGTH, MAX_SECRET_BYTE_LENGTH]` bounds explicitly enforces checked integer arithmetic and pre-proves both raw-draw and `6`-byte-framed `SecretWrapper` descriptor invariants without reading runtime payload bytes.
//!   Dependency: `OsEntropyDeclaration::admits_draw_byte_length`, `usize::checked_add`, and `EntropyDrawFormDescriptor::secret_form_descriptor`. Outcome: returns `Ok(OsEntropyResolvedForms)` binding `plan_params`, `request_form`, `draw_form`, `payload_secret_form`, `framed_encoding_secret_form`, `request_encoding_byte_length` (`ENTROPY_REQUEST_ENCODING_BYTE_LENGTH`), and `framed_draw_encoding_byte_length`.
//!
//! Branches (`declare_os_entropy`):
//! - `BRANCH-DECLARE-OS-ENTROPY-REFUSE-INVALID-SCOPE`: Condition: `params.scope` is `OsEntropyDeclarationScope::ExplicitDrawBounds { min_draw_byte_length, max_draw_byte_length }` violating `OS_ENTROPY_MIN_DRAW_BYTE_LENGTH <= min_draw_byte_length <= max_draw_byte_length <= OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`.
//!   Decision: destructures fieldless `deps` (`&DeclareOsEntropyDeps {}`) and `payload` (`DeclareOsEntropyPayload {}`), delegates declaration validation and construction to `OsEntropyDeclaration::try_new(OsEntropyDeclarationConstructorParams { scope: params.scope })`, and surfaces the resulting `OsEntropyDeclarationError::PortDeclaration` unchanged.
//!   Dependency: `OsEntropyDeclaration::try_new`. Outcome: returns `Err(OsEntropyDeclarationError::PortDeclaration(error))` carrying `ZeroMinDrawByteLength`, `MaxDrawByteLengthExceedsFamilyCeiling`, or `InvertedDrawBounds` intact.
//! - `BRANCH-DECLARE-OS-ENTROPY-SUCCESS`: Condition: `params.scope` is `OsEntropyDeclarationScope::FullMemberDomain`, `OsEntropyDeclarationScope::AdmittedSettings { .. }`, or `OsEntropyDeclarationScope::ExplicitDrawBounds` within `OS_ENTROPY_MIN_DRAW_BYTE_LENGTH..=OS_ENTROPY_MAX_DRAW_BYTE_LENGTH`.
//!   Decision: destructures fieldless `deps` (`&DeclareOsEntropyDeps {}`) and `payload` (`DeclareOsEntropyPayload {}`), constructs `declaration` via `OsEntropyDeclaration::try_new(OsEntropyDeclarationConstructorParams { scope: params.scope })`, and wraps it in `DeclareOsEntropySuccessReturn`.
//!   Dependency: `OsEntropyDeclaration::try_new`. Outcome: returns `Ok(DeclareOsEntropySuccessReturn { declaration })`.
//!
//! Branches (`OsEntropyDeclarationError::fmt` for `std::fmt::Display` and `OsEntropyDeclarationError::source` for `std::error::Error`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-SECRET-FREE`: Condition: any `OsEntropyDeclarationError` variant formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` with no wildcard arm formats non-secret inner `EntropyDeclarationError` facts, zero-width draw refusal, requested width vs `ceiling_byte_length`, or requested width vs `allowed_bounds` (`min_draw_byte_length`, `max_draw_byte_length`) without raw secret bytes.
//!   Dependency: `EntropyDeclarationError::fmt`, `EntropyDrawBounds::min_draw_byte_length`, `EntropyDrawBounds::max_draw_byte_length`, and `std::fmt::Formatter::write_fmt`. Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-PORT`: Condition: `std::error::Error::source` called on `OsEntropyDeclarationError::PortDeclaration(inner)`.
//!   Decision: exposes a shared reference to the carried `EntropyDeclarationError` for typed reference downcasting without `as` casts.
//!   Dependency: none. Outcome: returns `Some(inner)`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-LOCAL`: Condition: `std::error::Error::source` called on any locally originated `OsEntropyDeclarationError` variant (`ZeroRequestedDrawWidth`, `DrawByteLengthExceedsCeiling`, or `DrawByteLengthOutsideHandleScope`).
//!   Decision: exhaustive `match` with no wildcard arm identifies no lower error source.
//!   Dependency: none. Outcome: returns `None`.
//!
//! Branches (canonical closed-set ordering on `OsEntropyDeclarationScope`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: `OsEntropyDeclarationScope` variants (`FullMemberDomain`, `AdmittedSettings`, `ExplicitDrawBounds`) are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders `OsEntropyDeclarationScope` strictly by variant declaration order and carried settings/bound fields.
//!   Dependency: none. Outcome: `OsEntropyDeclarationScope` variants sort deterministically in `BTreeSet`.

mod interface;

use boundary_wrappers::secret_wrapper::{
    MAX_SECRET_BYTE_LENGTH, MIN_SECRET_BYTE_LENGTH, SecretCustodyClass, SecretFormDescriptor,
    SecretMaterialKind,
};
use entropy_port::declaration::{
    ENTROPY_DRAW_HEADER_BYTE_LENGTH, ENTROPY_REQUEST_ENCODING_BYTE_LENGTH, EntropyDeclaration,
    EntropyDrawBounds, EntropyDrawBoundsConstructorParams, EntropyDrawFormDescriptor,
    EntropyHandleScope, EntropyHandleScopeConstructorParams, EntropyIdentifier, EntropyPlanParams,
    EntropyRequestFormDescriptor,
};

use crate::settings::{
    OS_ENTROPY_MAX_DRAW_BYTE_LENGTH, OS_ENTROPY_MIN_DRAW_BYTE_LENGTH, OsEntropySettings,
};

pub use self::interface::{
    DeclareOsEntropyDeps, DeclareOsEntropyFn, DeclareOsEntropyParams, DeclareOsEntropyPayload,
    DeclareOsEntropyReturn, DeclareOsEntropySuccessReturn, OS_ENTROPY_DECLARATION_PARAMS,
    OS_ENTROPY_EMITTED_CUSTODY_CLASS, OS_ENTROPY_EMITTED_MATERIAL_KIND, OsEntropyDeclaration,
    OsEntropyDeclarationConstructorParams, OsEntropyDeclarationError, OsEntropyDeclarationReturn,
    OsEntropyDeclarationScope, OsEntropyResolvedForms, OsEntropyResolvedFormsReturn,
};
#[cfg(any(test, feature = "test-support"))]
mod mock;

#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DeclareOsEntropyDepsOverrides, DeclareOsEntropyParamsOverrides,
    DeclareOsEntropyPayloadOverrides, DeclareOsEntropySuccessReturnOverrides,
    OsEntropyDeclarationConstructorParamsOverrides, OsEntropyResolvedFormsOverrides,
    build_declare_os_entropy_deps, build_declare_os_entropy_params,
    build_declare_os_entropy_payload, build_declare_os_entropy_success_return,
    build_os_entropy_declaration, build_os_entropy_declaration_constructor_params,
    build_os_entropy_resolved_forms, mock_declare_os_entropy,
};
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_declare_and_error;
#[cfg(test)]
mod test_narrow_and_forms;

impl std::fmt::Display for OsEntropyDeclarationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PortDeclaration(inner) => {
                write!(f, "OS entropy port declaration refused: {inner}")
            }
            Self::ZeroRequestedDrawWidth => write!(
                f,
                "OS entropy draw byte length must be at least {} byte, received 0",
                OS_ENTROPY_MIN_DRAW_BYTE_LENGTH
            ),
            Self::DrawByteLengthExceedsCeiling {
                draw_byte_length,
                ceiling_byte_length,
            } => write!(
                f,
                "OS entropy draw byte length {draw_byte_length} exceeds adapter ceiling {ceiling_byte_length}"
            ),
            Self::DrawByteLengthOutsideHandleScope {
                draw_byte_length,
                allowed_bounds,
            } => write!(
                f,
                "OS entropy draw byte length {draw_byte_length} lies outside holder handle scope [{}..={}]",
                allowed_bounds.min_draw_byte_length(),
                allowed_bounds.max_draw_byte_length()
            ),
        }
    }
}

impl std::error::Error for OsEntropyDeclarationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::PortDeclaration(inner) => Some(inner),
            Self::ZeroRequestedDrawWidth
            | Self::DrawByteLengthExceedsCeiling { .. }
            | Self::DrawByteLengthOutsideHandleScope { .. } => None,
        }
    }
}

impl OsEntropyDeclaration {
    /// Constructs the static `1..=4096` operating-system member declaration and binds its holder-scoped [`EntropyHandleScope`] and [`EntropyDeclaration`] according to `params.scope`.
    pub fn try_new(params: OsEntropyDeclarationConstructorParams) -> OsEntropyDeclarationReturn {
        let member_declaration = EntropyDeclaration::try_new(OS_ENTROPY_DECLARATION_PARAMS)
            .map_err(OsEntropyDeclarationError::PortDeclaration)?;
        match params.scope {
            OsEntropyDeclarationScope::FullMemberDomain => {
                let member_bounds = member_declaration.draw_bounds();
                let handle_scope =
                    EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
                        member_draw_bounds: member_bounds,
                        holder_draw_bounds: member_bounds,
                    })
                    .map_err(OsEntropyDeclarationError::PortDeclaration)?;
                Ok(Self {
                    member_declaration,
                    scoped_declaration: member_declaration,
                    handle_scope,
                })
            }
            OsEntropyDeclarationScope::AdmittedSettings { settings } => {
                let handle_scope = settings.handle_scope();
                let scoped_declaration = member_declaration
                    .try_with_handle_scope(handle_scope)
                    .map_err(OsEntropyDeclarationError::PortDeclaration)?;
                Ok(Self {
                    member_declaration,
                    scoped_declaration,
                    handle_scope,
                })
            }
            OsEntropyDeclarationScope::ExplicitDrawBounds {
                min_draw_byte_length,
                max_draw_byte_length,
            } => {
                let holder_draw_bounds =
                    EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
                        min_draw_byte_length,
                        max_draw_byte_length,
                    })
                    .map_err(OsEntropyDeclarationError::PortDeclaration)?;
                let handle_scope =
                    EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
                        member_draw_bounds: member_declaration.draw_bounds(),
                        holder_draw_bounds,
                    })
                    .map_err(OsEntropyDeclarationError::PortDeclaration)?;
                let scoped_declaration = member_declaration
                    .try_with_handle_scope(handle_scope)
                    .map_err(OsEntropyDeclarationError::PortDeclaration)?;
                Ok(Self {
                    member_declaration,
                    scoped_declaration,
                    handle_scope,
                })
            }
        }
    }

    /// Returns [`EntropyIdentifier::Os`] from `self.scoped_declaration`.
    #[must_use]
    pub const fn identifier(&self) -> EntropyIdentifier {
        self.scoped_declaration.identifier()
    }

    /// Returns the full-domain static [`EntropyDeclaration`] (`1..=4096`) for pre-fold member discovery.
    #[must_use]
    pub const fn member_declaration(&self) -> EntropyDeclaration {
        self.member_declaration
    }

    /// Returns the active holder-scoped [`EntropyDeclaration`] bounded to `self.allowed_draw_bounds()`.
    #[must_use]
    pub const fn scoped_declaration(&self) -> EntropyDeclaration {
        self.scoped_declaration
    }

    /// Returns the operating-system adapter's outer [`EntropyDrawBounds`] (`1..=4096`).
    #[must_use]
    pub const fn member_draw_bounds(&self) -> EntropyDrawBounds {
        self.member_declaration.draw_bounds()
    }

    /// Returns the active holder-scoped [`EntropyHandleScope`].
    #[must_use]
    pub const fn handle_scope(&self) -> EntropyHandleScope {
        self.handle_scope
    }

    /// Returns the holder's admitted [`EntropyDrawBounds`] sub-interval.
    #[must_use]
    pub const fn allowed_draw_bounds(&self) -> EntropyDrawBounds {
        self.handle_scope.allowed_draw_bounds()
    }

    /// Returns [`OS_ENTROPY_EMITTED_MATERIAL_KIND`] ([`SecretMaterialKind::EntropyDraw`]).
    #[must_use]
    pub const fn emitted_material_kind(&self) -> SecretMaterialKind {
        OS_ENTROPY_EMITTED_MATERIAL_KIND
    }

    /// Returns the memory-only [`SecretCustodyClass`] governing operating-system entropy draws via [`SecretMaterialKind::custody_class`].
    #[must_use]
    pub const fn emitted_custody_class(&self) -> SecretCustodyClass {
        OS_ENTROPY_EMITTED_MATERIAL_KIND.custody_class()
    }

    /// Returns `true` when `draw_byte_length` lies inside this declaration's holder-scoped draw-width interval.
    #[must_use]
    pub const fn admits_draw_byte_length(&self, draw_byte_length: usize) -> bool {
        self.handle_scope.admits_draw_byte_length(draw_byte_length)
    }

    /// Monotonically narrows `handle_scope` and `scoped_declaration` to `settings.allowed_draw_bounds()` without permitting widening.
    pub fn try_narrow_to_settings(
        &self,
        settings: OsEntropySettings,
    ) -> OsEntropyDeclarationReturn {
        self.try_narrow_draw_bounds(settings.allowed_draw_bounds())
    }

    /// Monotonically narrows `handle_scope` and `scoped_declaration` to `narrower_draw_bounds` without permitting widening.
    pub fn try_narrow_draw_bounds(
        &self,
        narrower_draw_bounds: EntropyDrawBounds,
    ) -> OsEntropyDeclarationReturn {
        let narrowed_scope = self
            .handle_scope
            .try_narrow(narrower_draw_bounds)
            .map_err(OsEntropyDeclarationError::PortDeclaration)?;
        let narrowed_declaration = self
            .scoped_declaration
            .try_with_handle_scope(narrowed_scope)
            .map_err(OsEntropyDeclarationError::PortDeclaration)?;
        Ok(Self {
            member_declaration: self.member_declaration,
            scoped_declaration: narrowed_declaration,
            handle_scope: narrowed_scope,
        })
    }

    /// Validates `draw_byte_length` against `1..=4096` and `self.handle_scope` and projects stage plan parameters, slot descriptors, memory-only secret-wrapper descriptors, and checked canonical frame byte lengths.
    pub fn resolve_draw_forms(&self, draw_byte_length: usize) -> OsEntropyResolvedFormsReturn {
        if draw_byte_length < OS_ENTROPY_MIN_DRAW_BYTE_LENGTH {
            return Err(OsEntropyDeclarationError::ZeroRequestedDrawWidth);
        }
        if draw_byte_length > OS_ENTROPY_MAX_DRAW_BYTE_LENGTH {
            return Err(OsEntropyDeclarationError::DrawByteLengthExceedsCeiling {
                draw_byte_length,
                ceiling_byte_length: OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
            });
        }
        if !self.admits_draw_byte_length(draw_byte_length) {
            return Err(
                OsEntropyDeclarationError::DrawByteLengthOutsideHandleScope {
                    draw_byte_length,
                    allowed_bounds: self.allowed_draw_bounds(),
                },
            );
        }
        let Some(framed_draw_encoding_byte_length) =
            ENTROPY_DRAW_HEADER_BYTE_LENGTH.checked_add(draw_byte_length)
        else {
            return Err(OsEntropyDeclarationError::DrawByteLengthExceedsCeiling {
                draw_byte_length,
                ceiling_byte_length: OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
            });
        };
        if !(MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH)
            .contains(&framed_draw_encoding_byte_length)
        {
            return Err(OsEntropyDeclarationError::DrawByteLengthExceedsCeiling {
                draw_byte_length,
                ceiling_byte_length: OS_ENTROPY_MAX_DRAW_BYTE_LENGTH,
            });
        }
        let plan_params = EntropyPlanParams { draw_byte_length };
        let request_form = EntropyRequestFormDescriptor::FreshDraw { draw_byte_length };
        let draw_form = EntropyDrawFormDescriptor::SecretRandomBytes { draw_byte_length };
        let payload_secret_form = draw_form.secret_form_descriptor();
        let framed_encoding_secret_form = SecretFormDescriptor::EntropyDraw {
            declared_byte_length: framed_draw_encoding_byte_length,
        };
        Ok(OsEntropyResolvedForms {
            plan_params,
            request_form,
            draw_form,
            payload_secret_form,
            framed_encoding_secret_form,
            request_encoding_byte_length: ENTROPY_REQUEST_ENCODING_BYTE_LENGTH,
            framed_draw_encoding_byte_length,
        })
    }
}

/// Constructs and validates an [`OsEntropyDeclaration`] for [`EntropyIdentifier::Os`] under the four-slot standalone signature.
///
/// # Examples
///
/// ```
/// // Covers: CR-05, BRANCH-DECLARE-OS-ENTROPY-REFUSE-INVALID-SCOPE, BRANCH-DECLARE-OS-ENTROPY-SUCCESS
/// // Contract: declare_os_entropy admits FullMemberDomain, AdmittedSettings, and valid ExplicitDrawBounds scopes and refuses invalid ExplicitDrawBounds via PortDeclaration.
/// // Arrange: fieldless deps and payload, valid ExplicitDrawBounds 16..=64, and invalid zero-min ExplicitDrawBounds 0..=64.
/// // Act: invoke declare_os_entropy on both valid and invalid scope parameters.
/// // Assert: valid scope returns Ok scoped to 16..=64 while preserving 1..=4096 member bounds; invalid scope returns Err(PortDeclaration(ZeroMinDrawByteLength)).
/// use adapter_entropy_os::declaration::{
///     DeclareOsEntropyDeps, DeclareOsEntropyParams, DeclareOsEntropyPayload,
///     OsEntropyDeclarationError, OsEntropyDeclarationScope, declare_os_entropy,
/// };
/// use entropy_port::declaration::{EntropyDeclarationError, EntropyIdentifier};
///
/// // Arrange
/// let deps = DeclareOsEntropyDeps {};
/// let payload = DeclareOsEntropyPayload {};
/// let valid_params = DeclareOsEntropyParams {
///     scope: OsEntropyDeclarationScope::ExplicitDrawBounds {
///         min_draw_byte_length: 16,
///         max_draw_byte_length: 64,
///     },
/// };
/// let invalid_params = DeclareOsEntropyParams {
///     scope: OsEntropyDeclarationScope::ExplicitDrawBounds {
///         min_draw_byte_length: 0,
///         max_draw_byte_length: 64,
///     },
/// };
///
/// // Act
/// let declared = declare_os_entropy(&deps, valid_params, payload)?;
/// let refused = declare_os_entropy(&deps, invalid_params, payload);
///
/// // Assert
/// assert_eq!(declared.declaration.identifier(), EntropyIdentifier::Os);
/// assert_eq!(declared.declaration.member_draw_bounds().min_draw_byte_length(), 1);
/// assert_eq!(declared.declaration.member_draw_bounds().max_draw_byte_length(), 4096);
/// assert_eq!(declared.declaration.allowed_draw_bounds().min_draw_byte_length(), 16);
/// assert_eq!(declared.declaration.allowed_draw_bounds().max_draw_byte_length(), 64);
/// assert_eq!(
///     refused,
///     Err(OsEntropyDeclarationError::PortDeclaration(
///         EntropyDeclarationError::ZeroMinDrawByteLength
///     ))
/// );
/// Ok::<(), OsEntropyDeclarationError>(())
/// ```
pub fn declare_os_entropy(
    deps: &DeclareOsEntropyDeps,
    params: DeclareOsEntropyParams,
    payload: DeclareOsEntropyPayload,
) -> DeclareOsEntropyReturn {
    let &DeclareOsEntropyDeps {} = deps;
    let DeclareOsEntropyPayload {} = payload;
    let declaration = OsEntropyDeclaration::try_new(OsEntropyDeclarationConstructorParams {
        scope: params.scope,
    })?;
    Ok(DeclareOsEntropySuccessReturn { declaration })
}
