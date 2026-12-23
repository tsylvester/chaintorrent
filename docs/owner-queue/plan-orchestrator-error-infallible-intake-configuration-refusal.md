# Proposed Correction: Add Narrowed `ValidatedIntakeConfigurationRefusalDetail` and Infallible `ConfigurationRefusal::from_intake` to `plan-orchestrator/src/error`

- **Kind:** `proposed correction`
- **Status:** `released`
- **Source:** Discovery from `validate` (`7e6b2b0d`) on Story 1 `packages/plan-orchestrator/src/plan_intake`, analyzed against built `packages/plan-orchestrator/src/error` (`8877d97d`) by `correction` (`9cd29d40`)
- **Affected built folder:** `packages/plan-orchestrator/src/error` (not a coupled revision set; downstream `packages/plan-orchestrator/src/plan_intake` is still plan-only)
- **Planning-document edits (`docs/planning`):** None required
- **Research-area changes (`docs/research`):** None required
- **Build-manifest (`Cargo.toml`) and package-root (`src/lib.rs`) changes:** None required

## Discovery

`packages/plan-orchestrator/src/error` (built at `8877d97d`) currently exposes only fallible `ConfigurationRefusal::try_from_intake(IntakeConfigurationRefusalParams) -> Result<ConfigurationRefusal, ErrorPrimitiveValidationError>` over the wide `ConfigurationRefusalDetail` enum (which includes `MemberSettings` and unchecked `DocumentByteCeilingExceeded { actual_byte_length, max_byte_length }`). Because downstream `packages/plan-orchestrator/src/plan_intake` constructs strictly intake-only `ConfigurationRefusal` values from typed state and pre-parse positive byte-ceiling checks, calling `ConfigurationRefusal::try_from_intake` forces unreachable `Err(ErrorPrimitiveValidationError)` arms in violation of `narrowest-type.md`, `illegal-states-are-unrepresentable.md`, `strict-typing.md`, and `composition/classes.md`. In addition, `packages/plan-orchestrator/src/error/mod.rs` already exports `SampleOpaqueFamilyErrorOverrides` and `build_sample_opaque_family_error` without listing them in its `test-support` prose bullet.

## Proposed Planning Update

### 1. `packages/plan-orchestrator/src/error` (`packages/plan-orchestrator/src/error/mod.rs`)

- **Cross-references (`Dependencies:`):** Unchanged (`boundary_wrappers::idempotency_primitives`, `boundary_wrappers::secret_wrapper`, `boundary_wrappers::single_use_wrapper`).
- **`Coupled:` line:** None (`packages/plan-orchestrator/src/error` is the sole built folder; `plan_intake` is still plan-only).
- **`Requirements:` tags:**
  - `IC-05` -> **`IC-05@v2`**
  - `SI-10` (unchanged)
  - `XA-04` -> **`XA-04@v2`**
- **Architectural-surface additions** (retaining existing `ConfigurationRefusalDetail`, `IntakeConfigurationRefusalParams`, `ConfigurationRefusalReturn`, `ConfigurationRefusal::try_from_intake`, and `ConfigurationRefusal::from_member_settings` unchanged):
  1. **Validated byte-ceiling exceedance witness `DocumentByteCeilingExceedance`** (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Display`, `std::error::Error`, `Send + Sync + 'static`, zero `Arc`/`Rc`, omitting `Default`):
     - Private fields `actual_byte_length: usize` and `max_byte_length: std::num::NonZeroUsize` (`actual_byte_length > max_byte_length.get() >= 1`).
     - `DocumentByteCeilingExceedanceParams { pub actual_byte_length: usize, pub max_byte_length: usize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default`) and `DocumentByteCeilingExceedanceReturn = Result<DocumentByteCeilingExceedance, ErrorPrimitiveValidationError>`.
     - `DocumentByteCeilingExceedance::try_new(params: DocumentByteCeilingExceedanceParams) -> DocumentByteCeilingExceedanceReturn` (refusing `max_byte_length == 0` with `ZeroMaxByteLength` and `actual_byte_length <= max_byte_length` with `ActualByteLengthNotExceedingMaximum`).
     - `const fn` accessors `actual_byte_length(self) -> usize`, `max_byte_length(self) -> usize`, `max_byte_length_non_zero(self) -> std::num::NonZeroUsize`, plus secret-free `Display`.
  2. **Pre-parse boundary byte-length admission `AdmittedDocumentByteLength`** (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default`):
     - Private fields `actual_byte_length: usize` and `max_byte_length: std::num::NonZeroUsize` (`actual_byte_length <= max_byte_length.get()`).
     - `AdmittedDocumentByteLengthParams { pub actual_byte_length: usize, pub max_byte_length: std::num::NonZeroUsize }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, omitting `Default`) and `AdmittedDocumentByteLengthReturn = Result<AdmittedDocumentByteLength, DocumentByteCeilingExceedance>`.
     - `AdmittedDocumentByteLength::try_new(params: AdmittedDocumentByteLengthParams) -> AdmittedDocumentByteLengthReturn` (admitting `actual_byte_length <= max_byte_length.get()` as `Ok(AdmittedDocumentByteLength)` and returning `Err(DocumentByteCeilingExceedance)` when `actual_byte_length > max_byte_length.get()`).
     - `const fn` accessors `actual_byte_length(self) -> usize`, `max_byte_length(self) -> usize`, `max_byte_length_non_zero(self) -> std::num::NonZeroUsize`.
  3. **Narrowed intake refusal detail `ValidatedIntakeConfigurationRefusalDetail`** (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`):
     - Closed 8-variant enum structurally excluding `MemberSettings` and carrying `DocumentByteCeilingExceeded(DocumentByteCeilingExceedance)` alongside `JsonSyntax`, `MissingSchemaVersion`, `UnsupportedSchemaVersion`, `MalformedStructure`, `DuplicateStage`, `UnknownFamily`, and `UnknownMember`.
     - Total widening method `ValidatedIntakeConfigurationRefusalDetail::into_detail(self) -> ConfigurationRefusalDetail` (exhaustive `match`, zero runtime checks).
  4. **Infallible intake constructor & params on `ConfigurationRefusal`:**
     - `ValidatedIntakeConfigurationRefusalParams { pub detail: ValidatedIntakeConfigurationRefusalDetail }` (`Clone`, `Debug`, `PartialEq`, `Eq`, omitting `Default`).
     - `#[must_use] pub fn ConfigurationRefusal::from_intake(params: ValidatedIntakeConfigurationRefusalParams) -> ConfigurationRefusal` (infallible mapping via `params.detail.into_detail()` with `member_settings_source: None`; zero runtime checks, `unwrap`, `expect`, or `panic!`).
  5. **`#[cfg(any(test, feature = "test-support"))]` builders & detached prose sync:**
     - Add `DocumentByteCeilingExceedanceParamsOverrides`, `build_document_byte_ceiling_exceedance_params`, `build_document_byte_ceiling_exceedance`, `AdmittedDocumentByteLengthParamsOverrides`, `build_admitted_document_byte_length_params`, `build_admitted_document_byte_length`, `ValidatedIntakeConfigurationRefusalParamsOverrides`, and `build_validated_intake_configuration_refusal_params` (zero enum builder on `ValidatedIntakeConfigurationRefusalDetail`).
     - List the already-exported `SampleOpaqueFamilyErrorOverrides` and `build_sample_opaque_family_error` alongside `SampleOpaqueFamilyError` in the `test-support` prose bullet.
- **Branch contract additions** (keeping all existing branch tags unchanged):
  - `BRANCH-CEILING-EXCEEDANCE-ZERO-MAX`, `BRANCH-CEILING-EXCEEDANCE-NOT-EXCEEDED`, `BRANCH-CEILING-EXCEEDANCE-VALID`, `BRANCH-CEILING-EXCEEDANCE-ACCESSORS-AND-DISPLAY` (`DocumentByteCeilingExceedance::try_new`, accessors, and `Display::fmt`);
  - `BRANCH-ADMITTED-DOC-LEN-EXCEEDED`, `BRANCH-ADMITTED-DOC-LEN-VALID` (`AdmittedDocumentByteLength::try_new` and accessors);
  - `BRANCH-VALIDATED-INTAKE-DETAIL-WIDEN` (`ValidatedIntakeConfigurationRefusalDetail::into_detail`);
  - `BRANCH-CONFIG-INTAKE-FROM-VALIDATED` (`ConfigurationRefusal::from_intake`).

### 2. Downstream `packages/plan-orchestrator/src/plan_intake` Impact (Unbuilt Plan-Only Spec)

Once `packages/plan-orchestrator/src/error` `@v2` lands, `packages/plan-orchestrator/src/plan_intake/mod.rs` updates `PlanDocumentByteCeiling` to expose `max_bytes_non_zero() -> NonZeroUsize`, routes `BRANCH-INTAKE-BYTE-CEILING-EXCEEDED` and `BRANCH-INTAKE-DELEGATE-VALUE` through `AdmittedDocumentByteLength::try_new`, and replaces `ConfigurationRefusal::try_from_intake` with infallible `ConfigurationRefusal::from_intake` across all 17 intake refusal branches (with no `@vN` tag versioning on `plan_intake`).
