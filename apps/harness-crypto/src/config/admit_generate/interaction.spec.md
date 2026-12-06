# `admit_generate` — interaction spec

Branch contract for the `admit_generate` module of `apps/harness-crypto`: `admit_generate` turns the `selection` text and the document's `generate` table into the types the generate family declares. Each branch states condition, decision, dependency call, and the exact return outcome.

## `admit_generate`

`admit_generate(deps: &AdmitGenerateDeps, params: AdmitGenerateParams, payload: AdmitGeneratePayload) -> AdmitGenerateReturn`, the trusted form: the selection text and the document's `generate` table arrive as data in `payload`; the function reads no file, no environment variable, and no clock.

### Lookup

Private `member_named`: given a text, a slice of members, and `name_of(member) -> &'static str`, it returns the first member in declared order whose `name_of(member)` equals the text whole and case-sensitively, or none, never using `Debug`; a mock member is never a member of a real declared set, so its text names no member.

### Selection

Decision `member_named` over `GENERATE_CONCRETES` and `payload.selection` with `GenerateConcrete::name`; no member returns `Err(AdmitGenerateErrorReturn::Generate { text })`; a member continues with that `GenerateConcrete`.

### Member's table

The member's own table is `payload.generate.members` at the raw key `payload.selection`, an absent key read as an empty object `serde_json::Value::Object(Map::new())`; dependency call `(deps.admit_generate_selection)(&ADMIT_GENERATE_SELECTION_DEPS, AdmitGenerateSelectionParams { identifier: member }, member_table)`; a refusal returns `Err(AdmitGenerateErrorReturn::GenerateSelection(error))` with the family's error unchanged; `Ok` continues with the `GenerateSelection` its `selection` holds, the member's settings inside.

### Kinds

Per entry of `payload.generate.kinds` in key order: decision `member_named` over `VECTOR_KINDS` and the entry's key with `VectorKind::name`; no member returns `Err(AdmitGenerateErrorReturn::Kind { text })`; a member continues with that `VectorKind`.

### Count

Condition the entry's `count` is `Some`; dependency call `VectorCount::try_new(VectorCountConstructorParams { count })`; a refusal returns `Err(AdmitGenerateErrorReturn::Count { kind, error })`, `kind` the admitted `VectorKind` and `error` the refusal unchanged; `None` continues as `None`.

### Terms

The same over `terms` and `MsmTermCount::try_new`, returning `Err(AdmitGenerateErrorReturn::Terms { kind, error })` with `kind` the admitted `VectorKind`.

### Message length

The entry's `message_length` continues as the document holds it.

### Success

Outcome `Ok(AdmitGenerateSuccessReturn { admitted: AdmittedGenerate { concrete, identifier: member, kinds } })`, `member` the `GenerateConcrete` the Selection branch continued with, `concrete` the `GenerateSelection` the injected `deps.admit_generate_selection` returned, and `kinds` the admitted `VectorKindConfiguration`s in key order.

### Ordering

The selection, then the member's own table through `deps.admit_generate_selection`, then each kind in key order with its key, count, terms, and message length; the first refusal returns with no declaration read and no later work after refusal; `params` carries nothing and is not read; no side effect.

### Unreached branches

A quantity present for a kind whose declared sizing does not take it, and a kind set that omits or repeats a declared kind: the function admits each kind it is given and the map holds each key once, so those refusals are `harness-crypto/generate/factory`'s and have no unit block here.

## Integration: own entries

- `every_declared_kind_is_admitted_to_its_own_configuration`: condition `admit_generate` over a document whose `selection` is each member of `GENERATE_CONCRETES` by canonical `name()` with an empty member table and whose `kinds` names one member of `VECTOR_KINDS` by canonical `name()` with the quantities the document holds, every collaborator real through `ADMIT_GENERATE_DEPS`; outcome `Ok` whose `admitted.kinds` holds the `VectorKindConfiguration` of that kind with the quantities the document holds, whose `concrete` is the `GenerateSelection` the family's selection admission returns at the member's declared defaults, and whose `identifier` is the `GenerateConcrete` the selection text names; variation every member of `VECTOR_KINDS` in turn and all eight presence combinations of its three optional quantities, with no pairing cross-product; edge a text matched to a neighbouring kind, a quantity placed in another field, or a selection whose defaults do not come from the real selection admission differs from the independently built value.
- `an_undeclared_name_is_never_admitted`: condition `admit_generate` over a payload whose `selection` is the canonical mock spelling `"mock"`, and over a payload whose `kinds` key is a text no member of `VECTOR_KINDS` spells by `name()`, the other values admitted; outcome `Err` carrying `Generate` or `Kind` and that text; variation the two texts in turn; edge a real declared set that held a mock member would admit `"mock"`.

## Integration: callee dispositions

`harness-crypto/generate/admit_generate_selection`: absorb `every_declared_member_is_selected_at_its_declared_defaults_by_the_real_chain`, `a_document_supplying_nothing_selects_the_declared_defaults_admitted_by_the_real_constructors`, and `the_selected_default_names_are_distinct_across_the_kinds_and_the_libraries` into `every_declared_kind_is_admitted_to_its_own_configuration` in `integration_test.rs`; `a_value_the_document_supplies_replaces_its_declared_default_in_the_selected_settings` and `a_compiler_version_outside_the_declared_bounds_is_refused_by_the_admission_in_the_settings_variant` are proven inside the generate family by the blocks of the same names in `harness-crypto/generate/admit_generate_selection`'s private integration test element, and are neither absorbed nor carried by this node; no entry from the type-only dependencies is dispositioned.

## Integration: private surface

The chain of real functions `admit_generate`, `member_named`, the injected selection function (`ADMIT_GENERATE_DEPS.admit_generate_selection`) with `ADMIT_GENERATE_SELECTION_DEPS`, `SolidityGenerateSettingsDocument::try_from`, `lookup_generate_declaration`, `admit_solidity_generate_settings`, `VectorCount::try_new`, and `MsmTermCount::try_new`, all running for real over the real declared sets with no outer-edge collaborator; the observable result is the `AdmitGenerateReturn`; the entries proven are `every_declared_kind_is_admitted_to_its_own_configuration` (absorbing `every_declared_member_is_selected_at_its_declared_defaults_by_the_real_chain`, `a_document_supplying_nothing_selects_the_declared_defaults_admitted_by_the_real_constructors`, and `the_selected_default_names_are_distinct_across_the_kinds_and_the_libraries`) and `an_undeclared_name_is_never_admitted`.

## Integration: public surface

An outside caller invokes `admit_generate` through the crate root with `&ADMIT_GENERATE_DEPS`, `AdmitGenerateParams`, and an `AdmitGeneratePayload` holding the `selection` text and a `GenerateTable`, through `member_named`, `admit_generate_selection` with `ADMIT_GENERATE_SELECTION_DEPS`, `SolidityGenerateSettingsDocument::try_from`, `lookup_generate_declaration`, `admit_solidity_generate_settings`, `VectorCount::try_new`, and `MsmTermCount::try_new`, and observes the `AdmitGenerateReturn` and the `AdmittedGenerate` in its success; the entries proven are `every_declared_kind_is_admitted_to_its_own_configuration` (with the three absorbed default-selection entries) and `an_undeclared_name_is_never_admitted`; there is no outer-edge collaborator.
