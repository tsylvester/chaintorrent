# `config` — interaction spec

Branch contract for the `config` module of `apps/harness-crypto`: `config` is the harness's composing function — it hands the command line and the shipped defaults text to `layers`, the document's `selections` and `chain` tables to `admit_selections`, the document's deployment records, statements, and identities to `admit_statements` under the identity scope `admit_selections` admitted, the generate selection text and table to `admit_generate`, and the output and report tables to `admit_output`; it admits the benchmark's and the measurement's iteration counts, the measurement's conditions, and the report's defaults and adjustment itself; and it returns the one typed configuration every factory call and every write in the harness takes, or the first refusal. Each branch states condition, decision, dependency call, and the exact return outcome.

## `config`

`config(deps: &ConfigDeps, params: ConfigParams, payload: ConfigPayload) -> ConfigReturn`, the trusted form: the command line arrives as handed arguments in `params`, the program name first; the defaults text arrives as handed text in `payload`; the function reads no file, no environment variable, and no clock itself — `layers` alone reads the files the arguments name; `deps` holds the five functions it calls.

### Layers

Dependency call `(deps.layers)(&LayersDeps, LayersParams { arguments: params.arguments }, LayersPayload { defaults: payload.defaults })`; a refusal returns `Err(ConfigErrorReturn::Layers(error))` unchanged; success continues with the `ConfigDocument` the call returns.

### Selections

Dependency call `(deps.admit_selections)(&AdmitSelectionsDeps, AdmitSelectionsParams, AdmitSelectionsPayload { selections: document.selections.clone(), chain: document.chain.clone() })`; a refusal returns `Err(ConfigErrorReturn::Selections(error))` unchanged; success continues with the admitted selections.

### Statements

Dependency call `(deps.admit_statements)(&AdmitStatementsDeps, AdmitStatementsParams, AdmitStatementsPayload { deployment_records, statements, identities, scope })` over clones of the document's `deployment_records`, `statements`, and `identities` tables, `scope` the `scope` of `admitted.kem`; a refusal returns `Err(ConfigErrorReturn::Statements(error))` unchanged; success continues with the admitted deployment records, statements, and identities.

### Generate

Dependency call `(deps.admit_generate)(&ADMIT_GENERATE_DEPS, AdmitGenerateParams, AdmitGeneratePayload { selection: document.selections.generate.clone(), generate })` over a clone of the document's `generate` table; a refusal returns `Err(ConfigErrorReturn::Generate(error))` unchanged; success continues with the admitted generate selection.

### Output

Dependency call `(deps.admit_output)(&AdmitOutputDeps, AdmitOutputParams, AdmitOutputPayload { output, report })` over clones of the document's `output` and `report` tables; a refusal returns `Err(ConfigErrorReturn::Output(error))` unchanged; success continues with the `AdmittedOutput` the call returns.

### Benchmark iterations

Decision `NonZeroU32::new(document.benchmark.iterations)`; none returns `Err(ConfigErrorReturn::BenchmarkIterations)`; some continues with the count.

### Measurement

Decision `NonZeroU32::new(document.measurement.iterations)`; none returns `Err(ConfigErrorReturn::MeasurementIterations)`; some continues, then decision `ReportText::try_new` over `document.measurement.conditions`; a refusal returns `Err(ConfigErrorReturn::MeasurementConditions(error))` unchanged; success continues with the `MeasurementSettings` of both admitted values.

### Report defaults

Decision `NonZeroU32::new(document.report.piece_group_size)`; none returns `Err(ConfigErrorReturn::ReportPieceGroupSize)`; some continues, then `document.report.primary_curve` is admitted through private `curve_named` over `PAIRING_CURVES`, comparing `member.name()` whole and case-sensitively and returning `Err(ConfigErrorReturn::ReportPrimaryCurve { text })` when no member matches; success builds `ReportDefaults { piece_group_size, primary_curve }`.

### Report adjustment absent

Condition `document.report.adjustment` is `None`; outcome `None`, nothing read.

### Report adjustment present

Condition `document.report.adjustment` is `Some`: each present `piece_group_size` through `NonZeroU32::new`, none returning `Err(ConfigErrorReturn::AdjustmentPieceGroupSize)`; each present `primary_curve` admitted through private `curve_named` over `PAIRING_CURVES`, unknown text returning `Err(ConfigErrorReturn::AdjustmentPrimaryCurve { text })`; absent fields stay `None` in `ReportAdjustment`, stopping later work on the first refusal.

### Selections carried

`admitted.chain`, `admitted.verifier`, the typed deployment-record map (`BTreeMap<ContractSuiteIdentifier, BTreeMap<PairingCurve, CanonicalFieldValue>>`), statements, identities, generate selection, output, counts, and typed report settings are carried into `HarnessConfiguration`, without matching deployment records to curves or constructing a verifier.

### Success

Outcome `Ok(ConfigSuccessReturn { configuration })`, the `HarnessConfiguration` holding `selections`, `deployment_records`, `statements`, `identities`, `generate`, `output`, `benchmark_iterations`, `measurement`, and `report` — each field the called function's value unchanged or the value admitted above.

### Unreached branches

- Every refusal arm in unit tests: `mock_layers`, `mock_admit_selections`, `mock_admit_statements`, `mock_admit_generate`, and `mock_admit_output` return `Ok` alone, and the document `mock_layers` returns holds a nonzero count, a non-empty conditions text, and a declared primary curve in each field this function admits, so no unit block reaches a refusal arm; every refusal arm is proven by an own entry below over the real functions.

### Ordering

Layers, selections, statements, generate, output, benchmark iterations, measurement iterations, measurement conditions, report piece-group size, report primary curve, then report adjustment; the first refusal returns; no side effect beyond `layers`' reads.

## Integration: own entries

- `the_shipped_defaults_configure_the_harness`: condition `config` over `SHIPPED_DEFAULTS` and the program name alone, every callee real; outcome `Ok` whose configuration holds every real declared selection at its declared defaults, the three lists each the owning family's whole real declared set in declared order, the corrected Base settings inside `selections.chain`, an empty typed deployment-record map, the statements' purposes `1` and `2`, the Solidity `GenerateSelection` with all fourteen kind configurations including `CellValues`, canonical output and report destinations, counts, and `PairingCurve::Bls12381` as the report primary curve; variation the default text alone; edge a key the text omits, a text that names no declared member, or a value the text declares that a callee refuses, differs from the configuration built in Arrange or refuses.
- `a_file_and_a_flag_each_replace_a_shipped_default`: condition `config` over `SHIPPED_DEFAULTS` and a command line naming a `--config` file, a `--set` assignment, or both in each order, each over a default the document declares as a scalar, as a table key, and as an array, every callee real and the filesystem real; outcome `Ok` whose configuration holds, for each key a later layer named, the value of the last layer that named it and, for each key no layer named, the shipped default; variation the interleavings file then flag, flag then file, and file alone, each over `benchmark.iterations`, `selections.identity_scope`, and `selections.pairing_concretes`, proving scalar, table-key, and whole-array replacement in command-line order and narrowing the pairing list to the members the last layer names; edge a layer applied out of command-line order, an array extended instead of replaced, a `selections.pairing_concretes` entry naming no declared member, which `admit_selections` refuses, or a flag that reaches the document but not the admitted value, differs from the configuration built in Arrange.
- `an_unadmissible_value_is_refused_by_the_function_that_admits_it`: condition `config` over `SHIPPED_DEFAULTS` with one value overridden by a `--set` assignment, every callee real; outcome `Err` carrying the callee's complete nested refusal unchanged inside the variant of the function that returned it; variation an unknown argument and an undeclared document key for `Layers`, canonical `"mock"` in `selections.kem` for `Selections`, an unknown kind in `deployment_records.evm.bn254.kind` for `Statements`, an unknown `selections.generate` for `Generate`, and an empty `output.destinations` for `Output`; edge a refusal that is converted, summarized, or returned inside another function's variant differs.
- `a_value_this_function_admits_is_refused_with_its_own_variant`: condition `config` over `SHIPPED_DEFAULTS` with one value overridden by a `--set` assignment, every callee real; outcome `Err` of the variant that names the document path, `BenchmarkIterations`, `MeasurementIterations`, `MeasurementConditions`, `ReportPieceGroupSize`, `ReportPrimaryCurve { text }`, `AdjustmentPieceGroupSize`, and `AdjustmentPrimaryCurve { text }`; variation a zero for each count, whitespace alone for the conditions text, and unknown primary-curve text for `report.primary_curve` and `report.adjustment.primary_curve`, with no curve-label or verifier-endpoint variation; edge a zero admitted as `NonZeroU32::MIN`, a blank conditions text admitted, an unknown primary curve admitted, or a refusal reported at another path differs.
- `the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them`: condition `config` over `SHIPPED_DEFAULTS` with each Base setting under `chain.members.base` and each deployment-record entry under `deployment_records.evm.<curve>` overridden, every callee real; outcome `Ok` whose `selections.chain` holds the admitted Base settings inside its `ChainSelection` beside `ChainMemberIdentifier::Base` and whose `deployment_records` holds each overridden record beneath typed `ContractSuiteIdentifier::Evm` and `PairingCurve` keys, with untouched defaults otherwise; variation each Base setting overridden alone, each deployment-record entry overridden alone and together, and a single record layer over the shipped empty map; edge a member's own table that never reached its family's selection admission, a record carried beneath another pair of keys, or a key of the map dropped, differs.
- `the_first_refusal_is_returned_in_the_stated_order`: condition `config` over `SHIPPED_DEFAULTS` with a refused value in two or more steps, every callee real; outcome the earlier step's refusal; variation `Layers` before `Selections`, `Selections` before `Statements`, `Statements` before `Generate`, `Generate` before `Output`, `Output` before `BenchmarkIterations`, `BenchmarkIterations` before `MeasurementIterations`, `MeasurementIterations` before `ReportPieceGroupSize`, and `ReportPieceGroupSize` before report adjustment, with no verifier-endpoint pair; edge a step run before its predecessor differs.

## Integration: callee dispositions

- `layers` entry `layered_sources_merge_in_command_line_order`: carried; restated where this node transforms it: `config` hands the command line to `layers` unchanged and every admission reads the merged document, so each admitted value is the value of the last layer that named its key; route `layers`, then `admit_selections`, `admit_statements`, `admit_generate`, and `admit_output` over the merged document, then `config`; outer-edge collaborator the filesystem; proven by `a_file_and_a_flag_each_replace_a_shipped_default` of the public integration test element of this node.
- `admit_selections` entries `every_member_of_every_declared_set_is_admitted_by_its_own_name` and `a_mock_selections_name_is_never_admitted`: carried; restated where this node transforms them: the admitted selections reach the configuration unchanged and a refusal reaches the caller inside `ConfigErrorReturn::Selections`; route `layers`, `admit_selections`, `member_named`, then `config`; outer-edge collaborator none; proven by the blocks of the same names of the public integration test element.
- `admit_statements` entries `every_declared_kind_admits_its_value_text_to_its_own_variant`, `a_kind_outside_the_declared_sets_is_never_admitted`, `identities_are_admitted_under_the_scope_the_payload_names`, `each_deployment_record_is_admitted_beneath_its_own_admitted_keys`, and `a_malformed_deployment_record_is_refused_with_its_admitted_keys`: carried; restated where this node transforms them: the admitted records, statements, and identities reach the configuration unchanged, each deployment record carried beneath typed `ContractSuiteIdentifier` and `PairingCurve` keys, the scope handed is the one `admit_selections` admitted, and a refusal reaches the caller whole inside `ConfigErrorReturn::Statements`; route `layers`, `admit_selections`, `admit_statements`, `kind_named`, `canonical_value`, typed key admission through `CONTRACT_SUITE_IDENTIFIERS` and `PAIRING_CURVES`, and the constructors, then `config`; outer-edge collaborator none; proven by the blocks of the same names of the public integration test element.
- `admit_generate` entries `every_declared_kind_is_admitted_to_its_own_configuration` and `an_undeclared_name_is_never_admitted`: carried; restated where this node transforms them: the admitted `GenerateSelection` and kind configurations reach the configuration unchanged and a refusal reaches the caller whole inside `ConfigErrorReturn::Generate`; route `layers`, `admit_generate` with `ADMIT_GENERATE_DEPS`, `member_named`, `admit_generate_selection`, `VectorKind` admission over `VECTOR_KINDS`, `VectorCount::try_new`, and `MsmTermCount::try_new`, then `config`; outer-edge collaborator none; proven by the blocks of the same names of the public integration test element.
- `admit_output` entries `every_declared_destination_kind_is_admitted_to_its_own_variant`, `a_destination_list_keeps_the_order_the_document_holds`, and `an_unadmissible_destination_list_is_never_admitted`: carried; restated where this node transforms them: the admitted destinations reach the configuration unchanged in order and a refusal reaches the caller inside `ConfigErrorReturn::Output`; route `layers`, `admit_output`, then `config`; outer-edge collaborator none; proven by the blocks of the same names of the public integration test element.

## Integration: private surface

The chain of real functions `config`, `layers`, `admit_selections`, `admit_statements`, `admit_generate` with `ADMIT_GENERATE_DEPS`, `admit_output`, `curve_named`, and `ReportText::try_new`, all running for real over `SHIPPED_DEFAULTS`; the outer-edge collaborator is the filesystem only for file-layer cases, a directory beneath the operating system's temporary directory removed before each act; the observable result is the `ConfigReturn`; the entries proven are the six own entries (`the_shipped_defaults_configure_the_harness`, `a_file_and_a_flag_each_replace_a_shipped_default`, `an_unadmissible_value_is_refused_by_the_function_that_admits_it`, `a_value_this_function_admits_is_refused_with_its_own_variant`, `the_members_settings_and_the_record_map_reach_the_configuration_as_their_functions_returned_them`, and `the_first_refusal_is_returned_in_the_stated_order`), each assigned to the private block of the same name.

## Integration: public surface

An outside caller invokes `config` through the crate root with `ConfigDeps` holding the five functions, `ConfigParams` holding command-line arguments, and `ConfigPayload` holding `SHIPPED_DEFAULTS`, through `layers`, `admit_selections`, `admit_statements`, `admit_generate` with `ADMIT_GENERATE_DEPS`, `admit_output`, `curve_named`, and `ReportText::try_new`, and observes the `ConfigReturn` and `HarnessConfiguration`.
The entries proven are the six own entries above and every carried entry named in the dispositions: `layered_sources_merge_in_command_line_order`; `every_member_of_every_declared_set_is_admitted_by_its_own_name` and `a_mock_selections_name_is_never_admitted`; `every_declared_kind_admits_its_value_text_to_its_own_variant`, `a_kind_outside_the_declared_sets_is_never_admitted`, `identities_are_admitted_under_the_scope_the_payload_names`, `each_deployment_record_is_admitted_beneath_its_own_admitted_keys`, and `a_malformed_deployment_record_is_refused_with_its_admitted_keys`; `every_declared_kind_is_admitted_to_its_own_configuration` and `an_undeclared_name_is_never_admitted`; and `every_declared_destination_kind_is_admitted_to_its_own_variant`, `a_destination_list_keeps_the_order_the_document_holds`, and `an_unadmissible_destination_list_is_never_admitted`, each assigned to its public block.
The outer-edge collaborator is the filesystem only for file-layer cases, with no other outer-edge collaborator.
