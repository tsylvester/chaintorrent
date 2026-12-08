# `output` — interaction spec

Branch contract for the `output` module of `apps/harness-crypto`: `output` renders the run's outcome as one JSON document — a success as the benchmark's measurement of each configured concrete and, per curve, its label, the files written, its measurement, and its report document, a refusal as the refusal the run returned — and writes the text to each destination it is handed, standard output or a file at its path, in the order handed, returning the text or the first refused write with the destination it concerned. It computes, compares, and selects nothing and renders each value as it was handed. Each branch states condition, decision, dependency call, and the exact return outcome.

## `output`

`output(deps: &OutputDeps, params: OutputParams, payload: OutputPayload) -> OutputReturn`, the trusted form: every input is a typed value from the caller — the fieldless deps, the ordered destinations in `params`, and the outcome the run returned in `payload`; the deps carry nothing and are not read.

### Render

Private `render_outcome(outcome: &RunReturn) -> String`, the first step and a pure function: dependency call none; the document is a `serde_json::Value` built once from the outcome as handed and compared with nothing, and the text is its indented form `format!("{value:#}")`, a single JSON document with no trailing line feed.

### Render, success

Condition the outcome is `Ok(success)`; decision the `Result` match; outcome the object `{ "outcome": "succeeded", "benchmarks": [ … ], "cells": [ … ] }`, `benchmarks` holding one object per pair and `cells` one per cell, in the order held.

### Render, pair

Per entry of `success.benchmarks` in order, an exhaustive `match` on `PairOutcome`.

#### `Completed(RunPairOutcome)`

Outcome the object `{ "concrete": <concrete>, "target_group_encoding": <target_group_encoding>, "outcome": "completed", "iterations": <iterations>, "timings": { "mul_g1", "mul_g2", "msm_g1", "msm_g2", "pairing_product": each a duration } }`, `<concrete>` and `<target_group_encoding>` `concrete.name()` and `target_group_encoding.name()`, each its canonical spelling as a JSON string, `<iterations>` the JSON number `measurement.iterations.get()`, and the timings the `measurement.timings`.

#### `Incompatible { concrete, target_group_encoding, refusal }`

Outcome the object `{ "concrete": <concrete>, "target_group_encoding": <target_group_encoding>, "outcome": "incompatible", "refusal": <refusal> }`, with `<concrete>` as `concrete.name()`, `<target_group_encoding>` as `target_group_encoding.name()`, and `<refusal>` as the diagnostic `Debug` text of `refusal`, whole, as a JSON string.

#### `Refused { concrete, target_group_encoding, refusal }`

Outcome the object `{ "concrete": <concrete>, "target_group_encoding": <target_group_encoding>, "outcome": "refused", "refusal": <refusal> }`, `<concrete>` as `concrete.name()`, `<target_group_encoding>` as `target_group_encoding.name()`, and `<refusal>` as the diagnostic `Debug` text of `refusal`, whole, as a JSON string.

### Render, duration

Wherever a `Duration` is recorded: outcome the object `{ "seconds": <as_secs>, "subsec_nanos": <subsec_nanos> }`, so no precision is lost and no conversion can fail.

### Render, cell

Per entry of `success.cells` in order, an exhaustive `match` on `CellOutcome`.

#### `Completed(RunCellOutcome)`

Outcome the object `{ "concrete": <concrete>, "target_group_encoding": <target_group_encoding>, "encoding": <encoding>, "outcome": "completed", "files": [ … ], "measurement": { … }, "report": <document> }`, `<concrete>` as `concrete.name()`, `<target_group_encoding>` as `target_group_encoding.name()`, and `<encoding>` as `encoding.concrete.name()` as a JSON string and `<document>` the entry's `report.document` as one JSON string, verbatim.

#### `Incompatible { concrete, target_group_encoding, encoding, refusal }`

Outcome the object `{ "concrete": <concrete>, "target_group_encoding": <target_group_encoding>, "encoding": <encoding>, "outcome": "incompatible", "refusal": <refusal> }`, with `<concrete>` as `concrete.name()`, `<target_group_encoding>` as `target_group_encoding.name()`, `<encoding>` as `encoding.concrete.name()`, and `<refusal>` as the diagnostic `Debug` text of `refusal`, whole, as a JSON string.

#### `Refused { concrete, target_group_encoding, encoding, refusal }`

Outcome the object `{ "concrete": <concrete>, "target_group_encoding": <target_group_encoding>, "encoding": <encoding>, "outcome": "refused", "refusal": <refusal> }`, `<concrete>` as `concrete.name()`, `<target_group_encoding>` as `target_group_encoding.name()`, `<encoding>` as `encoding.concrete.name()`, and `<refusal>` as the diagnostic `Debug` text of `refusal`, whole, as a JSON string.

### Render, file

Per entry of `files` in order: outcome the object `{ "kind": <kind>, "path": <path> }`; decision the `Option` match on the file's `kind`; `<kind>` `kind.name()` when it is `Some(kind)` and the JSON `null` when it is `None`; `<path>` the text `path.to_string_lossy().into_owned()`.

### Render, measurement

Within a completed cell: outcome the object `{ "iterations": <iterations>, "timings": { "prove_mint", "prove_transfer", "verify_mint", "verify_transfer", "decapsulate": each a duration }, "sizes_bytes": { "capsule", "envelope", "mint_proof", "transfer_proof": each the size }, "costs": { "mint", "transfer": each { "description": { "entries": [ each entry { "name": <name>, "unit": <unit>, "quantity": <quantity as decimal text> } ] } } } }`, every value taken from the entry's `measurement` as handed.

### Render, cost entries

Within a cost: dependency call none; each entry of a cost's `description.entries` renders in the order the description carries it as `{ "name": <name>, "unit": <unit>, "quantity": <quantity> }`, the quantity its `u128` as decimal text; a description holding no entries renders `{ "entries": [] }`, no entry dropped and none invented.

### Render, cells refused

Condition the outcome is `Err(RunErrorReturn::Cells { benchmarks, cells })`; decision the variant match; outcome the object `{ "outcome": "refused", "benchmarks": [ … ], "cells": [ … ] }`, each pair rendered by the same exhaustive `match` on `PairOutcome` and each cell by the same exhaustive `match` on `CellOutcome` the success arm applies.

### Render, refusal before the pairs

Condition the outcome is `Err(RunErrorReturn::RandomSource(error))`; decision the `Result` match; outcome the object `{ "outcome": "refused", "refusal": <refusal> }` with `<refusal>` the `Debug` text of `error`, whole, as a JSON string.

### Destination file

Per destination of `params.destinations` in order: condition the destination is `OutputDestination::File { path }`; decision the variant match; dependency call `std::fs::write(&path, text.as_bytes())`, which replaces the content of a file at the path and creates no directory; outcome a failure returns `Err(OutputErrorReturn::File { path, error })`, the error unchanged, before any later destination is written.

### Destination standard output

Per destination in order: condition the destination is `OutputDestination::StandardOutput`; decision the variant match; dependency call `std::io::stdout().write_all(text.as_bytes())`; outcome a failure returns `Err(OutputErrorReturn::StandardOutput(error))`, the error unchanged, before any later destination is written.

### No destination

Condition `params.destinations` is empty; decision the loop's bound; dependency call none; outcome the text is returned and nothing is written.

### Unreached branches

- Refused standard output: no input and no failure mode of the official mocks makes standard output refuse a write in a test process, so `Err(OutputErrorReturn::StandardOutput(..))` has no unit block.
- Refusal before the pairs: every constructor error of the random family's concretes is uninhabited, so `Err(RunErrorReturn::RandomSource(..))` has no unit block and no own entry.

### Computed

`Ok(OutputSuccessReturn { text })`, the text every destination received.

### Ordering

The text is rendered once; the destinations are written in the order the params carry them; the first failure returns and later destinations are not written; a refusal the run returned is rendered and written, not returned; no side effect beyond the writes; the same payload always renders the same text.

## Integration: callee dispositions

The entries of `harness-crypto/run` and `harness-crypto/config/admit_output` that this node's route reaches: each is carried — the property survives this node's boundary — restated where this node transforms it, with the chain of real functions it passes through ending at this node and the outer-edge collaborators that chain reaches.

- `the_run_returns_a_measurement_per_pair_and_an_outcome_per_cell` of `harness-crypto/run`: carried.
  - Restated where this node transforms it: the document's `benchmarks` array holds an object for each pair in iteration order, each naming its concrete and its target-group encoding identifier by canonical `name()` spellings and its outcome, and its `cells` array holds an object for each cell in iteration order, each naming its concrete, its target-group encoding identifier, and its encoding by canonical `name()` spellings, compatible entries holding their completed values (the measurement for a pair, and the files, measurement, and report for a cell) and cross-curve entries holding `"incompatible"` and their refusal's `Debug` text.
  - Route: `create_random_source`, `consume_random_source`, `lookup_chain_declaration`, `lookup_pairing_declaration`, `admit_pairing_composition`, `create_pairing`, the selected pairing concrete's `try_new`, `PairingBenchmark::try_new`, `PairingBenchmark::consume_pairing`, `PairingConsumer::try_new`, `consume_pairing`, the consumers and factories beneath `consume_pairing`, `report`, `run`, `render_outcome`, then `output`, ending at `output`.
  - Outer-edge collaborators: the filesystem, a directory beneath the operating system's temporary directory, the operating system's generator and monotonic clock, all real, and the verifier family's mock concrete.
  - Proven by the block of the same name of the public integration test element of this node.
- `each_completed_cell_is_reported_under_its_names_with_the_configured_defaults` of `harness-crypto/run`: carried; restated where this node transforms it — the `report` member of each completed cell's object holds that cell's report document verbatim as one string, the document the file written to the configured report destination holds; route as the entry above states, ending at `output`; outer-edge collaborators as the entry above states; proven by the block of the same name of the public integration test element.
- `every_refused_cell_is_its_outcome_once_in_iteration_order` of `harness-crypto/run`: carried.
  - Restated where this node transforms it: the document's `cells` array holds one object per cell in iteration order, each cell's object naming its members by canonical `name()` spellings and its outcome — a refused or incompatible cell holding its refusal's diagnostic `Debug` text — and the document's `outcome` is `"refused"`.
  - Route: `create_random_source`, `consume_random_source`, `lookup_chain_declaration`, `lookup_pairing_declaration`, `admit_pairing_composition`, `create_pairing`, the verifier family's mock concrete, `PairingConsumer::try_new`, `consume_pairing`, the consumers and factories beneath `consume_pairing`, `report`, `run`, `render_outcome`, then `output`, ending at `output`.
  - Outer-edge collaborators: the filesystem, a directory beneath the operating system's temporary directory, the operating system's generator and monotonic clock, all real, and the verifier family's mock concrete.
  - Proven by the block of the same name of the public integration test element of this node.
- `every_declared_destination_kind_is_admitted_to_its_own_variant` of `harness-crypto/config/admit_output`: carried; restated where this node transforms it — a destination admitted for each member of `DESTINATION_KINDS` is a destination the text reaches, a file holding the path its entry carried and standard output the process's standard output; route `admit_output`, then `output`, ending at `output`; outer-edge collaborators the filesystem, a directory beneath the operating system's temporary directory, real; proven by the block of the same name of the public integration test element.
- `a_destination_list_keeps_the_order_the_document_holds` of `harness-crypto/config/admit_output`: carried; restated where this node transforms it — the destinations are written in the order the admitted list holds them, observed by a refused destination stopping the writes after it and leaving the writes before it; route and outer-edge collaborators as the entry above states; proven by the block of the same name of the public integration test element.

The other entries of `harness-crypto/run` and `harness-crypto/config/admit_output` end at those nodes' tests and are not observed through `output`'s text or writes, which hold the rendered outcome and no deployed verifier, selection, or document table of their own; none of them is dispositioned here.

## Integration: own entries

- `a_successful_runs_outcome_is_written_with_every_value_it_holds`: condition `output` over the `RunReturn` of the real `run` over the configuration the own entry `the_run_returns_a_measurement_per_pair_and_an_outcome_per_cell` of `harness-crypto/run` arranges, and destinations that are files beneath a directory under the operating system's temporary directory, every collaborator real and the verifier family's mock concrete under `NoFailure`.
  - Outcome: `Ok` whose text parsed with `serde_json::from_str::<Value>` equals the `json!` literal built in Arrange from the outcome's values field by field — rendering members and `VectorKind` by canonical `name()` spellings, with compatible pairs and cells rendered `"completed"` and cross-curve pairs and cells rendered `"incompatible"` — and each file read back equal to the returned text.
  - Variation: one file destination and two, over the three lists each in a configured order and in the reverse order, so a render that sorts, drops a pair, or reads one cell's file, measurement, or report document under another cell's members fails.
  - Edge: a cell's report document altered, a file or measurement omitted, a timing or the iteration count read from another field, a member's or vector kind's canonical `name()` spelling substituted, or a destination left unwritten differs from the literal built in Arrange.
- `a_run_refused_at_any_cell_is_written_with_every_cells_outcome`: condition `output` over the `RunReturn` of the real `run` over a configuration whose verifier selection is `AdmittedVerifier` holding `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure)` beside its member identifier and whose `deployment_records` hold a record keyed by the typed `ContractSuiteIdentifier` the verifier member's declaration requires and one `PairingCurve` a selected pairing concrete's declaration supplies, the compatible cells of the recorded curve completing, the compatible cells of the unrecorded curve writing their files and refusing at the verifier stage, and cross-curve pairs and cells returning `Incompatible`, and file destinations as the entry above states, every collaborator real.

  - Outcome: `Ok` whose text parsed equals the `json!` literal `{ "outcome": "refused", "benchmarks": [ … ], "cells": [ … ] }` built in Arrange, holding one object per pair and per cell in iteration order — rendering each member (`concrete.name()`, `target_group_encoding.name()`, `encoding.concrete.name()`) and present `VectorKind::name()` by canonical spelling, compatible recorded entries as `"completed"`, compatible unrecorded cells as `"refused"` with their `RunCellRefusal` `Debug` text taken before the outcome is handed, and cross-curve pairs and cells as `"incompatible"` with their `CreatePairingErrorReturn` `Debug` text — and each file read back equal to the returned text.
  - Variation: the typed `PairingCurve` key the record holds over each distinct `PairingCurve` the selected concretes' declarations supply.
  - Edge: a cell's object dropped or duplicated, a refused cell rendered with files or a report, or a cell's refusal rendered under another cell's members differs.

## Integration: private surface

The chain of real functions `admit_output`, `create_random_source`, `consume_random_source`, `lookup_chain_declaration`, `lookup_pairing_declaration`, `admit_pairing_composition`, `create_pairing`, the selected pairing concretes' `try_new`, `PairingBenchmark::try_new`, `PairingBenchmark::consume_pairing`, `PairingConsumer::try_new`, `consume_pairing`, the consumers and factories beneath it that `harness-crypto/run`'s route lists, `report`, `run`, `render_outcome`, and `output`, and the adapter methods they call.

The outer-edge collaborators are the filesystem, a directory beneath the operating system's temporary directory removed before each act, the operating system's generator and monotonic clock running real, the verifier family's mock concrete under `NoFailure`, and the deployment records keyed by typed `ContractSuiteIdentifier` and one `PairingCurve` a selected pairing concrete's declaration supplies for the cell refusals; the observable result is the `OutputReturn` and the files read back; the entries proven are `a_successful_runs_outcome_is_written_with_every_value_it_holds` and `a_run_refused_at_any_cell_is_written_with_every_cells_outcome`.

## Integration: public surface

An outside caller invokes `output` through the crate root with an `OutputDeps`, an `OutputParams` holding the destinations `admit_output` admitted, and an `OutputPayload` holding the `RunReturn` that `run` returned through the crate root, and observes the `OutputReturn`, the text, and the files written; the outer-edge collaborators are the filesystem, the operating system's generator and monotonic clock, and the families' mock concretes selected by configuration where an entry names a failure mode.

The entries proven are the two own entries `a_successful_runs_outcome_is_written_with_every_value_it_holds` and `a_run_refused_at_any_cell_is_written_with_every_cells_outcome`, and the five carried entries `the_run_returns_a_measurement_per_pair_and_an_outcome_per_cell`, `each_completed_cell_is_reported_under_its_names_with_the_configured_defaults`, `every_refused_cell_is_its_outcome_once_in_iteration_order`, `every_declared_destination_kind_is_admitted_to_its_own_variant`, and `a_destination_list_keeps_the_order_the_document_holds`.
