# `report` — interaction spec

Branch contract for the `report` module of `apps/harness-crypto`: `report` renders the release-evidence document of one cell's delivery measurement — a JSON object recording the measurement `measure` returned, the cell's typed curve, pairing-concrete, and encoding identifiers, the piece-group size and primary curve defaults in force, any adjustment the data supports, and the conditions the measurement was taken under — and writes it, as the same text, to each destination its params carry in the order the params carry them, selecting nothing against a threshold. It composes no measurement and decides no default. Each branch states condition, decision, dependency call, and the exact return outcome.

## `ReportText::try_new`

`ReportText::try_new(params: ReportTextConstructorParams) -> ReportTextTryNewReturn`, the constructor of the admitted text of the conditions.

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| empty text | the text has no character other than whitespace | the emptiness check, `params.text.trim().is_empty()` | none | `Err(ReportTextTryNewErrorReturn::Empty)` |
| admitted text | the text has a non-whitespace character | none further | none | `Ok(ReportText { text })`, moved from the params |

## `ReportText::as_str`

`ReportText::as_str(&self) -> &str`: one branch; outcome the held text.

## `report`

`report(deps: &ReportDeps, params: ReportParams, payload: ReportPayload) -> ReportReturn`, the trusted form: every input is a typed value from the caller — the fieldless deps, the ordered destinations in `params`, and the measurement, the typed curve, pairing-concrete, and encoding identifiers, the conditions, the defaults in force, and the adjustment in `payload`; the function computes, compares, and selects nothing and records each value as it was handed.

### Render

The first step: dependency call none; the document is the indented text of a `serde_json::Value` object of the shape

```text
{
    "curve": <payload.curve.name()>,
    "pairing_concrete": <payload.pairing_concrete.name()>,
    "encoding": <payload.encoding.name()>,
    "conditions": <conditions text>,
    "iterations": <iterations>,
    "timings": {
        "prove_mint": { "seconds": <as_secs>, "subsec_nanos": <subsec_nanos> },
        "prove_transfer": { "seconds": <as_secs>, "subsec_nanos": <subsec_nanos> },
        "verify_mint": { "seconds": <as_secs>, "subsec_nanos": <subsec_nanos> },
        "verify_transfer": { "seconds": <as_secs>, "subsec_nanos": <subsec_nanos> },
        "decapsulate": { "seconds": <as_secs>, "subsec_nanos": <subsec_nanos> }
    },
    "sizes_bytes": {
        "capsule": <size>,
        "envelope": <size>,
        "mint_proof": <size>,
        "transfer_proof": <size>
    },
    "costs": {
        "mint": { "description": { "entries": [ <entry> ] } },
        "transfer": { "description": { "entries": [ <entry> ] } }
    },
    "defaults_in_force": {
        "piece_group_size_bytes": <size>,
        "primary_curve": <payload.defaults.primary_curve.name()>
    },
    "adjustment": <adjustment>
}
```

every identifier rendered by `name()` only here and every other value taken from the payload as it was handed and compared with nothing.

### Entries

Within render: dependency call none; each entry of a cost's `description.entries` renders in the order the description carries it as `{ "name": <name>, "unit": <unit>, "quantity": <quantity> }`, the quantity its `u128` as decimal text; a description holding no entries renders `{ "entries": [] }`, no entry dropped and none invented.

### Adjustment

Within render: condition `payload.adjustment` is `None`; decision the `Option` match; outcome the JSON `null`; condition it is `Some`; outcome `{ "piece_group_size_bytes": <size or null>, "primary_curve": <the curve Option::map of name() gives or null> }`, each field `null` where the adjustment holds `None`.

### Destination file

Per destination in order: condition the destination is `ReportDestination::File { path }`; decision the variant match; dependency call `std::fs::write(&path, document.as_bytes())`; outcome a failure returns `Err(ReportErrorReturn::File { path, error })`, the path and the error unchanged, before any later destination is written.

### Destination standard output

Per destination in order: condition the destination is `ReportDestination::StandardOutput`; decision the variant match; dependency call `std::io::stdout().write_all(document.as_bytes())`; outcome a failure returns `Err(ReportErrorReturn::StandardOutput(error))`, the error unchanged, before any later destination is written.

### No destination

Condition `params.destinations` is empty; decision the loop's bound; dependency call none; outcome the document is returned and nothing is written.

### Unreached branches

- Refused standard output: no input and no failure mode of the official mocks makes standard output refuse a write in a test process, so `Err(ReportErrorReturn::StandardOutput(..))` has no unit block.

### Computed

`Ok(ReportSuccessReturn { document })`, the document the text every destination received.

### Ordering

The document is rendered once; the destinations are written in the order the params carry them; the first failure returns; no side effect beyond the writes; the same payload always renders the same document.

## Integration: callee dispositions

The entries of `harness-crypto/measure` that this node's route reaches: each is carried — the property survives this node's boundary — restated where this node transforms it, with the chain of real functions it passes through ending at this node and the outer-edge collaborators that chain reaches.

- `every_operation_is_timed_on_every_concrete`: carried; restated where this node transforms it — each of the five timings the document records is greater than zero seconds or greater than zero subsecond nanoseconds.
  Route `create_random_source`, `create_pairing`, the arm's concrete through its `try_new`, `create_hash_to_scalar`, `create_encoding`, `create_chain_forms`, `create_chain` over `CreateChainPayload { forms }` carrying `ConsumeChainFormsPayload.declaration`, `create_kem`, `create_key_agreement` with `lookup_envelope_declaration`, `create_delivery_proof` over `CreateDeliveryProofPayload { envelope_declaration, pairing_declaration }`, `create_verifier` over the chain-forms, chain, pairing, encoding, and generate declarations, `measure`, `report`.
  Outer-edge collaborators: each declared member's generator and the monotonic clock running real, the verifier family's mock concrete, and the filesystem.
- `the_measurement_carries_the_iteration_count_its_means_were_computed_from`: carried; restated where this node transforms it — the document's `iterations` equals the count the measurement was taken with; route and outer-edge collaborators as the entry above.
- `every_object_is_sized_by_the_encodings_of_its_elements`: carried; restated where this node transforms it — the document's `sizes_bytes` equal the encoded lengths of the object's elements, each computed in Arrange through the received pairing's encoders over its generators and a scalar its sampling bound samples; route and outer-edge collaborators as the first entry above.
- `every_accepted_delivery_reports_the_cost_the_verifier_returned`: carried; restated where this node transforms it — the document's `costs` equal the cost the verifier family's mock concrete returns for each submission, asserted against the independently built `execution_gas` `gas` quantity `1` and `l1_data_fee` `wei` quantity `2` description, each entry recorded with its name, unit, and quantity; route and outer-edge collaborators as the first entry above.

## Integration: own entries

- `the_document_records_every_value_a_measurement_holds`: condition `report` over the measurement the real `measure` returned for a case with an iteration count of one, every adapter real, the source `create_random_source` returns for each member of `RANDOM_SOURCE_KINDS`, running real, and the verifier family's mock concrete under `NoFailure`.
  The payload's `curve` and `pairing_concrete` are the `curve` and `concrete` the retained `ConsumePairingPayload.declaration` carries, and its `encoding` is the `concrete` `lookup_encoding_declaration` returns for the case's selected encoding member, each a typed identifier and never a text or a trait-held constant, with one file destination.
  Outcome `Ok`, the file read back equal to the returned document, and the document parsed to a JSON value whose `iterations`, five `timings`, four `sizes_bytes`, and two `costs` equal the measurement's values, each timing as the whole seconds and subsecond nanoseconds of its `Duration`.
  Its `curve`, `pairing_concrete`, `encoding`, `defaults_in_force.primary_curve`, and `adjustment.primary_curve` equal the identifiers' declared `name()` spellings, and its cost descriptions equal the independently built `execution_gas` `gas` quantity `1` and `l1_data_fee` `wei` quantity `2` description.
  Variation every member of `PAIRING_CONCRETES` crossed with the selections the other families declare and with the verifier form `ConsumePairingPayload.declaration` declares, so every cell and both verifier forms run.
  Edge a timing or a size read from another field, a cost read from the other relation, an entry of its description dropped or invented, an identifier rendered other than by `name()`, or a field omitted, differs from the values the measurement holds.

## Integration: private surface

The chain of real functions `create_random_source` for each member of `RANDOM_SOURCE_KINDS`, `create_pairing`, the arm's concrete through its `try_new`, `create_hash_to_scalar`, `create_encoding`, `create_chain_forms`, `create_chain` over `CreateChainPayload { forms }` carrying `ConsumeChainFormsPayload.declaration`, `create_kem`, `create_key_agreement` with `lookup_envelope_declaration`, `create_delivery_proof` over `CreateDeliveryProofPayload { envelope_declaration, pairing_declaration }`, and `create_verifier` over the chain-forms, chain, pairing, encoding, and generate declarations, each selected concrete through its `try_new`, `measure`, `mint`, `transfer`, every adapter method those functions call, `report`, and the `Secret` of `domain`, all running for real.
The cases are those `harness-crypto/measure`'s private surface lists, the verifier the family's mock concrete under `NoFailure`; the outer-edge collaborators are each declared member's generator and the monotonic clock running real, the verifier family's mock concrete, and the filesystem, a directory beneath the operating system's temporary directory removed before each act.
The observable result is the `ReportReturn`, the file read back, and the document parsed, whose JSON spellings are the identifiers' declared `name()` values; the entry proven is `the_document_records_every_value_a_measurement_holds`.

## Integration: public surface

An outside caller invokes `report` through the crate root with a `ReportDeps`, a `ReportParams` holding a file destination, and a `ReportPayload` over the measurement `measure` returned through the crate root, the curve and the cell's pairing concrete the `curve` and `concrete` of `ConsumePairingPayload.declaration` and the encoding the `concrete` `lookup_encoding_declaration` returns for the selected member, each a typed identifier, conditions, defaults, and an adjustment.
The caller observes the `ReportReturn`, the document, and the file written, the JSON spellings the identifiers' declared `name()` values, with the official mocks selectable through each family's params under the `mocks` feature.
The entries proven are `the_document_records_every_value_a_measurement_holds` and the carried `measure` entries `every_operation_is_timed_on_every_concrete`, `the_measurement_carries_the_iteration_count_its_means_were_computed_from`, `every_object_is_sized_by_the_encodings_of_its_elements`, and `every_accepted_delivery_reports_the_cost_the_verifier_returned`.
The outer-edge collaborators are each declared member's generator and the monotonic clock behind `create_random_source`, running real, the verifier family's mock concrete selected by configuration, and the filesystem.
