# `admit_statements` — interaction spec

Branch contract for the `admit_statements` module of `apps/harness-crypto`: `admit_statements` turns the document's `deployment_records`, `statements`, and `identities` tables and the identity scope the payload carries into the admitted deployment records, statements, and identities the later modules take — each deployment record admitted beneath its typed contract-suite and pairing-curve keys, each canonical value's kind text mapped to the member of `CANONICAL_FIELD_KINDS` it names and its value text read as the kind declares, each context's identifier, root, and version admitted through the domain and hashing constructors, each purpose through its relation's declared code, and each identity admitted under the one scope — and refuses the first text any step refuses, carrying the document path that held it and the callee's refusal whole. Each branch states condition, decision, dependency call, and the exact return outcome.

## `admit_statements`

`admit_statements(deps: &AdmitStatementsDeps, params: AdmitStatementsParams, payload: AdmitStatementsPayload) -> AdmitStatementsReturn`, the trusted form: the document's `deployment_records`, `statements`, and `identities` tables and the `IdentityScope` arrive as data in `payload`; the function reads no file, no environment variable, and no clock; `deps` and `params` carry nothing and are not read.

### `kind_named`

Private `kind_named`: given a text, decision the first member of all eight `CANONICAL_FIELD_KINDS` whose declared `name()` equals the text whole and case-sensitively; outcome that member, or none, with no `Debug` comparison and no `Text` or `Bytes` exclusion; dependency call none — the declared set is a constant the encoding family declares.

### `bytes_from_hex`

Private `bytes_from_hex`: given a text, decision a text that lacks the `0x` prefix, holds an odd count of digits after it, or holds a character that is not an ASCII hexadecimal digit of either case returns `Err(HexRefusal::Malformed { text })`; outcome otherwise the bytes the digit pairs name, in order, and none for the empty digit string.

### `fixed_from_hex`

Private `fixed_from_hex<const N: usize>`: given a text, decision `bytes_from_hex` first, its refusal returned unchanged, and a byte count other than `N` returns `Err(HexRefusal::WrongWidth { expected: N, actual })`; outcome otherwise the array.

### `unsigned256_from_decimal`

Private `unsigned256_from_decimal`: given a digit text already known to be non-empty ASCII digits, an accumulator of 32 zero bytes, and for each digit in text order the accumulator multiplied by ten and increased by the digit, byte by byte from the least significant with a carry; decision a carry out of the most significant byte returns `Err(CanonicalValueRefusal::OutOfRange { text })`; outcome otherwise the accumulator.

### `canonical_value`

Private `canonical_value`: given a `CanonicalValueTable`, decision `kind_named` over its `kind`, no member returning `Err(CanonicalValueRefusal::UnknownKind { text })`; a member continues by its variant:

- `FixedBytes32` and `FixedBytes20` admit `fixed_from_hex` over the variant's array width, a refusal returned as `Err(CanonicalValueRefusal::Hex(refusal))` and a success as the variant over the array;
- `Unsigned16`, `Unsigned32`, and `Unsigned64` check non-empty ASCII digits, malformed text returning `Err(CanonicalValueRefusal::MalformedDecimal { text })`, then `str::parse` into the variant's integer, an overflow returning `Err(CanonicalValueRefusal::OutOfRange { text })`;
- `Unsigned256` checks the digits the same way and continues with `unsigned256_from_decimal`;
- `Text` returns `CanonicalFieldValue::Text(value.value)` unchanged; and
- `Bytes` returns `CanonicalFieldValue::Bytes(bytes_from_hex(&value.value)?)`.

### Deployment records

Before the statements, for each outer entry of `payload.deployment_records` in map order, admit its suite text through `CONTRACT_SUITE_IDENTIFIERS`; an unknown text returns `Err(AdmitStatementsErrorReturn::DeploymentSuite { text })`.

For each inner entry in map order, admit its curve text through `PAIRING_CURVES`; an unknown text returns `Err(AdmitStatementsErrorReturn::DeploymentCurve { suite, text })` with the admitted outer suite.

A known entry's value then passes through `canonical_value`; a refusal returns `Err(AdmitStatementsErrorReturn::DeploymentRecord { suite, curve, refusal })` with both admitted keys and the refusal unchanged.

On success, insert each `CanonicalFieldValue` under those typed suite and curve keys. The empty map is preserved, the first refusal returns, and no unchecked key or string-keyed output reaches the result.

### Context refused

Per relation in the order `Mint`, `Transfer`, each over its `ContextTable`, the steps in this order and the first refusal returning `Err(AdmitStatementsErrorReturn::Context { relation, field, refusal })`:

- suite identifier text through `fixed_from_hex::<SUITE_IDENTIFIER_LENGTH>` — a refusal `ContextRefusal::Hex` at `ContextField::SuiteIdentifier`;
- `suite_version` through `u16::try_from` — a failure `ContextRefusal::SuiteVersion { version }` at `ContextField::SuiteVersion`;
- `SuiteIdentifier::try_new` over the array and the version — a refusal `ContextRefusal::Suite` at `ContextField::SuiteIdentifier`;
- asset root text through `fixed_from_hex::<32>` — a refusal `ContextRefusal::Hex` at `ContextField::AssetRoot`, then `Root::try_new` — a refusal `ContextRefusal::Root` at `ContextField::AssetRoot`;
- parameter set text through `fixed_from_hex::<PARAMETER_SET_IDENTIFIER_LENGTH>` — a refusal `ContextRefusal::Hex` at `ContextField::ParameterSetIdentifier`, then `ParameterSetIdentifier::try_new` — a refusal `ContextRefusal::ParameterSet` at `ContextField::ParameterSetIdentifier`;
- `canonical_value` over `source_entitlement`, `target_entitlement`, `old_interval`, `new_interval`, `seller`, and `buyer` in that order — a refusal `ContextRefusal::Value` at the value's field;
- purpose through `MintPurpose::try_from(code)` for `Mint` and `TransferPurpose::try_from(code)` for `Transfer` — a refusal `ContextRefusal::Purpose` at `ContextField::Purpose`.

### Context admitted

Outcome `CanonicalDeliveryContext` holding the admitted suite identifier, the admitted root, the admitted parameter-set identifier, the six admitted canonical values, and `expiry` as the table holds it; it carries no chain identifier and no entitlement contract. The relation's purpose field holds the admitted purpose.

### Identity refused

Per text in the order `proof`, then each `mapping` entry in the order held, under `payload.scope`: `IdentityScope::Asset` through `fixed_from_hex::<32>` — a refusal `Err(AdmitStatementsErrorReturn::Identity { identity, refusal: IdentityRefusal::Hex(refusal) })`, then `Root::try_new` — a refusal `Err(AdmitStatementsErrorReturn::Identity { identity, refusal: IdentityRefusal::Root(error) })`; `IdentityScope::Entitlement` through `bytes_from_hex` — a refusal `Err(AdmitStatementsErrorReturn::Identity { identity, refusal: IdentityRefusal::Hex(refusal) })`; `identity` `IdentityField::Proof` or `IdentityField::Mapping { index }`, the index the entry's position.

### Identity admitted

Outcome `AdmittedIdentity::Asset { root }` under the asset scope and `AdmittedIdentity::Entitlement { canonical }` under the entitlement scope.

### Success

Outcome `Ok(AdmitStatementsSuccessReturn { deployment_records, statements, identities })`.

### Ordering

The deployment records, then each context in the relation order above, then the identities; the first refusal returns and every later text is unread; `deps` and `params` carry nothing and are not read; no side effect.

## Integration: own entries

- `each_deployment_record_is_admitted_beneath_its_own_admitted_keys`:
  - condition deployment records hold canonical values beneath `ContractSuiteIdentifier::Evm.name()` and real `PairingCurve` spellings;
  - outcome `Ok` whose map holds each value beneath the corresponding typed suite and curve, with the empty map preserved;
  - variation every real key, unknown outer text refused `DeploymentSuite { text }`, and unknown inner text refused `DeploymentCurve { suite: Evm, text }`;
  - edge an unchecked key, string-keyed output, dropped entry, or substituted key fails.
- `a_malformed_deployment_record_is_refused_with_its_admitted_keys`:
  - condition a known `Evm`/real-curve entry's `kind` text names no member of `CANONICAL_FIELD_KINDS`;
  - outcome `Err(AdmitStatementsErrorReturn::DeploymentRecord { suite: ContractSuiteIdentifier::Evm, curve: the entry's PairingCurve, refusal: CanonicalValueRefusal::UnknownKind { text } })`;
  - edge a refusal carrying another pair of keys or no typed key differs.
- `every_declared_kind_admits_its_value_text_to_its_own_variant`:
  - condition canonical values name every member of all eight `CANONICAL_FIELD_KINDS` by its `name()` with an admitted value text;
  - outcome `Ok` whose admitted value equals that kind's variant over the bytes, integer, raw string, or decoded bytes;
  - variation every kind in a deployment record and `source_entitlement`, fixed-width text in either case, decimals at zero and maximum, `Text` preserved, and `Bytes` decoded by `bytes_from_hex`;
  - edge a wrong width, decimal read as hex, truncation, excluded `Text` or `Bytes`, or a variant chosen by position differs from the independently built value.
- `a_kind_outside_the_declared_sets_is_never_admitted`:
  - condition a deployment record's `kind` text names no member of `CANONICAL_FIELD_KINDS`;
  - outcome `Err(AdmitStatementsErrorReturn::DeploymentRecord { suite: ContractSuiteIdentifier::Evm, curve: the entry's PairingCurve, refusal: CanonicalValueRefusal::UnknownKind { text } })` carrying the admitted keys;
  - variation each unknown text, with `Text` and `Bytes` already proven as admitted kinds;
  - edge only text outside the canonical set reaches this refusal.
- `identities_are_admitted_under_the_scope_the_payload_names`:
  - condition `admit_statements` over a payload whose identities are 32-byte hex texts and whose `scope` is `IdentityScope::Asset`, and over identities of differing lengths with `IdentityScope::Entitlement`;
  - outcome the asset scope returns `AdmittedIdentity::Asset` over a `Root` holding the text's bytes for the proof and each mapping entry in the document's order, and the entitlement scope returns `AdmittedIdentity::Entitlement` over the decoded bytes;
  - variation both scopes, an empty mapping list, and an entitlement text of no digits;
  - edge an identity admitted under the other scope's shape, a mapping list reordered, or a 31-byte text admitted under the asset scope differs.

## Integration: callee dispositions

No entry of a direct dependency passes through `admit_statements` or ends at its tests, because it calls no factory and no adapter, and each constructor it calls is a leaf function proven by its own node.

## Integration: private surface

The chain of real functions `admit_statements`, `kind_named`, `canonical_value`, `bytes_from_hex`, `fixed_from_hex`, and `unsigned256_from_decimal` runs for real, together with typed key admission through `CONTRACT_SUITE_IDENTIFIERS` and `PAIRING_CURVES`, `SuiteIdentifier::try_new`, `ParameterSetIdentifier::try_new`, `Root::try_new`, and the purposes' `try_from`.

There is no outer-edge collaborator. The observable result is the `AdmitStatementsReturn` with typed deployment keys. The entries proven are `every_declared_kind_admits_its_value_text_to_its_own_variant`, `a_kind_outside_the_declared_sets_is_never_admitted`, `identities_are_admitted_under_the_scope_the_payload_names`, `each_deployment_record_is_admitted_beneath_its_own_admitted_keys`, and `a_malformed_deployment_record_is_refused_with_its_admitted_keys`, including unknown outer and inner keys in the deployment entry.

## Integration: public surface

An outside caller invokes `admit_statements` through the crate root with fieldless deps and params and an `AdmitStatementsPayload` holding the three document tables and an `IdentityScope`. The call passes through `kind_named`, `canonical_value`, `bytes_from_hex`, `fixed_from_hex`, `unsigned256_from_decimal`, `CONTRACT_SUITE_IDENTIFIERS`, and `PAIRING_CURVES`, then the existing context and identity constructors.

The caller observes the `AdmitStatementsReturn` and its typed deployment map, corrected contexts, and identities. The entries proven are the corrected own entries above; there is no outer-edge collaborator or unchecked text key.
