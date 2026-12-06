# `admit_selections` — interaction spec

Branch contract for the `admit_selections` module of `apps/harness-crypto`: `admit_selections` admits the document's selection texts through each family's real selection admission, using the declared `name()` spelling of each real member and carrying the admitted values in the corrected `AdmittedSelections` shape. Each branch states its decision, dependency call, and exact return outcome.

## `admit_selections`

`admit_selections(deps: &AdmitSelectionsDeps, params: AdmitSelectionsParams, payload: AdmitSelectionsPayload) -> AdmitSelectionsReturn`, the trusted form. The payload holds the document's `SelectionsTable` and `ChainTable`; `deps` and `params` carry nothing and are not read; there is no side effect.

### Lookup

Private `member_named`: given a text, a real declared member slice, and `name_of(member) -> &'static str`, return the first member whose declared `name()` spelling equals the text by whole, case-sensitive comparison, or none. No `Debug`, declaration `name`, direct declaration lookup, or mock member participates.

### Random source

Decision `member_named` over `RANDOM_SOURCE_KINDS` and `payload.selections.random_source`. No member returns `Err(AdmitSelectionsErrorReturn::RandomSource { text })`. A member continues through `admit_random_selection` with an empty object, yielding that member.

### Hash-to-scalar

Decision `member_named` over `HASH_TO_SCALAR_CONCRETES` and `payload.selections.hash_to_scalar` by each member's `concrete.name()`. No member returns `Err(AdmitSelectionsErrorReturn::HashToScalar { text })`. A member continues through `admit_hash_to_scalar_selection` with an empty object, yielding `AdmittedHashToScalar { concrete: member }`.

### Chain

Decision `member_named` over `DECLARED_CHAIN_MEMBERS` by `ChainMemberIdentifier::name()`. No member returns `Err(AdmitSelectionsErrorReturn::Chain { text })`. A member continues with its own document, `payload.chain.members` at that spelling or an empty object when absent, handed to `admit_chain_selection(&ADMIT_CHAIN_SELECTION_DEPS, AdmitChainSelectionParams { identifier: member }, member_table)`. A refusal returns `Err(AdmitSelectionsErrorReturn::ChainSelection(error))`, the callee refusal carried unchanged. `Ok` continues with `AdmittedChain { selection: the returned ChainSelection, identifier: member }`.

### Verifier

Decision `member_named` over `VERIFIER_CONCRETES` by `VerifierConcreteKind::name()`. No member returns `Err(AdmitSelectionsErrorReturn::Verifier { text })`. A member continues through `admit_verifier_selection(&ADMIT_VERIFIER_SELECTION_DEPS, AdmitVerifierSelectionParams { identifier: member }, serde_json::Value::Object(Map::new()))`, yielding `AdmittedVerifier { concrete: the returned VerifierConcrete, identifier: member }` with no verifier table or `VerifierSelection`.

### Chain forms

Decision `member_named` over `CHAIN_FORMS_CONCRETES` and `payload.selections.chain_forms` by each member's `name()`. No member returns `Err(AdmitSelectionsErrorReturn::ChainForms { text })`. A member continues through `admit_chain_forms_selection` with an empty object. Then `chain_forms_identifier` is admitted through `CHAIN_FORMS_IDENTIFIERS` by canonical `name()`; unknown text returns `Err(AdmitSelectionsErrorReturn::ChainFormsIdentifier { text })`. Both yield `AdmittedChainForms { concrete, identifier }`.

### Identity scope

Decision `member_named` over `IDENTITY_SCOPES` by canonical `name()`. No member returns `Err(AdmitSelectionsErrorReturn::IdentityScope { text })`. A member continues with that identifier as the admitted scope.

### Envelope algebra

Decision `member_named` over `ENVELOPE_ALGEBRAS` by canonical `name()`. No member returns `Err(AdmitSelectionsErrorReturn::EnvelopeAlgebra { text })`. A member continues with that identifier as the admitted algebra.

### KEM

Decision `member_named` over `KEM_CONCRETES` and `payload.selections.kem` by each member's `concrete.name()`. No member returns `Err(AdmitSelectionsErrorReturn::Kem { text })`. A member continues through `admit_kem_selection` with an empty object, yielding `AdmittedKem { concrete, scope: the admitted identity scope }` with no scope filtering.

### Key agreement

Decision `member_named` over `KEY_AGREEMENT_CONCRETES` and `payload.selections.key_agreement` by each member's `concrete.name()`. No member returns `Err(AdmitSelectionsErrorReturn::KeyAgreement { text })`. A member continues through `admit_envelope_selection` with an empty object, yielding `AdmittedKeyAgreement { concrete, algebra: the admitted envelope algebra }` with no algebra filtering.

### Delivery proof

Decision `member_named` over `DELIVERY_PROOF_CONCRETES` and `payload.selections.delivery_proof` by canonical `name()`. No member returns `Err(AdmitSelectionsErrorReturn::DeliveryProof { text })`. A member continues through `admit_proof_selection` with an empty object. Then `delivery_statement_version` is admitted through `DELIVERY_STATEMENT_VERSION_IDENTIFIERS` by canonical `name()`; unknown text returns `Err(AdmitSelectionsErrorReturn::DeliveryStatementVersion { text })`. The outcome is `AdmittedDeliveryProof { concrete, algebra: the admitted algebra, statement_version }`.

### Pairing concretes

Read the list `payload.selections.pairing_concretes`. Where the table carries none, the admitted list is `PAIRING_CONCRETES` in declared order. Where it carries one, per text in document order, decision `member_named` over `PAIRING_CONCRETES` by canonical `name()`; a text naming no member returns `Err(AdmitSelectionsErrorReturn::PairingConcretes { index, text })`, `index` the text's position in the list. Every named member continues through `admit_pairing_selection` with an empty object, preserving document order.

### Target-group encodings

Read the list `payload.selections.target_group_encodings`. Where the table carries none, the admitted list is `TARGET_GROUP_ENCODING_IDENTIFIERS` in declared order. Where it carries one, per text in document order, decision `member_named` over `TARGET_GROUP_ENCODING_IDENTIFIERS`; a text naming no member returns `Err(AdmitSelectionsErrorReturn::TargetGroupEncodings { index, text })`.

### Encodings

Read the list `payload.selections.encodings`. Where the table carries none, the admitted list is `ENCODING_CONCRETES` in declared order. Where it carries one, per text in document order, decision `member_named` over `ENCODING_CONCRETES` by each member's `concrete.name()`; a text naming no member returns `Err(AdmitSelectionsErrorReturn::Encodings { index, text })`. Each member continues through `admit_encoding_selection` with an empty object, yielding `AdmittedEncoding { concrete: member }` in document order.

### Success

Outcome `Ok(AdmitSelectionsSuccessReturn { admitted })`.

### Ordering

Random source, hash-to-scalar, chain, verifier, chain forms and its identifier, identity scope, envelope algebra, KEM, key agreement, delivery proof and statement version, the `pairing_concretes` list, the `target_group_encodings` list, then the `encodings` list. The first refusal returns; `deps` and `params` carry nothing and are not read; there is no side effect.

## Integration: own entries

- `every_member_of_every_declared_set_is_admitted_by_its_own_name`:
  - Condition every input text is a declared `name()` spelling and every selection admission runs for real with an empty object except Base's own document.
  - Outcome `Ok` carrying each selection the real admission returns in the corrected admitted shape and every list in declared or document order.
  - Variation every member of `RANDOM_SOURCE_KINDS`, `HASH_TO_SCALAR_CONCRETES`, `DECLARED_CHAIN_MEMBERS`, `VERIFIER_CONCRETES`, `CHAIN_FORMS_CONCRETES`, `CHAIN_FORMS_IDENTIFIERS`, `IDENTITY_SCOPES`, `ENVELOPE_ALGEBRAS`, `KEM_CONCRETES`, `KEY_AGREEMENT_CONCRETES`, `DELIVERY_PROOF_CONCRETES`, `DELIVERY_STATEMENT_VERSION_IDENTIFIERS`, `PAIRING_CONCRETES`, `TARGET_GROUP_ENCODING_IDENTIFIERS`, and `ENCODING_CONCRETES`, with each list absent and present.
  - Edge a neighbouring member, deleted duplicate field, unexamined Base document, or reordered list fails.
- `a_mock_selections_name_is_never_admitted`:
  - Condition each member family's canonical `mock` spelling is supplied in turn while every other text names a real member.
  - Outcome the family's unknown-text variant carrying that spelling.
  - Variation every member family and indexed list family.
  - Edge the spelling matches no member of the real declared set, proving no mock enters it.

## Integration: callee dispositions

- `chain/admit_chain_selection` and `harness-crypto/verifier/admit_verifier_selection`:
  - Carry `a_base_selection_carries_settings_admitted_from_its_own_document`, `a_base_document_refusal_is_carried_whole`, `a_base_settings_refusal_is_carried_whole`, `base_document_shape_refusals_are_carried_whole`, `base_value_refusals_are_carried_whole`, and `every_chain_member_declaration_is_read_without_constructing_the_member` through `admit_chain_selection`.
  - Absorb `the_declared_settings_are_admitted_through_the_real_constructors` into the private default-settings block.
  - Carry `the_evm_member_selects_its_fieldless_concrete_through_the_real_lookup`, `every_declared_member_is_selected_at_its_declared_defaults_by_the_real_chain`, and `every_declared_member_returns_the_declaration_it_owns` through `admit_verifier_selection`.
  - Mock-only and nonempty-document entries are unreachable from the corrected payload, and no `VerifierSelection` exists.
- `chain/lookup_chain_declaration` and `harness-crypto/verifier/lookup_verifier_declaration`:
  - Declaration-dependent entries pass only through the families' real selection admissions named above, never through a direct declaration lookup by `admit_selections`.
  - Declaration-only, supplied-setting, mock-only, and lookup-dependent entries that do not cross this boundary do not pass.

## Integration: private surface

- Route: the real `admit_selections`, `member_named`, and every family's selection admission with an empty object, except `admit_chain_selection` with Base's own document or an empty object, over every real declared set.
- Outer-edge collaborator: none.
- Observable result: the `AdmitSelectionsReturn`.
- Entries proven: the two own entries, `every_declared_member_is_admitted_to_the_selection_naming_it`, `admission_returns_each_declared_member_for_a_document_without_a_setting`, `admission_returns_each_declared_member_for_a_null_document`, `declared_member_selection_through_the_public_surface`, `every_declared_member_is_admitted_to_the_selection_that_names_it`, `a_document_supplying_no_setting_selects_the_params_member`, `every_admitted_key_agreement_selection_declares_the_member_it_names`, `each_declared_real_member_returns_its_selection`, and the absorbed Base default-settings entry `the_declared_settings_are_admitted_through_the_real_constructors`.

## Integration: public surface

- Invocation: an outside caller invokes `admit_selections` through the crate root with fieldless deps and params and an `AdmitSelectionsPayload` holding only `SelectionsTable` and `ChainTable`, running `member_named` and every real selection admission with an empty object except Base's document.
- Observation: the `AdmitSelectionsReturn` and corrected `AdmittedSelections`.
- Entries proven: `every_member_of_every_declared_set_is_admitted_by_its_own_name`, `a_mock_selections_name_is_never_admitted`, and each carried selection-admission entry named on the private surface.
- Outer-edge collaborator: none; no `VerifierTable`.
