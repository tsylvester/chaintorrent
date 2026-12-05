# `admit_verifier_selection` — interaction spec

Branch contract for the `admit_verifier_selection` module of the `verifier` module of `apps/harness-crypto`: `admit_verifier_selection` turns the member identifier its params carry and the untrusted settings document its payload carries into the selection the family's factory constructs from. Each function's branches state condition, decision, dependency call, and the exact return outcome.

## `admit_verifier_selection`

`admit_verifier_selection(deps: &AdmitVerifierSelectionDeps, params: AdmitVerifierSelectionParams, payload: serde_json::Value) -> AdmitVerifierSelectionReturn`, the validating form; `deps` supplies the declaration lookup alone; the decision is an exhaustive `match` on `params.identifier`, so a further member adds an arm, each arm's first decision the same empty-object check.

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| EVM | `params.identifier` is `VerifierConcreteKind::Evm` | whether `payload` is an object with no entries, the first statement of the arm; a non-object or a nonempty object returns `Err(AdmitVerifierSelectionErrorReturn::UnexpectedSettings { member: params.identifier })` before the lookup is called | for an empty object, `(deps.lookup_verifier_declaration)(&LookupVerifierDeclarationDeps, LookupVerifierDeclarationParams { identifier: params.identifier }, LookupVerifierDeclarationPayload)`, bound through the irrefutable pattern `let Ok(looked_up) = …;` because its error arm is `Infallible` | `Ok(AdmitVerifierSelectionSuccessReturn { selection: VerifierConcrete::Evm })`, the declaration read and the fieldless selection returned |
| Mock, under `#[cfg(any(test, feature = "mocks"))]` | `params.identifier` is `VerifierConcreteKind::Mock` | the same empty-object decision; a non-object or a nonempty object returns `Err(AdmitVerifierSelectionErrorReturn::UnexpectedSettings { member: params.identifier })` before the lookup | for an empty object, the lookup as the EVM arm calls it | `Ok(AdmitVerifierSelectionSuccessReturn { selection: VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure) })` |

### Ordering

The empty-object decision, then the declaration read, then the selection; a refusal returns before the lookup is called; no side effect. The lookup's error arm is uninhabited, so the refusal ordering is observable through a counting lookup and the empty-document order is not distinguished further.

## Integration: callee dispositions

- `harness-crypto/verifier/lookup_verifier_declaration`: carried entries `every_declared_member_returns_the_declaration_it_owns` and `the_mock_member_returns_the_declaration_it_owns`: carried, proven by this node's public integration test, which invokes the selection over each member with the real lookup and observes the declaration the public `lookup_verifier_declaration` returns for the same identifier, restated in this node's terms: the member's declaration reaches the selection through the family's own function and no private constant; route `admit_verifier_selection` then `lookup_verifier_declaration`; no outer-edge collaborator.
- `harness-crypto/verifier/evm`: no entry of its interaction spec passes through a function of this node or ends at one of its tests, this node reading the family's selection types and calling none of the adapter's functions.

## Integration: own entries

- `a_member_without_settings_refuses_every_nonempty_document`: condition the call over `VerifierConcreteKind::Evm` and over `VerifierConcreteKind::Mock`, each with a payload that is not an object and with an object holding a supplied key; outcome `Err(AdmitVerifierSelectionErrorReturn::UnexpectedSettings { member })`, `member` the identifier the params carry, returned before the lookup is called; variation each member, a non-table, and a nonempty object, so a member that admitted any document content fails; edge that must survive the composition: the refusal is the family's own typed member error and reaches no lookup.
- `the_evm_member_selects_its_fieldless_concrete_through_the_real_lookup`: condition the call over `VerifierConcreteKind::Evm` with an empty object; outcome `Ok` whose selection is the fieldless `VerifierConcrete::Evm`, the member's declaration read through the real `lookup_verifier_declaration`; variation the Evm variant against the Mock variant, so a selection built in another variant fails; edge that must survive the composition: the selection carries nothing, the member declaring no settable value.
- `the_mock_member_selects_the_mock_concrete_under_no_failure_through_the_real_lookup`: condition the call over `VerifierConcreteKind::Mock` with an empty object, under the `mocks` feature; outcome `Ok` whose selection is `VerifierConcrete::Mock(MockIVerifierAdapterFailureMode::NoFailure)`, the member's declaration read through the real lookup; edge that must survive the composition: the failure mode that stands for no failure is the family's own, not the configuration's.
- `every_declared_member_is_selected_at_its_declared_defaults_by_the_real_chain`: condition `admit_verifier_selection` is called over each member of `VERIFIER_CONCRETES` with an empty-object payload; outcome `Ok` whose selection equals the declared-selection builder's selection for that member; variation every member of the declared set, so a branch that returns another member's selection fails; edge that must survive the composition: the selection is the value `build_verifier_concrete` returns for that member.

## Integration: private surface

The chain of real functions `admit_verifier_selection` and `lookup_verifier_declaration`, reached through `ADMIT_VERIFIER_SELECTION_DEPS`; no outer-edge collaborator is mocked; the observable result is the `AdmitVerifierSelectionReturn`; the entries proven are `a_member_without_settings_refuses_every_nonempty_document`, the two successful selections, and `every_declared_member_is_selected_at_its_declared_defaults_by_the_real_chain`, with the carried `every_declared_member_returns_the_declaration_it_owns` and `the_mock_member_returns_the_declaration_it_owns` observed through the real lookup.

The unit blocks of `test.rs` prove every branch, the lookup supplied as a production-typed handle: `a_member_without_settings_refuses_every_nonempty_document` over a supplied key and a non-table for EVM and Mock, `the_evm_member_selects_its_fieldless_concrete`, and `the_mock_member_selects_the_mock_concrete_under_no_failure`.

## Integration: public surface

The crate's `lib.rs` re-exports `verifier/provides.rs`, which re-exports this module's `provides.rs`, so the function itself, its types and, under the `mocks` feature, its builders and function mock are public; the public integration test `apps/harness-crypto/tests/admit_verifier_selection_integration_test.rs` invokes `admit_verifier_selection` with `ADMIT_VERIFIER_SELECTION_DEPS` over EVM and Mock, observes each whole `UnexpectedSettings` error, each fieldless selection, and each declaration the public `lookup_verifier_declaration` returns, and proves the refusal entry, both successful selections, and the carried `every_declared_member_returns_the_declaration_it_owns` and `the_mock_member_returns_the_declaration_it_owns`.
