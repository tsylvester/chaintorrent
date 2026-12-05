# `admit_chain_composition` — interaction spec

Branch contract for the `admit_chain_composition` module of the `chain` crate: `admit_chain_composition` decides whether the chain member its params name may be composed with the chain forms concrete the declaration in its payload resolved, reading the member's declaration through the declaration lookup its deps carry and comparing the forms identifier that declaration lists with the identifier the received forms declaration declares — before anything is constructed and with no side effect. Each branch states condition, decision, dependency call, and the exact return outcome.

## `admit_chain_composition(deps: &AdmitChainCompositionDeps, params: AdmitChainCompositionParams, payload: AdmitChainCompositionPayload<'_>) -> AdmitChainCompositionReturn`

The trusted form: no input is narrowed, no selection is read, and no selection-admission or forms-lookup call is made. The function holds no branch on `params.identifier` — the handle selects the member's declaration, so a further member adds no arm here.

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| declaration read | every call | none | `(deps.lookup_chain_declaration)(&LookupChainDeclarationDeps, LookupChainDeclarationParams { identifier: params.identifier }, LookupChainDeclarationPayload)`, bound through the irrefutable pattern `let Ok(looked_up) = …;` because its error arm is `Infallible` | the member's declaration `looked_up.declaration` is retained for comparison |
| incompatible | `looked_up.declaration.forms_identifier` differs from `payload.forms.identifier`, decided by typed identifier equality after the declaration read | none | none | `Err(AdmitChainCompositionErrorReturn::Incompatible { forms: ChainFormsIdentifierDisagreement { required: looked_up.declaration.forms_identifier, declared: payload.forms.identifier } })`, with no adapter or effect |
| compatible | the two forms identifiers are equal | none | none | `Ok(AdmitChainCompositionSuccessReturn)`, with no selection or declaration returned and no adapter or effect |

The incompatible arm is a branch of the contract no supplied input reaches: every declaration the official builders and the real lookup supply lists a forms identifier a caller can match, so no block of `test.rs` or `integration_test.rs` proves this refusal.

### Ordering and effects

The declaration lookup precedes the single comparison, which precedes either return; no selection or settings admission, forms lookup, text comparison, concrete construction, logging, network, clock, filesystem, or other side effect runs.

## Integration: callee dispositions

- `chain/admit_chain_selection` entries `a_base_selection_carries_settings_admitted_from_its_own_document`, `a_base_document_refusal_is_carried_whole`, `a_base_settings_refusal_is_carried_whole`, `base_document_shape_refusals_are_carried_whole`, `base_value_refusals_are_carried_whole`, and `a_member_without_settings_refuses_every_nonempty_document`: none passes through this function or ends at one of its tests, because this function receives no selection and calls no selection admission.
- The selection admission's absorbed `chain/base/settings` entry `the_declared_settings_are_admitted_through_the_real_constructors` likewise does not pass through this function or its tests; its carried chain declaration lookup entry is the same upstream entry dispositioned below, so it is not duplicated here.
- `chain/lookup_chain_declaration` entry `every_chain_member_declaration_is_read_without_constructing_the_member`: carried; route `lookup_chain_declaration` ending at `admit_chain_composition`, with no outer-edge collaborator; the public integration test observes the declaration through the public lookup and the compatible composition result it enables.
- `chain-forms/lookup_chain_forms_declaration` entries `each_declared_member_is_looked_up_to_the_declaration_it_owns` and `the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns`: carried; each route is `lookup_chain_forms_declaration`, then `lookup_chain_declaration`, ending at `admit_chain_composition`, with no outer-edge collaborator.
- The public forms-lookup observations are the declaration returned by the public forms lookup and the composition result it enables; the forms declaration's `concrete` and `identifier` remain observable through that public lookup rather than through private constants.

## Integration: own entries

- `every_declared_member_is_admitted_against_the_forms_identifier_it_lists`: condition `admit_chain_composition` is called for each member of `DECLARED_CHAIN_MEMBERS` with a resolved forms declaration whose `identifier` equals the `forms_identifier` of the declaration `lookup_chain_declaration` returns for that member; outcome `Ok(AdmitChainCompositionSuccessReturn)`; variation each real chain member and independently built real and mock forms declarations carrying the required identifier, so a lookup for another member, a concrete comparison instead of an identifier comparison, or an adapter construction fails; edge that must survive composition: the selected chain declaration is read before the comparison and no selection, concrete, or side effect is constructed.
- `the_mock_member_is_admitted_against_the_forms_identifier_it_lists`: condition `admit_chain_composition` is called for mocks-gated `ChainMemberIdentifier::Mock` with real and mock forms declarations whose identifiers equal the mock chain declaration's required identifier; outcome `Ok(AdmitChainCompositionSuccessReturn)`; variation the mock chain member beside the real Base member and forms declarations whose concrete values differ while their required identifiers agree, so a branch returning the Base declaration, comparing member concrete, or constructing an adapter fails, the real declared set never holding Mock; edge that must survive composition: the mock chain declaration is read without constructing the mock adapter and the compatible result remains fieldless.

## Integration: private surface

`build_chain_forms_concrete` supplies declared forms selections before the real `lookup_chain_forms_declaration`, `lookup_chain_declaration`, and `admit_chain_composition`; no outer-edge collaborator is mocked and no adapter or selection is constructed; the observable result is the composition return, and the entries proven are both own entries — `every_declared_member_is_admitted_against_the_forms_identifier_it_lists` and `the_mock_member_is_admitted_against_the_forms_identifier_it_lists` — each by its block of `integration_test.rs`.

## Integration: public surface

An outside caller uses `build_chain_forms_concrete` for declared-set arrangements and invokes `chain-forms::lookup_chain_forms_declaration`, `chain::lookup_chain_declaration`, and `chain::admit_chain_composition` with `ADMIT_CHAIN_COMPOSITION_DEPS`, observing each declaration through the public lookups and the compatible composition result.

Public entries: own `every_declared_member_is_admitted_against_the_forms_identifier_it_lists` and `the_mock_member_is_admitted_against_the_forms_identifier_it_lists`; carried `every_chain_member_declaration_is_read_without_constructing_the_member`; and carried `each_declared_member_is_looked_up_to_the_declaration_it_owns` with `the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns`.
