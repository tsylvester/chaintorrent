# `admit_chain_forms_composition` — interaction spec

Branch contract for the `admit_chain_forms_composition` module of the `chain-forms` crate: the chain forms family's composition admission, a family-owned function in the trusted form that reads the selected member's `ChainFormsDeclaration` and the handed encoder's `EncodingDeclaration` through the declaration lookups its deps carry, compares the member's declared forms identifier with the required forms identifier and the member's declared encoding identifier with the identifier the resolved encoder declares, and returns success or the family's `Incompatible` refusal carrying one `ChainFormsCompositionDisagreement` for each provision that disagrees — before the factory constructs anything and with no side effect. Each branch states condition, decision, dependency call, and the exact return outcome.

## `admit_chain_forms_composition(deps: &AdmitChainFormsCompositionDeps, params: AdmitChainFormsCompositionParams, payload: AdmitChainFormsCompositionPayload) -> AdmitChainFormsCompositionReturn`

The trusted form: every input is an in-crate typed value, so no guard narrows anything. `deps.lookup_chain_forms_declaration` and `deps.lookup_encoding_declaration` are the injected declaration-lookup handles through which each declaration is read without constructing its member, and `payload` is fieldless and is not read. The function holds no branch on the concrete — the handles select each declaration, and the real and mock members use the same comparisons. The decision is two independent comparisons, each included or omitted on its own decision, and the success-versus-incompatible decision follows both.

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| member declaration read | every call | none | `(deps.lookup_chain_forms_declaration)(&LookupChainFormsDeclarationDeps, LookupChainFormsDeclarationParams { concrete: params.concrete }, LookupChainFormsDeclarationPayload)`, bound through the irrefutable pattern `let Ok(looked_up) = …;` because its error arm is `Infallible` | the member's declaration is `looked_up.declaration` |
| encoder declaration read | every call | none | `(deps.lookup_encoding_declaration)(&LookupEncodingDeclarationDeps, LookupEncodingDeclarationParams { concrete: params.encoder }, LookupEncodingDeclarationPayload)`, bound through the irrefutable pattern `let Ok(encoder_looked_up) = …;` because its error arm is `Infallible` | the encoder's declaration is `encoder_looked_up.declaration` |
| forms comparison | both declarations read | `looked_up.declaration.identifier` is not equal to `params.required_forms` | none | `ChainFormsCompositionDisagreement::Forms { declared: looked_up.declaration.identifier, required: params.required_forms }` is included where unequal and omitted where equal |
| encoding comparison | both declarations read | `looked_up.declaration.encoding_identifier` is not equal to `encoder_looked_up.declaration.identifier` | none | `ChainFormsCompositionDisagreement::Encoding { declared: encoder_looked_up.declaration.identifier, required: looked_up.declaration.encoding_identifier }` is included where unequal and omitted where equal |
| incompatible | at least one disagreement is included | the included disagreements | none | `Err(AdmitChainFormsCompositionErrorReturn::Incompatible { concrete: params.concrete, disagreements })` holding both disagreements where both compare unequal, in the order forms then encoding |
| compatible | no disagreement is included | none | none | `Ok(AdmitChainFormsCompositionSuccessReturn)` |

## Ordering and edges

- Both declarations are read, then the comparisons, then the outcome returns; no member arm exists and the real and mock members use the same comparisons.
- Side effects none; the function constructs no forms, no encoder, and no adapter, reads no settings document, admits no selection, and writes no file, and no forms or encoding concrete is constructed and no side effect occurs before this admission.
- `payload` is fieldless and is not read.
- The `Incompatible` arm is proven by no block of `test.rs` or of the integration test: each value identifier declares only one real member, so no input the official builders and the real lookups supply reaches a disagreement — the arm is a branch of the contract whose coverage waits for a further identifier while the compatible branches are proven. An arm no input reaches is not an entry.

## Integration: callee dispositions

- `chain-forms/lookup_chain_forms_declaration`'s own entries `each_declared_member_is_looked_up_to_the_declaration_it_owns` and `the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns` neither pass through a function of this node nor end at one of its tests: this node reads `identifier` and `encoding_identifier` from the declaration the handle returns and its outcome is a function of those fields, the required forms identifier, and the encoder declaration's identifier alone, so the property that the lookup returns a member's own declaration is proven by the lookup's own tests.
- `encoding/lookup_encoding_declaration`'s declared-member entries likewise: none passes through a function of this node or ends at one of its tests, because this node reads `identifier` from the declaration the handle returns, so the property that the lookup returns an encoder's own declaration is proven by the lookup's own tests.
- This node calls no function of `chain-forms/evm` or `chain-forms/factory` and reads their declaration types and constants alone, through the lookups, so no entry of their specs passes through a function of this node or ends at one of its tests.

## Integration: own entries

- `every_declared_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires`: condition `admit_chain_forms_composition` is called over each member of `CHAIN_FORMS_CONCRETES` through the real declaration lookups, with `required_forms` the forms identifier that member's declaration lists and `encoder` each encoder member whose declaration carries the encoding identifier the member's declaration requires; outcome `Ok(AdmitChainFormsCompositionSuccessReturn)`; variation the member and the encoder, so a member composed against a forms identifier its declaration does not list, or an encoder whose declaration lacks the required encoding identifier, fails; edge that must survive composition: the member's declared requirements are read through the real lookups and never restated by the caller.
- `the_mock_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires`: condition `admit_chain_forms_composition` is called over `ChainFormsConcrete::Mock` through the real declaration lookups, with `required_forms` the forms identifier the mock member's declaration lists and `encoder` the mock encoder member whose declaration carries the encoding identifier the mock declaration requires; outcome `Ok(AdmitChainFormsCompositionSuccessReturn)`; variation the member, the mock member standing outside the declared set; edge that must survive composition: the mock concrete reaches its declaration through the same lookup the declared members use.

## Integration: private surface

- Chain of real functions: `admit_chain_forms_composition`, `lookup_chain_forms_declaration`, and `lookup_encoding_declaration`, the lookups reached through `ADMIT_CHAIN_FORMS_COMPOSITION_DEPS`.
- Outer-edge collaborators mocked: none, each lookup reading constants alone.
- Observable result: the `AdmitChainFormsCompositionReturn`.
- Entries proven: the own entries above, each by its block of the integration test.

## Integration: public surface

The crate's `lib.rs` re-exports `admit_chain_forms_composition::provides`, so the function, the interface types, and, under the `mocks` feature, the builders and the function mock are public; `chain-forms/factory` and outside composition roots call `admit_chain_forms_composition` through the crate's public surface.

- It observes the `AdmitChainFormsCompositionReturn`: the `Ok` arm's fieldless success and the `Err` arm's `Incompatible` through its `concrete` and `disagreements` fields.
- The entries proven are `every_declared_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires` and `the_mock_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires`, each by its block of `admit_chain_forms_composition_integration_test.rs`.
- The route is `admit_chain_forms_composition` to `lookup_chain_forms_declaration` and `lookup_encoding_declaration`, with no outer-edge collaborator.
