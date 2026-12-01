# `lookup_chain_forms_declaration` — interaction spec

Branch contract for the `lookup_chain_forms_declaration` module of the `chain-forms` crate: the chain forms family's declaration lookup, a total function from a member identifier to that member's declaration, so a level that holds an identifier reads the forms identifier, the encoding identifier, and every value the member fixes, without constructing the member, and a caller outside the crate, which cannot name a member's declaration constant, reads it here alone. Each branch states condition, decision, dependency call, and the exact return outcome.

## `lookup_chain_forms_declaration(deps: &LookupChainFormsDeclarationDeps, params: LookupChainFormsDeclarationParams, payload: LookupChainFormsDeclarationPayload) -> LookupChainFormsDeclarationReturn`

The trusted form; `deps` and `payload` are not read; the decision is an exhaustive `match` on `params.concrete`, so a further member adds an arm.

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| evm | `params.concrete` is `ChainFormsConcrete::Evm` | the match arm | none | `Ok(LookupChainFormsDeclarationSuccessReturn { declaration: EVM_FORMS_DECLARATION })` |
| mock — under `#[cfg(any(test, feature = "mocks"))]` | `params.concrete` is `ChainFormsConcrete::Mock` | the match arm | none | `Ok(LookupChainFormsDeclarationSuccessReturn { declaration: MOCK_I_CHAIN_FORMS_DECLARATION })` |

The error arm has no branch: the identifier is a closed enum the `match` covers, so `Infallible` is uninhabited.

## Ordering and invariants

- The matched branch returns; the function constructs no forms, reads no settings document, admits no settings, compares no declaration with another, and has no side effect.

## Integration: own entries and callee dispositions

### Own entries

- **`each_declared_member_is_looked_up_to_the_declaration_it_owns`.** Condition: `lookup_chain_forms_declaration` is called once for each member of `CHAIN_FORMS_CONCRETES` by a caller outside the crate. Outcome: `Ok` whose `declaration.concrete` equals the identifier looked up. Variation: each member of the declared set, so a lookup that returns one member's declaration for every identifier, or a declaration built from the identifier, fails. Edge that must survive the composition: the declaration reaches the outside caller through this function alone, the member's constant being unnameable outside the crate.
- **`the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns`.** Condition: `lookup_chain_forms_declaration` is called over `ChainFormsConcrete::Mock` by a caller outside the crate under the `mocks` feature, and over the first member of `CHAIN_FORMS_CONCRETES`. Outcome: `Ok` whose `declaration.concrete` is `ChainFormsConcrete::Mock` and which differs from the declaration the declared member returns, no real declared member returning the mock declaration. Variation: the mock member beside a declared member's, so a branch that returns the declared member's declaration for the mock member fails. Edge that must survive the composition: the mock member's declaration is its own and the declared set never holds the `Mock` member.

### Callee dispositions

- No entry of the interaction spec of `chain-forms/evm` passes through a function of this node or ends at one of its tests, this node calling none of that node's functions and reading the member constants alone, so no absorbed entry is recorded.

### Private surface

The real function `lookup_chain_forms_declaration`, which calls no function; the observable result is the `LookupChainFormsDeclarationReturn`; the branches are proven by the unit blocks of `test.rs`, and the node carries no private integration test.

### Public surface

The crate's `lib.rs` re-exports `lookup_chain_forms_declaration::provides`, so an outside caller invokes `lookup_chain_forms_declaration` over a member identifier.

- It observes the `LookupChainFormsDeclarationReturn`: the `Ok` arm's declaration through its public fields.
- The entries proven are `each_declared_member_is_looked_up_to_the_declaration_it_owns` and `the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns`.
- The route is `lookup_chain_forms_declaration`, with no outer-edge collaborator.
