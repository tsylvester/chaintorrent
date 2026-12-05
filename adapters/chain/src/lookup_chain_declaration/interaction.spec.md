# `lookup_chain_declaration` — interaction spec

Branch contract for the `lookup_chain_declaration` module of the `chain` crate: the chain family's declaration lookup — a total function from a member identifier to that member's declaration, returned by value without constructing the member, so a level holding the identifier reads the forms identifier the member binds and every value the member fixes. Each branch states condition, decision, dependency call, and the exact return outcome.

## `lookup_chain_declaration(_deps: &LookupChainDeclarationDeps, params: LookupChainDeclarationParams, _payload: LookupChainDeclarationPayload) -> LookupChainDeclarationReturn`

The trusted form: `deps` and `payload` are not read. An exhaustive `match` on `params.identifier` selects the branch, with no dependency call and no error branch, because the error arm `Infallible` is uninhabited.

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| base | `params.identifier` is `ChainMemberIdentifier::Base` | the exhaustive identifier match | none — the function reads `BASE_CHAIN_DECLARATION` from `crate::base::interface` | `Ok(LookupChainDeclarationSuccessReturn { declaration: BASE_CHAIN_DECLARATION })`, with no `BaseChain` or settings admission constructed or called |
| mock — `#[cfg(any(test, feature = "mocks"))]` | `params.identifier` is `ChainMemberIdentifier::Mock` | the exhaustive identifier match | none — the function reads `MOCK_I_CHAIN_ADAPTER_DECLARATION` from `crate::factory::provides` | `Ok(LookupChainDeclarationSuccessReturn { declaration: MOCK_I_CHAIN_ADAPTER_DECLARATION })`, with no mock adapter constructed |

## Ordering and effects

The identifier decision and the constant read are the whole operation. The declaration is copied into the success return, and the same identifier always yields the same declaration. No concrete constructor, network, clock, filesystem, or other side effect runs.

## Integration: callee dispositions

No entry of `chain/base`, `chain/base/settings`, `chain-forms/evm`, or `pairing/factory` passes through a function of this node or ends at one of its tests: this node reads their declaration constants and typed values and calls none of their functions.

## Integration: own entries

- `every_chain_member_declaration_is_read_without_constructing_the_member`: condition `lookup_chain_declaration` is called once for each member of `DECLARED_CHAIN_MEMBERS` and, under the mocks gate, for `ChainMemberIdentifier::Mock`; outcome `Ok` carrying that member's interface- or mock-owned declaration, each declaration carrying its own member identifier and the mock carrying only real provided values; variation the real and mock member identifiers and their distinct declarations, so a branch that returns another member's declaration, a default declaration, or a mock-only provided value fails; edge that must survive composition the declaration is returned without any concrete construction or outer-edge collaborator.

## Integration: private surface

None: the lookup calls no other function and completes no private in-crate chain, so it carries no private integration test.

## Integration: public surface

An outside caller invokes `chain::lookup_chain_declaration` through the crate barrel with the official deps, params, and payload builders and observes the returned declaration. The public integration test proves the same own entry — `every_chain_member_declaration_is_read_without_constructing_the_member` — over every real declared member and the mocks-gated `Mock` member, with no carried entry.
