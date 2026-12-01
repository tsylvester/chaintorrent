# `admit_chain_forms_selection` — interaction spec

`admit_chain_forms_selection(deps: &AdmitChainFormsSelectionDeps, params: AdmitChainFormsSelectionParams, payload: serde_json::Value) -> AdmitChainFormsSelectionReturn`, the validating form; `deps` supplies nothing, the function calling no collaborator; the decision first computes whether `payload` supplies a setting — `Value::Null` or an empty `Value::Object` supplies none and every other `serde_json::Value` supplies one — then uses an exhaustive `match` on `params.concrete`, so a further member adds an arm.

## Branches

- **Evm, no setting supplied.** Condition: `params.concrete` is `ChainFormsConcrete::Evm` and `payload` is `Value::Null` or an empty `Value::Object`. No dependency call. Outcome: `Ok(AdmitChainFormsSelectionSuccessReturn { selection: params.concrete })`.
- **Evm, a setting supplied.** Condition: `params.concrete` is `ChainFormsConcrete::Evm` and `payload` is any other `serde_json::Value`. No dependency call. Outcome: `Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied { concrete: params.concrete })`.
- **Mock** — under `#[cfg(any(test, feature = "mocks"))]`. Condition: `params.concrete` is `ChainFormsConcrete::Mock`. No dependency call. Outcome: `Ok(AdmitChainFormsSelectionSuccessReturn { selection: params.concrete })` when no setting is supplied and `Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied { concrete: params.concrete })` when any setting is supplied, the mock member having no settings module either.

Ordering: the setting-supplied decision precedes the member arm; no side effect.

## Callee dispositions

This node invokes no function and reads no constant of another node, so no absorbed entry is recorded.

## Own entries

- `a_document_supplying_no_setting_selects_the_params_member` — condition: `admit_chain_forms_selection` is called over each member of `CHAIN_FORMS_CONCRETES` and, separately, over `ChainFormsConcrete::Mock`, once with `Value::Null` and once with an empty `Value::Object`; outcome: `Ok` whose `selection` equals the member the params carry; variation: each member beside each no-setting document kind, so a selection built from the document, or one that admits a supplied setting, fails; edge that must survive the composition: the selection returned is the member the params carry, nothing read from the document.
- `a_document_supplying_a_setting_is_refused_naming_the_member` — condition: `admit_chain_forms_selection` is called over a real member and over `ChainFormsConcrete::Mock` with a nonempty object, a scalar, an array, a boolean, a string, and a number; outcome: `Err(AdmitChainFormsSelectionErrorReturn::SettingSupplied { concrete })` naming the member the params carry; variation: each supplied-document kind beside each member, so a document kind silently admitted, or a refusal naming another member, fails; edge that must survive the composition: the refusal names the member the params carry and arrives whole.

## Private surface

The real function `admit_chain_forms_selection`, which calls no function; the observable result is the `AdmitChainFormsSelectionReturn`; the unit blocks of `test.rs` prove each branch, and the node carries no private integration test because the function composes no private collaborator.

## Public surface

An outside caller invokes `admit_chain_forms_selection` with `&ADMIT_CHAIN_FORMS_SELECTION_DEPS` over a member with the untrusted document it holds.

- It observes the `AdmitChainFormsSelectionReturn`: the `Ok` arm's `selection` through its public field and the `Err` arm's `SettingSupplied` through its `concrete` field.
- The entries proven are `a_document_supplying_no_setting_selects_the_params_member` over every declared member and the mock member, and `a_document_supplying_a_setting_is_refused_naming_the_member` over each supplied-document kind.
- The route is `admit_chain_forms_selection`, with no outer-edge collaborator.
