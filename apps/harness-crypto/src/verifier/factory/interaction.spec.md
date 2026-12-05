# `create_verifier` — interaction spec

Branch contract for the `factory` module of the `verifier` module of `apps/harness-crypto`: the verifier family's construction point, which maps the settings-free selection to its member identifier, admits the composition before any lookup or construction, admits the delivery-statement version against the selected declaration, constructs the selected concrete with no settings, and hands it with that declaration to a consumer generic over the family's interface.

## `create_verifier<'a, P: IPairingAdapter, C: IChainAdapter, D: IDeliveryProofAdapter<Pairing = P, Forms = <C as IEntitlementStateAdapter>::Forms>, K: IVerifierConsumer<D>>(deps: &CreateVerifierDeps<'a, P, C, D, K>, params: CreateVerifierParams, payload: CreateVerifierPayload) -> CreateVerifierReturn<K::Output>`

The trusted form, with the bounds the deps state.

## Branch contract

- Selection map:
  - decision: an exhaustive `match` on `params.concrete`, so a variant with no arm fails to compile.
  - the `Evm` arm yields `VerifierConcreteKind::Evm`.
  - under `#[cfg(any(test, feature = "mocks"))]`, the `Mock(failure_mode)` arm yields `VerifierConcreteKind::Mock` and retains the failure mode for construction.
  - the composition admission below runs once against that member identifier and the received declarations, and the version admission then runs against the declaration the lookup returns.
- Incompatible composition:
  - condition: `(deps.admit_verifier_composition)(deps.admit_verifier_composition_deps, AdmitVerifierCompositionParams { identifier }, AdmitVerifierCompositionPayload { chain_forms: deps.chain_forms, chain: deps.chain_declaration, encoder: deps.encoder, pairing: deps.pairing_declaration, generate: deps.generate })` returns `Err`.
  - decision: none of this function's.
  - dependency call: the family's composition admission, once, before the declaration lookup, before the version is read, and before any construction.
  - outcome: `Err(CreateVerifierErrorReturn::Composition(error))` carrying `AdmitVerifierCompositionErrorReturn` unchanged, with no lookup performed, nothing constructed, and the consumer not called; otherwise the function proceeds.
- Declaration lookup:
  - dependency call: `(deps.lookup_verifier_declaration)(&LookupVerifierDeclarationDeps, LookupVerifierDeclarationParams { identifier }, LookupVerifierDeclarationPayload)`, once, after the composition admits and before any construction.
  - outcome: its infallible declaration is destructured for the version admission and the consumer payload.
- Statement version:
  - condition: the declaration's `statement_versions` does not contain `params.statement_version`.
  - outcome: `Err(CreateVerifierErrorReturn::UnsupportedStatementVersion { version: params.statement_version })`, the typed identifier the params carry.
- Admitted, `Evm` arm:
  - dependency call: `EvmVerifier::try_new(EvmVerifierConstructorParams { pairing: deps.pairing, chain: deps.chain, delivery_proof: deps.delivery_proof, verifier_address: params.verifier_address })`, once.
  - outcome: `Err(error)` returns `Err(CreateVerifierErrorReturn::Evm(error))`, `error` unchanged and the consumer not called; `Ok(adapter)` continues.
- Admitted, `Mock(failure_mode)` arm:
  - dependency call: `MockIVerifierAdapter::try_new(MockIVerifierAdapterConstructorParams { failure_mode, delivery_proof: deps.delivery_proof })`, once.
  - outcome: its success is destructured by `let Ok(adapter) = …;` because its error arm is `Infallible`.
- Consumer:
  - dependency call: in either admitted arm, `deps.consumer.consume_verifier(ConsumeVerifierParams, ConsumeVerifierPayload { adapter, declaration })`, once.
  - outcome: `Ok(CreateVerifierSuccessReturn { output })`.

## Ordering and invariants

- The selection map, then the composition admission, then the declaration lookup, then the version, then construction, then the consumer.
- The first refusal returns.
- `payload` carries nothing and is not read.
- No declaration is read through a trait-held constant.

## Integration: own entries

- `every_concrete_refuses_a_proof_of_the_other_relation_before_any_chain_read`:
  - condition: `verify_on_chain` on the adapter `create_verifier` hands the consumer for a member of `VERIFIER_CONCRETES`, selected by `build_verifier_concrete(member, VerifierConcreteOverrides::default())`, and for the mock selection under `NoFailure`, over a real mint statement with the real proof `prove_transfer` returned, and over a real transfer statement with the real proof `prove_mint` returned.
  - outcome: `Err(VerifyOnChainErrorReturn::RelationMismatch { statement, proof })` with the relations the case names, asserted by a pattern naming every field because `VerifyOnChainErrorReturn` omits `PartialEq`.
  - variation: every member of `VERIFIER_CONCRETES` and the mock selection, crossed with every member of `PAIRING_CONCRETES` and both orders.
  - edge that must survive the composition: the refusal is the family's flavor, decided from the payload by every concrete the factory constructs before any chain read, so the chain adapter's endpoint is never connected to.
- `a_refused_read_returns_the_mock_concretes_own_error`:
  - condition: `verify_on_chain` on the adapter `create_verifier` hands the consumer for `VerifierConcrete::Mock` carrying `MockIVerifierAdapterFailureMode::RpcRefused`, over a real mint statement and the real proof `prove_mint` returned.
  - outcome: `Err(VerifyOnChainErrorReturn::Mock(MockIVerifierAdapterVerifyOnChainErrorReturn::RpcRefused))`, asserted by a pattern naming every field.
  - variation: the failure mode against `NoFailure`.
  - edge: the mode is an error arm no input reaches, selected only through configuration.
- `an_adapter_handed_to_the_consumer_declares_the_pairings_verifier_form_and_the_params_statement_version`:
  - condition: `create_verifier` over a member of `VERIFIER_CONCRETES`, selected by `build_verifier_concrete(member, VerifierConcreteOverrides::default())`, and over the mock selection, at `DELIVERY_STATEMENT_VERSION_ONE`, with a consumer that returns the `declaration` field of the payload it receives.
  - outcome: `Ok(CreateVerifierSuccessReturn { output })` carrying that declaration, independently asserted.
  - the declaration's `identifier` is the selected member's `VerifierConcreteKind`, `VerifierConcreteKind::Mock` for the mock selection.
  - its `verifier_forms` contains the pairing declaration's `verifier_group_arithmetic`, its `statement_versions` contains `DeliveryStatementVersionIdentifier::V1`, and its `interface_version` equals `VERIFIER_INTERFACE_VERSION`.
  - variation: every member of `VERIFIER_CONCRETES` crossed with every member of `PAIRING_CONCRETES`, whose members declare both verifier forms, and the mock selection, so a factory that hands a declaration not serving the pairing's form, or the wrong member's, fails.
  - edge: the adapter is constructed before the consumer runs and the consumer's output reaches the return unaltered.
- `a_statement_version_the_selected_declaration_does_not_list_is_refused_and_the_declared_version_admitted`:
  - condition: `create_verifier` over a member of `VERIFIER_CONCRETES`, selected by `build_verifier_concrete(member, VerifierConcreteOverrides::default())`, with `statement_version` `DeliveryStatementVersionIdentifier::V1`.
  - the factory's direct `lookup_verifier_declaration` is first overridden by a production-typed handle returning the member's declaration with `statement_versions` empty while the composition admission's deps retain the real lookup, and then the real direct lookup is restored.
  - outcome: `Err(CreateVerifierErrorReturn::UnsupportedStatementVersion { version: DeliveryStatementVersionIdentifier::V1 })` under the override and `Ok(CreateVerifierSuccessReturn { output })` under the real lookup, each asserted by a pattern.
  - variation: every member of `VERIFIER_CONCRETES` crossed with every member of `PAIRING_CONCRETES`, and the two lookup handles.
  - edge: the version is admitted against the selected member's declaration read through the factory's injected lookup, never named by the caller and never read from a trait constant.
- `create_verifier_carries_the_composition_refusal_unchanged`:
  - condition: `create_verifier` over a composition admission's handle that returns `Err`, whatever its comparisons are.
  - outcome: `Err(CreateVerifierErrorReturn::Composition(error))`, the whole `AdmitVerifierCompositionErrorReturn` independently built and compared by `assert_eq!` inside the outer variant, no part translated or remapped, with spies proving the direct lookup, the constructor, and the consumer are never called.
  - variation: a refusal carrying a chain member disagreement and no other, so a factory that swallowed the refusal or wrapped it in another variant fails.
  - edge: the composition refusal is the family's flavor, returned before the declaration lookup, before the version is read, and before any construction.
- `create_verifier_refuses_a_chain_member_declaring_another_member_identifier`:
  - condition: `create_verifier` over the chain family's mock member, whose declaration's `identifier` is `ChainMemberIdentifier::Mock`, beside a selected member whose declaration requires `ChainMemberIdentifier::Base`.
  - outcome: `Err(CreateVerifierErrorReturn::Composition(AdmitVerifierCompositionErrorReturn::Incompatible { chain_member, chain_forms, encoding, verifier_form, contract_suite }))`, the whole error independently built and compared by `assert_eq!`, with the direct lookup never reached, nothing constructed, and the consumer never called.
  - `chain_member` is `Some(ChainMemberIdentifierDisagreement { required: ChainMemberIdentifier::Base, declared: ChainMemberIdentifier::Mock })`.
  - `chain_forms` is `None`, `encoding` is `None`, `verifier_form` is `None`, and `contract_suite` is `None`.
  - variation: every real member of `VERIFIER_CONCRETES` and the `Mock` selection, each over the chain mock, so an admission that ignores the chain member, compares with a constant, or compares the wrong direction admits a member it must refuse.
  - edge: the refusal is decided by the family's composition admission from the chain member's own declaration and the selected member's own requirement before anything is constructed.
- `every_unmet_requirement_is_named_in_one_refusal`:
  - condition: `create_verifier` over a real member of `VERIFIER_CONCRETES`, both the factory's direct `lookup_verifier_declaration` and the lookup inside `admit_verifier_composition_deps` overridden by the same production-typed function returning a declaration serving only `FirstGroupOnly`, the chain family's mock member declaring `ChainMemberIdentifier::Mock`, and a pairing declaration at `BothGroups`.
  - outcome: `Err(CreateVerifierErrorReturn::Composition(AdmitVerifierCompositionErrorReturn::Incompatible { chain_member, chain_forms, encoding, verifier_form, contract_suite }))`, the whole error independently built and compared by `assert_eq!`, with zero constructor and consumer calls.
  - `chain_member` is `Some(ChainMemberIdentifierDisagreement { required: ChainMemberIdentifier::Base, declared: ChainMemberIdentifier::Mock })`.
  - `verifier_form` is `Some(VerifierFormDisagreement { required: VerifierGroupArithmetic::FirstGroupOnly, declared: VerifierGroupArithmetic::BothGroups })`.
  - `chain_forms` is `None`, `encoding` is `None`, and `contract_suite` is `None`.
  - edge: every unmet requirement is named in the one refusal rather than the first alone, so an admission returning after one disagreement drops the other unreported.

## Integration: callee dispositions

- `harness-crypto/verifier/admit_verifier_composition` entry `the_mock_member_is_admitted_against_the_values_it_requires`:
  - absorbed, proven by `a_refused_read_returns_the_mock_concretes_own_error` and the mock-selection case of `an_adapter_handed_to_the_consumer_declares_the_pairings_verifier_form_and_the_params_statement_version`, each run under the real admission in the private integration test element `integration_test.rs`.
  - restated in this node's terms: the mock member's composition is admitted over the declarations the case's real forms, chain, encoder, pairing, and generate member carry before its construction runs.
- `harness-crypto/verifier/admit_verifier_composition` entry `every_declared_member_is_admitted_against_the_values_it_requires`:
  - absorbed, proven by `every_concrete_refuses_a_proof_of_the_other_relation_before_any_chain_read` and `an_adapter_handed_to_the_consumer_declares_the_pairings_verifier_form_and_the_params_statement_version` in the private integration test element `integration_test.rs`, each run over `VERIFIER_CONCRETES` under the real admission.
  - restated in this node's terms: every declared member's composition is admitted over the declarations the case's real forms, chain, encoder, pairing, and generate member carry before its construction runs.
- `harness-crypto/verifier/admit_verifier_composition` entry `every_unmet_requirement_is_named_in_one_refusal`:
  - absorbed, proven by this node's own entry of the same name in the private integration test element `integration_test.rs`.
  - restated in this node's terms: the refusal the composition admission returns names every unmet requirement in one `Incompatible`, the aggregate block's two disagreements carried whole in `CreateVerifierErrorReturn::Composition`.
- `harness-crypto/verifier/lookup_verifier_declaration` entries `every_declared_member_returns_the_declaration_it_owns` and `the_mock_member_returns_the_declaration_it_owns`, recorded by `harness-crypto/verifier/admit_verifier_composition`:
  - carried, restated in this node's terms: the declaration the composition admission compares and the declaration the consumer's payload carries are each the member's own, the real lookup returning it for the member identifier the selection maps to through the factory's direct handle and through the handle inside the admission's deps.
  - route: `create_verifier`, `admit_verifier_composition`, `lookup_verifier_declaration`, `lookup_verifier_declaration`, `consume_verifier`; the route reaches no outer-edge collaborator.
- `harness-crypto/verifier/evm` entry `a_real_proof_of_the_other_relation_is_refused_before_any_chain_read`:
  - absorbed, proven by `every_concrete_refuses_a_proof_of_the_other_relation_before_any_chain_read` in the private integration test element `integration_test.rs`.
  - restated in this node's terms: the EVM concrete `create_verifier` constructs over the chain adapter and deployed location it is handed refuses a statement and proof of different relations with the family's `RelationMismatch` before its provider is read.
- `harness-crypto/verifier/evm` entries `a_real_proofs_calldata_decodes_to_its_statement_and_proof_at_the_pairings_encoding_lengths`, `an_accepted_verdict_and_its_cost_reaches_the_caller_for_a_real_proof`, and `a_reverting_chain_returns_rejected_for_a_real_proof`:
  - carried, restated in this node's terms: the adapter `create_verifier` hands the consumer for the `Evm` selection is constructed over the borrowed pairing, chain, and delivery proof adapters and the deployed location the params carry, so the calldata reaches the delivery verifier deployed at that location and its verdict and cost reach the consumer unchanged.
  - route: `create_pairing`, the arm's `try_new`, `create_hash_to_scalar`, `create_encoding`, `create_chain_forms` of `chain-forms/factory`, `create_chain`, `create_delivery_proof`, `prove_mint` or `prove_transfer`, `create_verifier`, `admit_verifier_composition`, `lookup_verifier_declaration`, `EvmVerifier::try_new`, `consume_verifier`, `verify_on_chain`, `calldata`, `read_chain`, and `estimate_fee`.
  - the outer-edge collaborator is the chain the adapter's settings name, the deployed delivery verifier and the fee the adapter's own family estimates.
- `harness-crypto/verifier/evm`'s carried entries from `chain-forms/factory` and `proof/factory`:
  - carried as `harness-crypto/verifier/evm` restates them, the route that node states extended by `create_chain`, `create_verifier`, `EvmVerifier::try_new`, and `consume_verifier` ahead of `verify_on_chain`.
  - the outer-edge collaborator is the chain the adapter's settings name.
- Callee dispositions:
  - no entry of the interaction specs of `harness-crypto/verifier/admit_verifier_selection`, `harness-crypto/generate/lookup_generate_declaration`, `chain/admit_chain_composition`, `chain/lookup_chain_declaration`, or the chain-forms family's lookup and admissions passes through `create_verifier` or ends at one of its tests beyond the dispositions above.
  - the selection arrives admitted as a value, the declarations are read through their families' lookups, and those functions' own entries end at their own nodes' tests.
  - the adapter families' construction entries end at the blocks of their own nodes' tests, the runner being the same machinery every family's integration test runs.

## Integration: private surface

- Route: the chain of real functions `create_pairing`, the arm's concrete through its `try_new`, `create_hash_to_scalar`, the selected concrete's `try_new`, `create_encoding`, the chain-forms family's factory `create_chain_forms`, `create_chain` with the real `admit_chain_composition` and `lookup_chain_declaration`, `create_delivery_proof`, the selected concrete's `try_new`, `prove_mint`, `prove_transfer`, and `create_random_source` for each member of `RANDOM_SOURCE_KINDS`.
- Route and admission order: `create_verifier`, the real `admit_verifier_composition` and `lookup_verifier_declaration`, `EvmVerifier::try_new` or `MockIVerifierAdapter::try_new`, and `verify_on_chain`, every composition admission and declaration lookup completed before the construction that depends on it and each composed family's declaration passed through its consumer payload.
- Cases: every member of `PAIRING_CONCRETES` crossed with each member of `HASH_TO_SCALAR_CONCRETES`, `ENCODING_CONCRETES`, `CHAIN_FORMS_CONCRETES`, `DELIVERY_PROOF_CONCRETES`, `GENERATE_CONCRETES` and `GenerateConcrete::Mock`, each member of `RANDOM_SOURCE_KINDS`, and `VERIFIER_CONCRETES` and the mock selection, the chain selection `build_chain_selection` returns filtered to the `chain_member` the selected verifier declaration requires, read through `lookup_verifier_declaration`.
- Outer edge and observable result: the outer-edge collaborators are the chain, unreached since every entry on this surface returns before a read or runs the mock concrete, each declared member's generator running real, and the family's mock concrete under its failure mode for the failure-mode entries alone; the observable result is the `VerifyOnChainReturn` and the `CreateVerifierReturn`.
- Entries proven: `every_concrete_refuses_a_proof_of_the_other_relation_before_any_chain_read`, `a_refused_read_returns_the_mock_concretes_own_error`, `create_verifier_refuses_a_chain_member_declaring_another_member_identifier`, `every_unmet_requirement_is_named_in_one_refusal`, `every_declared_member_returns_the_declaration_it_owns`, `the_mock_member_returns_the_declaration_it_owns`, and the absorbed `harness-crypto/verifier/evm` entry `a_real_proof_of_the_other_relation_is_refused_before_any_chain_read`.

## Integration: public surface

- An outside caller invokes `create_verifier` with `CreateVerifierParams` from `harness_crypto`, a consumer implementing `IVerifierConsumer`, the pairing, chain, and delivery proof adapters the other families' factories hand it, and the chain-forms, chain, pairing, encoder, and generate declarations their consumer payloads and official builders supply.
- The composition admission's handle and deps and the declaration lookup's handle are carried at their builder defaults or overridden with production-typed functions the block declares.
- Every function is reached through the public surface and the official outer-edge mocks and never a trait constant or a crate-private item.
- The caller observes the `CreateVerifierReturn` and, inside its consumer, the received adapter, the `ConsumeVerifierPayload.declaration`, and the `VerifyOnChainReturn` through `IVerifierAdapter`.
- Entries proven: `a_statement_version_the_selected_declaration_does_not_list_is_refused_and_the_declared_version_admitted`, `an_adapter_handed_to_the_consumer_declares_the_pairings_verifier_form_and_the_params_statement_version`, `every_concrete_refuses_a_proof_of_the_other_relation_before_any_chain_read`, `create_verifier_carries_the_composition_refusal_unchanged`, `every_unmet_requirement_is_named_in_one_refusal`, `every_declared_member_returns_the_declaration_it_owns`, and `the_mock_member_returns_the_declaration_it_owns`, over `VERIFIER_CONCRETES` and each member of `DECLARED_CHAIN_MEMBERS`.
