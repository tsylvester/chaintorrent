# `admit_contexts` — interaction spec

Branch contract for the `admit_contexts` module of `apps/harness-crypto`: `admit_contexts` rebuilds a `CanonicalDeliveryContext` and a purpose, handed as data, into the typed `DeliveryContext<F, Purpose>` the delivery functions and the generate concrete take — the chain identifier, the entitlement contract, the source and target entitlements, the old and new intervals, the seller, and the buyer each rebuilt in transcript order through its form's `from_field`, and the suite identifier, the asset root, the parameter-set identifier, and the expiry carried from the canonical context — and returns a form's refusal whole, the chain identifier's as its own variant and every other's with the `DeliveryContextField` of the field that held the value. Each branch states condition, decision, dependency call, and the exact return outcome.

## `admit_contexts`

`admit_contexts<F: IChainForms, Purpose>(deps: &AdmitContextsDeps, params: AdmitContextsParams, payload: AdmitContextsPayload<'_, Purpose>) -> AdmitContextsReturn<F, Purpose>`, the trusted form: `F` is the function's own type parameter, since the forms it builds are the caller's and the success return names them, and every input is a typed value from the config module and the chain consumer.

### Chain identifier refused

Dependency call `<F::ChainIdentifier as ICanonicalField>::from_field(FromFieldParams, params.chain_identifier.clone())`; condition a refusal; outcome `Err(AdmitContextsErrorReturn::ChainIdentifier(error))` with `error` unchanged.

### Entitlement contract refused

Dependency call `<F::Identity as ICanonicalField>::from_field(FromFieldParams, params.entitlement_contract.clone())`; condition a refusal; outcome `Err(AdmitContextsErrorReturn::Field { field: DeliveryContextField::EntitlementContract, error })` with `error` unchanged.

### Source entitlement refused

Dependency call `<F::Entitlement as ICanonicalField>::from_field(FromFieldParams, payload.context.source_entitlement.clone())`; condition a refusal; outcome `Err(AdmitContextsErrorReturn::Field { field: DeliveryContextField::SourceEntitlement, error })` with `error` unchanged.

### Target entitlement refused

Dependency call `<F::Entitlement as ICanonicalField>::from_field(FromFieldParams, payload.context.target_entitlement.clone())`; condition a refusal; outcome `Err(AdmitContextsErrorReturn::Field { field: DeliveryContextField::TargetEntitlement, error })` with `error` unchanged.

### Old interval refused

Dependency call `<F::Interval as ICanonicalField>::from_field(FromFieldParams, payload.context.old_interval.clone())`; condition a refusal; outcome `Err(AdmitContextsErrorReturn::Field { field: DeliveryContextField::OldInterval, error })` with `error` unchanged.

### New interval refused

Dependency call `<F::Interval as ICanonicalField>::from_field(FromFieldParams, payload.context.new_interval.clone())`; condition a refusal; outcome `Err(AdmitContextsErrorReturn::Field { field: DeliveryContextField::NewInterval, error })` with `error` unchanged.

### Seller refused

Dependency call `<F::Identity as ICanonicalField>::from_field(FromFieldParams, payload.context.seller.clone())`; condition a refusal; outcome `Err(AdmitContextsErrorReturn::Field { field: DeliveryContextField::Seller, error })` with `error` unchanged.

### Buyer refused

Dependency call `<F::Identity as ICanonicalField>::from_field(FromFieldParams, payload.context.buyer.clone())`; condition a refusal; outcome `Err(AdmitContextsErrorReturn::Field { field: DeliveryContextField::Buyer, error })` with `error` unchanged.

### Success

Condition every form was built; outcome `Ok(AdmitContextsSuccessReturn { context })` with `context` a `DeliveryContext { suite_identifier, chain, entitlement_contract, asset_root, parameter_set_identifier, source_entitlement, target_entitlement, old_interval, new_interval, purpose, seller, buyer, expiry }`, the suite identifier and the parameter-set identifier cloned from the canonical context, the asset root and the expiry copied from it, the purpose moved from the payload, and each form the value its `from_field` returned in `FromFieldSuccessReturn { value }`.

### Ordering

The chain identifier, the entitlement contract, the source entitlement, the target entitlement, the old interval, the new interval, the seller, then the buyer; the first refusal returns and every later form is not built; `deps` carries nothing and is not read; no side effect.

## Integration: own entries

- `every_chain_forms_concrete_rebuilds_each_form_of_a_context_from_its_canonical_value`:
  - Condition: `admit_contexts` is called inside the consumer a concrete of `CHAIN_FORMS_CONCRETES` hands, with the canonical context and params whose domain values are `[0x55; SUITE_IDENTIFIER_LENGTH]` version `7`, `[0x56; 32]`, `[0x57; PARAMETER_SET_IDENTIFIER_LENGTH]`, and expiry `42`, and whose eight form-typed fields are pairwise distinct per field.
  - Outcome: `Ok` whose context holds forms whose `to_field` returns the independent literal canonical values `Unsigned256([0x21; 32])`, `FixedBytes20([0x31; 20])`, `Unsigned256([0x41; 32])`, `Unsigned256([0x42; 32])`, `Unsigned64(1)`, `Unsigned64(2)`, `FixedBytes20([0x61; 20])`, and `FixedBytes20([0x62; 20])`.
  - Outcome, domain values: the suite identifier, asset root, parameter-set identifier, and expiry equal the independently built domain values `[0x55; SUITE_IDENTIFIER_LENGTH]` version `7`, `[0x56; 32]`, `[0x57; PARAMETER_SET_IDENTIFIER_LENGTH]`, and `42`, never read back from the arrangement.
  - Variation: each `ChainFormsConcrete` member of `CHAIN_FORMS_CONCRETES` paired with every `EncodingConcrete` member of `ENCODING_CONCRETES` whose looked-up declaration carries the `encoding_identifier` the selected forms declaration requires.
  - Edge that must survive the composition: a value placed in another field's position, the source for the target, the old interval for the new, the seller for the buyer, or the entitlement contract for the seller, a form rebuilt from a default, and a form built by another form's type differ from the independently built values.
- `a_refused_form_names_the_field_that_held_its_value_over_every_chain_forms_concrete`:
  - Condition: `admit_contexts` is called inside the consumer a concrete of `CHAIN_FORMS_CONCRETES` hands, with the canonical context and params at their defaults except one form-typed value, which holds a `CanonicalFieldValue::Text`, a kind no form declares.
  - Outcome: `Err(AdmitContextsErrorReturn::ChainIdentifier(FromFieldErrorReturn::WrongKind { expected: CanonicalFieldKind::Unsigned256 }))` for the chain identifier.
  - Outcome, other fields: `Err(AdmitContextsErrorReturn::Field { field, error: FromFieldErrorReturn::WrongKind { expected } })` with literal `expected` kind, `FixedBytes20` for `EntitlementContract`, `Seller`, and `Buyer`, `Unsigned256` for `SourceEntitlement` and `TargetEntitlement`, and `Unsigned64` for `OldInterval` and `NewInterval`, never read from the arrangement or a form's `KIND`.
  - Variation: each of the eight fields in turn over each `ChainFormsConcrete` member paired with each compatible `EncodingConcrete` member.
  - Edge that must survive the composition: a refusal returned with another field's name, with the kind of another form, or as a different variant than the field's differs from the independently built error.

## Integration: callee dispositions

- `chain_forms_handed_to_the_consumer_carry_the_required_declaration` of `chain-forms/factory`: absorbed into a dedicated private block asserting `ConsumeChainFormsPayload.declaration` equals the independently looked-up `forms_declaration`, with the selected `concrete` and `CHAIN_FORMS_INTERFACE_VERSION`.
- `every_declared_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires` of `chain-forms/factory`: absorbed into a dedicated private block proving the real composition and `admit_contexts` succeed.
- `chain_forms_identity_survives_its_field_round_trip` of `chain-forms/factory`: absorbed into a dedicated private block using ascending `FixedBytes20` bytes and asserting the returned field and literal `CanonicalFieldKind::FixedBytes20`.
- `chain_forms_entitlement_survives_its_field_round_trip` of `chain-forms/factory`: absorbed into a dedicated private block using ascending `Unsigned256` bytes and asserting the returned field and literal `CanonicalFieldKind::Unsigned256`.
- `chain_forms_interval_survives_its_field_round_trip` of `chain-forms/factory`: absorbed into a dedicated private block using `0x0102_0304_0506_0708` and asserting the returned field and literal `CanonicalFieldKind::Unsigned64`.
- `chain_forms_chain_identifier_survives_its_field_round_trip` of `chain-forms/factory`: absorbed into a dedicated private block using ascending `Unsigned256` bytes and asserting the returned field and literal `CanonicalFieldKind::Unsigned256`.
- `every_concrete_is_handed_to_the_consumer_under_its_own_declaration` of `encoding/factory`: absorbed into a dedicated private block asserting `ConsumeCreateChainFormsCasePayload.declaration.concrete` equals the selected encoding member, `identifier` is in `ENCODING_IDENTIFIERS`, and `interface_version` equals `ENCODING_INTERFACE_VERSION`, while calling `admit_contexts` through the real route.
- Remaining entries of `chain-forms/factory`: `each_declared_member_is_looked_up_to_the_declaration_it_owns` is carried to the public surface; `the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns`, `the_mock_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires`, `a_composition_refusal_is_carried_whole_before_construction`, `chain_forms_key_identifier_survives_its_field_round_trip`, `chain_forms_signed_intent_survives_its_field_round_trip`, and `evm_signed_intent_types_its_members_by_the_names_its_encoder_returns` do not pass this node.
- Remaining entries of `encoding/factory`: `declared_member_declaration_through_the_public_surface` is carried publicly through `lookup_encoding_declaration` and the case payload into `CreateChainFormsParams.encoder`; selection-admission, codec, and refusal entries do not pass because tests use declared-selection builders and no codec operation.
- No entry of `proof/factory`, `harness-crypto/generate/solidity/challenge_vectors`, or `harness-crypto/config/admit_statements` passes through `admit_contexts` or ends at its tests, because only their types and builders are consumed.

## Integration: private surface

The real route is `create_chain_forms_case`, `create_encoding`, `lookup_encoding_declaration`, `create_chain_forms`, `admit_chain_forms_composition` with both internal declaration lookups, `lookup_chain_forms_declaration`, the selected producer, `consume_chain_forms`, `admit_contexts`, and each form's `from_field` and `to_field`, with no outer-edge mock. The observable result is the in-place independent assertions of the consumer on `AdmitContextsReturn` and declarations.

The nine entries proven, one block per entry, are:

- `every_chain_forms_concrete_rebuilds_each_form_of_a_context_from_its_canonical_value`
- `a_refused_form_names_the_field_that_held_its_value_over_every_chain_forms_concrete`
- `chain_forms_handed_to_the_consumer_carry_the_required_declaration`
- `every_declared_member_is_admitted_against_its_declared_forms_and_the_encoder_it_requires`
- `chain_forms_identity_survives_its_field_round_trip`
- `chain_forms_entitlement_survives_its_field_round_trip`
- `chain_forms_interval_survives_its_field_round_trip`
- `chain_forms_chain_identifier_survives_its_field_round_trip`
- `every_concrete_is_handed_to_the_consumer_under_its_own_declaration`

## Integration: public surface

An outside caller uses `chain-forms`' public case runner and consumer surfaces `create_chain_forms_case`, `create_chain_forms`, `ICreateChainFormsCaseConsumer`, and `IChainFormsConsumer`, plus `build_chain_forms_concrete`, `build_encoding_concrete`, `lookup_chain_forms_declaration`, `lookup_encoding_declaration`, `admit_chain_forms_composition`, and `ADMIT_CHAIN_FORMS_COMPOSITION_DEPS`. The caller then invokes `admit_contexts` through `harness_crypto` with no outside naming of a forms or encoding concrete and no outer-edge mock.

The four entries proven over the complete real routes are:

- `every_chain_forms_concrete_rebuilds_each_form_of_a_context_from_its_canonical_value`
- `a_refused_form_names_the_field_that_held_its_value_over_every_chain_forms_concrete`
- `each_declared_member_is_looked_up_to_the_declaration_it_owns`
- `declared_member_declaration_through_the_public_surface`
