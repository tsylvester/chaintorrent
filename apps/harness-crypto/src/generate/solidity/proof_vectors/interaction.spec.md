# `proof_vectors` — interaction spec

Branch contract for the `proof_vectors` module of the `solidity` module of the `generate` module of `apps/harness-crypto`: `proof_vectors` emits the mint-proof and transfer-proof vector records, each a drawn kind — per mint record one mint delivery over the typed mint context and the admitted identity, and per transfer record a mint delivery followed by a transfer delivery over the typed transfer context, the mint delivery's parameter set and identity element, and its recipient as the holder; each record carrying its draws, its statement as its context values and its elements' precompile encodings, and its proof's components, the first-group-only form carrying its second-group first messages — beside the two record descriptions with their member names and the shared record context. Each function's branches state condition, decision, dependency call, and the exact return outcome.

## `MintProofVectorDescription<F>::try_new`

`try_new(_params: MintProofVectorDescriptionConstructorParams) -> MintProofVectorDescriptionTryNewReturn<F>`: one branch; outcome `Ok` of the description holding `PhantomData`.

## `TransferProofVectorDescription<F>::try_new`

`try_new(_params: TransferProofVectorDescriptionConstructorParams) -> TransferProofVectorDescriptionTryNewReturn<F>`: one branch; outcome `Ok` of the description holding `PhantomData`.

## The record context

The context kinds: the fourteen kinds, in transcript order, `FixedBytes32`, `Unsigned16`, `<F::ChainIdentifier as ICanonicalField>::KIND`, `<F::Identity as ICanonicalField>::KIND`, `FixedBytes32`, `FixedBytes32`, `<F::Entitlement as ICanonicalField>::KIND` twice, `<F::Interval as ICanonicalField>::KIND` twice, `Unsigned16`, `<F::Identity as ICanonicalField>::KIND` twice, and `Unsigned64`; the context values: `CanonicalFieldValue::FixedBytes32` of `suite_identifier`, `CanonicalFieldValue::Unsigned16` of `suite_version`, clones of `chain` and `entitlement_contract`, `CanonicalFieldValue::FixedBytes32` of `asset_root` and of `parameter_set`, clones of `source_entitlement`, `target_entitlement`, `old_interval`, and `new_interval`, `CanonicalFieldValue::Unsigned16` of `purpose`, clones of `seller` and `buyer`, and `CanonicalFieldValue::Unsigned64` of `expiry`, each a `CanonicalFieldValue` in member order.

## `IEncodingContract` for `MintProofVectorDescription<F>`

`type Described = MintProofVector`, `type FromFieldsErrorReturn = MintProofVectorFromFieldsErrorReturn`, `FIELDS` the kinds `Bytes`, the context kinds, `Bytes` eight times, `Unsigned256` five times, and `Bytes`, in member order.

`to_fields(params: ToFieldsParams, payload: &MintProofVector) -> ToFieldsReturn`: one branch; outcome `Ok(ToFieldsSuccessReturn { fields })`, `values` being `CanonicalFieldValue::Bytes` of a clone of `draws`, the context values, `CanonicalFieldValue::Bytes` of clones of `hpub`, `identity_element`, `buyer_pk1`, `buyer_pk2`, `envelope_c1`, `envelope_c2`, `envelope_d1`, and `envelope_d2`, `CanonicalFieldValue::Unsigned256` of `challenge`, `alpha`, `r`, `rho`, and `sigma`, and `CanonicalFieldValue::Bytes` of a clone of `second_group_first_messages`, in member order.

`fields_to_value(params: FromFieldsParams, payload: CanonicalFields) -> FromFieldsReturn<MintProofVector, MintProofVectorFromFieldsErrorReturn>`:

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| fields refused | `CanonicalFieldReader::try_new` or any read returns `Err(error)` | the call's return | `CanonicalFieldReader::try_new(payload, Self::FIELDS)`, then the member-order reads | `Err(MintProofVectorFromFieldsErrorReturn::Fields(error))`, the refusal unchanged |
| rebuilt | the reader's construction and every read return `Ok` | none | the same calls | `Ok(FromFieldsSuccessReturn { described })`, each member the value its read returned |

### The reads, in member order

`read_bytes` for `draws`; for the context, `read_fixed_bytes32` for `suite_identifier`, `read_unsigned16` for `suite_version`, `read_form::<F::ChainIdentifier>` for `chain`, `read_form::<F::Identity>` for `entitlement_contract`, `read_fixed_bytes32` for `asset_root` and `parameter_set`, `read_form::<F::Entitlement>` for `source_entitlement` and `target_entitlement`, `read_form::<F::Interval>` for `old_interval` and `new_interval`, `read_unsigned16` for `purpose`, `read_form::<F::Identity>` for `seller` and `buyer`, and `read_unsigned64` for `expiry`; then `read_bytes` for `hpub`, `identity_element`, `buyer_pk1`, `buyer_pk2`, `envelope_c1`, `envelope_c2`, `envelope_d1`, and `envelope_d2`, `read_unsigned256` for `challenge`, `alpha`, `r`, `rho`, and `sigma`, and `read_bytes` for `second_group_first_messages`;
each form-typed context member the field the form `read_form` returned yields through its `to_field(ToFieldParams, &form)`, unpacked irrefutably.

## `IEncodingContract` for `TransferProofVectorDescription<F>`

`type Described = TransferProofVector`, `type FromFieldsErrorReturn = TransferProofVectorFromFieldsErrorReturn`, `FIELDS` the kinds `Bytes`, the context kinds, `Bytes` thirteen times, `Unsigned256` six times, and `Bytes`, in member order.

`to_fields(params: ToFieldsParams, payload: &TransferProofVector) -> ToFieldsReturn`: one branch; outcome `Ok(ToFieldsSuccessReturn { fields })`, `values` being `CanonicalFieldValue::Bytes` of a clone of `draws`, the context values, `CanonicalFieldValue::Bytes` of clones of `identity_element`, `seller_pk1`, `seller_pk2`, `buyer_pk1`, `buyer_pk2`, `old_envelope_c1`, `old_envelope_c2`, `old_envelope_d1`, `old_envelope_d2`, `new_envelope_c1`, `new_envelope_c2`, `new_envelope_d1`, and `new_envelope_d2`, `CanonicalFieldValue::Unsigned256` of `challenge`, `x`, `y`, `s`, `rho`, and `sigma`, and `CanonicalFieldValue::Bytes` of a clone of `second_group_first_messages`, in member order.

`fields_to_value(params: FromFieldsParams, payload: CanonicalFields) -> FromFieldsReturn<TransferProofVector, TransferProofVectorFromFieldsErrorReturn>`:

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| fields refused | `CanonicalFieldReader::try_new` or any read returns `Err(error)` | the call's return | `CanonicalFieldReader::try_new(payload, Self::FIELDS)`, then the member-order reads | `Err(TransferProofVectorFromFieldsErrorReturn::Fields(error))`, the refusal unchanged |
| rebuilt | the reader's construction and every read return `Ok` | none | the same calls | `Ok(FromFieldsSuccessReturn { described })`, each member the value its read returned |

### The reads, in member order

`read_bytes` for `draws`; for the context, `read_fixed_bytes32` for `suite_identifier`, `read_unsigned16` for `suite_version`, `read_form::<F::ChainIdentifier>` for `chain`, `read_form::<F::Identity>` for `entitlement_contract`, `read_fixed_bytes32` for `asset_root` and `parameter_set`, `read_form::<F::Entitlement>` for `source_entitlement` and `target_entitlement`, `read_form::<F::Interval>` for `old_interval` and `new_interval`, `read_unsigned16` for `purpose`, `read_form::<F::Identity>` for `seller` and `buyer`, and `read_unsigned64` for `expiry`; then `read_bytes` for `identity_element`, `seller_pk1`, `seller_pk2`, `buyer_pk1`, `buyer_pk2`, `old_envelope_c1`, `old_envelope_c2`, `old_envelope_d1`, `old_envelope_d2`, `new_envelope_c1`, `new_envelope_c2`, `new_envelope_d1`, and `new_envelope_d2`, `read_unsigned256` for `challenge`, `x`, `y`, `s`, `rho`, and `sigma`, and `read_bytes` for `second_group_first_messages`;
each form-typed context member the field the form `read_form` returned yields through its `to_field(ToFieldParams, &form)`, unpacked irrefutably.

## `member_names`

`member_names(&self) -> ProofVectorMemberNamesReturn` on each description: for each index in order, dependency call `SolidityMemberName::try_new(SolidityMemberNameConstructorParams { text })` over the description's member names at that index.

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| refused | `SolidityMemberName::try_new` returns `Err(error)` at an index | the constructor's return | the constructor, once per name in order | `Err(ProofVectorMemberNamesErrorReturn::MemberName(error))`, the refusal unchanged |
| admitted | every name is admitted | none | the constructor, once per name | `Ok` of the admitted names in order |

Every name is a distinct lower-camel identifier the constructor admits, other than `line`.

## `proof_vectors`

`proof_vectors<'a, P: IPairingAdapter, K: ICredentialKemAdapter<Pairing = P>, A: IKeyAgreementAdapter<Pairing = P>, D: IDeliveryProofAdapter<Pairing = P>>(deps: &ProofVectorsDeps<'a, P, K, A, D>, params: ProofVectorsParams, payload: ProofVectorsPayload<'_, D::Forms>) -> ProofVectorsReturn`, the trusted form: `F` below is `D::Forms`, which the return does not name. The function reads no clock and touches no filesystem; it names no curve, concrete, form, scope, count, identity, or context value; the counts arrive in its params, the typed contexts and the admitted identity in its payload, and every encoding is the selected pairing's.

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| mint refused | `mint` returns `Err(error)` | the call's return | `mint(&MintDeps { kem: deps.kem, key_agreement: deps.key_agreement, delivery_proof: deps.delivery_proof, random: deps.random }, MintParams, MintPayload { context: payload.mint, identity: payload.identity })` | `Err(ProofVectorsErrorReturn::Mint(error))`, the error unchanged |
| transfer refused | `transfer` returns `Err(error)` | the call's return | `transfer(&TransferDeps { kem: deps.kem, key_agreement: deps.key_agreement, delivery_proof: deps.delivery_proof, random: deps.random }, TransferParams, TransferPayload { context: payload.transfer, parameter_set: &minted.delivery.parameter_set, identity_element: &minted.delivery.identity_element, holder: &minted.delivery.recipient })` | `Err(ProofVectorsErrorReturn::Transfer(error))`, the error unchanged |
| scalar length | `<[u8; 32]>::try_from(success.bytes.expose().as_ref())` fails on an encoded scalar | the conversion's return | `deps.pairing.encode_scalar(EncodeScalarParams, EncodeScalarPayload { scalar })` | `Err(ProofVectorsErrorReturn::ScalarLength { actual })`, `actual` the encoding's length |
| wrong relation | `proof_components` returns a transfer variant over a mint proof or a mint variant over a transfer proof | the match's arm | `deps.delivery_proof.proof_components(ProofComponentsParams, ProofComponentsPayload { proof })` | `Err(ProofVectorsErrorReturn::ProofComponents { relation })`, the record's relation |
| computed | every delivery, encoding, and components call succeeds | none | the calls each subsection states | `Ok(ProofVectorsSuccessReturn { mint, transfer })`, each list in index order |

### Mint delivery

Dependency call `mint(&MintDeps { kem: deps.kem, key_agreement: deps.key_agreement, delivery_proof: deps.delivery_proof, random: deps.random }, MintParams, MintPayload { context: payload.mint, identity: payload.identity })`; a failure returns `Err(ProofVectorsErrorReturn::Mint(error))` unchanged.

### Transfer delivery

Dependency call `transfer(&TransferDeps { kem: deps.kem, key_agreement: deps.key_agreement, delivery_proof: deps.delivery_proof, random: deps.random }, TransferParams, TransferPayload { context: payload.transfer, parameter_set: &minted.delivery.parameter_set, identity_element: &minted.delivery.identity_element, holder: &minted.delivery.recipient })`; a failure returns `Err(ProofVectorsErrorReturn::Transfer(error))` unchanged; no input and no failure mode of the official mocks reaches this arm, since the mint delivery that precedes it calls every adapter and draws from the source the transfer delivery uses, and every mode that refuses a transfer-side call refuses the mint delivery's first.

### Record context

A `ProofVectorContext` read from the delivery statement's `context`: `suite_identifier` a copy of `suite_identifier.identifier()`, `suite_version` its `version()`, each form-typed value the field its form's `to_field(ToFieldParams, &form)` returns, unpacked irrefutably, `asset_root` and `parameter_set` copies of their `as_bytes()`, `purpose` the purpose's `code()`, and `expiry` the context's.

### Scalar bytes

For any scalar, dependency call `deps.pairing.encode_scalar(EncodeScalarParams, EncodeScalarPayload { scalar })`, unpacked irrefutably; condition `<[u8; 32]>::try_from(success.bytes.expose().as_ref())` fails, outcome `Err(ProofVectorsErrorReturn::ScalarLength { actual })`, `actual` the encoding's length; otherwise the array; a point's bytes are the `as_ref()` copy of `encode_g1` or `encode_g2` over a clone of it, unpacked irrefutably.

### Mint record

For each index from `0` below `params.mint_count.get()`: the mint delivery; the record context from its statement's `context`; the statement's `hpub`, `identity_element`, `buyer_keys.pk1` and `buyer_keys.pk2`, and `envelope.c1`, `envelope.c2`, `envelope.d1`, and `envelope.d2` encoded into the record; the draws a copy of the delivery's `draws`.

### Mint proof components

Dependency call `deps.delivery_proof.proof_components(ProofComponentsParams, ProofComponentsPayload { proof: &minted.delivery.proof })`, unpacked irrefutably; decision an exhaustive `match`: `MintBothGroups { challenge, responses }`, `second_group_first_messages` empty; `MintFirstGroupOnly { challenge, responses, first_messages }`, `second_group_first_messages` the `encode_g2` bytes of `first_messages.hpub`, `d1`, and `d2` concatenated in that order; a transfer arm returns `Err(ProofVectorsErrorReturn::ProofComponents { relation: DeliveryRelation::Mint })`; outcome a `MintProofVector` with the draws, the record context, the encoded points, and the scalar bytes of `challenge`, `responses.alpha`, `responses.r`, `responses.rho`, and `responses.sigma`.

### Transfer record

For each index from `0` below `params.transfer_count.get()`: the mint delivery, then the transfer delivery over it; the record context from the transfer statement's `context`; the transfer statement's `identity_element`, `seller_keys.pk1` and `seller_keys.pk2`, `buyer_keys.pk1` and `buyer_keys.pk2`, `old_envelope.c1`, `old_envelope.c2`, `old_envelope.d1`, and `old_envelope.d2`, and `new_envelope.c1`, `new_envelope.c2`, `new_envelope.d1`, and `new_envelope.d2` encoded into the record; the draws a copy of the mint delivery's `draws` followed by a copy of the transfer delivery's.

### Transfer proof components

Dependency call `deps.delivery_proof.proof_components(ProofComponentsParams, ProofComponentsPayload { proof: &transferred.delivery.proof })`, unpacked irrefutably; decision an exhaustive `match`: `TransferBothGroups { challenge, responses }`, `second_group_first_messages` empty; `TransferFirstGroupOnly { challenge, responses, first_messages }`, `second_group_first_messages` the `encode_g2` bytes of `first_messages.pk2`, `d1`, and `d2` concatenated in that order; a mint arm returns `Err(ProofVectorsErrorReturn::ProofComponents { relation: DeliveryRelation::Transfer })`; outcome a `TransferProofVector` with the draws, the record context, the encoded points, and the scalar bytes of `challenge`, `responses.x`, `responses.y`, `responses.s`, `responses.rho`, and `responses.sigma`.

### Ordering

The mint records, then the transfer records; within a mint record its mint delivery, then its record context, encodings, and proof components; within a transfer record its mint delivery, then its transfer delivery, then its record context, encodings, and proof components; the deliveries draw in the order master, `u0`, `u1`, issue, recipient `x` and `y`, and for a transfer buyer `x` and `y` and the rerandomization; the first failure returns; every delivery, with its witnesses and secrets, drops at the end of its record, each `Secret` cleared; no side effect beyond the deliveries' draws and the adapters' own.

## Integration: callee dispositions

- `every_mint_delivery_is_a_statement_and_proof_the_delivery_proof_verifies` (`delivery/mint`): absorbed, proven by `every_mint_record_is_a_statement_and_proof_the_delivery_proof_verifies` in the private integration test element `integration_test.rs`; the statement a mint record carries is the delivery's own, rebuilt from the record's bytes alone.
- `the_recipient_opens_its_envelope_to_a_credential_valid_for_the_identity` (`delivery/mint`): absorbed, proven by `every_transfer_record_is_a_statement_and_proof_the_delivery_proof_verifies` in the private integration test element `integration_test.rs`; the transfer delivery opens the mint delivery's recipient envelope, so a transfer record whose statement verifies is proof that the opening held.
- `every_draw_replays_to_the_objects_it_produced` (`delivery/mint`): absorbed, proven by `every_record_draw_replays_to_the_statement_elements_it_produced` in the private integration test element `integration_test.rs`; a record's first six uniforms are the mint delivery's.
- `a_refused_draw_reaches_the_caller_whole` (`delivery/mint`): absorbed, proven by `a_refused_mint_draw_reaches_the_caller_through_the_mint_variant` in the private integration test element `integration_test.rs`; the refusal reaches the caller inside `ProofVectorsErrorReturn::Mint`, unconverted.
- `every_transfer_delivery_is_a_statement_and_proof_the_delivery_proof_verifies` (`delivery/transfer`): absorbed, proven by `every_transfer_record_is_a_statement_and_proof_the_delivery_proof_verifies` in the private integration test element `integration_test.rs`.
- `every_draw_replays_to_the_objects_it_produced` (`delivery/transfer`): absorbed, proven by `every_record_draw_replays_to_the_statement_elements_it_produced` in the private integration test element `integration_test.rs`; a transfer record's last three uniforms are the transfer delivery's.
- `every_concrete_declaring_the_keccak256_identifier_hashes_the_context_the_encoding_factory_encodes_to_the_oracle` (`delivery/mint` and `delivery/transfer` carried entry): carried; restated in this node's terms as: `proof_vectors` encodes the statement's `identity_element`, the `element` of the identity element `derive_identity` returned inside the mint delivery, unchanged into each record's `identity_element` through `encode_g1`, so under the entitlement scope that field is the encoding of `add_g1` of the parameter set's `u0` and `mul_g1` of its `u1` by the scalar the pairing's scalar type samples from `expected_uniform_bytes` over the tag built from `kem_declaration.identity_tag`, the case payload's resolved KEM declaration, and the identity's canonical bytes;
  route `create_encoding` with `lookup_encoding_declaration`, `create_pairing` with `admit_pairing_composition` and `lookup_pairing_declaration`, the arm's concrete through its `try_new`, `create_hash_to_scalar` with `lookup_hash_to_scalar_declaration`, the selected concrete's `try_new`, `create_kem` with `admit_kem_composition` and `lookup_kem_declaration`, the selected concrete's `try_new`, `mint`, `derive_identity`, `transfer`, `identity_element_components`, `proof_vectors`, and `encode_g1`;
  outer-edge collaborators none.
- `a_sampled_scalar_encodes_through_secret` (`pairing/factory`): absorbed, proven by `every_record_encodes_its_elements_in_the_selected_pairings_encodings`, `every_mint_record_is_a_statement_and_proof_the_delivery_proof_verifies`, and `every_transfer_record_is_a_statement_and_proof_the_delivery_proof_verifies` in the private integration test element `integration_test.rs`.
- `every concrete decodes what it encodes` (`encoding/factory`): absorbed, proven by `a_mint_record_survives_its_description_round_trip` and `a_transfer_record_survives_its_description_round_trip` in the private integration test element `integration_test.rs`.
- `chain_forms_identity_survives_its_field_round_trip`, `chain_forms_entitlement_survives_its_field_round_trip`, `chain_forms_interval_survives_its_field_round_trip`, and `chain_forms_chain_identifier_survives_its_field_round_trip` (`chain-forms/factory`): absorbed, proven by `every_record_context_holds_the_fields_of_its_typed_context` in the private integration test element `integration_test.rs`.
- `a_proof_the_adapter_rebuilds_from_its_components_verifies` (`proof/factory`): absorbed, proven by `every_mint_record_is_a_statement_and_proof_the_delivery_proof_verifies` and `every_transfer_record_is_a_statement_and_proof_the_delivery_proof_verifies` in the private integration test element `integration_test.rs`; the components `proof_components` returns are the ones each record carries, and the proof rebuilt from them verifies.

## Integration: own entries

Each entry is proven by the block of the private integration test element `integration_test.rs` of the same name.

- `every_mint_record_is_a_statement_and_proof_the_delivery_proof_verifies`: condition `proof_vectors` over a case with a mint count above one, every adapter real and a source `create_random_source` builds for each member of `RANDOM_SOURCE_KINDS`, and each mint record rebuilt from its bytes alone: the `DeliveryContext` from the record context through `SuiteIdentifier::try_new`, `Root::try_new`, `ParameterSetIdentifier::try_new`, `MintPurpose::try_from` over the purpose code, and each form's `from_field` over its value; each point through `decode_g1` or `decode_g2` and each scalar through `decode_scalar`, into `PublicKeysComponents`, `EnvelopeComponents`, and `AlgebraicMintStatement`; the proof through `proof_from_components`, the both-groups variant where `second_group_first_messages` is empty and otherwise the first-group-only variant over its three equal chunks decoded through `decode_g2`;
  outcome `verify` over the statement and proof returns `is_valid` true for every record; variation every case: each member of `PAIRING_CONCRETES` crossed with each member of `CHAIN_FORMS_CONCRETES`, `DELIVERY_PROOF_CONCRETES`, and `KEY_AGREEMENT_CONCRETES`;
  each member of `KEM_CONCRETES` with each scope its looked-up `kem_declaration` declares; each member of `HASH_TO_SCALAR_CONCRETES` whose looked-up declaration carries `HashToScalarIdentifier::Keccak256V1`;
  each member of `ENCODING_CONCRETES` whose looked-up declaration carries `EncodingIdentifier::EthereumAbiV1`; and each member of `RANDOM_SOURCE_KINDS`, so both curves and both verifier forms run;
  edge the rebuild reads the record alone, so a statement element the record carries other than the one proven is refused.
- `every_transfer_record_is_a_statement_and_proof_the_delivery_proof_verifies`: condition as the mint entry over the transfer records, rebuilt through `TransferPurpose::try_from`, `AlgebraicTransferStatement`, `TransferResponses`, and the first-group-only variant's `pk2`, `d1`, and `d2` chunks; outcome `verify` returns `is_valid` true for every record; variation every case; edge the old and the new envelope, the seller's keys, and the buyer's keys each come from the record alone.
- `an_asset_identity_is_proved_under_the_asset_scope`: condition the KEM selection under the asset scope, an admitted identity whose setup scope and identity are the asset forms over one `Root`, and counts of one; outcome `Ok`, every record rebuilt and verified as the mint and transfer entries state; variation the asset scope against the entitlement scope of those entries, run for every member of `KEM_CONCRETES` whose looked-up `kem_declaration` declares the asset scope; edge the admitted setup scope and identity name one hash, so `derive_identity` inside the mint delivery returns `Ok`.
- `every_record_draw_replays_to_the_statement_elements_it_produced`: condition `proof_vectors` over a case with counts of one, each record's `draws` split at `UNIFORM_BYTES_LENGTH` into the uniforms of its calls in draw order, and `setup` under the admitted identity's setup scope, `derive_identity` over its identity, and `generate_keys` for the recipient, and for a transfer `generate_keys` for the buyer, called on the case's adapters over the uniforms of those calls;
  outcome the `hpub` of the replayed parameter set's components, the `element` of the replayed identity element's components, and each replayed key pair's `pk1` and `pk2`, each encoded through the pairing, equal the record's `hpub`, `identity_element`, and key fields; variation a mint record and a transfer record, and two admitted identities under the entitlement scope; edge draws in another order, or an identity other than the admitted one, replay to other elements.
- `every_record_carries_second_group_first_messages_exactly_in_the_first_group_only_form`: condition `proof_vectors` over a case with counts of one; outcome under a pairing whose `pairing_declaration` the case payload carries names the first-group-only verifier form each record's `second_group_first_messages` holds three encodings of a second-group point, its length three times the length `encode_g2` returns for the second-group generator, and the same record with one byte of it changed is refused by `verify`; under a pairing whose `pairing_declaration` names both groups it is empty; variation every member of `PAIRING_CONCRETES`, which holds both forms; edge the carried bytes are the ones the verifier needs, so a record without them or with others does not verify.
- `every_record_encodes_its_elements_in_the_selected_pairings_encodings`: condition `proof_vectors` over a case with counts of one; outcome every first-group point of a record is as long as the `encode_g1` of the first-group generator, every second-group point as long as the `encode_g2` of the second-group generator, and every scalar field 32 bytes; variation every member of `PAIRING_CONCRETES`, whose encoded lengths differ between the curves; edge the lengths are the selected pairing's own, read from it.
- `every_record_context_holds_the_fields_of_its_typed_context`: condition `proof_vectors` over each member of `CHAIN_FORMS_CONCRETES`, a typed mint context and a typed transfer context each holding a distinct form, built by `from_field` over a distinct value of the kind the forms declare, in every form-typed field, and distinct purposes; outcome each record's context holds, field by field, the `to_field` value of the chain identifier, entitlement contract, source and target entitlements, old and new intervals, seller, and buyer its typed context holds, its domain values and expiry, and the purpose's code; variation the two relations, with every form-typed field distinct, so a field read from another field's form reports otherwise; edge each form's `to_field` returns the value its `from_field` was given.
- `every_run_emits_the_configured_count_of_records_with_distinct_draws`: condition `proof_vectors` over a case with a mint count and a transfer count that differ, a source `create_random_source` builds for each member of `RANDOM_SOURCE_KINDS`; outcome the lists hold the configured counts, each mint record's `draws` holds the six uniforms of its calls and each transfer record's `draws` the nine, each `UNIFORM_BYTES_LENGTH` long, and no two records of either list share `draws`; variation every member of `PAIRING_CONCRETES`, whose sampling bounds differ from one another's; edge the draws are the bytes the selected member's generator yields.
- `a_mint_record_survives_its_description_round_trip`: condition a mint record from `proof_vectors` over a case, encoded by the `encode` of each member of `ENCODING_CONCRETES` whose looked-up declaration carries `EncodingIdentifier::EthereumAbiV1`, under `MintProofVectorDescription` over the forms the case selects, and the bytes decoded under the same description; outcome the decoded record equals the record; variation each encoding member and each member of `PAIRING_CONCRETES`; edge the form-typed context fields keep the values their forms rebuilt.
- `a_transfer_record_survives_its_description_round_trip`: condition as the mint entry over a transfer record under `TransferProofVectorDescription`; outcome the decoded record equals the record; variation each encoding case and each member of `PAIRING_CONCRETES`; edge the form-typed context fields keep the values their forms rebuilt.
- `a_refused_mint_draw_reaches_the_caller_through_the_mint_variant`: condition `proof_vectors` over a case whose source is the randomness family's mock concrete under `MockIRandomSourceAdapterFailureMode::FillBytesRefused`, selected by configuration through `create_random_source`, every other adapter real; outcome `Err(ProofVectorsErrorReturn::Mint(MintErrorReturn::RandomSource(FillBytesErrorReturn::MockIRandomSourceAdapter)))`; variation every member of `PAIRING_CONCRETES` with each scope each member of `KEM_CONCRETES`' looked-up `kem_declaration` declares; edge the first record's mint delivery refuses its first draw, and the refusal reaches the caller whole before any record is emitted.
- `member_names_declare_one_name_per_field`: condition `member_names()` and `to_fields` of each description over the forms of each member of `CHAIN_FORMS_CONCRETES`, `to_fields` over a record from `proof_vectors`; outcome `member_names()` returns `Ok` of the declared names in order and their count equals the length of the description's `FIELDS` built from that forms concrete's associated `KIND` constants, which equals the number of values `to_fields` emits; variation the mint description and the transfer description; edge the field kinds the count is compared against take the kinds the forms declare, so a names list that does not follow the fields reports otherwise.

## Integration: private surface

- `create_random_source` runs for each member of `RANDOM_SOURCE_KINDS`, with the source delivered through `IRandomSourceConsumer`.
- `create_pairing` runs with real `admit_pairing_composition` and `lookup_pairing_declaration`, the arm's concrete through its `try_new`.
- `create_hash_to_scalar` runs with real `lookup_hash_to_scalar_declaration`.
- `create_encoding` runs with real `lookup_encoding_declaration`.
- `create_chain_forms` runs over `CreateChainFormsParams { concrete, identifier, encoder }`, with the encoder `ConsumeEncodingPayload.declaration.concrete` determines, and with real `admit_chain_forms_composition` and `lookup_chain_forms_declaration`.
- `create_kem` runs with real `admit_kem_composition` and `lookup_kem_declaration`.
- `create_key_agreement` runs.
- `create_delivery_proof` runs with real `admit_proof_composition` and `lookup_proof_declaration`.

Each selected concrete runs through its `try_new`. The chain also runs `proof_vectors`, `mint`, `transfer`, every adapter method the functions and the block's rebuild call, the descriptions' `try_new`, `to_fields`, `fields_to_value`, and `member_names`, `SolidityMemberName::try_new` of `render`, `Root::try_new`, and the `Secret` of `domain`, all for real.

The cases cross `PAIRING_CONCRETES` with each member of `HASH_TO_SCALAR_CONCRETES` whose looked-up declaration declares `HashToScalarIdentifier::Keccak256V1`, each member of `ENCODING_CONCRETES` whose looked-up declaration declares `EncodingIdentifier::EthereumAbiV1`, `CHAIN_FORMS_CONCRETES`, `KEM_CONCRETES` with each scope each looked-up `kem_declaration` declares, `KEY_AGREEMENT_CONCRETES`, `DELIVERY_PROOF_CONCRETES`, and each member of `RANDOM_SOURCE_KINDS`, under the entitlement scope except where an entry names the asset scope.

Each context is built by `build_delivery_context` over the case's forms and each identity by `build_admitted_kem_identity` under the scope the case's `ConsumeKemPayload.scope` carries. The pairing, KEM, and delivery-proof declarations the case payload carries are the ones `lookup_pairing_declaration`, `lookup_kem_declaration`, and `lookup_proof_declaration` return.

No outer-edge collaborator is mocked; each declared member's generator behind `create_random_source` runs real. The randomness family's mock concrete under `FillBytesRefused` is a selection by configuration in the block of the entry that names it and nowhere else. The observable result is the `ProofVectorsReturn`, the records, the `is_valid` verdicts of `verify`, the encoder and decoder results, and the names. The entries proven are every own entry above and every absorbed entry.
