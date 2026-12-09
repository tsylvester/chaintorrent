# `transfer` — interaction spec

Branch contract for the `transfer` module of the `delivery` module of `apps/harness-crypto`: `transfer` produces the transfer delivery, generic over the credential KEM, the key agreement, and the delivery proof with its chain forms its caller hands it — over a typed transfer context, the parameter set, the identity element, and the holder it transfers from: the holder's envelope opened under the holder's key pair, the buyer's key pair generated and its public keys admitted with their proof of possession, the opened credential rerandomized, the result wrapped to the buyer's keys, and the transfer statement proved; it returns the statement and proof, the rerandomized credential, the witnesses the prover took, the buyer as a holder valid for the next transfer, and the uniforms it drew. Each branch states condition, decision, dependency call, and the exact return outcome. `S` below is `P::Scalar`.

## `transfer`

`transfer<'a, P: IPairingAdapter, K: ICredentialKemAdapter<Pairing = P>, A: IKeyAgreementAdapter<Pairing = P>, D: IDeliveryProofAdapter<Pairing = P>>(deps: &TransferDeps<'a, K, A, D>, params: TransferParams, payload: TransferPayload<'_, K, A, D::Forms>) -> TransferReturn<P, K, A, D>`, the trusted form: every input is a typed value from the caller — a borrowed KEM, key agreement, delivery proof, and randomness source in `deps`, and the transfer context, the parameter set, the identity element, and the holder in `payload`.

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| draw failed | `deps.random.fill_bytes(FillBytesParams, FillBytesPayload { length })` returns `Err(error)`, `length` `<S as ISampleUniformScalar>::UNIFORM_BYTES_LENGTH` | the call result | `deps.random.fill_bytes`, once per uniform | `Err(TransferErrorReturn::RandomSource(error))`, the error unchanged |
| key generation failed | `deps.key_agreement.generate_keys` returns `Err(error)` | the call result | `deps.key_agreement.generate_keys` | `Err(TransferErrorReturn::KeyAgreementKeys(error))`, the error unchanged |
| key admission failed | `deps.key_agreement.public_keys_from_components` returns `Err(error)` | the call result | `deps.key_agreement.public_keys_from_components` | `Err(TransferErrorReturn::KeyAgreementPublicKeys(error))`, the error unchanged |
| rerandomization failed | `deps.kem.rerandomize` returns `Err(error)` | the call result | `deps.kem.rerandomize` | `Err(TransferErrorReturn::KemRerandomization(error))`, the error unchanged |
| wrap failed | `deps.key_agreement.wrap_to` returns `Err(error)` | the call result | `deps.key_agreement.wrap_to` | `Err(TransferErrorReturn::KeyAgreementEnvelope(error))`, the error unchanged |
| proof failed | `deps.delivery_proof.prove_transfer` returns `Err(error)` | the call result | `deps.delivery_proof.prove_transfer` | `Err(TransferErrorReturn::DeliveryProof(error))`, the error unchanged |
| computed | every call succeeds | the delivery assembled | the draws and adapter calls stated below | `Ok(TransferSuccessReturn { delivery })` |

### Draw

Every draw is `deps.random.fill_bytes(FillBytesParams, FillBytesPayload { length: <S as ISampleUniformScalar>::UNIFORM_BYTES_LENGTH })`; a failure takes the draw-failed branch. A copy of `success.bytes.expose()` is appended to the delivery's `draws` and `success.bytes` is handed on as the uniform.

### Copy of a secret

A copy of a `Secret` is `Secret::try_new(SecretConstructorParams { value: secret.expose().clone() })`, `Result<_, Infallible>` unpacked irrefutably, the scalar being `Clone`; the copy is kept and the original handed on.

### Opening

`deps.key_agreement.unwrap(UnwrapParams, UnwrapPayload { key_pair: &payload.holder.key_pair, envelope: &payload.holder.envelope })`, `Result<_, Infallible>` unpacked irrefutably; `deps.kem.credential_from_components` over the opened components, `Result<_, Infallible>` unpacked irrefutably, the seller's credential from its fresh opening.

### Buyer

A first and a second draw as `x_uniform` and `y_uniform`; `deps.key_agreement.generate_keys(GenerateKeysParams, GenerateKeysPayload { x_uniform, y_uniform })`, a failure taking the key-generation-failed branch; `deps.key_agreement.key_pair_public_keys` over the key pair, `Result<_, Infallible>` unpacked irrefutably; `deps.key_agreement.public_keys_from_components(PublicKeysFromComponentsParams, PublicKeysFromComponentsPayload { components, possession: &generated.possession })`, `components` the public keys just read, a failure taking the key-admission-failed branch. No input and no failure mode of the official mocks reaches this arm, since the keys admitted are the ones `generate_keys` has just formed, with their own proof of possession.

### Rerandomization

A third draw; `deps.kem.rerandomize(RerandomizeParams, RerandomizePayload { parameter_set: payload.parameter_set, identity_element: payload.identity_element, credential: &opened, uniform })`, a failure taking the rerandomization-failed branch. No input and no failure mode of the official mocks reaches this arm, since the draw is of the length the sampling bound declares.

### Wrap

`deps.kem.credential_components` over the rerandomized credential, `Result<_, Infallible>` unpacked irrefutably; `deps.key_agreement.wrap_to(WrapToParams, WrapToPayload { public_keys: &admitted.public_keys, credential: components })`, a failure taking the wrap-failed branch.

### Statement

`deps.kem.identity_element_components` over `payload.identity_element`, `deps.key_agreement.public_keys_components` over `payload.holder.public_keys`, `deps.key_agreement.key_pair_public_keys` over the buyer's key pair, and `deps.key_agreement.envelope_components` over `payload.holder.envelope` and over the new envelope, each `Result<_, Infallible>` unpacked irrefutably; `AlgebraicTransferStatement { context: payload.context.clone(), identity_element: element, seller_keys: the holder's public-key components, buyer_keys: the buyer's public-key components, old_envelope: the holder envelope's components, new_envelope: the new envelope's components }`.

### Witnesses

`deps.key_agreement.key_pair_components` over `payload.holder.key_pair`, `Result<_, Infallible>` unpacked irrefutably, called twice, once for the prover and once for the witnesses; the rerandomization offset and each of the wrap's coins copied as above, the copy kept for the witnesses and the original handed to the prover; the offset is the total offset, the holder carrying none of its own.

### Proof

`deps.delivery_proof.prove_transfer(ProveTransferParams, ProveTransferPayload { seller_secrets, offset: rerandomized.offset, coins: wrap.coins, statement: &statement })`, a failure taking the proof-failed branch.

### Computed

`Ok(TransferSuccessReturn { delivery })`, a `TransferDelivery` with `statement`, `proof`, `rerandomized.credential` as `credential`, the `witnesses`, `DeliveryHolder { key_pair, public_keys, envelope }` as `buyer`, and the `draws`.

### Ordering

The opening; then the draws in the order buyer `x`, buyer `y`, rerandomization, each immediately before its consuming call, so key generation and admission precede the rerandomization; then the wrap, the statement, the witnesses, and the proof; the first failure returns; the opened credential is dropped with the call's scope; every uniform's and secret's `Secret` is cleared when it drops; no side effect beyond the draws and the adapters' own.

## Integration: callee dispositions

The entries of `delivery/mint`, `random/factory`, `pairing/factory`, `kem/factory`, `envelope/factory`, and `proof/factory` that this node's routes reach: each absorbed entry below is proven by the block of the same name of the private integration test element `integration_test.rs`, restated in this node's terms, over the cases the private surface states unless the restatement names others.

- `the_recipient_opens_its_envelope_to_a_credential_valid_for_the_identity` (`delivery/mint`): absorbed — `transfer` over a mint delivery's recipient returns witnesses whose `seller_secrets` open the recipient's envelope, through `unwrap` under the key pair `key_pair_from_components` rebuilds from them, to components that encode equal to those of the mint delivery's credential, and the credential `transfer` delivers is valid under the mint delivery's parameter set and identity element.
- `every_concrete_declaring_the_keccak256_identifier_hashes_the_context_the_encoding_factory_encodes_to_the_oracle` (`delivery/mint`, carried): carried — `transfer` hands the identity element to `rerandomize` and into the statement unchanged, so the transfer statement's `identity_element` is the `element` of the identity element `derive_identity` returned inside `mint`, whose `scalar` under the entitlement scope encodes to the encoding of the scalar the pairing's scalar type samples from `expected_uniform_bytes` over the tag built from the case payload's `kem_declaration.identity_tag` and the identity's canonical bytes, that declaration obtained through `lookup_kem_declaration`; route `create_pairing`, `create_encoding`, `create_chain_forms`, `create_hash_to_scalar`, `create_random_source`, `lookup_kem_declaration`, `create_kem`, `create_key_agreement`, `lookup_envelope_declaration`, `admit_proof_composition`, `lookup_proof_declaration`, `create_delivery_proof`, `mint`, `derive_identity`, `transfer`, and `identity_element_components`, every adapter and declaration reaching `mint` and `transfer` inside the consumer payloads; outer-edge collaborators none.
- `a_source_from_the_factory_draws_random_bytes_through_the_family_trait` (`random/factory`): absorbed — `transfer` over each member of `RANDOM_SOURCE_KINDS` returns draws of three uniforms, each `UNIFORM_BYTES_LENGTH` bytes long and each differing from every other.
- `a_sampled_scalar_encodes_through_secret` (`pairing/factory`): absorbed — the witnesses' offset, read through `Secret::expose`, encodes through `encode_scalar` to the encoding of the scalar the received scalar type samples from the delivery's third uniform.
- `the_consumer_receives_the_concrete_the_params_name` (`pairing/factory` entry and `kem/factory` carried): absorbed — the delivered credential's `b` encodes, through the pairing the case's params name, equal to `add_g2` of the holder's opened credential's `b` and `mul_g2` of that pairing's `g2_generator` by the offset witness, so every adapter `transfer` composes computes over the received pairing.
- `every_concrete_rerandomizes_a_credential_to_one_valid_for_its_identity` (`kem/factory`): absorbed — `is_valid` over `delivery.credential` and over the credential opened from the holder, under the payload's parameter set and identity element, each returns `true`, under each scope.
- `every_concrete_returns_the_offset_it_applied_under_rerandomization` (`kem/factory`): absorbed — `credential_components` over the delivery's credential holds a `b` that encodes, through `encode_g2`, equal to `add_g2` of the opened credential's `b` and `mul_g2` of `g2` by the offset witness, under each scope.
- `every_key_agreement_forms_the_public_keys_its_secrets_form` (`envelope/factory`): absorbed — `key_pair_components` over the buyer's key pair holds secrets that encode, through `encode_scalar`, to the encodings of the scalars the received scalar type samples from the delivery's first and second uniforms, and `key_pair_public_keys` holds a `pk1` and a `pk2` that encode equal to `mul_g1` of `g1_generator` and `mul_g2` of `g2_generator` by those scalars.
- `public_keys_are_admitted_with_their_own_proof_of_possession` (`envelope/factory`): absorbed — `public_keys_components` over the buyer's admitted public keys encode equal to `key_pair_public_keys` over its key pair.
- `every_envelope_opens_under_its_key_pair_to_the_components_it_wrapped` (`envelope/factory`): absorbed — `unwrap` of the buyer's envelope under its key pair returns components that encode equal to `credential_components` over the delivery's credential, and `unwrap` of the holder's envelope under the holder's key pair returns components that encode equal to those of the mint delivery's credential.
- `every_wrap_returns_the_coins_its_envelope_was_formed_with` (`envelope/factory`): absorbed — `envelope_components` over the buyer's envelope holds a `c1` that encodes equal to `mul_g1` of `g1_generator` by the witnesses' `rho`, a `c2` equal to `add_g1` of the delivered credential's `a` and `mul_g1` of the buyer's `pk1` by `rho`, a `d1` equal to `mul_g2` of `g2_generator` by the witnesses' `sigma`, and a `d2` equal to `add_g2` of the delivered credential's `b` and `mul_g2` of the buyer's `pk2` by `sigma`.
- `a_delivered_credential_opens_valid_for_its_recipient_and_invalid_for_another_key_pair` (`envelope/factory`): absorbed — `unwrap` of the buyer's envelope under the buyer's key pair and under the holder's key pair, `credential_from_components` over each opened pair, and `is_valid` under the payload's parameter set and identity element return `true` for the buyer's opening and `false` for the holder's.
- `a_refused_nonce_draw_returns_the_mock_error_whole` (`envelope/factory`): absorbed — `transfer` over a case whose key agreement is the family's mock concrete under `MockIKeyAgreementAdapterFailureMode::NonceDrawRefused`, selected by configuration, and a holder rebuilt on it from a mint delivery whose key agreement is the family's mock concrete under `MockIKeyAgreementAdapterFailureMode::NoFailure`, selected by configuration through the case params' `mint.key_agreement`, returns `Err(TransferErrorReturn::KeyAgreementKeys(GenerateKeysErrorReturn::Mock(MockIKeyAgreementAdapterGenerateKeysErrorReturn::NonceDrawRefused)))`; over every member of `PAIRING_CONCRETES` with each scope of the declarations `lookup_kem_declaration` resolves over `KEM_CONCRETES`.
- `a_refused_coin_draw_returns_the_mock_error_whole` (`envelope/factory`): absorbed — `transfer` over a case whose key agreement is the family's mock concrete under `MockIKeyAgreementAdapterFailureMode::CoinDrawRefused`, selected by configuration, and a holder rebuilt on it from a mint delivery whose key agreement is the family's mock concrete under `MockIKeyAgreementAdapterFailureMode::NoFailure`, selected by configuration through the case params' `mint.key_agreement`, returns `Err(TransferErrorReturn::KeyAgreementEnvelope(WrapToErrorReturn::Mock(MockIKeyAgreementAdapterWrapToErrorReturn::CoinDrawRefused)))`; over every member of `PAIRING_CONCRETES` with each scope of the declarations `lookup_kem_declaration` resolves over `KEM_CONCRETES`.
- `a_key_pair_restored_from_its_components_opens_the_envelope` (`envelope/factory`): absorbed — the key pair `key_pair_from_components` rebuilds on the failing key agreement from `key_pair_components` of a mint delivery's recipient key pair opens, through `unwrap` on that key agreement, the recipient envelope rebuilt there to components that encode equal to those of the mint delivery's credential, in the blocks of `a_refused_nonce_draw_returns_the_mock_error_whole` and `a_refused_coin_draw_returns_the_mock_error_whole`.
- `an_envelope_rebuilt_from_its_components_opens` (`envelope/factory`): absorbed — the envelope `envelope_from_components` rebuilds on the failing key agreement from `envelope_components` of the mint delivery's recipient envelope is the holder envelope `transfer` opens, and it opens under the rebuilt key pair to the mint delivery's credential, in the same blocks.
- `a_possession_rebuilt_from_its_components_is_admitted` (`envelope/factory`): absorbed — `public_keys_from_components` on the failing key agreement, over `public_keys_components` of the mint delivery's recipient public keys and the possession `possession_from_components` rebuilds there from `possession_components` of the possession `generate_keys` returns over the mint delivery's fifth and sixth uniforms on the mint-side key agreement, the family's mock concrete under `MockIKeyAgreementAdapterFailureMode::NoFailure`, returns `Ok`, so the rebuilt holder's admitted public keys reach `transfer`, in the same blocks; the mint-side and failing key agreements being one member under the mock declaration's tags.
- `an_adapter_handed_to_the_consumer_declares_the_required_algebra_form_and_version` (`proof/factory`): absorbed — inside the consumer `transfer` runs in, the payload's `transfer_proof_declaration.algebras` holds `transfer_envelope_declaration.algebra`, `transfer_proof_declaration.verifier_forms` holds the verifier form `pairing_declaration` declares, and `transfer_proof_declaration.statement_versions` holds the version the case's `CreateDeliveryProofParams.statement_version` names, the selected proof concrete identifying the declaration `lookup_proof_declaration` returned after real `admit_proof_composition` admitted it before each proof's construction, and the delivery's statement and proof `verify` accepts.
- `a_transfer_proof_the_adapter_returns_verifies` (`proof/factory`): absorbed — `verify` over `AlgebraicStatement::Transfer(&delivery.statement)` and `&delivery.proof` returns `is_valid` `true`, for each member of `TRANSFER_PURPOSES`.
- `a_credential_rerandomized_and_wrapped_to_the_buyer_is_proved_by_a_transfer_proof_that_verifies_and_opens` (`proof/factory`): absorbed — the delivery's proof verifies against its statement, and the new envelope the statement names opens under the buyer's key pair to a credential `is_valid` accepts under the payload's parameter set and identity element.
- `a_refused_nonce_draw_is_returned_by_each_prover` (`proof/factory`): absorbed — `transfer` over a case whose delivery proof is the family's mock concrete under `MockIDeliveryProofAdapterFailureMode::NonceDrawRefused`, selected by configuration, and a holder from a mint over the case's own delivery proof, returns `Err(TransferErrorReturn::DeliveryProof(ProveTransferErrorReturn::Mock(MockIDeliveryProofAdapterProveTransferErrorReturn::NonceDrawRefused)))`; over every member of `PAIRING_CONCRETES` with each scope of the declarations `lookup_kem_declaration` resolves over `KEM_CONCRETES`.

## Integration: own entries

Each entry is proven by the public integration block of the same name in `tests/transfer_integration_test.rs`, the private integration test element proving no own entry.

- `every_transfer_delivery_is_a_statement_and_proof_the_delivery_proof_verifies`: condition `mint` over a case, then `transfer` over that delivery's parameter set, identity element, and recipient, every adapter real and each member of `RANDOM_SOURCE_KINDS` real; outcome `verify` over `AlgebraicStatement::Transfer(&delivery.statement)` and `&delivery.proof` returns `is_valid` true; variation every case, each member of `PAIRING_CONCRETES` crossed with the members of `CHAIN_FORMS_CONCRETES`, `DELIVERY_PROOF_CONCRETES`, `KEM_CONCRETES`, `KEY_AGREEMENT_CONCRETES`, and `RANDOM_SOURCE_KINDS`, encoding and hash-to-scalar members included only when their looked-up declarations carry `EncodingIdentifier::EthereumAbiV1` and `HashToScalarIdentifier::Keccak256V1`, each KEM declaration's scopes iterated, each member of `TRANSFER_PURPOSES`, so both curves, both verifier forms, both scopes, and both purposes run; edge the statement is built from the holder's and the buyer's own objects, so a statement over another envelope or other keys reports otherwise.
- `the_witnesses_prove_the_statement_again`: condition `transfer` over a case, then `prove_transfer` called on the case's delivery proof over the delivery's witnesses and statement; outcome the second proof verifies against the statement; variation every case; edge the witnesses are copies independent of the values the delivery's own proof consumed.
- `the_buyer_opens_its_envelope_to_a_credential_valid_for_the_identity`: condition `transfer` over a case, then `unwrap` of `delivery.buyer.envelope` under `delivery.buyer.key_pair`, `credential_from_components` over the result, and `is_valid` under the payload's parameter set and identity element; outcome `is_valid` true, and the opened credential's components equal those of `delivery.credential`; variation every case; edge the envelope is the one the statement names as its new envelope.
- `a_transfer_from_a_transfers_buyer_is_a_transfer_the_delivery_proof_verifies`: condition `transfer` over a case, then `transfer` again over the same parameter set and identity element with `&delivery.buyer` as the holder; outcome `verify` over the second delivery's statement and proof returns `is_valid` true, its statement's `seller_keys` equal the first statement's `buyer_keys`, and its `old_envelope` equals the first statement's `new_envelope`; variation every case; edge the returned buyer is a complete holder, so a holder missing its admitted keys or its envelope cannot transfer.
- `every_draw_replays_to_the_objects_it_produced`: condition `transfer` over a case, the draws split at `UNIFORM_BYTES_LENGTH` into the uniforms of its calls in draw order, `generate_keys` run on the case's key agreement over the first two, and `rerandomize` run on the case's KEM over the third with the credential `unwrap` and `credential_from_components` open from the holder; outcome the replayed key pair's `pk1` and `pk2` and the replayed credential's `a` and `b`, each encoded through the case's pairing, equal those of the delivery's buyer keys and credential, and the draws are three uniforms long; variation every case; edge draws in another order replay to other objects.
- `a_refused_draw_reaches_the_caller_whole`: condition `transfer` over a case whose source is the randomness family's mock concrete under `MockIRandomSourceAdapterFailureMode::FillBytesRefused`, selected by configuration through `create_random_source`, the holder from a `mint` over each member of `RANDOM_SOURCE_KINDS`; outcome `Err(TransferErrorReturn::RandomSource(FillBytesErrorReturn::MockIRandomSourceAdapter))`; variation every member of `PAIRING_CONCRETES` with each scope of the declarations `lookup_kem_declaration` resolves over `KEM_CONCRETES`; edge the refusal of the first draw reaches the caller through the function's own variant after the opening and before any other adapter call.

## Integration: private surface

The chain of real functions `create_pairing` over `ConsumePairingPayload`'s adapter and declaration,
`create_encoding`,
`create_chain_forms` over `CreateChainFormsParams { concrete, identifier, encoder }` and its forms and declaration,
`create_hash_to_scalar`,
`create_random_source` for the mint and transfer sources,
`lookup_kem_declaration` and `create_kem`,
`create_key_agreement` with `lookup_envelope_declaration` for each side,
`admit_proof_composition`,
`lookup_proof_declaration`,
and `create_delivery_proof` over `CreateDeliveryProofParams { concrete, statement_version }` for each side,
each selected concrete through its `try_new`,
`mint`,
`transfer`,
every adapter method the functions and the blocks call,
`Root::try_new`,
and the `Secret` of `domain`,
all running for real,
every adapter and declaration reaching `mint` and `transfer` inside `ConsumeTransferCasePayload`;
the cases are the cases the private surface of `harness-crypto/delivery/mint` states,
each holder from `mint` over a context `build_delivery_context` builds over the case's forms with `MintPurpose::Mint`,
crossed with transfer contexts `build_delivery_context` builds over the same forms with each member of `TRANSFER_PURPOSES`;
the outer-edge collaborator is each declared member's generator,
each source reaching its consumer inside `IRandomSourceConsumer` behind `create_random_source` and driving only its designated mint or transfer side,
running real;
a family's mock concrete under a failure mode,
the key-agreement family's under `NonceDrawRefused` and `CoinDrawRefused`,
and the delivery-proof family's under `NonceDrawRefused`,
is a selection by configuration in the block of the entry that names it and nowhere else,
the holder formed under the case's own adapters, except that for a failing key agreement the holder is formed under the key-agreement family's mock concrete under `NoFailure`, selected through the case params' `mint.key_agreement`, and rebuilt on the failing one from components;
the observable result is the `TransferReturn`,
the delivery,
the verdicts of `verify` and `is_valid`,
and the encodings the pairing returns;
the entries proven are every absorbed entry above,
each by one block of its name,
the own entries and the carried entry being proven by the public integration test element and not here.

## Integration: public surface

An outside caller invokes `transfer` through the crate root with `TransferDeps` borrowing the adapters the KEM, key-agreement, delivery-proof, and random families hand their consumers inside `ConsumeTransferCasePayload`, `TransferParams`, and a `TransferPayload` over a context and the parameter set, identity element, and holder a `mint` it invoked through the crate root returned, and observes the `TransferReturn` and each adapter method it calls over the delivery; every outcome `transfer` returns is observable there, so the entries proven are every own entry above and the carried `every_concrete_declaring_the_keccak256_identifier_hashes_the_context_the_encoding_factory_encodes_to_the_oracle`, each by one block of its name, the absorbed entries being proven by the private integration test element and not here; the cases are the cases the public surface of `harness-crypto/delivery/mint` states, each holder from `mint` over a context `build_delivery_context` builds over the case's forms with `MintPurpose::Mint`, crossed with transfer contexts `build_delivery_context` builds over the same forms with each member of `TRANSFER_PURPOSES`; the outer-edge collaborator is each declared member's generator, each source reaching its consumer inside `IRandomSourceConsumer` behind `create_random_source` and driving only its designated mint or transfer side, running real; a family's mock concrete under a failure mode is a selection by the public configuration under each crate's `mocks` feature in the block of the entry that names it.
