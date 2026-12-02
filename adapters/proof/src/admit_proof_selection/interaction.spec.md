# admit_proof_selection interaction spec

## Signature

`admit_proof_selection(deps: &AdmitProofSelectionDeps, params: AdmitProofSelectionParams, payload: serde_json::Value) -> AdmitProofSelectionReturn`

The function has the validating form. `deps` is not read. The decision is an exhaustive `match` on `params.identifier`; each arm narrows `payload` through `AdmitProofSelectionPayload::try_from` on entry.

## Branches

### SchnorrFS, admitted

- Condition: `params.identifier` is `DeliveryProofConcrete::SchnorrFs` and `AdmitProofSelectionPayload::try_from(payload)` returns `Ok(AdmitProofSelectionPayload)` for an empty object.
- Dependency call: none beyond the conversion.
- Outcome: `Ok(AdmitProofSelectionSuccessReturn { selection: DeliveryProofConcrete::SchnorrFs })`.

### SchnorrFS, refused

- Condition: the identifier is `SchnorrFs` and the payload conversion returns `Err(error)` for a non-empty object or a non-object.
- Dependency call: none beyond the conversion.
- Outcome: `Err(AdmitProofSelectionErrorReturn::Payload { identifier: DeliveryProofConcrete::SchnorrFs, error })`, with the payload refusal carried unchanged.

### Mock, under `#[cfg(any(test, feature = "mocks"))]`

- Condition: `params.identifier` is `DeliveryProofConcrete::Mock(failure_mode)`.
- Dependency call: none beyond the conversion.
- Outcome: a successful payload conversion returns `Ok` with `selection: DeliveryProofConcrete::Mock(failure_mode)`; a conversion refusal `error` returns `Err(Payload { identifier: DeliveryProofConcrete::Mock(failure_mode), error })`.

## Ordering

Match the admitted identifier, narrow the untrusted document through the payload conversion in that arm, propagate its refusal unchanged with the member, and otherwise return that member's selection. No declaration lookup, constructor, factory, adapter, network, filesystem, or other side-effecting call occurs.

## Own entries

### `each_declared_real_member_returns_its_selection`

- Condition: each identifier in `DELIVERY_PROOF_CONCRETES` is admitted with an empty object.
- Outcome: `Ok` whose `selection` equals that identifier.
- Variation: every declared real member, so a branch that returns another member fails.
- Edge that must survive the public boundary: the settings-free selection is returned without constructing a member.

### `each_mock_failure_mode_returns_its_selection`

- Condition: each mock failure mode is admitted with an empty object.
- Outcome: `Ok` whose `selection` carries the same failure mode.
- Variation: `NoFailure` and `NonceDrawRefused`, so an admission that always selects `NoFailure` fails.
- Edge that must survive the public boundary: the mock selection remains settings-free.

### `a_real_member_document_supplying_any_setting_is_refused_with_the_members_error`

- Condition: each declared real member receives an object holding at least one setting.
- Outcome: the whole `Err(Payload { identifier, error })` for that member, with `error` carried unchanged from the payload conversion.
- Variation: every real member and distinct setting values.
- Edge that must survive the public boundary: no supplied setting is ignored.

### `a_mock_member_document_supplying_any_setting_is_refused_with_the_members_error`

- Condition: each mock failure mode receives an object holding at least one setting.
- Outcome: the whole `Err(Payload { identifier, error })` carrying that failure mode and the payload conversion's unchanged `error`.
- Variation: both failure modes and distinct setting values.
- Edge that must survive the public boundary: the mock branch applies the same refusal.

### `a_non_object_document_is_refused_with_the_members_error`

- Condition: a real or mock member receives a scalar, array, or null document.
- Outcome: the whole `Err(Payload { identifier, error })` for that member, with `error` carried unchanged from the payload conversion.
- Variation: each non-object JSON kind and each member kind.
- Edge that must survive the public boundary: only an empty object is admitted.

## Callee dispositions

### `proof/schnorr_fs`

Its own entries `a_mint_proof_verifies_in_both_forms`, `a_transfer_proof_verifies_in_both_forms`, `a_proof_rebuilt_from_its_components_verifies`, `a_mint_proofs_challenge_is_the_tagged_hash_of_its_transcripts_encoding`, and `a_transfer_proofs_challenge_is_the_tagged_hash_of_its_transcripts_encoding` pass through no function of this node and end at no test of this node.

Its own entries `a_proof_fails_against_a_statement_differing_in_one_field`, `a_proof_with_a_changed_response_or_challenge_fails`, `a_first_group_only_proof_with_a_changed_second_group_first_message_fails`, `a_proof_from_a_witness_the_statement_does_not_hold_fails`, and `a_proof_whose_second_group_errors_cancel_unweighted_fails_the_weighted_product` pass through no function of this node and end at no test of this node, since this node constructs no concrete and exercises no proof.

### `proof/schnorr_fs`'s callees

`the_mint_challenge_is_the_tagged_hash_of_the_mint_transcripts_encoding`, `the_transfer_challenge_is_the_tagged_hash_of_the_transfer_transcripts_encoding`, `a_transcript_differing_in_one_field_yields_another_challenge`, `the_challenge_tag_is_admitted_as_a_domain_tag`, and `a_sampled_scalar_encodes_through_secret` pass through no function of this node and end at no test of this node. Selection admission invokes no transcript, challenge, tag admission, pairing operation, or scalar sampling, so none is absorbed or carried.

### `proof/lookup_proof_declaration`

`each_declared_real_member_is_looked_up_to_the_declaration_it_owns`, `the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns`, and `a_declaration_is_read_without_constructing_a_member` pass through no function of this node and end at no test of this node, because selection admission makes no lookup call. No entry is absorbed or carried.

## Private surface

The chain of real functions is `admit_proof_selection` and `AdmitProofSelectionPayload::try_from` over `DeliveryProofConcrete` and `DELIVERY_PROOF_CONCRETES`. No outer-edge collaborator is mocked. The observable result is the complete `AdmitProofSelectionReturn`.

The entries proven are `each_declared_real_member_returns_its_selection`, `each_mock_failure_mode_returns_its_selection`, `a_real_member_document_supplying_any_setting_is_refused_with_the_members_error`, `a_mock_member_document_supplying_any_setting_is_refused_with_the_members_error`, and `a_non_object_document_is_refused_with_the_members_error`.

## Public surface

An outside caller invokes `admit_proof_selection` with `&AdmitProofSelectionDeps`, `AdmitProofSelectionParams { identifier }`, and a `serde_json::Value`; it observes the complete `AdmitProofSelectionReturn`.

## Public route

The route is `admit_proof_selection` and `AdmitProofSelectionPayload::try_from` over the family's `DeliveryProofConcrete` and `DELIVERY_PROOF_CONCRETES`. No outer-edge collaborator is mocked, and the public integration test proves the five own entries above.
