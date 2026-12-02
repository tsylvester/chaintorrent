# `lookup_proof_declaration` interaction spec

## Signature

`lookup_proof_declaration(deps: &LookupProofDeclarationDeps, params: LookupProofDeclarationParams, payload: LookupProofDeclarationPayload) -> LookupProofDeclarationReturn`

This is the trusted form. `deps` and `payload` are not read, and the decision is an exhaustive `match` on `params.identifier`.

## Branches

### SchnorrFS

- Condition: `params.identifier` is `DeliveryProofConcrete::SchnorrFs`.
- Dependency call: none.
- Outcome: `Ok(LookupProofDeclarationSuccessReturn { declaration: SCHNORR_FS_DELIVERY_PROOF_DECLARATION })`.
- `SchnorrFsDeliveryProof::DECLARATION` names the same value, and no instance is constructed.

### Mock

Compiled under `#[cfg(any(test, feature = "mocks"))]`.

- Condition: `params.identifier` is `DeliveryProofConcrete::Mock(failure_mode)`.
- Dependency call: none.
- Outcome: `Ok(LookupProofDeclarationSuccessReturn { declaration: DeliveryProofDeclaration { concrete: DeliveryProofConcrete::Mock(failure_mode), ..MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION } })`.
- The selected failure mode replaces only the declaration's `concrete` field, and the independent mock declaration supplies every other field.

## Ordering

Read the identifier, return its declaration, and make no constructor, factory, adapter, network, filesystem, or other side-effecting call. The `Infallible` error arm has no branch and is handled by the irrefutable `Ok` pattern.

## Unit entries

`each_declared_real_member_is_looked_up_to_the_declaration_it_owns` and `the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns` are the lookup's exhaustive-branch behavior proven by `test.rs`; neither is an integration entry, because the lookup is a leaf function composing no chain of real functions.

### `each_declared_real_member_is_looked_up_to_the_declaration_it_owns`

- Condition: `lookup_proof_declaration` is called with each identifier in `DELIVERY_PROOF_CONCRETES`.
- Outcome: `Ok` whose declaration's `concrete` equals the input identifier and whose fields are that member's declared algebra, verifier forms, statement versions, tags, and versions.
- Variation: every declared real member, so an arm that returns another member's declaration fails.
- Edge that must survive composition: the real declaration is read without constructing the member.

### `the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns`

- Condition: the lookup is called with `DeliveryProofConcrete::Mock(MockIDeliveryProofAdapterFailureMode::NoFailure)` and with `NonceDrawRefused`.
- Outcome: `Ok` whose declaration's `concrete` carries the selected failure mode and whose other fields equal `MOCK_I_DELIVERY_PROOF_ADAPTER_DECLARATION`'s.
- Variation: each failure mode, so a lookup that always returns `NoFailure` fails.
- Edge that must survive composition: only `concrete` is substituted.

### Integration obligation carried forward: `a_declaration_is_read_without_constructing_a_member`

The lookup reads a real or mock member identifier and returns its declaration with no call to `SchnorrFsDeliveryProof::try_new`, `MockIDeliveryProofAdapter::try_new`, `create_delivery_proof`, or any factory. This node does not consume the entry because those constructor and factory seams belong to the consumer-side composition, and `proof/factory` absorbs and proves it where the lookup, factory, and constructors are all present.

## Callee dispositions

- `proof/schnorr_fs`'s own entries `a_mint_proof_verifies_in_both_forms`, `a_transfer_proof_verifies_in_both_forms`, `a_proof_rebuilt_from_its_components_verifies`, `a_mint_proofs_challenge_is_the_tagged_hash_of_its_transcripts_encoding`, and `a_transfer_proofs_challenge_is_the_tagged_hash_of_its_transcripts_encoding` pass through no function of this node and end at no test of this node.
- `proof/schnorr_fs`'s own entries `a_proof_fails_against_a_statement_differing_in_one_field`, `a_proof_with_a_changed_response_or_challenge_fails`, `a_first_group_only_proof_with_a_changed_second_group_first_message_fails`, `a_proof_from_a_witness_the_statement_does_not_hold_fails`, and `a_proof_whose_second_group_errors_cancel_unweighted_fails_the_weighted_product` pass through no function of this node and end at no test of this node, since this node does not construct the concrete or exercise a proof.
- `proof/schnorr_fs`'s callee entries `the_mint_challenge_is_the_tagged_hash_of_the_mint_transcripts_encoding`, `the_transfer_challenge_is_the_tagged_hash_of_the_transfer_transcripts_encoding`, `a_transcript_differing_in_one_field_yields_another_challenge`, `the_challenge_tag_is_admitted_as_a_domain_tag`, and `a_sampled_scalar_encodes_through_secret` likewise pass through no function of this node and end at no test of this node. The declaration lookup alone does not prove a transcript, a challenge, a tag admission, or a sampled scalar, so none is absorbed or carried here.

## Private surface

None. `lookup_proof_declaration` is a leaf function with no in-crate chain and no outer-edge collaborator, so this node has no private integration element.

## Public surface

No integration entries. The crate barrel exposes the lookup, but no distinct public-boundary property exists beyond the unit-level branch behavior, so this node has no public integration element.
