# `admit_proof_composition` interaction spec

## Signature

`admit_proof_composition(deps: &AdmitProofCompositionDeps, params: AdmitProofCompositionParams, payload: AdmitProofCompositionPayload) -> AdmitProofCompositionReturn`

The admission uses the trusted form. No input is narrowed, and no adapter or selection is constructed.

## Branch contract

### Declaration read

- Condition: every invocation.
- Dependency call: call `(deps.lookup)(&LookupProofDeclarationDeps, LookupProofDeclarationParams { identifier: params.identifier }, LookupProofDeclarationPayload)` once, before any comparison.
- Outcome: bind its infallible result with an irrefutable `Ok` pattern and read only the returned declaration's three supported-value slices.

### Envelope algebra refused

- Condition: `payload.envelope_declaration.algebra` is absent from `declaration.algebras`.
- Decision: the first membership comparison.
- Outcome: `Err(AdmitProofCompositionErrorReturn::Incompatible(AdmitProofCompositionIncompatible::EnvelopeAlgebra { concrete: params.identifier, supported: declaration.algebras, provided: payload.envelope_declaration.algebra }))`.

### Verifier form refused

- Condition: the algebra is supported and `payload.pairing_declaration.verifier_group_arithmetic` is absent from `declaration.verifier_forms`.
- Decision: the second membership comparison.
- Outcome: `Err(AdmitProofCompositionErrorReturn::Incompatible(AdmitProofCompositionIncompatible::VerifierForm { concrete: params.identifier, supported: declaration.verifier_forms, provided: payload.pairing_declaration.verifier_group_arithmetic }))`.

### Delivery statement version refused

- Condition: the algebra and verifier form are supported and `params.statement_version` is absent from `declaration.statement_versions`.
- Decision: the third membership comparison.
- Outcome: `Err(AdmitProofCompositionErrorReturn::Incompatible(AdmitProofCompositionIncompatible::StatementVersion { concrete: params.identifier, supported: declaration.statement_versions, required: params.statement_version }))`.

### Compatible

- Condition: all three values are members of their respective supported slices.
- Dependency call: only the declaration lookup above.
- Outcome: `Ok(AdmitProofCompositionSuccessReturn)`, with no declaration duplicated into the success and no construction or other side effect.

## Ordering and effects

Read the selected declaration once, compare algebra, verifier form, and statement version in that order, and return immediately on the first disagreement. The real and mock members follow this same declaration-driven contract, and no branch calls a concrete constructor, a factory, a prover, a verifier, a network, or a filesystem.

## Own integration entries

### `a_compatible_composition_is_admitted`

- Condition: the selected declaration supports the resolved envelope algebra, pairing verifier form, and required statement version.
- Outcome: `Ok(AdmitProofCompositionSuccessReturn)` and exactly one declaration lookup carrying the selected identifier and returning the declaration whose supported values were compared.
- Variation: both verifier forms, every real declared proof member, and every mock failure mode, so dropping a comparison, skipping the lookup, or fixing the selected member fails.
- Edge that must survive composition: compatibility is decided entirely from declarations before construction.

### `an_unsupported_envelope_algebra_is_refused_as_incompatible`

- Condition: the selected declaration's `algebras` does not contain the resolved declaration's algebra.
- Outcome: the whole `Incompatible(EnvelopeAlgebra)` naming the proof member, the supported slice, and the provided algebra.
- Variation: an empty supported slice against `EnvelopeAlgebra::PairingElGamal`, the declared algebra no alternative value can represent.
- Edge: no later comparison or construction occurs.

### `an_unsupported_verifier_form_is_refused_as_incompatible`

- Condition: the algebra is supported and the selected declaration's `verifier_forms` does not contain the resolved pairing declaration's form.
- Outcome: the whole `Incompatible(VerifierForm)` naming the proof member and the supported and provided forms.
- Variation: support for `BothGroups` alone against provided `FirstGroupOnly`.
- Edge: the pairing declaration supplies the form, never a concrete associated constant.

### `an_unsupported_delivery_statement_version_is_refused_as_incompatible`

- Condition: the first two values are supported and the selected declaration's `statement_versions` does not contain the params' required version.
- Outcome: the whole `Incompatible(StatementVersion)` naming the proof member, supported slice, and required version.
- Variation: an empty supported slice against required `V1`.
- Edge: the hash-card's version is compared as an identifier, not text or a wire code.

### `the_first_disagreement_in_comparison_order_is_returned`

- Condition: more than one value disagrees.
- Outcome: the whole error for the first disagreement in algebra, verifier-form, statement-version order.
- Variation: all three disagreeing, then only form and version disagreeing, so an implementation that reorders the comparisons fails.
- Edge: no error aggregation hides which comparison refused first.

### `every_declared_member_is_admitted_over_every_declared_algebra_form_and_version`

- Condition: the real `lookup_proof_declaration` reads the declaration of each member of `DELIVERY_PROOF_CONCRETES` and of each `Mock` failure mode, `NoFailure` and `NonceDrawRefused`, while the params carry each member of `DELIVERY_STATEMENT_VERSION_IDENTIFIERS` and the payload carries each member of `ENVELOPE_ALGEBRAS` and each `VerifierGroupArithmetic` value, `FirstGroupOnly` and `BothGroups`.
- Outcome: `Ok(AdmitProofCompositionSuccessReturn)` for every combination.
- Variation: every declared member against every declared value, so a declaration that drops a supported value, or an admission that compares a value against another slice, fails.
- Edge that must survive composition: no composition of declared members and declared values is refused.
- Route: `admit_proof_composition`, then `lookup_proof_declaration`; the route reaches no outer-edge collaborator.

## Integration obligation carried forward

### `composition_is_admitted_without_constructing_a_member`

A compatible real or mock composition is admitted by declaration lookup and comparison alone, with exactly one declaration lookup and zero calls to `SchnorrFsDeliveryProof::try_new`, `MockIDeliveryProofAdapter::try_new`, `create_delivery_proof`, or any other factory during the spied lookup-and-admission segment. This node does not consume the entry because those constructor and factory seams belong to the consumer-side composition, and `proof/factory` absorbs and proves it where the admission, lookup, factory, and constructors are all present.

## Callee dispositions

### `proof/admit_proof_selection`

`each_declared_real_member_returns_its_selection`, `each_mock_failure_mode_returns_its_selection`, `a_real_member_document_supplying_any_setting_is_refused_with_the_members_error`, `a_mock_member_document_supplying_any_setting_is_refused_with_the_members_error`, and `a_non_object_document_is_refused_with_the_members_error` pass through no function and end at no test of this node. The already-admitted identifier is consumed, selection admission is not rerun, and no entry is absorbed or carried.

### `proof/lookup_proof_declaration`

- `each_declared_real_member_is_looked_up_to_the_declaration_it_owns`: absorbed, proven by `a_compatible_composition_is_admitted` in `integration_test.rs`; restated here as: each real selected member's own declaration is read through the real lookup and its supported values drive the admission.
- `the_mock_member_is_looked_up_to_the_declaration_the_mock_concrete_owns`: absorbed, proven by `a_compatible_composition_is_admitted` in `integration_test.rs`, with each failure mode carried into the mock declaration whose values are compared.
- `a_declaration_is_read_without_constructing_a_member`: carried; restated in this node's terms as: the composition is admitted from the selected member's declaration alone, with no member constructed; route `lookup_proof_declaration`, then `admit_proof_composition`; the route reaches no outer-edge collaborator. The entry is carried forward to `proof/factory`, which absorbs and proves it where the lookup, factory, and constructors are all present.

### `envelope/lookup_envelope_declaration`

`every_declared_key_agreement_member_declares_itself`: absorbed, proven by `a_compatible_composition_is_admitted` in `integration_test.rs`; route `lookup_envelope_declaration`, supplying the payload's resolved declaration, then `admit_proof_composition`, with the declaration's member and algebra observed independently.

### `pairing/lookup_pairing_declaration`

- `declaration_names_the_member_looked_up`: absorbed, proven by `a_compatible_composition_is_admitted` in `integration_test.rs`; route `lookup_pairing_declaration` inside `create_pairing`, then `IPairingConsumer::consume_pairing` receiving `ConsumePairingPayload` and reading its declaration into `AdmitProofCompositionPayload`, then `admit_proof_composition`, with the member and verifier form observed independently.
- `mock_declaration_names_the_identifier_looked_up`: absorbed, proven by `a_compatible_composition_is_admitted` in `integration_test.rs`, with the selected mock identifier carried into the declaration the composition reads through `ConsumePairingPayload`; route `lookup_pairing_declaration` inside `create_pairing`, then `IPairingConsumer::consume_pairing`, then `admit_proof_composition`; no direct-dependency entry is carried to the public surface.

## Private surface

The real chain is `admit_proof_composition` and `lookup_proof_declaration` through the crate's private path, with `ADMIT_PROOF_COMPOSITION_DEPS` holding the real lookup. No outer-edge collaborator is mocked.

The private observable result is the complete `AdmitProofCompositionReturn`. The entry proven is `every_declared_member_is_admitted_over_every_declared_algebra_form_and_version`.

## Public surface

An outside caller invokes `admit_proof_composition` with `&ADMIT_PROOF_COMPOSITION_DEPS`, params from `build_admit_proof_composition_params`, and a payload from `build_admit_proof_composition_payload` over the providing families' official declaration builders, and observes the complete `AdmitProofCompositionReturn`.

The public integration test proves `every_declared_member_is_admitted_over_every_declared_algebra_form_and_version`. The carried entry is observable through no public call and is not listed on this surface.
