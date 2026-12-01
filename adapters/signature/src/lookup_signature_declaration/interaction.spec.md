# `lookup_signature_declaration` — interaction spec

Branch contract for the `lookup_signature_declaration` module of the `signature` crate: a family-owned function that reads the declaration the member identifier `params.concrete` names, before any adapter exists. Each branch states condition, decision, dependency call, and the exact return outcome.

## `lookup_signature_declaration(deps: &LookupSignatureDeclarationDeps, params: LookupSignatureDeclarationParams, payload: LookupSignatureDeclarationPayload) -> LookupSignatureDeclarationReturn`

The trusted form: every input is an in-crate typed value, so no guard narrows anything, and `deps` and `payload` are fieldless and are not read. The decision is an exhaustive `match` on `params.concrete`, one arm per `SignatureConcrete` variant — `Ed25519`, `Secp256k1`, `MlDsa65`, and, under `#[cfg(any(test, feature = "mocks"))]`, `Mock` — so a variant with no arm fails to compile. No branch refuses: the error arm of the return is uninhabited.

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| Ed25519 | `params.concrete` is `SignatureConcrete::Ed25519` | an exhaustive `match` on `params.concrete` | none; `ED25519_DECLARATION` is read as a constant through `crate::ed25519::provides` | `Ok(LookupSignatureDeclarationSuccessReturn { declaration: ED25519_DECLARATION })` |
| secp256k1 | `params.concrete` is `SignatureConcrete::Secp256k1` | the same `match` | none; `SECP256K1_DECLARATION` is read as a constant through `crate::secp256k1::provides` | `Ok(LookupSignatureDeclarationSuccessReturn { declaration: SECP256K1_DECLARATION })` |
| ML-DSA-65 | `params.concrete` is `SignatureConcrete::MlDsa65` | the same `match` | none; `ML_DSA_65_DECLARATION` is read as a constant through `crate::ml_dsa_65::provides` | `Ok(LookupSignatureDeclarationSuccessReturn { declaration: ML_DSA_65_DECLARATION })` |
| mock member, under `#[cfg(any(test, feature = "mocks"))]` | `params.concrete` is `SignatureConcrete::Mock` | the same `match` | none; `MOCK_I_SIGNATURE_ADAPTER_DECLARATION` is read as a constant through `crate::factory::provides` | `Ok(LookupSignatureDeclarationSuccessReturn { declaration: MOCK_I_SIGNATURE_ADAPTER_DECLARATION })` |

## Ordering and edges

- The decision is the `match` on `params.concrete`, and each arm yields a declaration; no arm returns the error arm.
- Side effects none; the function constructs no adapter, recomputes no declaration, reads no settings or untrusted input, and performs only its interface-held constant read and success construction. The `match` is exhaustive over `SignatureConcrete`.
- `deps` holds no collaborator and `payload` carries nothing; neither is read.
- An arm no input reaches is not an entry.

## Integration: callee dispositions

No entry of `signature/ed25519`, `signature/secp256k1`, or `signature/ml_dsa_65` passes through `lookup_signature_declaration` or ends at one of its tests; those entries concern signing and verification behavior that this lookup never invokes, so no callee entry is absorbed or carried.

## Integration: own entries

- `each_identifier_returns_its_declaration_without_constructing_its_member`: condition any `SignatureConcrete` is supplied with no adapter instance; outcome the matching `SignatureDeclaration` is returned with its member, scheme, lengths, recovery support, layers, and versions intact; variation every real member and the mock member, whose declarations differ, so a lookup returning another member's declaration fails; edge that must survive the composition: construction or member-specific guessing replacing the direct interface-held declaration read.

## Integration: private surface

- Chain of real functions: `lookup_signature_declaration` to the three concrete interface constants — `ED25519_DECLARATION`, `SECP256K1_DECLARATION`, and `ML_DSA_65_DECLARATION` — and, under `#[cfg(any(test, feature = "mocks"))]`, the factory mock's independent declaration constant `MOCK_I_SIGNATURE_ADAPTER_DECLARATION`.
- Outer-edge collaborator: none; no adapter constructor or other outer-edge collaborator runs.
- Observable result: each returned declaration for `each_identifier_returns_its_declaration_without_constructing_its_member`.

## Integration: public surface

An outside caller invokes `lookup_signature_declaration` through the crate's public surface with each real member and the mock member and observes the same declaration; the entry proven is `each_identifier_returns_its_declaration_without_constructing_its_member`, by the block of the same name in `lookup_signature_declaration_integration_test.rs`.
