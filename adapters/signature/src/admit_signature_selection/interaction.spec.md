# `admit_signature_selection` — interaction spec

Branch contract for the `admit_signature_selection` module of the `signature` crate: a family-owned function in the validating form that admits the member identifier `params.concrete` together with the untrusted settings document `payload`, returning the member's selection before composition or construction. Each branch states condition, decision, dependency call, and the exact return outcome.

## `admit_signature_selection(deps: &AdmitSignatureSelectionDeps, params: AdmitSignatureSelectionParams, payload: serde_json::Value) -> AdmitSignatureSelectionReturn`

The validating form: `payload` arrives as the untrusted settings document, so the first line narrows it through `AdmitSignatureSelectionPayload::try_from(AdmitSignatureSelectionPayloadTryFromParams { concrete: params.concrete, document: payload })`, the module's only raw-document decision; `deps` is fieldless and is not read. On success the decision is an exhaustive `match` on `params.concrete`, one arm per `SignatureConcrete` variant — `Ed25519`, `Secp256k1`, `MlDsa65`, and, under `#[cfg(any(test, feature = "mocks"))]`, `Mock` — so a member with no arm fails to compile. No arm reads the document again.

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| Ed25519 admitted | the entry conversion has produced `AdmitSignatureSelectionPayload` and `params.concrete` is `SignatureConcrete::Ed25519` | the first-line conversion followed by the exhaustive member `match` | none | `Ok(AdmitSignatureSelectionSuccessReturn { selection: SignatureConcrete::Ed25519 })` |
| Ed25519 refused | `AdmitSignatureSelectionPayload::try_from(AdmitSignatureSelectionPayloadTryFromParams { concrete: SignatureConcrete::Ed25519, document: payload })` fails because the document is neither null nor an empty object | the entry conversion | none | `Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings { concrete: SignatureConcrete::Ed25519 })`, returned unchanged |
| secp256k1 admitted | the entry conversion has produced `AdmitSignatureSelectionPayload` and `params.concrete` is `SignatureConcrete::Secp256k1` | the first-line conversion followed by the exhaustive member `match` | none | `Ok(AdmitSignatureSelectionSuccessReturn { selection: SignatureConcrete::Secp256k1 })` |
| secp256k1 refused | `AdmitSignatureSelectionPayload::try_from(AdmitSignatureSelectionPayloadTryFromParams { concrete: SignatureConcrete::Secp256k1, document: payload })` fails because the document is neither null nor an empty object | the entry conversion | none | `Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings { concrete: SignatureConcrete::Secp256k1 })`, returned unchanged |
| ML-DSA-65 admitted | the entry conversion has produced `AdmitSignatureSelectionPayload` and `params.concrete` is `SignatureConcrete::MlDsa65` | the first-line conversion followed by the exhaustive member `match` | none | `Ok(AdmitSignatureSelectionSuccessReturn { selection: SignatureConcrete::MlDsa65 })` |
| ML-DSA-65 refused | `AdmitSignatureSelectionPayload::try_from(AdmitSignatureSelectionPayloadTryFromParams { concrete: SignatureConcrete::MlDsa65, document: payload })` fails because the document is neither null nor an empty object | the entry conversion | none | `Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings { concrete: SignatureConcrete::MlDsa65 })`, returned unchanged |
| mock admitted, under `#[cfg(any(test, feature = "mocks"))]` | the entry conversion has produced `AdmitSignatureSelectionPayload` and `params.concrete` is `SignatureConcrete::Mock` | the first-line conversion followed by the exhaustive member `match` | none | `Ok(AdmitSignatureSelectionSuccessReturn { selection: SignatureConcrete::Mock })` |
| mock refused, under `#[cfg(any(test, feature = "mocks"))]` | `AdmitSignatureSelectionPayload::try_from(AdmitSignatureSelectionPayloadTryFromParams { concrete: SignatureConcrete::Mock, document: payload })` fails because the document is neither null nor an empty object | the entry conversion | none | `Err(AdmitSignatureSelectionErrorReturn::UnexpectedSettings { concrete: SignatureConcrete::Mock })`, returned unchanged |

## Ordering and edges

- The first line evaluates `AdmitSignatureSelectionPayload::try_from(AdmitSignatureSelectionPayloadTryFromParams { concrete: params.concrete, document: payload })`, returns its error unchanged on refusal, and binds it as `_payload` on success; only then does the exhaustive member `match` select a success arm, with no raw-document decision repeated in an arm.
- Side effects none; no declaration lookup, adapter construction, settings admission, signature operation, or other side effect runs during production admission.
- `deps` holds no collaborator and is not read; the fieldless narrowed payload is bound as `_payload` and is not read.
- An arm no input reaches is not an entry.

## Integration: callee dispositions

- `signature/lookup_signature_declaration`'s own entry `each_identifier_returns_its_declaration_without_constructing_its_member` is **absorbed** by this node's private integration block of the same name, which runs settings-free selection admission before the real lookup for every real member and the mock member and asserts the complete declaration.
- No entry of `signature/ed25519`, `signature/secp256k1`, or `signature/ml_dsa_65` passes through `admit_signature_selection` or ends at one of its tests, since no signing, verification, key, or randomness operation runs.

## Integration: own entries

- `every_admitted_signature_selection_declares_the_member_it_names`: condition each real member and the mock member is admitted with a null or empty settings document, then its declaration is read without constructing a member; outcome the returned selection equals the admitted member and the declaration's `concrete` equals that selection; variation every member of `SIGNATURE_CONCRETES` and `Mock`, over both accepted document forms, so an admission returning another member or a lookup returning another declaration fails; edge that must survive composition: selection and declaration identities diverging before composition or construction.
- `every_document_supplying_a_signature_setting_is_refused_with_its_member`: condition each real member and the mock member supplies a non-empty settings object through the public admission; outcome the whole `UnexpectedSettings { concrete }` error names that member; variation every member of `SIGNATURE_CONCRETES` and `Mock` against the accepted null and empty documents, with the supplied values `true`, `false`, `0`, and `null` distinguishing the cases; edge that must survive the public boundary: a supplied setting admitted or an error naming another member.
- `every_non_object_signature_settings_document_is_refused_with_its_member`: condition each real member and the mock member supplies a non-object JSON value through the public admission; outcome the whole `UnexpectedSettings { concrete }` error names that member; variation every member of `SIGNATURE_CONCRETES` and `Mock` against the accepted null and empty documents, with `Value::Bool(true)` as the non-object input; edge that must survive the public boundary: a malformed document admitted or an error naming another member.

## Integration: private surface

- Chain of real functions: `admit_signature_selection` followed by `lookup_signature_declaration` to the selected member's interface-held declaration — the own selection/declaration entry's route; the absorbed lookup entry follows the same route and observes the complete declaration.
- Outer-edge collaborator: none; no adapter constructor or other outer-edge collaborator runs.
- Observable results: the admitted selection and the returned declaration.

## Integration: public surface

An outside caller invokes the public `admit_signature_selection` with each real member and the mock member over null and empty documents, then invokes the public `lookup_signature_declaration` for that selection and observes the declaration's matching `concrete`; it also invokes admission with non-empty objects and non-object values for every member and observes each whole `UnexpectedSettings { concrete }`. The public integration test proves all three own entries through those calls, by the blocks of the same names in `admit_signature_selection_integration_test.rs`; the absorbed lookup entry remains proved on the private surface.
