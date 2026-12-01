# `admit_signature_composition` — interaction spec

Branch contract for the `admit_signature_composition` module of the `signature` crate: a family-owned function in the trusted form that reads the admitted selection's declaration through the family's declaration lookup, compares its typed scheme identifier, served layers, public-key and signature lengths, and recovery support with the caller's requirements, and returns the admitted selection and declaration or the family's `Incompatible` refusal — before any adapter is constructed or signature operation begins. Each branch states condition, decision, dependency call, and the exact return outcome.

## `admit_signature_composition(deps: &AdmitSignatureCompositionDeps, params: AdmitSignatureCompositionParams, payload: AdmitSignatureCompositionPayload) -> AdmitSignatureCompositionReturn`

The trusted form: every input is an in-crate typed value, so no guard narrows anything. `deps.lookup_signature_declaration` is the injected declaration-lookup handle through which the selected member's declaration is read without an adapter instance, and `payload` is fieldless and is not read — this family admits the selected member against caller requirements and has no other family's declaration to supply. The decision is five comparisons of the caller's requirements against the declaration, in scheme, layer, public-key-length, signature-length, recovery-support order; every disagreement is collected, and the success-versus-incompatible decision follows all five.

| Branch | Condition | Decision | Dependency call | Outcome |
|---|---|---|---|---|
| declaration read | any admitted `params.selection` | invoke the injected lookup and bind its infallible success | `deps.lookup_signature_declaration` with fieldless `LookupSignatureDeclarationDeps` and `LookupSignatureDeclarationPayload` and `LookupSignatureDeclarationParams { concrete: params.selection }` | `admitted.declaration` supplies every comparison; no adapter is constructed |
| compatible | the declaration's scheme equals `params.scheme`, its layers contain `params.layer`, its public-key and signature lengths equal the params lengths, and its recovery support equals `params.recovery_supported` | all five comparisons | none | `Ok(AdmitSignatureCompositionSuccessReturn { selection: params.selection, declaration })` with an empty disagreement collection |
| scheme disagreement | the declaration's scheme differs from `params.scheme` | compare the typed scheme identifiers | none | append `SignatureCompositionDisagreement::Scheme { required: params.scheme, declared: declaration.scheme }`; the incompatible branch returns `Err(AdmitSignatureCompositionErrorReturn::Incompatible { concrete: params.selection, disagreements })` with that collection and every other collected disagreement preserved |
| layer disagreement | the declaration's served layers do not contain `params.layer` | compare the required typed layer with the declared layer sequence | none | append `SignatureCompositionDisagreement::Layers { required: params.layer, declared: declaration.layers }`; the incompatible branch returns `Err(AdmitSignatureCompositionErrorReturn::Incompatible { concrete: params.selection, disagreements })` with that collection and every other collected disagreement preserved |
| public-key-length disagreement | the declaration's public-key length differs from `params.public_key_length` | compare the declared public-key length with the required length | none | append `SignatureCompositionDisagreement::PublicKeyLength { required: params.public_key_length, declared: declaration.public_key_length }`; the incompatible branch returns `Err(AdmitSignatureCompositionErrorReturn::Incompatible { concrete: params.selection, disagreements })` with that collection and every other collected disagreement preserved |
| signature-length disagreement | the declaration's signature length differs from `params.signature_length` | compare the declared signature length with the required length | none | append `SignatureCompositionDisagreement::SignatureLength { required: params.signature_length, declared: declaration.signature_length }`; the incompatible branch returns `Err(AdmitSignatureCompositionErrorReturn::Incompatible { concrete: params.selection, disagreements })` with that collection and every other collected disagreement preserved |
| recovery-support disagreement | the declaration's recovery support differs from `params.recovery_supported` | compare the declared recovery support with the required flag | none | append `SignatureCompositionDisagreement::RecoverySupport { required: params.recovery_supported, declared: declaration.recovery_supported }`; the incompatible branch returns `Err(AdmitSignatureCompositionErrorReturn::Incompatible { concrete: params.selection, disagreements })` with that collection and every other collected disagreement preserved |
| incompatible | at least one disagreement was collected | preserve every disagreement in scheme, layer, public-key-length, signature-length, recovery-support order | none | `Err(AdmitSignatureCompositionErrorReturn::Incompatible { concrete: params.selection, disagreements })`; no success is returned |

## Ordering and edges

- The real declaration lookup completes before any comparison; every requirement is compared before the success-versus-incompatible decision, and no early return drops a later disagreement.
- Side effects none; no settings admission, adapter construction, random draw, signing, verification, key recovery, address derivation, or external side effect occurs.
- `payload` is fieldless and is not read.
- An arm no input reaches is not an entry.

## Integration: callee dispositions

- `signature/lookup_signature_declaration`'s own entry `each_identifier_returns_its_declaration_without_constructing_its_member` is **absorbed** by this node's private integration block of the same name, whose route is real composition admission and then the real lookup inside composition to the interface-held declaration; the observable result is the composition success's complete declaration for every real member and the mock member.
- `signature/admit_signature_selection`'s own entry `every_admitted_signature_selection_declares_the_member_it_names` does not pass through composition and is not arranged by this node's tests, which obtain real selections through `build_signature_concrete` and select the mock member directly rather than calling selection admission, so the entry is neither absorbed nor carried.
- The selection entries `every_document_supplying_a_signature_setting_is_refused_with_its_member` and `every_non_object_signature_settings_document_is_refused_with_its_member` do not pass through composition and are not arranged by this node's tests, which begin composition with an already produced selection, so neither entry is absorbed or carried.

## Integration: own entries

- `every_compatible_signature_composition_returns_its_admitted_selection_without_construction`: condition each real member's selection comes from `build_signature_concrete` at default overrides and the mock member is selected directly, then the selection is composed with its declared scheme, each layer it serves, lengths, and recovery support; outcome the success returns that selection and complete declaration without an adapter; variation every member and served layer, so a substituted selection, layer check based on list equality, or constructed member fails; edge that must survive composition: member-generic admission through the real lookup.
- `every_signature_requirement_disagreement_is_refused_as_incompatible_before_construction`: condition an admitted member's declaration disagrees with one or more caller requirements; outcome the whole `Incompatible` error carries the selected member and every required-versus-declared disagreement in requirement order; variation each of the five disagreements independently and all five together, so an omitted comparison, early return, wrong value, or reordered collection fails; failure that must survive composition: refusal before adapter construction or signing.

## Integration: private surface

- Chain of real functions: the own compatible entry and the absorbed lookup entry follow `admit_signature_composition` to `lookup_signature_declaration` and the selected interface-held declaration; the own incompatible entry follows the same route through the lookup and ends at `Incompatible`.
- Outer-edge collaborator: none; no adapter constructor or other outer-edge collaborator runs.
- Observable results: the success selection and declaration, or the whole typed refusal.

## Integration: public surface

An outside caller invokes public composition admission with selections from the official declared-selection builders and observes the compatible success or the whole `Incompatible` refusal; the public integration test proves the two own entries, while the absorbed lookup entry remains proved on the private surface.
