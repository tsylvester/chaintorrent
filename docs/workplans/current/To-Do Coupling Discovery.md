## Discovery

**The surfaces carry the pairing construction's model.** The credential KEM, envelope and delivery proof families put pairing-construction words and pairing group types on their surfaces: master scalar, identity element, `rerandomize`, credential components, and "statement types over the pairing's group elements". The specification and the planning set both define the interfaces this way.

That breaks "A family's surface carries no concrete's model". It also fails the measure, because a further concrete of any one of these families would change the other two.

## Proposed correction

**Each surface uses only capability vocabulary.** Member-only types stay associated types, and the pairing appears in no surface.
- **Credential KEM family.**
  - Surface methods: set up a parameter set under a declared scope; bind an identity from canonical identity bytes; issue a credential; reissue a credential to a new holder from a held one without the issuance secret; check a credential; encapsulate per piece group; check a capsule; decapsulate to the encapsulated key.
  - Associated types: parameter set, issuance secret, identity, credential, capsule and reissue witness.
  - The encapsulated key is a family-owned secret-typed byte value of declared length. Its encoding is the member's, stated in the member's declaration.
  - "Reissue without the issuance secret" stays on the surface because `cryptography.md` makes it a conformance requirement of every member ("What the interface constrains"). Whether a given construction, ML-KEM included, can meet it is a fact about that construction, not a coupling.
- **Envelope family.**
  - Surface methods: generate recipient keys with a proof of possession; admit recipient keys; wrap a value to recipient keys; unwrap.
  - What is wrapped: the value arrives as its canonical field sequence under the encoding family's canonical-field contract. It is not the KEM's credential components.
  - How it gets back to typed values: the envelope member rebuilds its own typed values from those fields and validates them, which is how the proof transcripts already handle group elements.
- **Delivery proof family.**
  - Surface methods: prove a mint, prove a transfer, verify.
  - Statement: the factory owns a statement type whose credential, key and envelope fields are the KEM and envelope families' values as canonical field sequences, beside the context fields. It is not a type over pairing group elements.
  - Witnesses: these come from the KEM's reissue witness and the envelope's wrap coins as those families' secret-typed descriptions. Per `families.md` ("A result only one member's model shapes"), a per-member shape crosses as a description.
- **Pairing becomes a collaborator family of members, not of surfaces.**
  - Who depends on it: the pairing-based members, `kem/bb1_depth_one`, `envelope/pairing_elgamal` and `proof/schnorr_fs`.
  - How: each states its pairing requirements (curve, verifier arithmetic, precompile encoding, target-group encoding) in the pairing family's value identifiers inside its own declaration.
  - Precedent: `mocks.md` already describes this relationship as "the pairing beneath a KEM".
  - The hash-to-scalar family's surface no longer says "scalar of the resolved pairing's field". It maps domain-tagged bytes into the field its params name, and the requiring member supplies that field from its own declaration.

**Agreement between families is value identifiers and admission, as `families.md` "A value families must agree on" states:**
- The KEM family provides a credential-form identifier and the identity-scope identifier.
- The envelope family provides the envelope-algebra identifier.
- The proof family provides the delivery-statement-version identifier.
- The pairing family provides its curve and verifier-form identifiers.
- Each envelope member declares, in the KEM family's identifier, which credential forms it can wrap.
- Each proof member declares the credential forms, envelope algebras, statement versions and pairing values it can prove over.
- Each family's composition admission compares these as identifiers before its factory constructs anything.

**The compatibility statement.**
- **What it is.** The success arm of the composition admissions, chained across the families a deployment composes, is the compatibility statement: a typed record of each family's member identifier and every declared value the admissions compared.
- **The suite identifier.** The specification says the suite identifier "fixes" these components, so the suite identifier names an admitted compatibility statement.
- **Hash-card validation.** The hash-card names each composed family's member identifier and the value identifiers the statement carries. A client validates a hash-card by admitting those identifiers through each family's selection admission and composition admission. The result must equal the statement the card names; otherwise the card is refused before any effect.
- **Per release.** A release's compatibility statement, the set of statements its declared sets admit, is the per-release suite compatibility statement IC-09 already requires.

**What a further concrete then changes.** A further KEM, envelope or proof concrete changes its own module and its family's listed locations, nothing else. Whether it composes with a given member of another family is decided by declarations and admission, not by editing other families.

## Impact

- **`cryptography.md`.** The key agreement, credential KEM and delivery proof interface sections are restated in capability vocabulary. Their pairing statements move into each pairing-based member's section.
- **TRD.**
  - The subsystem register rows for the credential KEM, envelope, delivery proof, pairing and hash-to-scalar families are restated.
  - In the `Deployment` schema, `targetGroupEncodingId` and the bare `suiteId` give way to the composed families' member identifiers plus the compared value identifiers.
  - The file tree's comments for those crates change to match.
- **Dependency map and milestones.**
  - Restated tickets: `kem/bb1_depth_one`, `envelope/possession_statement`, `envelope/pairing_elgamal`, `proof/mint_statement`, `proof/transfer_statement`, `proof/schnorr_fs` and `hash-to-scalar/keccak256`.
  - Restated admissions: `kem/admit_kem_composition`, a new `envelope/admit_envelope_composition`, and `proof/admit_proof_composition`.
  - Restated harness tickets: `harness-crypto/delivery/mint`, `harness-crypto/delivery/transfer` and the run's consumers. They pass canonical descriptions between families instead of pairing elements.

## Subset-only collaborators (settled)

**How a factory hands a collaborator only to the members that require it.** Settled in [composition.md, Collaborators follow ownership](../../agents/composition.md#collaborators-follow-ownership-rust-and-typescript), [families.md](../../agents/families.md), [dependency-injection.md](../../agents/dependency-injection.md), and [mocks.md](../../agents/mocks.md):
- Each family whose members do not all share the same collaborators owns a `<Family>CollaboratorSet` value identifier, an `I<Family>Collaborators` visitor-dispatch trait held on `Create<Family>Deps<B, C>` as `pub collaborators: B`, and one capability-named bundle struct per variant carrying **only** the type parameters its own fields hold:
  - **`kem/factory` (`KemCollaboratorSet`):** `None` (`NoKemCollaborators`, used by `MockICredentialKemAdapter`), `PairingAndHashToScalar` (`PairingKemCollaborators<'a, P: IPairingArithmetic>`, required by `kem/bb1_depth_one`), and `LatticeXof` / `None` (required by pure-PQ `kem/c12_mp`, carrying zero `Pairing` type parameters).
  - **`envelope/factory` (`EnvelopeCollaboratorSet`):** `None`, `Pairing` (`PairingEnvelopeCollaborators<'a, P: IPairingArithmetic>`, required by `envelope/pairing_elgamal`), and `Lattice` (`LatticeEnvelopeCollaborators<'a>`, required by pure-PQ `envelope/mlwe_envelope`).
  - **`proof/factory` (`DeliveryProofCollaboratorSet`):** `None`, `Pairing` (`PairingProofCollaborators<'a, P: IPairingArithmetic>`, required by `proof/schnorr_fs`), and `Lattice` (`LatticeProofCollaborators<'a>`, required by pure-PQ `proof/lnp22_ve`).
  - **`signature/factory` (`SignatureCollaboratorSet`):** aligns `signature` to the same rule — `None` (`NoSignatureCollaborators`, required by deterministic `ed25519` and `secp256k1` and `MockISignatureAdapter`) and `RandomSource` (`RandomSourceSignatureCollaborators<'a>`, required by hedged `ml_dsa_65` and `ml_dsa_87`), removing `CreateRandomSourceParams` and private `create_random_source` construction from `CreateSignatureParams` / `create_signature`.
- `admit_<family>_composition` compares `declaration.collaborators == B::SET` before construction, returning `Incompatible` on mismatch, while `create_<family>` dispatches through the visitor method with zero `Option` fields, zero `Box<dyn Any>`, zero placeholder type parameters, and zero concrete names on any surface.
