## Private project

**User stories**
- As a team that maintains a package already published through ChainTorrent, we host our private repository on the same identities, daemon, swarm and ledger.
- As an owner, I register a private project; neither its plaintext roots nor its content roots appear in the clear on chain.
- As a member, I read every commit or file version with the single membership I hold. No per-object credential is minted, delivered or verified.

**Requirements**
- A project record is the subject that membership, parameter sets, owners, writer delegations and references bind to. Content objects register under it by their ciphertext roots.
- Private objects use the `Keyed` or `Absent` plaintext-root mode and are keyed by ciphertext root.
- Each commit or file version is its own deployment, with a fresh IV and fresh piece-group keys.
- Each deployment carries a sidecar for every parameter set live in its project.
- A member's credential opens every deployment that carries a sidecar under its set.

**Enabling capabilities and seams**
- **Private-asset keying:** `Asset.root` holds `ciphertextRoot` in `Keyed`/`Absent` mode; `Deployment.plaintextRootMode`; `CR-02` `Public`/`Keyed`/`Absent`; `LC-01` (`ciphertext_root` for private assets).
- **Credential scope:** the native credential definition (it "decrypts every capsule of every deployment under its parameter set").
- **Fresh deployments:** the `CR-01`/`CR-05` deployment nonce invariant.
- **Sidecars:** `LC-09` sidecar coverage, `sidecar-stage-port` / `concrete-sidecar-stage`, `kem-port` asset scope (`C12-MP`).
- **Storage and seeding:** `SW-05` ciphertext store keyed by root, `cas-port`, `apps/daemon`, `apps/seed-host`.
- **Identity and custody:** `IW-01`, `IW-03`, `LC-13`, `IW-04`, shared with the package use.

**Changes:** `LC-01`, `LC-02`, `LC-09`, cryptography spec asset identity.

## Membership and privilege levels

**User stories**
- As an owner, I grant an identity view, write or own privilege.
- As a viewer, I read and cannot write.
- As a writer, I create, modify and delete files or commits.
- As an owner, I manage membership, rotation and ownership.

**Requirements**
- Membership is issued by owners and cannot be transferred. It has no sale, lock, payment, transfer or `reissue` lineage, and members cannot author grants.
- Privilege levels:
  - **Read** is cryptographic: holding the credential.
  - **Write** (create, modify, delete, publish) is enforced by the ledger on signed intents checked against the roster.
  - **Own** covers membership changes, parameter-set rotation and ownership.
  - **Execute** is a file attribute carried in the tree and is not enforced.
- An owner issues the credential with the issuance secret (`issue`). It is wrapped to the member's PoP-registered envelope keys and can be recovered from chain history.
- Non-transferability is a ledger rule. A credential passed off-ledger confers no membership and fails per-attempt authorization on conforming clients. A modified client using it falls under the accepted analog hole.

**Enabling capabilities and seams**
- **Membership adapter:** `Asset.entitlementAdapter` and `issuanceAuthority`, and `AdapterRegistry` binding the entitlement token form (`LC-01`). Membership is an entitlement adapter alongside the bearer `ERC-721` form.
- **Privilege enforcement:** `LC-13` signed intents verified against signer permissions (`DeviceSigner.permissions uint256`); `chain-port` `evaluateAuthorization` and `quorum_view`; `EC-03`, `EC-04`.
- **Credential issuance:** `kem-port` `issue`, `envelope-port`, `LC-08`, `CD-01` shape, `CD-04`.
- **Issuance-secret custody:** `custody-port` (`IW-04`).

**Changes:** `LC-11`, `CD-01`, `CD-03`, `CD-05`, `CD-08`.

## Revocation

**User stories**
- As an owner, I revoke a member. They can no longer read existing or new commits, and can no longer publish.

**Requirements**
- Revocation is an appended ledger transition that ends a membership. The registry stays append-only.
- A revoked member's conforming client fails its next per-attempt authorization and purges the credential and envelopes.
- Revocation triggers rotation to a new parameter set:
  - owners issue fresh credentials to the remaining members;
  - existing deployments gain a sidecar under the new set and their ciphertext is unchanged;
  - later deployments carry only the live sets;
  - the old set retires once no live membership remains under it.
- The ledger refuses transitions from a writer whose privilege is revoked.
- Plaintext already obtained is outside the protocol's claim, so the analog hole is accepted. Whether a conforming client also purges the working copy is client policy.
- Each revocation costs one issuance per remaining member.

**Enabling capabilities and seams**
- **Purge precedent:** device revocation and purge at the next state view (`EC-04`, `IW-05`).
- **Rotation mechanics:** `registerParameterSet`, `retireParameterSet` and `addSidecar` (`LC-09`); the escrow lineage's sidecar addition without re-encryption (`CD-06`); unwrapping a piece-group key under two sets (`CR-11`).
- **Multi-step execution:** the rotation saga runs through `plan-orchestrator` `saga_runner` and `completer`, `idempotency-store-port` and `at-rest-cipher-port`.
- **Accepted bound:** the plaintext non-revocability statement in the cryptography spec.

**Changes:** `LC-11`, `LC-09`.

## Ownership: multiple owners and transfer

**User stories**
- As an owner, I share ownership with other parties.
- As an owner, I transfer ownership.
- As the owners, we remove an owner.

**Requirements**
- The project record holds an owner set. Any owner can issue, so every owner holds the issuance secret in custody.
- Adding or transferring an owner passes the issuance secret encrypted to the recipient's envelope keys, with a proof that it matches the set.
- Removing an owner is a revocation rotation plus a new issuance secret under the new parameter set.

**Enabling capabilities and seams**
- **Handover:** the escrow issuance-secret handover with a compatibility proof (`CD-06`).
- **Transferable authority:** complete authority transfer (`PC-05`) and the Publisher Authority Adapter as a transferable authority.
- **Custody:** `IW-04`.

**Changes:** `IW-06`.

## Contributors and write-only contributors

**User stories**
- As an owner, I approve contributors who publish commits or file changes to the project, and I can revoke that approval.
- As a write-only contributor, I upload into a project I cannot read: a true drop box.

**Requirements**
- A writer delegation is issued by an owner, scoped to the project and revocable.
- Each transition carries the contributor's signed intent and the delegation it relies on.
- The ledger accepts deployment and transition registration from delegated writers.
- Encrypting under a published parameter set is a public operation, so a writer produces sidecars for every live set without holding a credential.
- Contributors don't hold the publisher hierarchy seed, so their deployments draw piece-group keys and capsule coins from a cryptographic random source.

**Enabling capabilities and seams**
- **Public encryption:** the escrow-lineage statement that encryption under a published set is public.
- **Intents and signatures:** `LC-13`, `signature-port`.
- **Publishing and randomness:** the `concrete-publish-stage` flow, `entropy-port`, and the First Finder random-source precedent (`CR-05`).

**Changes:** `LC-09`, `CR-05`.

## Transitions, history and deletion

**User stories**
- As a writer, I add, modify and delete files and folders. Each change is a transition in the project's history.

**Requirements**
- A tree manifest lists member deployments by their roots.
- Transitions are signed, ordered by the ledger and kept as a DAG that allows forks. Each front-end adapter chooses how forks resolve.
- A delete is a transition whose next tree leaves the object out; nothing is erased.
- Truly removing content means retention stops: members stop seeding its ciphertext, and private content carries no obligation to keep holding it.

**Enabling capabilities and seams**
- **Tree object:** the reference nesting recorded under Composable Container Objects (BitTorrent v2 per-file trees).
- **History:** the append-only registry.
- **Retention:** voluntary versus obligated holdings (`SW-05`), the `seed-host-port` holding-kind setting, and the per-object seed setting.

**Changes:** MVP Scope Composable Container Objects.

## Git front end

**User stories**
- As a developer, I commit and push. Push publishes, and history and branches carry over.
- As a developer, I reference another project's fixed version, as with a git submodule.

**Requirements**
- The git adapter maps a push to a staged batch of transitions.
- Branches are part of the transition DAG.
- Membership covers the whole project, every branch included. Finer read scope comes from nested projects.
- Submodules map to pinned references.

**Enabling capabilities and seams**
- **Adapter pattern:** the same front-end shape as `adapter-ingest-npm`, `adapter-package-host-npm` and `adapter-redirect-npm`, behind family ports.
- **Scope entry:** the MVP Scope Git Commit Wrapping entry.

**Changes:** cryptography spec asset identity, MVP Scope Git Commit Wrapping.

## Tracked-folder front end

**User stories**
- As a user, I save files into a tracked folder and they reach collaborators promptly.
- As a user, my keystrokes never become ledger writes; the ledger receives batched commits.
- As a user, conflicting edits survive as conflict copies.

**Requirements**
- A save is local. A commit is a signed, staged batch registered on the ledger.
- The staging policy is a set of settings with sensible defaults tuned from measurement: per-file quiet period, per-project batching window, explicit commit, and flush on idle or close.
- A staged change propagates through the swarm before its ledger commit. It is signed by its author and checked against the roster at the latest view; the ledger commit then anchors and orders it.
- Concurrent edits on the same parent resolve as conflict copies.

**Enabling capabilities and seams**
- **Settings:** `settings-catalogue` (`ST-01` to `ST-07`).
- **Propagation:** `transport-port`, `discovery-port`.
- **Author checks:** `chain-port` `quorum_view` for the roster, `signature-port`.
- **Batching precedent:** batched grant requests (`LC-12`).
- **Durable staging:** `filesystem-port` atomic commit, `idempotency-store-port` for staged batches, `apps/daemon`.

**Changes:** `EC-01`.

## Nested projects and per-path permissions

**User stories**
- As an owner, I share a subfolder with a different group, as a corporate environment requires.

**Requirements**
- A subfolder with its own permissions is a nested project with its own parameter set and membership.
- Membership of an outer project authorizes the outer ciphertext only.
- Parent owners are written into a nested project's owner set when it is created. That is a default, and the nested project's owners can remove them.
- Authority is never derived from placement in a tree.
- A nested project's reference, and so its name and existence, is visible to the parent's members.

**Enabling capabilities and seams**
- **Nesting rule:** the cryptography spec's payload nesting rule ("an outer entitlement authorizes decryption of the outer cyphertext only").
- **Tree object:** Composable Container Objects.
- **Project record:** the project record above.

**Changes:** MVP Scope Composable Container Objects.

## Cross-owner composition

**User stories**
- As a service provider, I place a client's shared container inside my project without duplicating it, and gain no privilege over it.
- As a client, I keep full authority over my container wherever it is referenced.

**Requirements**
- Placing a reference needs write privilege on the outer project only, and confers nothing on the inner one.
- Edits to the inner project are authorized by the inner roster.
- If the client revokes the provider, the reference stays in the provider's tree and stops opening for them.
- Outer members who can't read the inner project may still seed its ciphertext.
- A reference exposes the inner project's identifier to the outer project's members.
- **Pinned references** point at a fixed version root, for git.
- **Tracking references** point at the live head, for tracked folders.

**Enabling capabilities and seams**
- **Composition statement:** the MVP Scope statement that reference nesting touches "neither commitments, entitlements, nor delivery".
- **Blind holding:** the cryptography spec's statement that a container can be held and seeded by parties who cannot read its constituents.
- **Storage:** `SW-05`.

**Changes:** MVP Scope Composable Container Objects.

## Chain eligibility

**User stories**
- As an owner, I run a private project on `Base` or on any chain behind `chain-port`.

**Requirements**
- Private content uses the post-quantum suite: `C12-MP` for capsules, and `MlweEnvelope` or `ML-KEM-1024` for envelopes.
- The chain orders transitions, holds the roster and checks write privilege. Membership issuance needs no proof verified on chain, because nothing settles.
- **Residual:** administrative signatures on a classical chain become live-forgeable once a quantum computer exists. The `pq_key_commitment` anchors provide the migration path.

**Enabling capabilities and seams**
- **Chain abstraction:** `chain-port`, `chain-forms-port`, `adapter-chain-base`.
- **Migration path:** Day-1 `pq_key_commitment` anchors (`LC-01`).
- **Exposure scope:** `S23`'s exposure is specific to the classical pairing suite.

**Changes:** `LC-03`, `CD-01`, `CD-03`.

## Accepted residuals
- **Analog hole:** plaintext a member already saved cannot be removed.
- **Ledger metadata:** the public ledger shows when a private project is edited, how often and roughly how much changes.
- **Reference visibility:** parent members see that a nested or referenced project exists and what it is called.
- **Signature forgery:** administrative signatures on a classical chain become forgeable live once a quantum computer exists.

---

## Requirement changes

- **`LC-03`:** restricts all explicit publishing on classical `Base` to already-public `$0.00` plaintext. Its stated rationale (`S43` removing the `S23` exposure) covers only the classical pairing suite and priced confidential catalogs that need on-chain settlement verification.
  - **Change:** narrow it to that rationale, and admit private projects under the post-quantum suite with owner-issued membership on `Base`.
  - **Knock-on:** the product and technical requirements documents restate the broad restriction ("`Base` is restricted strictly to `$0.00` already-public plaintext") and must follow.
- **`LC-02`:** binds every entitlement to exactly one asset.
  - **Change:** a membership binds to a project and authorizes every object registered under it. No identifier authorizes another project.
- **`LC-11`:** ownership changes only through mint, grant and delivery, and no transition leaves a holder without an envelope.
  - **Change:** restrict this to the bearer entitlement form. Membership adds owner-issued grants and owner revocation that ends the membership.
- **`LC-09`:** parameter sets are registered per asset, and only the asset's authority adds sidecars.
  - **Change:** register parameter sets per project. Deployments under a project are registered by delegated writers, carrying sidecars for every live set. Owners add sidecars during rotation. A revocation removes live membership under a set, which is what lets the set retire.
- **`LC-01`:** the contract suite gains:
  - the project record and its owner set;
  - the membership roster with privilege levels;
  - writer delegations;
  - tree and transition records;
  - pinned and tracking references;
  - membership as an entitlement form bound in `AdapterRegistry`.
- **`CD-05`:** under asset scope, any current holder must be able to author grants.
  - **Change:** refuse holder authorship for membership. Only owners issue.
- **`CD-08`:** refuses holder-assisted authorship only under entitlement scope.
  - **Change:** also refuse it for membership, whatever the KEM's scope.
- **`CD-01`** and **`CD-03`:** the mint proof is verified on chain by the bound verifier before interval zero is recorded, and `Base` binds no `Lnp22Ve` verifier.
  - **Change:** membership issuance on a chain without the post-quantum verifier is checked by the recipient's client, natively, not by the contract.
- **`CR-05`:** explicit publisher derivation uses the `KMAC256` hierarchy.
  - **Change:** a contributor who doesn't hold the publisher seed draws piece-group keys and capsule coins from a cryptographic random source, as the First Finder does.
- **`IW-06`:** authority rotation must not change parameter sets.
  - **Change:** removing an owner from a private project changes both the parameter set and the issuance secret.
- **`EC-01`:** the client authenticates the deployment record and hash-card before exercising any credential.
  - **Change:** a staged object not yet committed to the ledger is authenticated by its author's signature, checked against the roster at the latest view, until its ledger commit.
- **Cryptography spec, asset identity:** today, every consumer of an asset's identity, the entitlement binding included, takes the root, and a git commit is identified by its root with no alias record.
  - **Change:** for private projects, the entitlement binding takes the project subject, and each commit or file version is identified by its ciphertext root under the project.
- **MVP Scope, Composable Container Objects:** reference nesting is deferred as undesigned.
  - **Change:** it becomes a prerequisite of both front ends and of per-path permissions, in two kinds: pinned and tracking.
- **MVP Scope, Git Commit Wrapping:** it covers wrapping `git commit` output only.
  - **Change:** it widens to the private-project object model, served by both the git and the tracked-folder front ends.