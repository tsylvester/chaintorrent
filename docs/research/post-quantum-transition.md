# Post-quantum transition: ChainTorrent's cryptography and launch chain

The working brief for moving ChainTorrent to post-quantum cryptography and to a chain whose own accounts and verification are post-quantum. It states the problem, the shape of the solution, the scope, what is established, what is not, and what to research next, so a reader can continue the work from here.

It builds on the post-quantum research already in the [research notebook](cryptography-research-notebook.md) (its Q11 to Q16 sections and candidate C12), the [critical path](cryptography-critical-path.md), and the [post-quantum credential KEM derivations](cryptography-pq-credential-kem-derivation.md). It does not restate them. The interface coupling that blocks every cryptographic replacement is recorded in [To-Do Coupling Discovery](../workplans/current/To-Do%20Coupling%20Discovery.md) and is taken as known here.

## Problem

Every asymmetric primitive in the MVP suite is classical, and the parts that protect confidentiality are exposed retroactively.

- **Confidentiality is lost from public material alone.** The credential KEM (`kem/bb1_depth_one`), the envelope (`envelope/pairing_elgamal`) and the delivery proof (`proof/schnorr_fs`) live in a pairing group. One discrete logarithm, of the parameter set's `hpub`, opens every capsule of every deployment under that set from the sidecar and parameter set alone, and every envelope in settlement calldata and events yields its credential to the same adversary. Ciphertext, sidecars and envelopes are published permanently, so this is harvest-now-decrypt-later exposure. See the notebook's Q11 section.
- **Authority is lost at use.** Ed25519 handshake keys, secp256k1 device and chain signers, and a discrete-logarithm claim-verifier key are all forgeable by a quantum adversary when it acts.
- **The ledger itself is classical.** Base's sequencer, Ethereum's consensus signatures, the EVM's secp256k1 transaction signatures and its twenty-byte account form are outside the construction's control. A post-quantum application on a classical chain is bounded by the chain's integrity.
- **Hash and symmetric margins are below the target strength.** AES-256 exceeds NIST category 3. BLAKE3 is claimed at a 128-bit level (category 1 class); 256-bit digests and single-scalar digests sit at category 2 for collision; the twenty-byte identity form gives about `2^80` collision work. See the margins table and its correction in the notebook's Q11 section.
- **The interfaces carry the pairing construction's model.** A post-quantum member of the credential KEM, envelope or delivery proof family cannot be added without changing the other two families. See [To-Do Coupling Discovery](../workplans/current/To-Do%20Coupling%20Discovery.md).
- **The NSA flags these algorithms.** Its advisory [*Immediate Actions to Push Toward Post-Quantum*](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) (PP-26-4956, Ver 1.0) lists for replacement "elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography". Its CNSA 2.0 table names AES-256, ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204) and SHA-384 or SHA-512, and its footnote limits CNSA 2.0 to national security systems.
- **The adversary may be classical and present, not only quantum and future.** Filippo Valsorda's [analysis of the advisory](https://words.filippo.io/nsa-advisory/) reads its list, together with its reference to "recent discoveries" by "Frontier SI companies", as signalling that 256-bit elliptic curves (P-256, Curve25519, X25519, Ed25519) are "likely broken or significantly weaker than we thought", and reads the attack as classical. He notes that pairing-based cryptography is "preponderantly done over curves with ~256-bit prime subgroup order", BLS12-381's being 255 bits. If that reading holds, every curve in the MVP suite is in the same class by our deduction: Ed25519, secp256k1, P-256 for npm's attestations, BN254 and BLS12-381. Authority is then exposed now rather than when a quantum computer exists, and so is the launch chain's own secp256k1 ledger. The reading is an interpretation of the advisory, not an established attack.

## Solution

The solution has two halves that proceed in parallel and meet at the chain concrete.

- **A post-quantum cryptographic suite.** Signatures move to ML-DSA. Confidentiality moves to a lattice credential KEM, a lattice envelope and a lattice delivery proof, as the notebook's C12, Q14 and Q15 sections sketch for the asset scope. Hashes and the KDF move to concretes whose claimed level meets the chosen strength. Every replacement is a further concrete beneath its family's factory, admitted by declaration, which requires the family surfaces to carry capability vocabulary only, as [To-Do Coupling Discovery](../workplans/current/To-Do%20Coupling%20Discovery.md) proposes.
- **A post-quantum launch chain.** A chain whose transaction signatures, account verification and contract-level verification of post-quantum objects are native, bound as a further chain-forms concrete, chain concrete and contract suite under `contracts/<suite>`. This is the notebook's Q16 alternative F. The chain lifts the limits that are the chain's (ledger integrity, account form width, the price of verifying lattice or hash-based objects) and changes nothing about the confidentiality research, which is the same on any chain.

## Scope

Each item carries its standing.

- **Classical weaknesses of the MVP suite.** Established: the notebook's Q11 section and the Problem section above.
- **Moving off pairing-based constructions.** Established as necessary for confidentiality; reinforced by the NSA advisory.
- **ML-DSA-87 beside ML-DSA-65.** Proposed. `signature/ml_dsa_87` is a further signature concrete beside `signature/ml_dsa_65`; the order of preference, ML-DSA-87, then ML-DSA-65, then Ed25519, is per-layer configuration the signature family admits. The planning set adopted ML-DSA-65 with no stated reason; CNSA 2.0 names ML-DSA-87. Valsorda reads CNSA 2.0's largest parameters as following from its uniform 256-bit security target and finds "no new concern about either ML-DSA or ML-KEM", so ML-DSA-65 is not itself in question outside national security systems.
- **The credential KEM, envelope and pairing coupling.** Discovered; correction proposed in [To-Do Coupling Discovery](../workplans/current/To-Do%20Coupling%20Discovery.md), with its open rule gap on collaborators only some members require.
- **ML-KEM-1024.** Open. Plain ML-KEM is an ordinary KEM with one decapsulation key per public key and does not meet the credential interface of [cryptography.md](cryptography.md). Its fitting uses are a standard post-quantum KEM under the notebook's Q16 alternative E, the device-pairing channel, and hybrid TLS key exchange.
- **The envelope and delivery proof that a lattice KEM requires.** Answered in shape for the asset scope by the notebook's Q14 section (E60's verifiable encryption, one proof for mint and transfer); unmeasured; quantum-oracle soundness open.
- **The entitlement scope.** Not reachable with the present attribution property in the lattice family (S27); the alternatives B, C and D in the notebook's Q16 section await the user's decision.
- **A post-quantum native chain, with precompiles or native verification and a contract method.** Open; requirements below; candidates surveyed below; none meets them.
- **Supporting surfaces.** Open: claim-verifier vouchers, release artifact signing, the ingest source's attestation, identity binding, network transport, and the device-pairing channel, each under Unknowns.
- **The planning set.** The TRD, PRD, dependency map and milestones assume Base, BN254 and BLS12-381 throughout and change with both halves of the solution.

## Knowns

### From the repository's research

- **Delivery validity survives a quantum adversary as built.** The mint and transfer relations are statistically sound and E53's Corollary 13 carries that through Fiat–Shamir with quantum oracle access. The minimum reduces to signatures and the chain's own integrity. Notebook Q11; critical path, chain walk.
- **Authority is restored by a post-quantum signer** on the identity account's scheme-tagged signer set, at the cost of verifying that scheme on chain. Notebook Q11 and Q15.
- **A lattice credential KEM under the asset scope exists at sketch level.** C12 Route 3: E55's scheme for master issuance, published kernel differences for authorship at sale, the kernel-hint lemma for confidentiality. Route 2 is excluded on E59's text (X24). [Derivation one](cryptography-pq-credential-kem-derivation.md#derivation-one-the-asset-scope).
- **The entitlement scope does not carry over** with attribution against every coalition; a bounded-coalition form exists and collapses to a handful of holders over structured lattices (S27). [Derivation two](cryptography-pq-credential-kem-derivation.md#derivation-two-the-entitlement-scope).
- **The lattice envelope and proof.** The statement becomes linear, so one verifiable-encryption proof serves mint and transfer and no envelope chain is needed; an envelope and proof run from 18 to 125 KB per settlement against about half a kilobyte now; extraction is relaxed and the KEM's parameters must absorb the slack. Notebook Q14.
- **Verification and the envelope's bytes stay in the settlement** (X25); no pairing precompile verifies lattice objects; the nearest measured analogue, on-chain verification of the smallest lattice signature set (category 2), is 1.23M gas. Notebook Q15.
- **Category 3 is reached only by AES-256 today.** BLAKE3's 128-bit claim, 256-bit digests, single-scalar digests and the twenty-byte identity form sit below it; reaching it takes further hashing and KDF concretes with wider internal state. Notebook Q11 margins and correction.
- **The Q16 alternatives.** A, post-quantum signatures now with confidentiality stated as classical; B, a lattice asset-scope suite for every deployment; C, bounded-coalition attribution; D, a hybrid of the present construction and a lattice asset-scope layer; E, a standard post-quantum KEM confidentiality floor that concedes distinctness (fails R04); F, a post-quantum chain. Notebook Q16.

### From the NSA advisory

- CNSA 2.0 key establishment is ML-KEM-1024; signatures ML-DSA-87; hashes SHA-384 or SHA-512; symmetric AES-256. Hybrid key exchange for TLS 1.3 follows IETF RFC 10024.
- The advisory's actions run from inventory, to TLS 1.3 with approved profiles, to post-quantum certificate authorities, to re-signing software and firmware, to updates, to isolating what cannot be remediated.
- Its scope is national security systems; for ChainTorrent it is the strictest available reference, not an obligation.
- The PDF refuses automated retrieval (HTTP 403); the statements here are from its text as supplied for this brief, and the inventory list matches the passage Valsorda quotes.

### From Valsorda's analysis of the advisory

- **The headline is post-quantum migration, faster than planned.** He reads the advisory's top-level message as "PQC" rather than CNSA 2.0, which sits in a footnote.
- **256-bit elliptic curves are the class in question.** P-256 is called out by exclusion and EdDSA implicates Ed25519; pairing curves share the roughly 256-bit order. RSA is not called out, and he treats RSA 3072 and P-384 as a possible interim only.
- **ML-DSA and ML-KEM are "doing fine".** CNSA 2.0's choice of ML-DSA-87 and ML-KEM-1024 follows from its uniform 256-bit target.
- **Hybrid key exchange is permitted.** The advisory's reference to RFC 10024 admits X25519MLKEM768 as the most widely available hybrid; he calls this "commendable policy". Hybrid signatures are not discussed.
- **Urgency.** Because "adversaries are already collecting encrypted information", post-quantum authentication is a present concern as well as confidentiality; he expects attacks on elliptic curves or RSA to "get better or materialize over the next weeks and months". A separate public statement that "recent SI advances do not present an immediate and widespread threat" is read as immediate but not yet widespread.
- **His practical order** for general systems: TLS to X25519MLKEM768 first, private PKI to ML-DSA (else RSA 3072 or P-384), OpenSSH to a hybrid ML-DSA key type.
- He describes the post as hastily written and the advisory's implications as "somewhat hard to interpret".

### ML-DSA parameter sets

From FIPS 204, the same algorithm at two strengths.

| | ML-DSA-65 | ML-DSA-87 |
| --- | --- | --- |
| NIST security category | 3 | 5 |
| Matrix dimensions | 6 × 5 | 8 × 7 |
| Public key | 1,952 bytes | 2,592 bytes |
| Private key | 4,032 bytes | 4,896 bytes |
| Signature | 3,309 bytes | 4,627 bytes |

The binding record and the device signer set carry a scheme identifier and a key commitment with the key in calldata, so key width changes no stored record.

### What a launch chain must provide

From the planning set's chain family, contract suite and services.

- Post-quantum transaction signatures, and contract-level verification of post-quantum signatures for the identity account's signer set and signed intents.
- Affordable verification of the post-quantum delivery proof inside settlement, with the envelope and proof bytes available to the contract.
- A programmable contract layer: entitlement tokens whose transfer is disabled except through delivery, locks, escrow, claims, parameter sets, alias records, grant requests, the adapter registry and paginated views.
- Finality that maps onto the settlement tiers INCLUDED, SOFT, HARD and SETTLED, with sellers destroying credentials at HARD.
- Several independent RPC providers for the quorum view, and archive access for envelope recovery.
- Sponsored transactions, so the relayer or paymaster can carry free onboarding, batched grant requests and fulfilling grants.
- Per-transaction cost the free path's subsidy budget can carry.
- Verification of the ingest source's attestation signature, ECDSA P-256 for npm, or another attestation path.
- Open source with a public repository and a public test network.

### Existing post-quantum chains

Each row is from the project's own pages or code listings; claims found only in press are marked.

| | Intrana | QRL 2.0 (Zond) | QoreChain | Algorand | Sui |
| --- | --- | --- | --- | --- | --- |
| Network | private testnet, "pre-public launch" | Testnet V2; mainnet date "TBD", gated on audit | mainnet live since 7 June 2026 | mainnet | ML-DSA-65 on testnet; mainnet accounts Q1 2027 |
| Transaction signatures | Ed25519 + ML-DSA-65 hybrid; ML-DSA-87 for high assurance | ML-DSA-87 for accounts and validators | secp256k1 + ML-DSA-87 hybrid; classical-only rejected on the Cosmos path | native Falcon-1024 accounts (FIPS 206 in draft) | ML-DSA-65, opt-in |
| Post-quantum verification in contracts | not described | claimed through the Hyperion compiler; mechanism and gas not stated | ML-DSA-87 precompile `0x0A01`, testnet only; mainnet active precompile list empty | `FALCON_VERIFY` opcode; use from ordinary app code unconfirmed | no ML-DSA verify function in Move |
| Contract layer | WebAssembly on Wasmtime | EVM-derived VM, Hyperion (a Solidity fork) | EVM live; CosmWasm and SVM off on mainnet | AVM | Move |
| Contract accounts, sponsorship | neither; sender pays | not mentioned | account abstraction disabled on mainnet; EIP-7702 delegation | not assessed | not assessed |
| Finality | BFT, "immediate finality", ~1 s blocks | 60 s blocks; finality about 4–6 h | ~3.1 s blocks; model not stated; CPoS "not yet wired" | consensus messages Ed25519; VRF classical | not stated |
| ML-KEM | named | library only (go-qrllib) | ML-KEM-1024 key registry and rollup envelopes | none | none |
| Source | no repository found; paper claims MIT / Apache-2.0 | github.com/theQRL | github.com/qorechain, Apache-2.0; "public builds refuse public networks" | open | open |

Further notes:

- **QoreChain** admits classical EVM transactions inside an authorisation window opened by a hybrid-signed message, and its docs say "a stolen classical key can act within an open window". Several of its press claims (a "complete, end-to-end" stack, on-chain reinforcement-learning tuning) are contradicted by its own docs for mainnet.
- **QRL 2.0** and **QoreChain** are EVM-derived, so either keeps the `contracts/evm` suite and its generator largely intact as a further chain-forms and chain concrete.
- **Quantus** is reported as a proof-of-work mainnet with ML-DSA-65 and ML-DSA-87 signatures; only secondhand coverage was found and nothing on contracts.
- No chain examined offers native contract accounts with sponsored transactions on mainnet, and none offers a verifier for a lattice delivery proof.

## Unknowns

### Cryptographic suite

- **The kernel-hint lemma's unchecked steps**, a parameter set at the strength target with the relaxation's slack, a capsule well-formedness check, and the structured-lattice question. Notebook C12 and the derivation file's unchecked lists.
- **Quantum-oracle soundness of the lattice delivery proof** (E60's protocol under E53's lattice section). Notebook Q14.
- **The entitlement scope's resolution**: which of the Q16 alternatives B, C or D, or the asset scope for every suite. A decision for the user.
- **Whether alternative A is adopted on the launch chain in the meantime**, and whether the free path may carry a post-quantum settlement at all. Notebook Q16.
- **Whether a classical attack on 256-bit-order curves exists, and its reach.** If it does, the threat model of the notebook's Q11 section, a quantum adversary arriving later, understates the exposure: authority under Ed25519 and secp256k1 is lost now, the pairing construction's confidentiality falls without a quantum computer, the classical half of any hybrid adds nothing, and the launch-chain decision becomes urgent. Undetermined.
- **The strength target.** The research targets NIST category 3 (P16); CNSA 2.0 parameters are category 5. Undecided.
- **Hybrid or pure post-quantum.** Every live chain examined uses hybrid signatures; the advisory specifies hybrid key exchange for TLS. Undecided for the suite and for each layer.
- **Hash and KDF concretes** with claimed levels at the target, the identity form's width, and digests that are not single scalars. Notebook Q11 correction.
- **The collaborator rule gap** recorded in [To-Do Coupling Discovery](../workplans/current/To-Do%20Coupling%20Discovery.md).
- **Measurement.** A lattice verifier's gas, settlement data fees on a candidate chain, decapsulation cost, and the piece-group size the kilobyte capsules push toward.
- **The single independent re-derivation** over Q11 to Q16, which every P16 conclusion awaits. Critical path.

### Supporting surfaces

- **Claim-verifier vouchers.** A post-quantum attestation key and its verification on chain.
- **Release artifact signing.** Sigstore, Authenticode and Apple notarization through the `artifact-verifier` family are classical; the advisory's code-signing action covers them.
- **The ingest attestation.** npm signs with ECDSA P-256, controlled upstream; on-chain verification uses Base's P-256 precompile.
- **Identity binding.** DID Document verification-method types for ML-DSA keys and post-quantum key-agreement keys.
- **The device-pairing channel.** Envelope secrets reach a reader device over a paired channel whose key exchange is unspecified; ML-KEM-1024 fits it directly.
- **Network transport.** RPC endpoints, the relayer and the claim verifier are TLS surfaces under the advisory's TLS 1.3 guidance.

### Launch chain

- **Which chain meets the requirements**, or when one will. None does now.
- **Contract-level post-quantum verification on mainnet**, its mechanism and its cost, on each candidate.
- **Sponsored transactions and contract accounts**, or a replacement for the ERC-4337 relayer and paymaster design and the ERC-1271 identity account.
- **Finality's mapping onto the settlement tiers**, especially HARD.
- **Chain migration.** The planning set records that entitlements and contract state do not move across chain concretes and that no migration mechanism exists, so the launch chain is effectively permanent for live entitlements.
- **What moves with the chain**: `chain-forms/evm` and its EIP-712 signed intent and address derivation, `chain/base`, the `contracts/evm` suite, the harness's `generate` and `verifier` families, the `wallet` family's EIP-1193 and WalletConnect members, the `payment` family's native asset, the relayer's `bundler` family, the Base Sepolia deployment and the harness measurement milestone.
- **The site demonstration**, built from the pairing and KEM crates, and the per-install cost model, both of which change with the suite and the chain.

## Research targets

### Cryptographic suite

- Track the advisory's "recent discoveries" and any published classical result against 256-bit elliptic curves or pairing groups, and restate the notebook's Q11 walk against a classical adversary of that kind if one is confirmed.
- Complete the kernel-hint lemma's unchecked steps and choose a parameter set at the strength target, with the relaxation's slack and a capsule check (notebook C12; [derivations](cryptography-pq-credential-kem-derivation.md)).
- Read E53's lattice section against E60's protocol for quantum-oracle soundness (notebook Q14).
- Bring the entitlement-scope decision and the Q16 alternatives to the user (notebook Q16).
- Search code-based and isogeny families for an identity-based or wildcard credential KEM that escapes S27 (notebook Q16 addendum).
- Specify the post-quantum suite against the capability surfaces in [To-Do Coupling Discovery](../workplans/current/To-Do%20Coupling%20Discovery.md), and settle its collaborator rule gap.
- Select hash and KDF concretes at the target and a wider identity form.
- Measure a lattice verifier and settlement data fees on a candidate chain.

### Supporting surfaces

- Specify `signature/ml_dsa_87` and the per-layer preference order.
- Specify ML-KEM-1024 for the device-pairing channel and hybrid TLS for the network surfaces.
- Specify post-quantum claim-verifier vouchers, release artifact signing, and DID Document key types.
- Establish how the ingest attestation is verified on a chain without a P-256 precompile.

### Launch chain

- Read QRL 2.0's node and Hyperion sources for the ML-DSA verification mechanism, its gas, and any contract-account or sponsorship support.
- Read QoreChain's account-abstraction, post-quantum signing and chain-parameter pages and its `qorechain-core` source, and establish whether the public source can run on its public networks.
- Establish whether Algorand's `FALCON_VERIFY` is callable from application code and at what cost, and its consensus migration.
- Follow Sui's mainnet rollout and any Move-level ML-DSA verification.
- Read Intrana's `/build` page and look for a published repository and public testnet.
- Search for further chains, including Ethereum's post-quantum work, against the requirements above.
- Define a migration mechanism for entitlements between chain concretes, or record that the launch chain is final.

## Sources

### Repository

- [cryptography.md](cryptography.md): the credential, envelope, delivery proof and composition interfaces.
- [cryptography-research-notebook.md](cryptography-research-notebook.md): Q11, C12, Q14, Q15, Q16 and the evidence register (E50–E65).
- [cryptography-critical-path.md](cryptography-critical-path.md): the chain walk against a quantum adversary and Q11–Q16 standing.
- [cryptography-pq-credential-kem-derivation.md](cryptography-pq-credential-kem-derivation.md): the asset-scope and entitlement-scope derivations.
- [cryptography-requirements.md](cryptography-requirements.md): P16's post-quantum reach.
- [To-Do Coupling Discovery](../workplans/current/To-Do%20Coupling%20Discovery.md): the interface coupling and its proposed correction.
- [technical-requirements.md](../project-planning/technical-requirements.md), [product-requirements.md](../project-planning/product-requirements.md), [dependency-map.md](../project-planning/dependency-map.md), [milestones.md](../project-planning/milestones.md): the planning set.

### Standards and guidance

- National Security Agency, [*Immediate Actions to Push Toward Post-Quantum*](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), Cybersecurity Advisory PP-26-4956, Ver 1.0, with its appendix of CNSA 2.0 and CNSA 1.0 algorithms.
- Filippo Valsorda, [analysis of the NSA advisory](https://words.filippo.io/nsa-advisory/).
- [FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final).
- [FIPS 204, Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final).
- [IETF RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3](https://datatracker.ietf.org/doc/rfc10024/).
- [NSA, CNSA 2.0 and Quantum Computing FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF).

### Chains

- Intrana: [/earth](https://intrana.net/earth), [/development](https://intrana.net/development), [/papers](https://intrana.net/papers), [blockchain paper](https://intrana.net/blockchain-paper).
- QRL: [roadmap](https://www.theqrl.org/roadmap), [QRL 2.0](https://www.theqrl.org/2/), [Zond testnet docs](https://test-zond.theqrl.org/testnet), [GitHub](https://github.com/theQRL).
- QoreChain: [docs](https://docs.qorechain.io/), [post-quantum security](https://docs.qorechain.io/architecture/post-quantum-security), [EVM precompiles](https://docs.qorechain.io/developer-guide/evm-precompiles), [consensus](https://docs.qorechain.io/architecture/consensus-mechanism), [version history](https://docs.qorechain.io/appendix/version-history), [GitHub](https://github.com/qorechain), [qorechain-sdk](https://docs.rs/crate/qorechain-sdk/0.6.1/source/src/lib.rs), [Quantum Computing Report coverage](https://quantumcomputingreport.com/qorechain-implements-complete-nist-post-quantum-cryptography-stack-on-public-mainnet/).
- Algorand: [post-quantum roadmap](https://algorand.co/blog/algorand-post-quantum-cryptography-roadmap), [post-quantum technology](https://algorand.co/technology/post-quantum).
- Sui: [Making Sui Quantum Ready](https://www.sui.io/blog/making-sui-quantum-ready), [signature verification in Move](https://docs.sui.io/develop/cryptography/signing).
- Quantus: [mainnet coverage](https://www.kucoin.com/news/flash/quantus-launches-mainnet-with-post-quantum-cryptography-from-block-one).
