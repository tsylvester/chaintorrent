//! Verifier-form, delivery-statement version, delivery-purpose, and mint, resale, grant, and replacement delivery statement and proof boundary product forms over [`boundary_wrappers::secret_wrapper`], [`canonical_codec::field_frame`], [`canonical_codec::evm_abi`], [`crate::deployment_identity`], [`crate::merkle_commitment`], [`crate::key_commitment`], [`crate::credential_forms`], and [`crate::envelope_and_pop_forms`].
//!
//! This shared-product folder sits in `protocol-products` with zero process-boundary dependencies and zero leaked algebraic or vendor types, owning the capability-isolated verifiable-delivery statement and proof boundary types exchanged across lattice (`NIST` Category 5 and Category 3 `Module-LWE`) and pairing (`BLS12-381`, `BN254`, and `Alternative D` conjunctive combiner) delivery-proof capabilities (`lnp22_ve_prover`, `lnp22_ve_verifier`, `schnorr_prover`, `schnorr_verifier`), cryptographic and ledger family ports (`chain-forms-port`, `proof-port`, `chain-port`, `delivery-stage-port`), compatibility-suite sibling products, `adapter-chain-base`, `adapter-chain-pq`, and pre-fold DAG composition.
//! Each boundary product pairs a closed bounded form descriptor with a private additive-versioned canonical encoding (`1`-byte closed `DeliveryStatementsEncodingVersion` wire tag prepended ahead of a `32`-byte-word EVM ABI frame produced via `EvmAbiCodec` from [`canonical_codec::evm_abi`] over `FieldFrameSchema` and `FieldFrame` from [`canonical_codec::field_frame`]), using checked integer arithmetic (`checked_add`, `u32::try_from`) across every production length, interval, round-index, and digest-transcript calculation.
//! Each product binds suite, principal, entitlement, interval, and parameter-set identities from [`crate::deployment_identity`], non-zero canonical asset roots from [`crate::merkle_commitment`], mandatory initial `ML-DSA-87` post-quantum recipient commitments from [`crate::key_commitment`], credential-form, capability-choice, identity-scope, and witness-origin properties from [`crate::credential_forms`], and `1`-byte-versioned registered recipient/author envelope public keys and wrapped-credential envelopes from [`crate::envelope_and_pop_forms`].
//! Every wrapper is constructed in production exclusively through its form encoder (`try_new`), is read exclusively through its receipt-decoder conformance check (`decode_receipt`), and supports chunk-folded domain-separated `NIST SP 800-185` `KMAC256` fingerprinting via `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`] without exposing raw secret bytes or private canonical encodings.
//!
//! Requirements:
//! - `CD-01@v2`
//! - `CD-02@v2`
//! - `CR-09@v2`
//! - `S32@v2`
//! - `XA-01@v2`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Width, modulus, round-count, byte-bound, `EvmAbiCodec` schema-ceiling (`*ABI_BYTES`), versioned product-ceiling (`*ENCODED_BYTES`), and domain-customization constants:
//!   - Upstream framing, identity, and digest constants reused from [`crate::deployment_identity`], [`crate::merkle_commitment`], and [`crate::credential_forms`]: `ENCODING_VERSION_TAG_BYTES` (`1`, single leading `u8` encoding-version discriminant prepended ahead of every `32`-byte-word `EvmAbiCodec` frame without multi-byte endian ambiguity), `BYTES64_IDENTIFIER_BYTES` (`64`), `EVM_PRINCIPAL_ID_BYTES` (`20`), `EVM_UINT256_ENTITLEMENT_ID_BYTES` (`32`), `PRODUCT_DIGEST_HEADER_BYTES` (`2`), `PRODUCT_DIGEST_LENGTH_PREFIX_BYTES` (`4`), `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`), `ProductKeyedDigestParams`, `MERKLE_ROOT_BYTE_LENGTH` (`64`), `PAIRING_SCALAR_BYTES` (`32`), and `BN254_EIP197_G2_BYTES` (`128`).
//!   - Upstream `1`-byte-versioned sub-frame ceilings reused from [`crate::envelope_and_pop_forms`]: `BLS12_381_PUBLIC_KEY_ENCODED_BYTES` (`609`), `BN254_PUBLIC_KEY_ENCODED_BYTES` (`417`), `MAX_MLWE_PUBLIC_KEY_ENCODED_BYTES` (`16_577`), `MAX_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES` (`17_089`), `BLS12_381_ELGAMAL_ENVELOPE_ENCODED_BYTES` (`1_217`), `BN254_ELGAMAL_ENVELOPE_ENCODED_BYTES` (`833`), `MAX_MLWE_ENVELOPE_ENCODED_BYTES` (`164_161`), and `MAX_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES` (`165_185`).
//!   - Curve big-endian modulus bounds and arity constants: `BLS12_381_SCALAR_MODULUS_BE` (`[u8; 32]` big-endian `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`), `BN254_SCALAR_MODULUS_BE` (`[u8; 32]` big-endian `0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`), `BN254_BASE_FIELD_MODULUS_BE` (`[u8; 32]` big-endian `0x30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47`), `SCHNORR_MINT_SCALAR_COUNT` (`5`), `SCHNORR_TRANSFER_SCALAR_COUNT` (`6`), `BN254_G2_FIRST_MESSAGE_COUNT` (`3`), and `LNP22_FIAT_SHAMIR_ROUND_COUNT` (`4`).
//!   - Embedded `1`-byte-versioned sub-frame lower bounds and `LNP22` `ABDLOP` byte-length bounds (lower bounds accommodating Category 3 `ModuleLweCat3` dimensions while refusing truncated sub-frames; upper bounds capping untrusted allocation at Category 5 `ModuleLweCat5` ceilings):
//!     `MIN_MLWE_PUBLIC_KEY_ENCODED_BYTES` (`1_217`, `ENCODING_VERSION_TAG_BYTES` plus `1_216`-byte minimum `Module-LWE` public-key ABI frame), `MIN_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES` (`1_729`, `1 + 1_728`), `MIN_MLWE_ENVELOPE_ENCODED_BYTES` (`5_441`, `1 + 5_440`), `MIN_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES` (`6_465`, `1 + 6_464`), `MIN_LNP22_REGIME_B_PROOF_BYTES` (`16_384`), `MAX_LNP22_REGIME_B_PROOF_BYTES` (`524_288`), `MIN_LNP22_REGIME_A_PROOF_BYTES` (`32_768`), and `MAX_LNP22_REGIME_A_PROOF_BYTES` (`1_048_576`).
//!   - Statement `EvmAbiCodec` `FieldFrameSchema` ceilings (`*ABI_BYTES`, accounting for `32`-byte dynamic-tail word alignment of `1`-byte-versioned sub-frames) and `1`-byte-version-prefixed product ceilings (`*ENCODED_BYTES`, equal to `ENCODING_VERSION_TAG_BYTES` plus `*ABI_BYTES` via checked `checked_add`):
//!     - Pairing statement ceilings: `CHAINED_SCHNORR_BLS12_381_MINT_STATEMENT_MAX_ABI_BYTES` (`3_328`) and `CHAINED_SCHNORR_BLS12_381_MINT_STATEMENT_MAX_ENCODED_BYTES` (`3_329`), `CHAINED_SCHNORR_BLS12_381_TRANSFER_STATEMENT_MAX_ABI_BYTES` (`5_408`) and `CHAINED_SCHNORR_BLS12_381_TRANSFER_STATEMENT_MAX_ENCODED_BYTES` (`5_409`), `CHAINED_SCHNORR_BN254_MINT_STATEMENT_MAX_ABI_BYTES` (`2_752`) and `CHAINED_SCHNORR_BN254_MINT_STATEMENT_MAX_ENCODED_BYTES` (`2_753`), and `CHAINED_SCHNORR_BN254_TRANSFER_STATEMENT_MAX_ABI_BYTES` (`4_256`) and `CHAINED_SCHNORR_BN254_TRANSFER_STATEMENT_MAX_ENCODED_BYTES` (`4_257`).
//!     - Lattice and `Alternative D` statement ceilings: `MAX_UNCHAINED_LNP22_STATEMENT_ABI_BYTES` (`182_240`) and `MAX_UNCHAINED_LNP22_STATEMENT_ENCODED_BYTES` (`182_241`), `MAX_ALTERNATIVE_D_MINT_STATEMENT_ABI_BYTES` (`183_840`) and `MAX_ALTERNATIVE_D_MINT_STATEMENT_ENCODED_BYTES` (`183_841`), and `MAX_ALTERNATIVE_D_TRANSFER_STATEMENT_ABI_BYTES` (`366_368`) and `MAX_ALTERNATIVE_D_TRANSFER_STATEMENT_ENCODED_BYTES` (`366_369`).
//!   - Proof `EvmAbiCodec` `FieldFrameSchema` ceilings (`*ABI_BYTES`) and `1`-byte-version-prefixed product ceilings (`*ENCODED_BYTES`, `ENCODING_VERSION_TAG_BYTES + *ABI_BYTES` via checked `checked_add`):
//!     - Pairing proof ceilings: `SCHNORR_G2_DIRECT_MINT_PROOF_ABI_BYTES` (`256`) and `SCHNORR_G2_DIRECT_MINT_PROOF_ENCODED_BYTES` (`257`), `SCHNORR_G2_DIRECT_TRANSFER_PROOF_ABI_BYTES` (`288`) and `SCHNORR_G2_DIRECT_TRANSFER_PROOF_ENCODED_BYTES` (`289`), `SCHNORR_BN254_G2_FIRST_MESSAGE_MINT_PROOF_ABI_BYTES` (`832`) and `SCHNORR_BN254_G2_FIRST_MESSAGE_MINT_PROOF_ENCODED_BYTES` (`833`), and `SCHNORR_BN254_G2_FIRST_MESSAGE_TRANSFER_PROOF_ABI_BYTES` (`864`) and `SCHNORR_BN254_G2_FIRST_MESSAGE_TRANSFER_PROOF_ENCODED_BYTES` (`865`).
//!     - Lattice and `Alternative D` proof ceilings: `MAX_LNP22_REGIME_B_PROOF_ABI_BYTES` (`524_704`) and `MAX_LNP22_REGIME_B_PROOF_ENCODED_BYTES` (`524_705`), `MAX_LNP22_REGIME_A_PROOF_ABI_BYTES` (`1_048_992`) and `MAX_LNP22_REGIME_A_PROOF_ENCODED_BYTES` (`1_048_993`), `MAX_ALTERNATIVE_D_REGIME_B_MINT_PROOF_ABI_BYTES` (`524_928`) and `MAX_ALTERNATIVE_D_REGIME_B_MINT_PROOF_ENCODED_BYTES` (`524_929`), `MAX_ALTERNATIVE_D_REGIME_B_TRANSFER_PROOF_ABI_BYTES` (`524_960`) and `MAX_ALTERNATIVE_D_REGIME_B_TRANSFER_PROOF_ENCODED_BYTES` (`524_961`), `MAX_ALTERNATIVE_D_REGIME_A_MINT_PROOF_ABI_BYTES` (`1_049_216`) and `MAX_ALTERNATIVE_D_REGIME_A_MINT_PROOF_ENCODED_BYTES` (`1_049_217`), and `MAX_ALTERNATIVE_D_REGIME_A_TRANSFER_PROOF_ABI_BYTES` (`1_049_248`) and `MAX_ALTERNATIVE_D_REGIME_A_TRANSFER_PROOF_ENCODED_BYTES` (`1_049_249`).
//!   - `KMAC256` customization domain tags: `DELIVERY_STATEMENTS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION` (`b"chaintorrent.delivery-statements.encoding-chunk.v1"`) and `DELIVERY_STATEMENTS_KEYED_DIGEST_CUSTOMIZATION` (`b"chaintorrent.delivery-statements.digest.v1"`, distinct non-empty `NIST SP 800-185` customization strings within `SecretWrapper`'s `256`-byte `MAX_DIGEST_CUSTOMIZATION_BYTE_LENGTH` ceiling folding up to `1_049_249`-byte product encodings in `32_768`-byte chunks so every `32_840`-byte chunk frame and `32_842`-byte outer transcript fits strictly inside `SecretWrapper`'s `65_536`-byte `MAX_DIGEST_CONTEXT_BYTE_LENGTH` ceiling while isolating inner chunk-fold sponges from outer product digests).
//! - Closed domain, encoding-version, verifier-form, statement-version, and delivery-purpose identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`), distinct nonzero `wire_code` (`u8` or `u16`, with `0_u8` and `0_u16` reserved and refused so zero-initialized memory, cleared buffers, and `32`-byte ABI zero-padding bytes never alias a valid variant), and boundary wire-code admission `try_from_wire_code` (delegated by `TryFrom<u8>` or `TryFrom<u16>`), returning two-arm boundary-admission return aliases `DeliveryStatementsDomainAdmissionReturn`, `DeliveryStatementsEncodingVersionAdmissionReturn`, `VerifierFormAdmissionReturn`, `DeliveryStatementVersionAdmissionReturn`, and `DeliveryPurposeAdmissionReturn`:
//!   - `DeliveryStatementsDomain` (`Domain`, `EncodingVersion`, `VerifierForm`, `DeliveryStatementVersion`, `DeliveryPurpose`, `DeliveryStatementForm`, `DeliveryProofForm`, spellings `"domain"`, `"encoding_version"`, `"verifier_form"`, `"delivery_statement_version"`, `"delivery_purpose"`, `"delivery_statement_form"`, `"delivery_proof_form"`, `u8` wire codes `1_u8..=7_u8`) typing unknown-spelling and unknown-wire-code refusals without carrying closed-set names as text.
//!   - `DeliveryStatementsEncodingVersion` (`V1`, spelling `"v1"`, wire code `1_u8` under `DeliveryStatementsDomain::EncodingVersion`, `DeliveryStatementsEncodingVersionAdmissionReturn`) identifying the additive private canonical encoding version prepended ahead of every product wrapper's `EvmAbiCodec` frame (`XA-01@v2`).
//!   - `VerifierForm` (`SchnorrG2Direct` at `1_u8`, `SchnorrBn254G2FirstMessage` at `2_u8`, `Lnp22VeCat5RegimeB` at `3_u8`, `Lnp22VeCat5RegimeA` at `4_u8`, `AlternativeDConjunctiveRegimeB` at `5_u8`, `AlternativeDConjunctiveRegimeA` at `6_u8`, `Lnp22VeCat3RegimeB` at `7_u8`, `Lnp22VeCat3RegimeA` at `8_u8`, spellings `"schnorr_g2_direct"`, `"schnorr_bn254_g2_first_message"`, `"lnp22_ve_cat5_regime_b"`, `"lnp22_ve_cat5_regime_a"`, `"alternative_d_conjunctive_regime_b"`, `"alternative_d_conjunctive_regime_a"`, `"lnp22_ve_cat3_regime_b"`, `"lnp22_ve_cat3_regime_a"`, `u8` wire codes `1_u8..=8_u8`):
//!     - Algebra and regime projections: `const fn statement_version(self) -> DeliveryStatementVersion`, `const fn capability_choice(self) -> AlgebraicCapabilityChoice` (`ModuleLweCat5` for `Lnp22VeCat5*`, `ModuleLweCat3` for `Lnp22VeCat3*`, `Bls12_381`, `Bn254`, `DualModuleLweBls12_381`), `const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier` (`ModuleLweCat5`, `ModuleLweCat3`, `ElGamalBls12_381`, `ElGamalBn254`, `DualModuleLweBls12_381`), `const fn admits_credential_form(self, credential_form: CredentialForm) -> bool`, `const fn uses_lattice_verifier(self) -> bool`, `const fn uses_pairing_verifier(self) -> bool`, `const fn is_conjunctive_hybrid(self) -> bool`, `const fn requires_g2_first_messages(self) -> bool`, and `const fn is_statistically_binding_regime_a(self) -> bool`.
//!   - `DeliveryStatementVersion` (`ChainedSchnorr`, `UnchainedLnp22`, `AlternativeDConjunctive`, spellings `"chained_schnorr"`, `"unchained_lnp22"`, `"alternative_d_conjunctive"`, `u16` wire codes `0x0001_u16..=0x0003_u16`), exposing `const fn carries_shared_t3_context_digest(self) -> bool` and `const fn chains_previous_envelope_for_purpose(self, purpose: DeliveryPurpose) -> bool`.
//!   - `DeliveryPurpose` (`Mint`, `Resale`, `Grant`, `Replacement`, spellings `"mint"`, `"resale"`, `"grant"`, `"replacement"`, `u16` wire codes `1_u16..=4_u16` in exact specification order), exposing `const fn witness_origin(self) -> WitnessOrigin`, `const fn chains_previous_envelope_in_schnorr(self) -> bool`, `const fn requires_asset_identity_scope(self) -> bool` (`true` solely for `Grant` per `CD-08@v2`), `const fn requires_distinct_entitlements(self) -> bool` (`true` solely for `Grant`), `const fn requires_distinct_principals(self) -> bool` (`true` for `Resale` and `Grant`), and `const fn records_genesis_new_interval(self) -> bool` (`true` for `Mint` and `Grant`).
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, `const fn name(self) -> &'static str`, `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), and `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning two-arm boundary-admission return aliases `DeliveryStatementFormDescriptorAdmissionReturn` and `DeliveryProofFormDescriptorAdmissionReturn`, plus `schema(self) -> DeliveryFormSchemaReturn` (`Result<FieldFrameSchema, DeliveryStatementsError>`) over [`canonical_codec::field_frame`]:
//!   - `DeliveryStatementFormDescriptor` (spellings `"delivery_statement_*"`, wire codes `1_u8..=16_u8`, admission return `DeliveryStatementFormDescriptorAdmissionReturn`):
//!     - Variants: `ChainedSchnorrBls12_381AssetMint` (`1_u8`), `ChainedSchnorrBls12_381AssetTransfer` (`2_u8`), `ChainedSchnorrBls12_381EntitlementMint` (`3_u8`), `ChainedSchnorrBls12_381EntitlementTransfer` (`4_u8`), `ChainedSchnorrBn254AssetMint` (`5_u8`), `ChainedSchnorrBn254AssetTransfer` (`6_u8`), `ChainedSchnorrBn254EntitlementMint` (`7_u8`), `ChainedSchnorrBn254EntitlementTransfer` (`8_u8`), `UnchainedLnp22Cat5RegimeBAsset` (`9_u8`), `UnchainedLnp22Cat5RegimeAAsset` (`10_u8`), `AlternativeDConjunctiveRegimeBMint` (`11_u8`), `AlternativeDConjunctiveRegimeBTransfer` (`12_u8`), `AlternativeDConjunctiveRegimeAMint` (`13_u8`), `AlternativeDConjunctiveRegimeATransfer` (`14_u8`), `UnchainedLnp22Cat3RegimeBAsset` (`15_u8`), and `UnchainedLnp22Cat3RegimeAAsset` (`16_u8`).
//!     - Algebra and form projections: `const fn statement_version(self) -> DeliveryStatementVersion`, `const fn verifier_form(self) -> VerifierForm`, `const fn credential_form(self) -> CredentialForm` (`C12MpCat5Asset` on `UnchainedLnp22Cat5*`, `C12MpCat3Asset` on `UnchainedLnp22Cat3*`, `BonehBoyen*`, `AlternativeDDualEntitlement`), `const fn capability_choice(self) -> AlgebraicCapabilityChoice`, `const fn identity_scope(self) -> IdentityScope` (`IdentityScope::Asset` or `IdentityScope::Entitlement`), `const fn envelope_algebra(self) -> EnvelopeAlgebraIdentifier`, `const fn recipient_public_key_form(self) -> EnvelopePublicKeyFormDescriptor` (`ModuleLweCat5Recipient`, `ModuleLweCat3Recipient`, `ElGamal*`, `AlternativeDDualRecipient`), and `const fn envelope_form(self) -> EnvelopeProductFormDescriptor` (`C12MpCat5AssetMlwe`, `C12MpCat3AssetMlwe`, `BonehBoyen*`, `AlternativeDDualEntitlement`).
//!     - Chaining, proof-form, and purpose resolution: `const fn chains_previous_envelope(self) -> bool`, `const fn carries_shared_t3_context_digest(self) -> bool`, `const fn expected_proof_form(self) -> DeliveryProofFormDescriptor`, `const fn admits_purpose(self, purpose: DeliveryPurpose) -> bool`, and `resolve(verifier_form: VerifierForm, credential_form: CredentialForm, purpose: DeliveryPurpose) -> DeliveryStatementFormResolveReturn`.
//!     - Common `22`-field `EvmAbiCodec` header: `[Uint16(statement_version), Uint8(verifier_form), Uint8(credential_form), Uint8(identity_scope), Uint16(purpose), Bytes64(suite_id), Uint64(chain_id), Uint8(principal_form), Bytes(20..=64)(entitlement_contract), Uint8(asset_root_scheme), Bytes64(asset_root), Bytes64(parameter_set_digest), Uint8(entitlement_form), Bytes(32..=64)(source_entitlement), Bytes(32..=64)(target_entitlement), Uint64(old_interval), Uint64(new_interval), Bytes(20..=64)(author_principal), Bytes(20..=64)(recipient_principal), Uint16(pq_anchor_scheme), Bytes64(recipient_pq_key_commitment), Uint64(expiry_unix_seconds)]`.
//!     - Trailing `EvmAbiCodec` `1`-byte-versioned sub-frame slots (`609`/`1_217` B on `BLS12-381`, `417`/`833` B on `BN254`, `1_217..=16_577` and `5_441..=164_161` B on `UnchainedLnp22Cat5*`/`UnchainedLnp22Cat3*`, and `1_729..=17_089` and `6_465..=165_185` B on `AlternativeDConjunctive*`, under exact `*ABI_BYTES` schema ceilings): `[Bytes(recipient_pk), Bytes(new_envelope)]` on `ChainedSchnorr*Mint` and `UnchainedLnp22*`; `[Bytes(author_pk), Bytes(recipient_pk), Bytes64(previous_envelope_digest), Bytes(previous_envelope), Bytes(new_envelope)]` on `ChainedSchnorr*Transfer`; and `Bytes64(shared_t3_context_digest)` followed by those respective mint or transfer sub-frames on `AlternativeDConjunctive*` (`S32@v2`).
//!   - `DeliveryProofFormDescriptor` (`SchnorrG2DirectMint` at `1_u8`, `SchnorrG2DirectTransfer` at `2_u8`, `SchnorrBn254G2FirstMessageMint` at `3_u8`, `SchnorrBn254G2FirstMessageTransfer` at `4_u8`, `Lnp22VeCat5RegimeB` at `5_u8`, `Lnp22VeCat5RegimeA` at `6_u8`, `AlternativeDConjunctiveRegimeBMint` at `7_u8`, `AlternativeDConjunctiveRegimeBTransfer` at `8_u8`, `AlternativeDConjunctiveRegimeAMint` at `9_u8`, `AlternativeDConjunctiveRegimeATransfer` at `10_u8`, `Lnp22VeCat3RegimeB` at `11_u8`, `Lnp22VeCat3RegimeA` at `12_u8`, spellings `"delivery_proof_*"`, wire codes `1_u8..=12_u8`):
//!     - Projections and resolution: `const fn statement_version(self) -> DeliveryStatementVersion`, `const fn verifier_form(self) -> VerifierForm`, `const fn carries_shared_t3_context_digest(self) -> bool`, `const fn admits_purpose(self, purpose: DeliveryPurpose) -> bool`, and `resolve(verifier_form: VerifierForm, purpose: DeliveryPurpose) -> DeliveryProofFormResolveReturn`.
//!     - `EvmAbiCodec` schemas (under exact `*ABI_BYTES` schema ceilings): leading `[Uint16(statement_version), Uint8(verifier_form), Uint16(purpose)]` followed by `5` (`Mint`) or `6` (`Transfer`) `Bytes32` scalars on `SchnorrG2Direct*`, plus `3` `Bytes(128..=128)` `EIP-197` `G2` first messages on `SchnorrBn254G2FirstMessage*`, `4` `Bytes64` `E84` round-chained `cSHAKE256-512` challenge digests plus `Bytes(16_384..=524_288)` (`Regime B`) or `Bytes(32_768..=1_048_576)` (`Regime A`) `ABDLOP` commitment/opening bytes on `Lnp22VeCat5*` and `Lnp22VeCat3*`, or `Bytes64(shared_t3_context_digest)` plus both the `BLS12-381` `G2`-direct scalars and the `Lnp22Ve` round digests and `ABDLOP` bytes on `AlternativeDConjunctive*` (`S32@v2`).
//! - Typed views and owned boundary product wrappers (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`), each wrapper keeping `form_descriptor` and `1`-byte `DeliveryStatementsEncodingVersion::V1`-prefixed `EvmAbiCodec` `encoding: Vec<u8>` in private fields (sized via checked `usize::checked_add`), exposing form encoder `try_new`, pre-decode descriptor reader `form_descriptor`, receipt-decoder conformance check `decode_receipt`, and chunk-folded `KMAC256` fingerprinter `keyed_digest(&self, params: ProductKeyedDigestParams<'_>) -> DeliveryKeyedDigestReturn`:
//!   - `DeliveryStatementProduct`:
//!     - Context and per-version views: `DeliveryStatementCommonContext` (binding `purpose`, `suite_id`, `chain_id`, `entitlement_contract`, `asset_root`, `parameter_set_digest`, `source_entitlement`, `target_entitlement`, `old_interval`, `new_interval`, `author_principal`, `recipient_principal`, `recipient_pq_key_commitment`, and `expiry_unix_seconds`), `ChainedSchnorrMintStatementView`, `ChainedSchnorrTransferStatementView`, `UnchainedLnp22StatementView`, `AlternativeDConjunctiveMintStatementView`, and `AlternativeDConjunctiveTransferStatementView`.
//!     - Closed sum view (`16` variants matching `DeliveryStatementFormDescriptor`, including `UnchainedLnp22Cat5RegimeBAsset(UnchainedLnp22StatementView)`, `UnchainedLnp22Cat5RegimeAAsset(UnchainedLnp22StatementView)`, `UnchainedLnp22Cat3RegimeBAsset(UnchainedLnp22StatementView)`, and `UnchainedLnp22Cat3RegimeAAsset(UnchainedLnp22StatementView)`) and boundary params/returns: `DeliveryStatementView` (exposing `form_descriptor`, `statement_version`, `verifier_form`, `credential_form`, `capability_choice`, `identity_scope`, `purpose`, `common`, and `shared_t3_context_digest`), `DeliveryStatementConstructorParams`, `DeliveryStatementReceiptParams`, `DeliveryStatementTryNewReturn`, and `DeliveryStatementDecodeReceiptReturn`.
//!   - `DeliveryProofProduct`:
//!     - Per-verifier views: `SchnorrG2DirectMintProofView`, `SchnorrG2DirectTransferProofView`, `SchnorrBn254G2FirstMessageMintProofView`, `SchnorrBn254G2FirstMessageTransferProofView`, `Lnp22VeProofView`, `AlternativeDConjunctiveMintProofView`, and `AlternativeDConjunctiveTransferProofView`.
//!     - Closed sum view (`12` variants matching `DeliveryProofFormDescriptor`, including `Lnp22VeCat5RegimeB(Lnp22VeProofView)`, `Lnp22VeCat5RegimeA(Lnp22VeProofView)`, `Lnp22VeCat3RegimeB(Lnp22VeProofView)`, and `Lnp22VeCat3RegimeA(Lnp22VeProofView)`) and boundary params/returns: `DeliveryProofView` (exposing `form_descriptor`, `statement_version`, `verifier_form`, `purpose`, and `shared_t3_context_digest`), `DeliveryProofConstructorParams`, `DeliveryProofReceiptParams<'a> { pub accepted_form: DeliveryProofFormDescriptor, pub expected_statement: Option<&'a DeliveryStatementProduct> }`, `DeliveryProofTryNewReturn`, and `DeliveryProofDecodeReceiptReturn`.
//! - Uniquely owned secret-free thread-safe error `DeliveryStatementsError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Callee-error, versioned-encoding, boundary-identifier, and digest variants: `CanonicalCodec(CanonicalCodecError)`, `SecretWrapper(SecretWrapperError)`, `DeploymentIdentity(DeploymentIdentityError)`, `MerkleCommitment(MerkleCommitmentError)`, `KeyCommitment(KeyCommitmentError)`, `CredentialForms(CredentialFormsError)`, `EnvelopeForms(EnvelopeFormsError)` (each surfaced intact via `std::error::Error::source`), `EmptyProductEncoding`, `UnsupportedEncodingVersion { wire_code: u8 }`, `UnknownIdentifierName { domain: DeliveryStatementsDomain, unrecognized_name: String }`, `UnknownU8WireCode { domain: DeliveryStatementsDomain, wire_code: u8 }`, `UnknownU16WireCode { domain: DeliveryStatementsDomain, wire_code: u16 }`, `DigestContextExceedsMaximum { actual_bytes: usize, max_bytes: usize }`, and `DigestTranscriptLengthOverflow { context_bytes: usize, encoding_bytes: usize }`.
//!   - Form-resolution and scope-refusal variants: `IncompatibleCredentialFormForVerifier { verifier_form: VerifierForm, credential_form: CredentialForm }`, `HolderAssistedGrantRefusedForEntitlementScope { credential_form: CredentialForm, identity_scope: IdentityScope }`, and `PurposeDisallowedForForm { purpose: DeliveryPurpose }`.
//!   - Form-descriptor and header mismatch variants: `DeliveryStatementFormMismatch { expected_form: DeliveryStatementFormDescriptor, actual_form: DeliveryStatementFormDescriptor }`, `DeliveryProofFormMismatch { expected_form: DeliveryProofFormDescriptor, actual_form: DeliveryProofFormDescriptor }`, `DeliveryStatementVersionMismatch { expected_version: DeliveryStatementVersion, actual_version: DeliveryStatementVersion }`, `VerifierFormMismatch { expected_verifier_form: VerifierForm, actual_verifier_form: VerifierForm }`, `CredentialFormMismatch { expected_form: CredentialForm, actual_form: CredentialForm }`, and `IdentityScopeMismatch { expected_scope: IdentityScope, actual_scope: IdentityScope }`.
//!   - Statement chain-width and anchor variants: `ZeroChainId`, `ZeroSettlementExpiry`, `PrincipalFormMismatch { expected_form: PrincipalIdFormDescriptor, actual_form: PrincipalIdFormDescriptor }`, `InvalidPrincipalByteWidth { form_descriptor: PrincipalIdFormDescriptor, actual_bytes: usize }`, `EntitlementFormMismatch { expected_form: EntitlementIdFormDescriptor, actual_form: EntitlementIdFormDescriptor }`, `IncompatiblePrincipalAndEntitlementWidths { principal_form: PrincipalIdFormDescriptor, entitlement_form: EntitlementIdFormDescriptor }`, `InvalidEntitlementByteWidth { form_descriptor: EntitlementIdFormDescriptor, actual_bytes: usize }`, and `NonInitialPqAnchorForm { actual_form: PqKeyCommitmentFormDescriptor }`.
//!   - Statement purpose-transition variants: `EntitlementRelationViolation { purpose: DeliveryPurpose }`, `IntervalTransitionViolation { purpose: DeliveryPurpose, old_interval: u64, new_interval: u64 }`, and `SelfTransferPrincipalRefused { purpose: DeliveryPurpose }`.
//!   - Statement digest and embedded sub-frame variants: `ZeroSharedT3ContextDigest`, `ZeroPreviousEnvelopeDigest`, `PublicKeySuiteMismatch`, `EnvelopeParameterSetDigestMismatch`, `UnchangedChainedEnvelope`, and `NonCanonicalEmbeddedSubframe`.
//!   - Proof domain-invariant and relational `(Statement, Proof)` variants: `ZeroSchnorrScalar`, `NonCanonicalSchnorrScalarModulus { verifier_form: VerifierForm }`, `ZeroBn254G2FirstMessage`, `NonCanonicalBn254G2Coordinate`, `ZeroLnp22RoundChallengeDigest { round_index: usize }`, `DuplicateLnp22RoundChallengeDigest { first_round: usize, second_round: usize }`, `ZeroLnp22CommitmentAndOpeningBytes`, and `StatementProofRelationMismatch`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders for every context/view struct, `*ConstructorParams`, `*ReceiptParams` (`build_delivery_proof_receipt_params` taking handed `Option<&DeliveryStatementProduct>` ahead of `overrides`), `RelatedDeliveryStatementProofPair`, and real product instances (`build_delivery_statement_product`, `build_delivery_proof_product`), reusing `build_product_keyed_digest_params` from [`crate::deployment_identity`].
//!   - Multi-sample seeded `proptest` form builders returning strategy aliases `DeliveryStatementProductStrategy`, `DeliveryProofProductStrategy`, and `RelatedDeliveryStatementProofPairStrategy` across every closed `*FormDescriptor` variant (`16` statement forms and `12` proof forms, including Category 5 and Category 3 `Module-LWE`), exact parameter/payload boundary extreme (`Mint`/`Resale`/`Grant`/`Replacement` interval transitions, `EvmBytes20`+`EvmUint256` and `ProtocolBytes64`+`ProtocolBytes64` widths, scalar/field modulus boundaries, and `Lnp22Ve` `Regime B`/`Regime A` slice bounds), seeded interior ranges, and relational `(DeliveryStatementProduct, DeliveryProofProduct)` pairs (`arb_delivery_statement_product_for_form`, `arb_delivery_statement_product`, `arb_delivery_proof_product_for_form`, `arb_delivery_proof_product`, `arb_related_delivery_statement_proof_pair_for_form`, `arb_related_delivery_statement_proof_pair`).
//!   - Shrinking malformed-encoding and mismatched-relation `proptest` generators (`arb_malformed_delivery_statement_product`, `arb_malformed_delivery_proof_product`, `arb_mismatched_delivery_statement_proof_pair`) returning `DeliveryStatementProductStrategy`, `DeliveryProofProductStrategy`, and `RelatedDeliveryStatementProofPairStrategy`, composing empty `Vec<u8>` encodings, unsupported `DeliveryStatementsEncodingVersion` wire codes (`0_u8`, `2_u8..=u8::MAX`), `V1`-prefixed `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`] (including `1`-byte `[1_u8]` empty-ABI frames), unsupported `EnvelopeFormsEncodingVersion` wire codes on embedded sub-frames, and domain-invariant and cross-field/cross-category corruptions wrapped under valid form descriptors.
//!   - Reusable four-slot form conformance runner `run_delivery_statements_conformance(deps: &DeliveryStatementsConformanceDeps, params: DeliveryStatementsConformanceParams, payload: DeliveryStatementsConformancePayload) -> DeliveryStatementsConformanceReturn` (`Result<DeliveryStatementsConformanceSuccessReturn, DeliveryStatementsConformanceError>`, `DeliveryStatementsConformanceFn`, `mock_run_delivery_statements_conformance`) with `Overrides` and `build_*` builders for all conformance structs:
//!     - Persisted regression replay types: `DeliveryStatementsRegressionCase` and `DeliveryStatementsProductSample` (`DeliveryStatement`, `DeliveryProof`, `StatementProofPair`), replayed ahead of new seeded cases alongside `FileFailurePersistence::SourceParallel("proptest-regressions")`.
//!     - Closed conformance check identifier `DeliveryStatementsConformanceCheck` (`DeliveryStatementValidRoundTrip`, `DeliveryStatementMalformedRefusal`, `DeliveryProofValidRoundTrip`, `DeliveryProofMalformedRefusal`, `RelatedStatementProofPairValid`, `MismatchedStatementProofPairRefusal`, `EntitlementScopeGrantRefusal`) exposing `ALL` and `const fn name(self) -> &'static str`.
//!     - Uniquely owned thread-safe conformance-violation error `DeliveryStatementsConformanceError` (`Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes, carrying `minimized_regression: Box<DeliveryStatementsRegressionCase>`, and delegating `std::error::Error::source` to `Some(error)` on `ValidSampleDecodeFailed` and `None` on all other variants): `ValidSampleDecodeFailed`, `NonDeterministicReencode`, `EntitlementScopeGrantViolation`, and `MalformedOrMismatchedSampleAccepted`.
//! - Coverage-guided fuzz target `fuzz/fuzz_targets/delivery_statements.rs` in `packages/protocol-products/fuzz` exercising only the public and `test-support` surface across both untrusted product receipt decoders (`DeliveryStatementProduct::decode_receipt`, standalone and relational `DeliveryProofProduct::decode_receipt`) and every closed domain, encoding-version, verifier-form, statement-version, delivery-purpose, and form-descriptor `try_from_name` / `try_from_wire_code` boundary admission, seeded from `arb_malformed_delivery_statement_product`, `arb_malformed_delivery_proof_product`, and `arb_mismatched_delivery_statement_proof_pair` with reduced failing inputs persisted as `DeliveryStatementsRegressionCase` fixtures replayed by the unit tests (`XA-01@v2`).
//!
//! Branches (`DeliveryStatementsDomain::name`, `DeliveryStatementsEncodingVersion::name`, `VerifierForm::name`, `DeliveryStatementVersion::name`, `DeliveryPurpose::name`):
//! - `BRANCH-DOMAIN-IDENTIFIER-SPELLING@v2`: Condition: any closed variant of `DeliveryStatementsDomain` (`Domain`..=`DeliveryProofForm` including `EncodingVersion`), `DeliveryStatementsEncodingVersion` (`V1`), `VerifierForm` (`SchnorrG2Direct`..=`Lnp22VeCat3RegimeA`), `DeliveryStatementVersion`, or `DeliveryPurpose` is queried via `name(self)`. Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str` spelling. Dependency: none. Outcome: returns the variant's distinct static spelling.
//!
//! Branches (`DeliveryStatementsDomain::try_from_name`, `DeliveryStatementsEncodingVersion::try_from_name`, `VerifierForm::try_from_name`, `DeliveryStatementVersion::try_from_name`, `DeliveryPurpose::try_from_name`):
//! - `BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME@v2`: Condition: boundary `name` matches one spelling in the target identifier's `ALL` slice. Decision: total spelling comparison locates the unique identifier variant owning `name`. Dependency: `<Identifier>::name`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice (including unrecognized encoding-version names and unsplit `Lnp22Ve` names). Decision: spelling scan exhausts `ALL` without a match. Dependency: `<Identifier>::name`. Outcome: returns `Err(DeliveryStatementsError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`DeliveryStatementsDomain::wire_code`, `DeliveryStatementsEncodingVersion::wire_code`, `VerifierForm::wire_code`, `DeliveryStatementVersion::wire_code`, `DeliveryPurpose::wire_code`):
//! - `BRANCH-DOMAIN-IDENTIFIER-WIRE-CODE@v2`: Condition: any closed identifier variant is queried via `wire_code(self)`. Decision: exhaustive `match` maps each variant to its distinct nonzero `u8` (`1_u8..=7_u8` for `DeliveryStatementsDomain`, `1_u8` for `DeliveryStatementsEncodingVersion`, `1_u8..=8_u8` for `VerifierForm`) or `u16` (`0x0001_u16..=0x0003_u16` for `DeliveryStatementVersion`, `1_u16..=4_u16` for `DeliveryPurpose`) wire code (`0` reserved against zeroed memory and ABI padding). Dependency: none. Outcome: returns the variant's nonzero `u8` or `u16` wire code.
//!
//! Branches (`DeliveryStatementsDomain::try_from_wire_code`, `DeliveryStatementsEncodingVersion::try_from_wire_code`, `VerifierForm::try_from_wire_code`):
//! - `BRANCH-U8-WIRE-CODE-ADMIT-KNOWN@v2`: Condition: boundary `wire_code` equals the declared nonzero `u8` code of a variant in `DeliveryStatementsDomain::ALL` (`1_u8..=7_u8`), `DeliveryStatementsEncodingVersion::ALL` (`1_u8`), or `VerifierForm::ALL` (`1_u8..=8_u8`). Decision: exhaustive `match` maps `wire_code` to its owning variant. Dependency: `<Identifier>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-U8-WIRE-CODE-REFUSE-UNKNOWN@v2`: Condition: boundary `wire_code` matches no variant in the target `u8` identifier's `ALL` slice (including `0_u8` and out-of-range codes). Decision: boundary check fails closed on unrecognized `u8` wire code. Dependency: `<Identifier>::wire_code`. Outcome: returns `Err(DeliveryStatementsError::UnknownU8WireCode { domain, wire_code })`.
//!
//! Branches (`DeliveryStatementVersion::try_from_wire_code`, `DeliveryPurpose::try_from_wire_code`):
//! - `BRANCH-U16-WIRE-CODE-ADMIT-KNOWN`: Condition: boundary `wire_code` equals a declared nonzero `u16` code in `DeliveryStatementVersion::ALL` (`0x0001_u16..=0x0003_u16`) or `DeliveryPurpose::ALL` (`1_u16..=4_u16`). Decision: exhaustive `match` maps `wire_code` to its owning variant. Dependency: `<Identifier>::wire_code`. Outcome: returns `Ok(variant)`.
//! - `BRANCH-U16-WIRE-CODE-REFUSE-UNKNOWN`: Condition: boundary `wire_code` matches no variant in the target `u16` identifier's `ALL` slice (including `0_u16` and codes above `3_u16` or `4_u16`). Decision: boundary check fails closed on unrecognized `u16` wire code. Dependency: `<Identifier>::wire_code`. Outcome: returns `Err(DeliveryStatementsError::UnknownU16WireCode { domain, wire_code })`.
//!
//! Branches (`VerifierForm::statement_version`, `VerifierForm::capability_choice`, `VerifierForm::envelope_algebra`, `VerifierForm::admits_credential_form`, `VerifierForm::uses_lattice_verifier`, `VerifierForm::uses_pairing_verifier`, `VerifierForm::is_conjunctive_hybrid`, `VerifierForm::requires_g2_first_messages`, `VerifierForm::is_statistically_binding_regime_a`):
//! - `BRANCH-VERIFIER-FORM-ALGEBRA-AND-REGIME-PROJECTIONS@v2`:
//!   Condition: any closed `VerifierForm` variant (`SchnorrG2Direct`..=`Lnp22VeCat3RegimeA`) is queried for its `DeliveryStatementVersion`, `AlgebraicCapabilityChoice` (`ModuleLweCat5`, `ModuleLweCat3`, `Bls12_381`, `Bn254`, `DualModuleLweBls12_381`), `EnvelopeAlgebraIdentifier` (`ModuleLweCat5`, `ModuleLweCat3`, `ElGamalBls12_381`, `ElGamalBn254`, `DualModuleLweBls12_381`), lattice/pairing/conjunctive role, `G2`-first-message requirement (`true` solely for `SchnorrBn254G2FirstMessage`), or `Regime A` statistically binding mode (`true` for `Lnp22VeCat5RegimeA`, `Lnp22VeCat3RegimeA`, and `AlternativeDConjunctiveRegimeA`).
//!   Decision: exhaustive `match` projects the exact capability-isolated closed identifier or boolean property (`CR-09@v2`, `S32@v2`).
//!   Dependency: none.
//!   Outcome: returns the exact `DeliveryStatementVersion`, `AlgebraicCapabilityChoice`, `EnvelopeAlgebraIdentifier`, or `bool`.
//! - `BRANCH-VERIFIER-FORM-CREDENTIAL-FORM-ADMITTED@v2`:
//!   Condition: `admits_credential_form(self, credential_form)` is evaluated on a compatible pair (`(SchnorrG2Direct, BonehBoyenBls12_381Asset | BonehBoyenBls12_381Entitlement)`, `(SchnorrBn254G2FirstMessage, BonehBoyenBn254Asset | BonehBoyenBn254Entitlement)`, `(Lnp22VeCat5RegimeB | Lnp22VeCat5RegimeA, C12MpCat5Asset)`, `(Lnp22VeCat3RegimeB | Lnp22VeCat3RegimeA, C12MpCat3Asset)`, or `(AlternativeDConjunctiveRegimeB | AlternativeDConjunctiveRegimeA, AlternativeDDualEntitlement)`).
//!   Decision: exhaustive `match` confirms exact NIST category and curve/lattice agreement (`CR-09@v2`, `S32@v2`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-VERIFIER-FORM-CREDENTIAL-FORM-REFUSED@v2`:
//!   Condition: `admits_credential_form(self, credential_form)` is evaluated on a cross-category lattice pair (`(Lnp22VeCat5*, C12MpCat3Asset)` or `(Lnp22VeCat3*, C12MpCat5Asset)`) or any mismatched curve, lattice, or dual-combiner `(VerifierForm, CredentialForm)` pair.
//!   Decision: exhaustive `match` refuses cross-category and cross-algebra proof/credential combinations.
//!   Dependency: none.
//!   Outcome: returns `false`.
//!
//! Branches (`DeliveryStatementVersion::carries_shared_t3_context_digest`, `DeliveryStatementVersion::chains_previous_envelope_for_purpose`, `DeliveryPurpose::witness_origin`, `DeliveryPurpose::chains_previous_envelope_in_schnorr`, `DeliveryPurpose::requires_asset_identity_scope`, `DeliveryPurpose::requires_distinct_entitlements`, `DeliveryPurpose::requires_distinct_principals`, `DeliveryPurpose::records_genesis_new_interval`):
//! - `BRANCH-VERSION-AND-PURPOSE-SEMANTIC-PROJECTIONS`:
//!   Condition: any closed `DeliveryStatementVersion` or `DeliveryPurpose` variant is queried for shared `T3` context-digest presence (`true` solely on `AlternativeDConjunctive`), `E_o` chaining (`true` on `ChainedSchnorr` and `AlternativeDConjunctive` when `purpose` is `Resale` or `Grant`; `false` on `Mint`, `Replacement`, and all `UnchainedLnp22` purposes), `WitnessOrigin` (`MintIssuance` for `Mint`/`Replacement`; `TransferReissue` for `Resale`/`Grant`), `IdentityScope::Asset` requirement (`true` solely for `Grant` per `CD-08@v2`), distinct-entitlement requirement (`true` solely for `Grant`), distinct-principal requirement (`true` for `Resale`/`Grant`), or genesis `new_interval == 0` requirement (`true` for `Mint`/`Grant`).
//!   Decision: exhaustive `match` projects each protocol transition invariant without text comparison (`CD-01@v2`, `CD-02@v2`, `CR-09@v2`, `S32@v2`).
//!   Dependency: none.
//!   Outcome: returns the exact `WitnessOrigin` or `bool`.
//!
//! Branches (`DeliveryStatementFormDescriptor::*`, `DeliveryProofFormDescriptor::*`, `DeliveryStatementView::*`, `DeliveryProofView::*`):
//! - `BRANCH-FORM-DESCRIPTOR-SPELLING-AND-PROJECTIONS@v2`:
//!   Condition: any closed variant of `DeliveryStatementFormDescriptor` (`16` variants), `DeliveryProofFormDescriptor` (`12` variants), `DeliveryStatementView` (`16` variants), or `DeliveryProofView` (`12` variants) is queried for `name`, `wire_code`, `form_descriptor`, `statement_version`, `verifier_form`, `credential_form`, `capability_choice`, `identity_scope`, `envelope_algebra`, `recipient_public_key_form`, `envelope_form`, `chains_previous_envelope`, `carries_shared_t3_context_digest`, `expected_proof_form`, `purpose`, `common`, or `shared_t3_context_digest`.
//!   Decision: exhaustive `match` returns the exact static spelling, nonzero `u8` wire code, projected closed identifier (`ModuleLweCat5`/`ModuleLweCat3`, `C12MpCat5Asset`/`C12MpCat3Asset`, `IdentityScope::{Asset, Entitlement}`, `ModuleLweCat5Recipient`/`ModuleLweCat3Recipient`, `C12MpCat5AssetMlwe`/`C12MpCat3AssetMlwe`, `Lnp22VeCat5*`/`Lnp22VeCat3*`), descriptor, or borrowed view context.
//!   Dependency: `VerifierForm::envelope_algebra`, `CredentialForm::capability_choice`, `CredentialForm::identity_scope`, `EnvelopePublicKeyFormDescriptor::from_algebra`, and `EnvelopeProductFormDescriptor::from_credential_form`.
//!   Outcome: returns the exact projected identifier, descriptor, `bool`, `Option<[u8; BYTES64_IDENTIFIER_BYTES]>`, or `&DeliveryStatementCommonContext`.
//! - `BRANCH-FORM-DESCRIPTOR-PURPOSE-ADMITTED@v2`:
//!   Condition: `admits_purpose(self, purpose)` is evaluated on `Mint` or `Replacement` for `*Mint` forms, `Resale` or `Grant` for `*AssetTransfer`, `SchnorrG2DirectTransfer`, or `SchnorrBn254G2FirstMessageTransfer`, `Resale` for `*EntitlementTransfer` or `AlternativeDConjunctive*Transfer`, or any of `Mint`, `Resale`, `Grant`, and `Replacement` for `UnchainedLnp22Cat5*`, `UnchainedLnp22Cat3*`, `Lnp22VeCat5*`, and `Lnp22VeCat3*`.
//!   Decision: exhaustive `match` admits the purpose for the form's relation and `IdentityScope` (`CD-01@v2`, `CD-02@v2`, `S32@v2`).
//!   Dependency: none.
//!   Outcome: returns `true`.
//! - `BRANCH-FORM-DESCRIPTOR-PURPOSE-REFUSED@v2`:
//!   Condition: `admits_purpose(self, purpose)` is evaluated on `Resale`/`Grant` for a `*Mint` form, `Mint`/`Replacement` for a `*Transfer` form, or `Grant` for an `IdentityScope::Entitlement` (`*Entitlement*` or `AlternativeDConjunctive*`) form.
//!   Decision: exhaustive `match` refuses mismatched relation modes and refuses holder-assisted grant authorship under `IdentityScope::Entitlement` (`CD-08@v2`, `S32@v2`).
//!   Dependency: none.
//!   Outcome: returns `false`.
//! - `BRANCH-STATEMENT-FORM-RESOLVE-INCOMPATIBLE-CREDENTIAL@v2`:
//!   Condition: `DeliveryStatementFormDescriptor::resolve(verifier_form, credential_form, purpose)` is called with `!verifier_form.admits_credential_form(credential_form)` (including cross-category `(Lnp22VeCat5*, C12MpCat3Asset)` and `(Lnp22VeCat3*, C12MpCat5Asset)`).
//!   Decision: refuses incompatible `(verifier_form, credential_form)` combination before purpose dispatch.
//!   Dependency: `VerifierForm::admits_credential_form`.
//!   Outcome: returns `Err(DeliveryStatementsError::IncompatibleCredentialFormForVerifier { verifier_form, credential_form })`.
//! - `BRANCH-STATEMENT-FORM-RESOLVE-GRANT-ENTITLEMENT-SCOPE-REFUSAL@v2`:
//!   Condition: `verifier_form.admits_credential_form(credential_form)` holds, `purpose == DeliveryPurpose::Grant`, and `!credential_form.admits_holder_assisted_grant()` (`credential_form.identity_scope() == IdentityScope::Entitlement`).
//!   Decision: refuses holder-assisted grant statement resolution under `IdentityScope::Entitlement` (`CD-08@v2`, `S32@v2`).
//!   Dependency: `CredentialForm::admits_holder_assisted_grant` and `CredentialForm::identity_scope` from [`crate::credential_forms`].
//!   Outcome: returns `Err(DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope { credential_form, identity_scope: credential_form.identity_scope() })`.
//! - `BRANCH-STATEMENT-FORM-RESOLVE-ADMITTED@v2`:
//!   Condition: `verifier_form.admits_credential_form(credential_form)` holds and either `purpose != DeliveryPurpose::Grant` or `credential_form.admits_holder_assisted_grant()`.
//!   Decision: exhaustive `match` over `(verifier_form, credential_form, purpose.chains_previous_envelope_in_schnorr())` selects the unique `DeliveryStatementFormDescriptor` across all `16` forms.
//!   Dependency: `VerifierForm::admits_credential_form`, `CredentialForm::admits_holder_assisted_grant`, and `DeliveryPurpose::chains_previous_envelope_in_schnorr`.
//!   Outcome: returns `Ok(DeliveryStatementFormDescriptor)`.
//! - `BRANCH-PROOF-FORM-RESOLVE-GRANT-CONJUNCTIVE-REFUSAL@v2`:
//!   Condition: `DeliveryProofFormDescriptor::resolve(verifier_form, purpose)` is called with `purpose == DeliveryPurpose::Grant` and `verifier_form.is_conjunctive_hybrid()` (`AlternativeDConjunctiveRegimeB` or `AlternativeDConjunctiveRegimeA`).
//!   Decision: refuses holder-assisted grant proof resolution on `IdentityScope::Entitlement`-only `Alternative D` conjunctive verifiers (`CD-08@v2`, `S32@v2`).
//!   Dependency: `VerifierForm::is_conjunctive_hybrid`.
//!   Outcome: returns `Err(DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope { credential_form: CredentialForm::AlternativeDDualEntitlement, identity_scope: IdentityScope::Entitlement })`.
//! - `BRANCH-PROOF-FORM-RESOLVE-ADMITTED@v2`:
//!   Condition: `DeliveryProofFormDescriptor::resolve(verifier_form, purpose)` is called with any non-`Grant` purpose or any non-conjunctive `verifier_form`.
//!   Decision: exhaustive `match` over `(verifier_form, purpose.chains_previous_envelope_in_schnorr())` selects the unique `DeliveryProofFormDescriptor` across all `12` forms (`Lnp22VeCat5*` and `Lnp22VeCat3*` included).
//!   Dependency: `VerifierForm::is_conjunctive_hybrid` and `DeliveryPurpose::chains_previous_envelope_in_schnorr`.
//!   Outcome: returns `Ok(DeliveryProofFormDescriptor)`.
//! - `BRANCH-FORM-DESCRIPTOR-ADMIT-KNOWN@v2`: Condition: boundary `name` or `wire_code` matches a declared variant of `DeliveryStatementFormDescriptor` (`1_u8..=16_u8`) or `DeliveryProofFormDescriptor` (`1_u8..=12_u8`). Decision: total spelling or wire-code match selects the owning descriptor variant. Dependency: `*FormDescriptor::name` or `*FormDescriptor::wire_code`. Outcome: returns `Ok(descriptor)`.
//! - `BRANCH-FORM-DESCRIPTOR-REFUSE-UNKNOWN@v2`: Condition: boundary `name` or `wire_code` matches no variant of `DeliveryStatementFormDescriptor` or `DeliveryProofFormDescriptor` (including `0_u8`, unsplit legacy names, and codes above `16_u8` or `12_u8`). Decision: boundary admission fails closed on unrecognized descriptor spelling or `u8` wire code. Dependency: `*FormDescriptor::name` or `*FormDescriptor::wire_code`. Outcome: returns `Err(DeliveryStatementsError::UnknownIdentifierName { domain, unrecognized_name })` or `Err(DeliveryStatementsError::UnknownU8WireCode { domain, wire_code })`.
//! - `BRANCH-FORM-DESCRIPTOR-SCHEMA@v2`: Condition: any closed variant of `DeliveryStatementFormDescriptor` (`16` variants) or `DeliveryProofFormDescriptor` (`12` variants) is queried via `schema(self)`. Decision: constructs the validated `FieldFrameSchema` defining that form's `32`-byte-word `EvmAbiCodec` field sequence (using `1`-byte-versioned sub-frame bounds on statement slots) and exact `*ABI_BYTES` `max_encoded_bytes` ceiling (distinct from the `ENCODING_VERSION_TAG_BYTES + *ABI_BYTES` `*ENCODED_BYTES` versioned product ceiling). Dependency: `FieldFrameSchema::try_new` from [`canonical_codec::field_frame`]. Outcome: returns `Ok(FieldFrameSchema)`.
//!
//! Branches (`DeliveryStatementProduct::try_new`):
//! - `BRANCH-STATEMENT-ENCODE-FORM-OR-PURPOSE-MISMATCH@v2`:
//!   Condition: `params.form_descriptor != params.view.form_descriptor()` across all `16` `DeliveryStatementFormDescriptor` variants, an inner view's `verifier_form` or `credential_form` disagrees with `params.form_descriptor`, or `!params.form_descriptor.admits_purpose(params.view.purpose())` (including `DeliveryPurpose::Grant` under `IdentityScope::Entitlement`).
//!   Decision: refuses mismatched statement form descriptor, inner algebra/credential metadata, or disallowed `DeliveryPurpose` ahead of context or sub-frame serialization (`CD-01@v2`, `CD-02@v2`, `S32@v2`, `XA-01@v2`).
//!   Dependency: `DeliveryStatementView::form_descriptor`, `DeliveryStatementFormDescriptor::admits_purpose`, and `DeliveryStatementFormDescriptor::identity_scope`.
//!   Outcome: returns `Err(DeliveryStatementsError::DeliveryStatementFormMismatch { ... })`, `Err(DeliveryStatementsError::VerifierFormMismatch { ... })`, `Err(DeliveryStatementsError::CredentialFormMismatch { ... })`, `Err(DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope { ... })`, or `Err(DeliveryStatementsError::PurposeDisallowedForForm { ... })`.
//! - `BRANCH-STATEMENT-ENCODE-ZERO-CHAIN-EXPIRY-OR-CONTEXT-DIGEST`:
//!   Condition: form and purpose validate, and `common.chain_id == 0`, `common.expiry_unix_seconds == 0`, `shared_t3_context_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]` on an `AlternativeDConjunctive*` form, or `previous_envelope_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]` on a chained `*Transfer` form.
//!   Decision: rejects uninitialized zero chain ID, zero settlement expiry, zero `Alternative D` shared `T3` context digest (`S32@v2`), or zero stored previous-envelope digest (`CD-02@v2`, `XA-01@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStatementsError::ZeroChainId)`, `Err(DeliveryStatementsError::ZeroSettlementExpiry)`, `Err(DeliveryStatementsError::ZeroSharedT3ContextDigest)`, or `Err(DeliveryStatementsError::ZeroPreviousEnvelopeDigest)`.
//! - `BRANCH-STATEMENT-ENCODE-WIDTH-OR-PQ-ANCHOR-REFUSAL`:
//!   Condition: non-zero scalar/digest fields hold, and `author_principal.form_descriptor()` or `recipient_principal.form_descriptor()` differs from `entitlement_contract.form_descriptor()`, `target_entitlement.form_descriptor()` differs from `source_entitlement.form_descriptor()`, `(principal_form, entitlement_form)` is neither `(EvmBytes20, EvmUint256)` nor `(ProtocolBytes64, ProtocolBytes64)`, or `recipient_pq_key_commitment.form_descriptor() != PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`.
//!   Decision: enforces uniform chain-addressing widths across contract, principals, and entitlements and requires compact initial `bytes64` `ML-DSA-87` post-quantum anchor form on `recipient_pq_key_commitment` (`CR-09@v2`, `XA-01@v2`).
//!   Dependency: `PrincipalId::form_descriptor` and `EntitlementId::form_descriptor` from [`crate::deployment_identity`], and `PqKeyCommitment::form_descriptor` from [`crate::key_commitment`].
//!   Outcome: returns `Err(DeliveryStatementsError::PrincipalFormMismatch { ... })`, `Err(DeliveryStatementsError::EntitlementFormMismatch { ... })`, `Err(DeliveryStatementsError::IncompatiblePrincipalAndEntitlementWidths { ... })`, or `Err(DeliveryStatementsError::NonInitialPqAnchorForm { ... })`.
//! - `BRANCH-STATEMENT-ENCODE-PURPOSE-TRANSITION-REFUSAL`:
//!   Condition: widths and anchor form validate, and `(source_entitlement != target_entitlement)` disagrees with `purpose.requires_distinct_entitlements()`, `(old_interval, new_interval)` violates `(0, 0)` on `Mint`, `new_interval == 0` on `Grant`, or `old_interval.checked_add(1) == Some(new_interval)` on `Resale`/`Replacement`, or `author_principal == recipient_principal` when `purpose.requires_distinct_principals()` (`Resale`/`Grant`).
//!   Decision: enforces per-purpose entitlement binding, checked interval counter progression (`CD-01@v2`, `CD-02@v2`), and distinct transfer/grant principals (`XA-01@v2`).
//!   Dependency: `IntervalIndex::decode_receipt` from [`crate::deployment_identity`], `DeliveryPurpose::requires_distinct_entitlements`, `DeliveryPurpose::records_genesis_new_interval`, `DeliveryPurpose::requires_distinct_principals`, and `u64::checked_add`.
//!   Outcome: returns `Err(DeliveryStatementsError::EntitlementRelationViolation { purpose })`, `Err(DeliveryStatementsError::IntervalTransitionViolation { purpose, old_interval, new_interval })`, or `Err(DeliveryStatementsError::SelfTransferPrincipalRefused { purpose })`.
//! - `BRANCH-STATEMENT-ENCODE-EMBEDDED-KEY-OR-ENVELOPE-REFUSAL@v2`:
//!   Condition: purpose transitions validate, and `recipient_envelope_public_key` or `author_envelope_public_key` fails `EnvelopePublicKeyProduct::decode_receipt` under `params.form_descriptor.recipient_public_key_form()` (`ModuleLweCat5Recipient`, `ModuleLweCat3Recipient`, `ElGamal*`, or `AlternativeDDualRecipient`) or carries `suite_id != common.suite_id`, `new_envelope` or `previous_envelope` fails `EnvelopeProduct::decode_receipt` under `params.form_descriptor.envelope_form()` (`C12MpCat5AssetMlwe`, `C12MpCat3AssetMlwe`, `BonehBoyen*`, or `AlternativeDDualEntitlement`) or carries `parameter_set_digest != common.parameter_set_digest`, or `previous_envelope == new_envelope` on a chained `*Transfer` form.
//!   Decision: enforces cross-product suite, parameter-set digest, NIST category, envelope-algebra, and non-replayed `E_o != E_n` invariants across embedded public keys and envelopes (`CD-01@v2`, `CD-02@v2`, `CR-09@v2`, `S32@v2`).
//!   Dependency: `EnvelopePublicKeyProduct::decode_receipt` and `EnvelopeProduct::decode_receipt` from [`crate::envelope_and_pop_forms`].
//!   Outcome: returns `Err(DeliveryStatementsError::EnvelopeForms(error))`, `Err(DeliveryStatementsError::PublicKeySuiteMismatch)`, `Err(DeliveryStatementsError::EnvelopeParameterSetDigestMismatch)`, or `Err(DeliveryStatementsError::UnchangedChainedEnvelope)`.
//! - `BRANCH-STATEMENT-ENCODE-VALID@v2`:
//!   Condition: form descriptor, `DeliveryPurpose`, non-zero chain/expiry/digest fields, uniform principal/entitlement widths, `InitialMlDsa87Anchor` recipient commitment, checked interval transitions, and embedded public-key and envelope bindings all hold.
//!   Decision: extracts validated identity, root, and anchor fields via upstream `decode_receipt` calls, serializes canonical `1`-byte `EnvelopeFormsEncodingVersion::V1`-prefixed `EvmAbiCodec` sub-frames (sized via `ENCODING_VERSION_TAG_BYTES.checked_add`) for each embedded `EnvelopePublicKeyProduct` and `EnvelopeProduct`, encodes the statement `FieldFrame` under `params.form_descriptor.schema()` (`*ABI_BYTES`) via `EvmAbiCodec::encode_frame`, sizes the outer buffer via `ENCODING_VERSION_TAG_BYTES.checked_add(abi_bytes.len())`, and prepends `DeliveryStatementsEncodingVersion::V1.wire_code()` (`1_u8`).
//!   Dependency: `CompatibilitySuiteId::decode_receipt`, `PrincipalId::decode_receipt`, `ParameterSetDigest::decode_receipt`, `EntitlementId::decode_receipt`, and `IntervalIndex::decode_receipt` from [`crate::deployment_identity`]; `MerkleRoot::scheme_id` and `MerkleRoot::to_bytes` from [`crate::merkle_commitment`]; `PqKeyCommitment::decode_receipt` from [`crate::key_commitment`]; `EnvelopeFormsEncodingVersion::wire_code`, `EnvelopePublicKeyProduct::decode_receipt`, and `EnvelopeProduct::decode_receipt` from [`crate::envelope_and_pop_forms`]; `FieldFrame::try_new` from [`canonical_codec::field_frame`]; `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]; and `usize::checked_add`.
//!   Outcome: returns `Ok(DeliveryStatementProduct)` holding private `form_descriptor` and `1`-byte-version-prefixed `encoding`.
//!
//! Branches (`DeliveryStatementProduct::decode_receipt`):
//! - `BRANCH-STATEMENT-DECODE-FORM-MISMATCH@v2`: Condition: `self.form_descriptor != params.accepted_form` across all `16` `DeliveryStatementFormDescriptor` variants. Decision: refuses unaccepted delivery-statement form descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(DeliveryStatementsError::DeliveryStatementFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-STATEMENT-DECODE-EMPTY-ENCODING`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding.is_empty()`. Decision: refuses zero-byte product buffer lacking the `1`-byte `DeliveryStatementsEncodingVersion` tag ahead of codec dispatch (`XA-01@v2`). Dependency: none. Outcome: returns `Err(DeliveryStatementsError::EmptyProductEncoding)`.
//! - `BRANCH-STATEMENT-DECODE-UNSUPPORTED-VERSION`: Condition: `self.form_descriptor == params.accepted_form`, `!self.encoding.is_empty()`, and `DeliveryStatementsEncodingVersion::try_from_wire_code(self.encoding[0])` fails (`0_u8` or `2_u8..=u8::MAX`). Decision: refuses unrecognized or unsupported leading encoding-version wire byte ahead of codec dispatch (`XA-01@v2`). Dependency: `DeliveryStatementsEncodingVersion::try_from_wire_code`. Outcome: returns `Err(DeliveryStatementsError::UnsupportedEncodingVersion { wire_code: self.encoding[0] })`.
//! - `BRANCH-STATEMENT-DECODE-CODEC-REFUSAL@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `DeliveryStatementsEncodingVersion::V1` (`1_u8`), and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (empty ABI body on `1`-byte `[1_u8]`, truncation, over-limit above `*ABI_BYTES`, non-canonical static words, dynamic offset/length/padding violations, or trailing bytes). Decision: delegates canonical `32`-byte-word EVM ABI validation to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeliveryStatementsError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-STATEMENT-DECODE-HEADER-OR-PURPOSE-REFUSAL@v2`:
//!   Condition: `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` decodes under `DeliveryStatementsEncodingVersion::V1` via `EvmAbiCodec::decode_frame`, and any wire code (`statement_version`, `verifier_form` in `1_u8..=8_u8`, `credential_form` in `1_u8..=7_u8`, `identity_scope` in `1_u8..=2_u8`, `purpose`, `principal_form`, `asset_root_scheme`, `entitlement_form`, or `pq_anchor_scheme`) is unrecognized, disagrees with `params.accepted_form`, violates `(EvmBytes20, EvmUint256)` / `(ProtocolBytes64, ProtocolBytes64)` width pairing, or `!params.accepted_form.admits_purpose(purpose)`.
//!   Decision: refuses unrecognized wire tags, descriptor-contradicting headers (including cross-category `Cat5`/`Cat3` disagreements), mismatched chain-addressing widths, or disallowed `DeliveryPurpose` (including `Grant` under `IdentityScope::Entitlement`) (`CR-09@v2`, `S32@v2`, `XA-01@v2`).
//!   Dependency: `DeliveryStatementVersion::try_from_wire_code`, `VerifierForm::try_from_wire_code`, `DeliveryPurpose::try_from_wire_code`, `CredentialForm::try_from_wire_code` and `IdentityScope::try_from_wire_code` from [`crate::credential_forms`], `PrincipalIdFormDescriptor::try_from_wire_code` and `EntitlementIdFormDescriptor::try_from_wire_code` from [`crate::deployment_identity`], `CommitmentSchemeId::try_from_wire_code` from [`crate::merkle_commitment`], and `SignatureSchemeId::try_from_wire_code` from [`crate::key_commitment`].
//!   Outcome: returns `Err(DeliveryStatementsError)` naming the unknown wire code, header/width mismatch, `HolderAssistedGrantRefusedForEntitlementScope`, or `PurposeDisallowedForForm`.
//! - `BRANCH-STATEMENT-DECODE-IDENTITY-ROOT-OR-TRANSITION-REFUSAL@v2`:
//!   Condition: `V1` header wire codes validate, and `chain_id == 0`, `expiry_unix_seconds == 0`, principal slice length disagrees with `principal_form` (`20` vs `64`), entitlement slice length disagrees with `entitlement_form` (`32` vs `64`), `CompatibilitySuiteId::try_new`, `PrincipalId::try_new`, `MerkleRoot::try_new`, `ParameterSetDigest::try_new`, `EntitlementId::try_new`, `IntervalIndex::try_new`, or `PqKeyCommitment::try_new` rejects its bytes, `shared_t3_context_digest` or `previous_envelope_digest` is all-zero, or purpose entitlement, checked `old_interval.checked_add(1)` interval, or distinct-principal transition rules fail.
//!   Decision: refuses interior `21..=63`-byte principal or `33..=63`-byte entitlement slices, zeroed identifiers/roots/anchors/digests, non-`ML-DSA-87` anchors, and invalid `Mint`/`Resale`/`Grant`/`Replacement` transitions (`CD-01@v2`, `CD-02@v2`, `S32@v2`, `XA-01@v2`).
//!   Dependency: `CompatibilitySuiteId::try_new`, `PrincipalId::try_new`, `ParameterSetDigest::try_new`, `EntitlementId::try_new`, and `IntervalIndex::try_new` from [`crate::deployment_identity`]; `MerkleRoot::try_new` from [`crate::merkle_commitment`]; `PqKeyCommitment::try_new` from [`crate::key_commitment`]; and `u64::checked_add`.
//!   Outcome: returns `Err(DeliveryStatementsError)` carrying the specific width, zero-field, transition, or upstream `DeploymentIdentity`, `MerkleCommitment`, or `KeyCommitment` refusal.
//! - `BRANCH-STATEMENT-DECODE-SUBFRAME-OR-BINDING-REFUSAL@v2`:
//!   Condition: `V1` common context fields validate, and any embedded `EnvelopePublicKeyProduct` or `EnvelopeProduct` sub-frame carries an empty slice or unrecognized leading `EnvelopeFormsEncodingVersion` byte, fails `EvmAbiCodec::decode_frame` over `&subframe_bytes[ENCODING_VERSION_TAG_BYTES..]`, fails canonical `V1`-prefixed re-encoding byte equality (`NonCanonicalEmbeddedSubframe`), fails `EnvelopePublicKeyProduct::try_new` or `EnvelopeProduct::try_new`, disagrees with `common.suite_id` or `common.parameter_set_digest`, or has `previous_envelope == new_envelope` on a chained `*Transfer` form.
//!   Decision: receipt conformance check enforces `1`-byte-versioned canonical sub-frame encoding, Category 5 and Category 3 `Module-LWE` and pairing public-key and envelope domain invariants, suite/parameter-set binding equality, and distinct chained envelopes (`CD-01@v2`, `CD-02@v2`, `CR-09@v2`, `S32@v2`, `XA-01@v2`).
//!   Dependency: `ICanonicalWordCodec::decode_frame` and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`], `EnvelopeFormsEncodingVersion::try_from_wire_code`, `EnvelopePublicKeyProduct::try_new`, and `EnvelopeProduct::try_new` from [`crate::envelope_and_pop_forms`], and `usize::checked_add`.
//!   Outcome: returns `Err(DeliveryStatementsError::EnvelopeForms(error))`, `Err(DeliveryStatementsError::CanonicalCodec(error))`, `Err(DeliveryStatementsError::NonCanonicalEmbeddedSubframe)`, `Err(DeliveryStatementsError::PublicKeySuiteMismatch)`, `Err(DeliveryStatementsError::EnvelopeParameterSetDigestMismatch)`, or `Err(DeliveryStatementsError::UnchangedChainedEnvelope)`.
//! - `BRANCH-STATEMENT-DECODE-VALID@v2`:
//!   Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `DeliveryStatementsEncodingVersion::V1`, and all wire, chain-width, identity/root/anchor, purpose-transition, canonical `V1`-prefixed sub-frame, and suite/parameter-set binding checks succeed.
//!   Decision: constructs the matching `DeliveryStatementView` variant (`16` closed forms) exposing strictly the fields `params.accepted_form` declares.
//!   Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec`, upstream `try_new` constructors, and `EnvelopePublicKeyProduct::try_new` / `EnvelopeProduct::try_new`.
//!   Outcome: returns `Ok(DeliveryStatementView)`.
//!
//! Branches (`DeliveryProofProduct::try_new`):
//! - `BRANCH-PROOF-ENCODE-FORM-OR-PURPOSE-MISMATCH@v2`:
//!   Condition: `params.form_descriptor != params.view.form_descriptor()` across all `12` `DeliveryProofFormDescriptor` variants, an inner `Lnp22VeProofView` or `AlternativeDConjunctive*ProofView`'s `verifier_form` disagrees with `params.form_descriptor.verifier_form()`, or `!params.form_descriptor.admits_purpose(params.view.purpose())` (including `DeliveryPurpose::Grant` on `AlternativeDConjunctive*` under `IdentityScope::Entitlement`).
//!   Decision: refuses mismatched proof form descriptor, inner verifier-form tag, or disallowed `DeliveryPurpose` ahead of payload validation (`CD-01@v2`, `CD-02@v2`, `CR-09@v2`, `S32@v2`).
//!   Dependency: `DeliveryProofView::form_descriptor`, `DeliveryProofView::purpose`, and `DeliveryProofFormDescriptor::admits_purpose`.
//!   Outcome: returns `Err(DeliveryStatementsError::DeliveryProofFormMismatch { ... })`, `Err(DeliveryStatementsError::VerifierFormMismatch { ... })`, `Err(DeliveryStatementsError::HolderAssistedGrantRefusedForEntitlementScope { ... })`, or `Err(DeliveryStatementsError::PurposeDisallowedForForm { ... })`.
//! - `BRANCH-PROOF-ENCODE-ZERO-SHARED-CONTEXT-DIGEST`:
//!   Condition: `params.form_descriptor.carries_shared_t3_context_digest()` is `true` and `shared_t3_context_digest == [0_u8; BYTES64_IDENTIFIER_BYTES]`.
//!   Decision: refuses uninitialized all-zero `Alternative D` shared `T3` settlement context digest (`S32@v2`, `XA-01@v2`).
//!   Dependency: `DeliveryProofFormDescriptor::carries_shared_t3_context_digest`.
//!   Outcome: returns `Err(DeliveryStatementsError::ZeroSharedT3ContextDigest)`.
//! - `BRANCH-PROOF-ENCODE-SCHNORR-SCALAR-OR-G2-REFUSAL`:
//!   Condition: on `SchnorrG2Direct*`, `SchnorrBn254G2FirstMessage*`, or `AlternativeDConjunctive*`, any `32`-byte Schnorr challenge or response scalar equals `[0_u8; PAIRING_SCALAR_BYTES]` or is big-endian `>= BLS12_381_SCALAR_MODULUS_BE` (`BLS12-381` / `Alternative D`) or `>= BN254_SCALAR_MODULUS_BE` (`BN254`), or (on `SchnorrBn254G2FirstMessage*`) any `128`-byte `EIP-197` `G2` first message is all-zero or carries a `32`-byte coordinate word big-endian `>= BN254_BASE_FIELD_MODULUS_BE`.
//!   Decision: rejects zero or unreduced Schnorr scalars and identity or non-canonical `EIP-197` `BN254` `G2` first-message coordinates ahead of ABI serialization (`CR-09@v2`, `XA-01@v2`).
//!   Dependency: none.
//!   Outcome: returns `Err(DeliveryStatementsError::ZeroSchnorrScalar)`, `Err(DeliveryStatementsError::NonCanonicalSchnorrScalarModulus { verifier_form })`, `Err(DeliveryStatementsError::ZeroBn254G2FirstMessage)`, or `Err(DeliveryStatementsError::NonCanonicalBn254G2Coordinate)`.
//! - `BRANCH-PROOF-ENCODE-LNP22-ROUND-OR-COMMITMENT-REFUSAL@v2`:
//!   Condition: on `Lnp22VeCat5*`, `Lnp22VeCat3*`, or `AlternativeDConjunctive*`, any `64`-byte `E84` round-chained `cSHAKE256-512` challenge digest at `round_index` in `0..LNP22_FIAT_SHAMIR_ROUND_COUNT` is all-zero, any two rounds `first_round` and `second_round` (scanned from `first_round.checked_add(1)`) carry equal challenge digests, or `abdlop_commitment_and_opening_bytes` is non-empty yet all-zero.
//!   Decision: rejects degenerate zero or unchained duplicate `4`-round `E84` QROM Fiat–Shamir challenge digests and zeroed `ABDLOP` commitment/opening payloads (`CR-09@v2`, `S32@v2`, `XA-01@v2`).
//!   Dependency: `usize::checked_add`.
//!   Outcome: returns `Err(DeliveryStatementsError::ZeroLnp22RoundChallengeDigest { round_index })`, `Err(DeliveryStatementsError::DuplicateLnp22RoundChallengeDigest { first_round, second_round })`, or `Err(DeliveryStatementsError::ZeroLnp22CommitmentAndOpeningBytes)`.
//! - `BRANCH-PROOF-ENCODE-CODEC-REFUSAL@v2`:
//!   Condition: domain checks pass and `abdlop_commitment_and_opening_bytes` (`Lnp22VeCat5*`, `Lnp22VeCat3*`, or `AlternativeDConjunctive*`) violates `MIN_LNP22_REGIME_B_PROOF_BYTES..=MAX_LNP22_REGIME_B_PROOF_BYTES` (`16_384..=524_288`) or `MIN_LNP22_REGIME_A_PROOF_BYTES..=MAX_LNP22_REGIME_A_PROOF_BYTES` (`32_768..=1_048_576`) so `FieldFrame::try_new` or `EvmAbiCodec::encode_frame` rejects the frame under `params.form_descriptor.schema()`.
//!   Decision: delegates regime byte-bound framing validation to `FieldFrame::try_new` and `EvmAbiCodec::encode_frame`.
//!   Dependency: `FieldFrame::try_new` from [`canonical_codec::field_frame`] and `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `Err(DeliveryStatementsError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-PROOF-ENCODE-VALID@v2`:
//!   Condition: descriptor, `DeliveryPurpose`, non-zero `shared_t3_context_digest` (where conjunctive), canonical curve-reduced non-zero Schnorr scalars and `EIP-197` `G2` first messages (where pairing/conjunctive), and non-zero pairwise-distinct `4`-round `E84` digests plus in-bounds non-zero `ABDLOP` bytes (where Category 5 or Category 3 lattice/conjunctive) all hold.
//!   Decision: serializes the canonical `32`-byte-word EVM ABI proof frame under `params.form_descriptor.schema()` (`*ABI_BYTES`) via `EvmAbiCodec::encode_frame`, sizes the versioned buffer via `ENCODING_VERSION_TAG_BYTES.checked_add(abi_bytes.len())`, and prepends `DeliveryStatementsEncodingVersion::V1.wire_code()` (`1_u8`).
//!   Dependency: `FieldFrame::try_new` from [`canonical_codec::field_frame`], `ICanonicalWordCodec::encode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`], and `usize::checked_add`.
//!   Outcome: returns `Ok(DeliveryProofProduct)` holding private `form_descriptor` and `1`-byte-version-prefixed `encoding`.
//!
//! Branches (`DeliveryProofProduct::decode_receipt`):
//! - `BRANCH-PROOF-DECODE-FORM-MISMATCH@v2`: Condition: `self.form_descriptor != params.accepted_form` across all `12` `DeliveryProofFormDescriptor` variants. Decision: refuses unaccepted delivery-proof form descriptor ahead of wire decoding. Dependency: none. Outcome: returns `Err(DeliveryStatementsError::DeliveryProofFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`.
//! - `BRANCH-PROOF-DECODE-EMPTY-ENCODING`: Condition: `self.form_descriptor == params.accepted_form` and `self.encoding.is_empty()`. Decision: refuses zero-byte product buffer lacking the `1`-byte `DeliveryStatementsEncodingVersion` tag ahead of codec dispatch (`XA-01@v2`). Dependency: none. Outcome: returns `Err(DeliveryStatementsError::EmptyProductEncoding)`.
//! - `BRANCH-PROOF-DECODE-UNSUPPORTED-VERSION`: Condition: `self.form_descriptor == params.accepted_form`, `!self.encoding.is_empty()`, and `DeliveryStatementsEncodingVersion::try_from_wire_code(self.encoding[0])` fails (`0_u8` or `2_u8..=u8::MAX`). Decision: refuses unrecognized or unsupported leading encoding-version wire byte ahead of codec dispatch (`XA-01@v2`). Dependency: `DeliveryStatementsEncodingVersion::try_from_wire_code`. Outcome: returns `Err(DeliveryStatementsError::UnsupportedEncodingVersion { wire_code: self.encoding[0] })`.
//! - `BRANCH-PROOF-DECODE-CODEC-REFUSAL@v2`: Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `DeliveryStatementsEncodingVersion::V1` (`1_u8`), and `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` fails `EvmAbiCodec::decode_frame` under `params.accepted_form.schema()` (empty ABI body on `1`-byte `[1_u8]`, truncation, over-limit above `*ABI_BYTES`, non-canonical static words, dynamic offset/length/padding violations, or trailing bytes). Decision: delegates canonical `32`-byte-word EVM ABI validation to `EvmAbiCodec::decode_frame`. Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` from [`canonical_codec::evm_abi`]. Outcome: returns `Err(DeliveryStatementsError::CanonicalCodec(error))` unchanged.
//! - `BRANCH-PROOF-DECODE-HEADER-OR-PURPOSE-REFUSAL@v2`:
//!   Condition: `&self.encoding[ENCODING_VERSION_TAG_BYTES..]` decodes under `DeliveryStatementsEncodingVersion::V1` via `EvmAbiCodec::decode_frame`, and leading `statement_version`, `verifier_form` (`1_u8..=8_u8`), or `purpose` wire code is unrecognized, disagrees with `params.accepted_form`, or `!params.accepted_form.admits_purpose(purpose)`.
//!   Decision: refuses unrecognized wire codes, descriptor-contradicting proof headers (including `Cat5`/`Cat3` disagreements), or disallowed `DeliveryPurpose` (including `Grant` on `AlternativeDConjunctive*` under `IdentityScope::Entitlement`) (`CR-09@v2`, `S32@v2`, `XA-01@v2`).
//!   Dependency: `DeliveryStatementVersion::try_from_wire_code`, `VerifierForm::try_from_wire_code`, `DeliveryPurpose::try_from_wire_code`, and `DeliveryProofFormDescriptor::admits_purpose`.
//!   Outcome: returns `Err(DeliveryStatementsError)` (`UnknownU16WireCode`, `UnknownU8WireCode`, `DeliveryStatementVersionMismatch`, `VerifierFormMismatch`, `HolderAssistedGrantRefusedForEntitlementScope`, or `PurposeDisallowedForForm`).
//! - `BRANCH-PROOF-DECODE-DOMAIN-INVARIANT-REFUSAL@v2`:
//!   Condition: `V1` header validates, and `shared_t3_context_digest` is all-zero, any Schnorr scalar is all-zero or `>= scalar_modulus`, any `BN254` `G2` first message is all-zero or has a `32`-byte coordinate word `>= BN254_BASE_FIELD_MODULUS_BE`, any `Lnp22Ve` `E84` round digest (`Lnp22VeCat5*`, `Lnp22VeCat3*`, or `AlternativeDConjunctive*`) is all-zero or duplicated across rounds (scanned via `first_round.checked_add(1)`), or `abdlop_commitment_and_opening_bytes` is all-zero.
//!   Decision: receipt conformance check rejects degenerate, unreduced, or non-canonical proof material (`CR-09@v2`, `S32@v2`, `XA-01@v2`).
//!   Dependency: `usize::checked_add`.
//!   Outcome: returns `Err(DeliveryStatementsError)` naming the specific violated proof invariant.
//! - `BRANCH-PROOF-DECODE-STATEMENT-RELATION-REFUSAL@v2`:
//!   Condition: standalone `V1` proof conformance passes, `params.expected_statement` is `Some(statement)`, and `statement.form_descriptor().expected_proof_form() != params.accepted_form` (including cross-category `(UnchainedLnp22Cat5*, Lnp22VeCat3*)` and `(UnchainedLnp22Cat3*, Lnp22VeCat5*)` pairs), `statement.decode_receipt(...)` fails, `statement_view.purpose() != proof_view.purpose()`, or (on `AlternativeDConjunctive*`) `statement_view.shared_t3_context_digest() != proof_view.shared_t3_context_digest()`.
//!   Decision: enforces cross-product `(DeliveryStatementProduct, DeliveryProofProduct)` form, NIST category, purpose, and `Alternative D` shared `T3` context-digest agreement (`CD-01@v2`, `CD-02@v2`, `CR-09@v2`, `S32@v2`).
//!   Dependency: `DeliveryStatementProduct::form_descriptor`, `DeliveryStatementFormDescriptor::expected_proof_form`, and `DeliveryStatementProduct::decode_receipt`.
//!   Outcome: propagates `statement`'s `DeliveryStatementsError` if `statement` fails receipt conformance, or returns `Err(DeliveryStatementsError::StatementProofRelationMismatch)`.
//! - `BRANCH-PROOF-DECODE-VALID@v2`:
//!   Condition: `self.form_descriptor == params.accepted_form`, standalone `V1` proof conformance succeeds, and any supplied `params.expected_statement` decodes cleanly with matching `expected_proof_form()`, `purpose()`, and `shared_t3_context_digest()`.
//!   Decision: constructs the matching `DeliveryProofView` variant across all `12` closed proof forms.
//!   Dependency: `ICanonicalWordCodec::decode_frame` on `EvmAbiCodec` and `DeliveryStatementProduct::decode_receipt` (when `expected_statement` is `Some`).
//!   Outcome: returns `Ok(DeliveryProofView)`.
//!
//! Branches (`DeliveryStatementProduct::form_descriptor`, `DeliveryProofProduct::form_descriptor`):
//! - `BRANCH-PRODUCT-INSPECT-FORM-DESCRIPTOR@v2`: Condition: either owned product wrapper is borrowed by shared reference for pre-decode family `acceptance` or receipt checking. Decision: reads private `form_descriptor` (`16` statement forms or `12` proof forms) by value without exposing private `encoding` bytes. Dependency: none. Outcome: returns the wrapper's closed `*FormDescriptor`.
//!
//! Branches (`DeliveryStatementProduct::keyed_digest`, `DeliveryProofProduct::keyed_digest`):
//! - `BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-EXCEEDS-MAX`: Condition: `params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`). Decision: refuses oversized caller context ahead of assembling the domain-separated transcript buffer. Dependency: none. Outcome: returns `Err(DeliveryStatementsError::DigestContextExceedsMaximum { actual_bytes: params.context.len(), max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-TRANSCRIPT-OVERFLOW`:
//!   Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES`, and checked transcript or chunk length framing converts `context_bytes`, `encoding_bytes`, or `chunk_index` via `u32::try_from` or sums `PRODUCT_DIGEST_HEADER_BYTES`, `PRODUCT_DIGEST_LENGTH_PREFIX_BYTES`, digest, chunk, and context byte lengths via `usize::checked_add`, and any conversion or addition overflows `u32` or `usize` (zero numeric `as`, zero bare `+`).
//!   Decision: checked `u32::try_from` conversion and `usize::checked_add` sizing refuse overflowing chunk or outer transcript dimensions ahead of buffer allocation or `SecretWrapper::keyed_digest` invocation.
//!   Dependency: `u32::try_from` and `usize::checked_add`.
//!   Outcome: returns `Err(DeliveryStatementsError::DigestTranscriptLengthOverflow { context_bytes, encoding_bytes })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL@v2`: Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES`, checked `u32::try_from` and `usize::checked_add` transcript and chunk sizing succeed, and `params.secret.keyed_digest(...)` rejects `params.digest_key` (empty or exceeding `MAX_DIGEST_KEY_BYTE_LENGTH`). Decision: delegates `KMAC256` key-bound validation to `SecretWrapper::keyed_digest` without reading raw secret bytes. Dependency: `u32::try_from`, `usize::checked_add`, and `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`]. Outcome: returns `Err(DeliveryStatementsError::SecretWrapper(error))` carrying `SecretWrapperError` unchanged.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS@v2`:
//!   Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES`, checked `u32::try_from` and `usize::checked_add` transcript and chunk sizing succeed, and `params.digest_key` satisfies `SecretWrapper::keyed_digest` bounds.
//!   Decision: folds `32_768`-byte slices of `self.encoding` via `SecretWrapper::keyed_digest` under `DELIVERY_STATEMENTS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION` over `encoding_len_u32.to_le_bytes() || chunk_index_u32.to_le_bytes() || prev_digest || chunk` into `encoding_digest`, then frames injective transcript `[product_kind_tag, self.form_descriptor.wire_code()] || context_len_u32.to_le_bytes() || params.context || encoding_len_u32.to_le_bytes() || encoding_digest` under `DELIVERY_STATEMENTS_KEYED_DIGEST_CUSTOMIZATION` for a `64`-byte `NIST SP 800-185` `KMAC256` digest without exposing raw secret bytes or private `encoding` bytes.
//!   Dependency: `u32::try_from`, `usize::checked_add`, and `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Ok(KeyedDigest)`.
//!
//! Branches (`DeliveryStatementsError::fmt` for `std::fmt::Display`, `DeliveryStatementsError::source` for `std::error::Error`, and `#[cfg(any(test, feature = "test-support"))]` `DeliveryStatementsConformanceError`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`:
//!   Condition: any `DeliveryStatementsError` variant (or `DeliveryStatementsConformanceError` variant under `#[cfg(any(test, feature = "test-support"))]`) is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings, wire codes, interval numbers, round indices, byte lengths, conformance check names, or inner error messages with zero raw payload or secret bytes.
//!   Dependency: `<Identifier>::name` and inner error `Display` implementations.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`:
//!   Condition: `self` is `DeliveryStatementsError::CanonicalCodec(inner)`, `DeliveryStatementsError::SecretWrapper(inner)`, `DeliveryStatementsError::DeploymentIdentity(inner)`, `DeliveryStatementsError::MerkleCommitment(inner)`, `DeliveryStatementsError::KeyCommitment(inner)`, `DeliveryStatementsError::CredentialForms(inner)`, or `DeliveryStatementsError::EnvelopeForms(inner)` (or `DeliveryStatementsConformanceError::ValidSampleDecodeFailed { error, .. }` under `#[cfg(any(test, feature = "test-support"))]`) queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` surfaces the carried callee error reference intact as the underlying error source.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)` (or `Some(error)`).
//! - `BRANCH-ERROR-SOURCE-NONE`:
//!   Condition: `self` is any direct versioned-encoding, domain, digest-bound, transcript-overflow, form-resolution, width, purpose-transition, sub-frame, or proof-invariant `DeliveryStatementsError` variant (or direct `DeliveryStatementsConformanceError` variant `NonDeterministicReencode`, `EntitlementScopeGrantViolation`, or `MalformedOrMismatchedSampleAccepted` under `#[cfg(any(test, feature = "test-support"))]`) originating in `delivery_statements` and queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` identifies zero underlying callee source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`arb_*`, `arb_malformed_*`, `arb_related_*`, `arb_mismatched_*`, and `run_delivery_statements_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-PROPTEST-VALID-FORM-AND-RELATION-BUILDERS@v2`:
//!   Condition: caller requests a `proptest` strategy for any closed `DeliveryStatementFormDescriptor` (`1..=16`, including Category 5 and Category 3 `UnchainedLnp22*`), `DeliveryProofFormDescriptor` (`1..=12`, including Category 5 and Category 3 `Lnp22Ve*`), all variants, or relational `(DeliveryStatementProduct, DeliveryProofProduct)` pairs.
//!   Decision: composes deterministic boundary-extreme and seeded interior value strategies (covering `Mint`/`Resale`/`Grant`/`Replacement` interval transitions, `EvmBytes20`+`EvmUint256` and `ProtocolBytes64`+`ProtocolBytes64` widths, curve-reduced `1..modulus` scalars and `EIP-197` `BN254` `G2` coordinates, Category 5 and Category 3 `Lnp22Ve` `Regime B`/`Regime A` bounds, and matching `shared_t3_context_digest` bindings) encoded exclusively through `DeliveryStatementProduct::try_new` and `DeliveryProofProduct::try_new` with `DeliveryStatementsEncodingVersion::V1` framing.
//!   Dependency: `DeliveryStatementProduct::try_new` and `DeliveryProofProduct::try_new`.
//!   Outcome: returns `DeliveryStatementProductStrategy`, `DeliveryProofProductStrategy`, or `RelatedDeliveryStatementProofPairStrategy` whose emitted instances and `(statement, proof)` pairs all pass `decode_receipt`.
//! - `BRANCH-PROPTEST-MALFORMED-AND-MISMATCHED-GENERATORS@v2`:
//!   Condition: caller requests a shrinking malformed-encoding `proptest` strategy for any statement or proof form descriptor, or a mismatched `(DeliveryStatementProduct, DeliveryProofProduct)` pair strategy.
//!   Decision: composes empty `Vec<u8>` encodings, unsupported `DeliveryStatementsEncodingVersion` wire codes (`0_u8`, `2_u8..=u8::MAX`), `V1`-prefixed `arb_malformed_evm_abi_bytes` wire corruptions from [`canonical_codec::evm_abi`] (including `1`-byte `[1_u8]` empty-ABI frames), and unsupported `EnvelopeFormsEncodingVersion` wire codes on embedded sub-frames,
//!   alongside domain-invariant and cross-field corruptions (unknown/mismatched wire codes, cross-category `Cat5`/`Cat3` disagreements, `Grant` under `IdentityScope::Entitlement`, zero `chain_id`/expiry/digests, interior `21..=63`-byte principal or `33..=63`-byte entitlement slices, mismatched widths, invalid purpose transitions, non-canonical sub-frames, mismatched `suite_id`/`parameter_set_digest`, replayed `E_o == E_n`, zero or `>= modulus` scalars/`G2` coordinates, zero/duplicate `E84` round digests, zeroed `ABDLOP` bytes, and mismatched statement/proof forms, categories, purposes, or `shared_t3_context_digest` values).
//!   Dependency: `arb_malformed_evm_abi_bytes` from [`canonical_codec::evm_abi`].
//!   Outcome: returns `DeliveryStatementProductStrategy`, `DeliveryProofProductStrategy`, or `RelatedDeliveryStatementProofPairStrategy` emitting shrinking malformed instances or mismatched pairs refused by `decode_receipt`.
//! - `BRANCH-FORM-CONFORMANCE-VIOLATION@v2`:
//!   Condition: persisted regression replay or seeded `proptest` execution in `run_delivery_statements_conformance` encounters a valid-form `V1` sample or related `(statement, proof)` pair rejected by `decode_receipt`, a non-deterministic re-encoding, a `CD-08@v2` `IdentityScope::Entitlement` grant-refusal violation, or a malformed-encoding or mismatched-relation sample accepted by `decode_receipt`.
//!   Decision: replays `payload.regression_cases` and `FileFailurePersistence::SourceParallel("proptest-regressions")` fixtures ahead of new seeded cases, shrinking and persisting `Box<DeliveryStatementsRegressionCase>` inside the package before returning a typed thread-safe conformance error naming the violated `DeliveryStatementsConformanceCheck`.
//!   Dependency: `DeliveryStatementProduct::try_new`, `DeliveryStatementProduct::decode_receipt`, `DeliveryProofProduct::try_new`, `DeliveryProofProduct::decode_receipt`, `arb_*`, and `arb_malformed_*`.
//!   Outcome: returns `Err(DeliveryStatementsConformanceError)`.
//! - `BRANCH-FORM-CONFORMANCE-SUCCESS@v2`:
//!   Condition: every replayed regression fixture, boundary fixture, seeded `proptest` sample, and related `(statement, proof)` pair across all `16` `DeliveryStatementFormDescriptor` variants and all `12` `DeliveryProofFormDescriptor` variants passes `decode_receipt` round-trip and `CD-08@v2` `IdentityScope::Entitlement` scope conformance, and every shrinking malformed-encoding and mismatched-relation sample fails `decode_receipt`.
//!   Decision: records total verified cases across all statement, proof, and relational checks.
//!   Dependency: `DeliveryStatementProduct::try_new`, `DeliveryStatementProduct::decode_receipt`, `DeliveryProofProduct::try_new`, `DeliveryProofProduct::decode_receipt`, `arb_*`, and `arb_malformed_*`.
//!   Outcome: returns `Ok(DeliveryStatementsConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across all delivery-statement identifiers, form descriptors, and conformance checks):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `DeliveryStatementsDomain`, `DeliveryStatementsEncodingVersion`, `VerifierForm`, `DeliveryStatementVersion`, `DeliveryPurpose`, `DeliveryStatementFormDescriptor`, `DeliveryProofFormDescriptor`, or `#[cfg(any(test, feature = "test-support"))]` `DeliveryStatementsConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`. Decision: derived `Ord` orders every closed set strictly in ascending declaration and `wire_code` order matching its `ALL` slice. Dependency: none. Outcome: `ALL` is strictly ascending under `Ord` and `wire_code`, and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod common_and_digest;
mod descriptors;
mod descriptors_proof_and_views;
mod descriptors_views;
mod error_fmt;
mod identifiers;
mod interface;
mod interface_error;
mod interface_products;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_fixtures;
#[cfg(any(test, feature = "test-support"))]
mod mock_helpers;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed_proofs;
#[cfg(any(test, feature = "test-support"))]
mod mock_proofs;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_proofs;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_statements;
mod products_proof;
mod products_proof_decode;
mod products_statement;
mod products_statement_decode;
mod subframes;
mod subframes_encode;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_diagnostics;
#[cfg(test)]
mod test_form_descriptors;
#[cfg(test)]
mod test_form_schemas;
#[cfg(test)]
mod test_proof;
#[cfg(test)]
mod test_proof_decode;
#[cfg(test)]
mod test_statement_decode;
#[cfg(test)]
mod test_statement_encode;
#[cfg(test)]
mod test_statement_encode_transitions;

pub use self::interface::{
    BLS12_381_SCALAR_MODULUS_BE, BN254_BASE_FIELD_MODULUS_BE, BN254_G2_FIRST_MESSAGE_COUNT,
    BN254_SCALAR_MODULUS_BE, CHAINED_SCHNORR_BLS12_381_MINT_STATEMENT_MAX_ABI_BYTES,
    CHAINED_SCHNORR_BLS12_381_MINT_STATEMENT_MAX_ENCODED_BYTES,
    CHAINED_SCHNORR_BLS12_381_TRANSFER_STATEMENT_MAX_ABI_BYTES,
    CHAINED_SCHNORR_BLS12_381_TRANSFER_STATEMENT_MAX_ENCODED_BYTES,
    CHAINED_SCHNORR_BN254_MINT_STATEMENT_MAX_ABI_BYTES,
    CHAINED_SCHNORR_BN254_MINT_STATEMENT_MAX_ENCODED_BYTES,
    CHAINED_SCHNORR_BN254_TRANSFER_STATEMENT_MAX_ABI_BYTES,
    CHAINED_SCHNORR_BN254_TRANSFER_STATEMENT_MAX_ENCODED_BYTES,
    DELIVERY_STATEMENTS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
    DELIVERY_STATEMENTS_KEYED_DIGEST_CUSTOMIZATION, DeliveryFormSchemaReturn,
    DeliveryProofFormDescriptor, DeliveryProofFormDescriptorAdmissionReturn,
    DeliveryProofFormResolveReturn, DeliveryPurpose, DeliveryPurposeAdmissionReturn,
    DeliveryStatementFormDescriptor, DeliveryStatementFormDescriptorAdmissionReturn,
    DeliveryStatementFormResolveReturn, DeliveryStatementVersion,
    DeliveryStatementVersionAdmissionReturn, DeliveryStatementsDomain,
    DeliveryStatementsDomainAdmissionReturn, DeliveryStatementsEncodingVersion,
    DeliveryStatementsEncodingVersionAdmissionReturn, LNP22_FIAT_SHAMIR_ROUND_COUNT,
    MAX_ALTERNATIVE_D_MINT_STATEMENT_ABI_BYTES, MAX_ALTERNATIVE_D_MINT_STATEMENT_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_REGIME_A_MINT_PROOF_ABI_BYTES,
    MAX_ALTERNATIVE_D_REGIME_A_MINT_PROOF_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_REGIME_A_TRANSFER_PROOF_ABI_BYTES,
    MAX_ALTERNATIVE_D_REGIME_A_TRANSFER_PROOF_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_REGIME_B_MINT_PROOF_ABI_BYTES,
    MAX_ALTERNATIVE_D_REGIME_B_MINT_PROOF_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_REGIME_B_TRANSFER_PROOF_ABI_BYTES,
    MAX_ALTERNATIVE_D_REGIME_B_TRANSFER_PROOF_ENCODED_BYTES,
    MAX_ALTERNATIVE_D_TRANSFER_STATEMENT_ABI_BYTES,
    MAX_ALTERNATIVE_D_TRANSFER_STATEMENT_ENCODED_BYTES, MAX_LNP22_REGIME_A_PROOF_ABI_BYTES,
    MAX_LNP22_REGIME_A_PROOF_BYTES, MAX_LNP22_REGIME_A_PROOF_ENCODED_BYTES,
    MAX_LNP22_REGIME_B_PROOF_ABI_BYTES, MAX_LNP22_REGIME_B_PROOF_BYTES,
    MAX_LNP22_REGIME_B_PROOF_ENCODED_BYTES, MAX_UNCHAINED_LNP22_STATEMENT_ABI_BYTES,
    MAX_UNCHAINED_LNP22_STATEMENT_ENCODED_BYTES, MIN_ALTERNATIVE_D_ENVELOPE_ENCODED_BYTES,
    MIN_ALTERNATIVE_D_PUBLIC_KEY_ENCODED_BYTES, MIN_LNP22_REGIME_A_PROOF_BYTES,
    MIN_LNP22_REGIME_B_PROOF_BYTES, MIN_MLWE_ENVELOPE_ENCODED_BYTES,
    MIN_MLWE_PUBLIC_KEY_ENCODED_BYTES, SCHNORR_BN254_G2_FIRST_MESSAGE_MINT_PROOF_ABI_BYTES,
    SCHNORR_BN254_G2_FIRST_MESSAGE_MINT_PROOF_ENCODED_BYTES,
    SCHNORR_BN254_G2_FIRST_MESSAGE_TRANSFER_PROOF_ABI_BYTES,
    SCHNORR_BN254_G2_FIRST_MESSAGE_TRANSFER_PROOF_ENCODED_BYTES,
    SCHNORR_G2_DIRECT_MINT_PROOF_ABI_BYTES, SCHNORR_G2_DIRECT_MINT_PROOF_ENCODED_BYTES,
    SCHNORR_G2_DIRECT_TRANSFER_PROOF_ABI_BYTES, SCHNORR_G2_DIRECT_TRANSFER_PROOF_ENCODED_BYTES,
    SCHNORR_MINT_SCALAR_COUNT, SCHNORR_TRANSFER_SCALAR_COUNT, VerifierForm,
    VerifierFormAdmissionReturn,
};
pub use self::interface_error::DeliveryStatementsError;
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_error::{
    DeliveryProofProductStrategy, DeliveryStatementProductStrategy,
    DeliveryStatementsConformanceCheck, DeliveryStatementsConformanceDeps,
    DeliveryStatementsConformanceError, DeliveryStatementsConformanceFn,
    DeliveryStatementsConformanceParams, DeliveryStatementsConformancePayload,
    DeliveryStatementsConformanceReturn, DeliveryStatementsConformanceSuccessReturn,
    DeliveryStatementsProductSample, DeliveryStatementsRegressionCase,
    RelatedDeliveryStatementProofPair, RelatedDeliveryStatementProofPairStrategy,
};
pub use self::interface_products::{
    AlternativeDConjunctiveMintProofView, AlternativeDConjunctiveMintStatementView,
    AlternativeDConjunctiveTransferProofView, AlternativeDConjunctiveTransferStatementView,
    ChainedSchnorrMintStatementView, ChainedSchnorrTransferStatementView,
    DeliveryKeyedDigestReturn, DeliveryProofConstructorParams, DeliveryProofDecodeReceiptReturn,
    DeliveryProofProduct, DeliveryProofReceiptParams, DeliveryProofTryNewReturn, DeliveryProofView,
    DeliveryStatementCommonContext, DeliveryStatementConstructorParams,
    DeliveryStatementDecodeReceiptReturn, DeliveryStatementProduct, DeliveryStatementReceiptParams,
    DeliveryStatementTryNewReturn, DeliveryStatementView, Lnp22VeProofView,
    SchnorrBn254G2FirstMessageMintProofView, SchnorrBn254G2FirstMessageTransferProofView,
    SchnorrG2DirectMintProofView, SchnorrG2DirectTransferProofView, UnchainedLnp22StatementView,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AlternativeDConjunctiveMintStatementViewOverrides,
    AlternativeDConjunctiveTransferStatementViewOverrides,
    ChainedSchnorrMintStatementViewOverrides, ChainedSchnorrTransferStatementViewOverrides,
    DeliveryStatementCommonContextOverrides, DeliveryStatementConstructorParamsOverrides,
    DeliveryStatementReceiptParamsOverrides, UnchainedLnp22StatementViewOverrides,
    build_alternative_d_conjunctive_mint_statement_view,
    build_alternative_d_conjunctive_transfer_statement_view,
    build_chained_schnorr_mint_statement_view, build_chained_schnorr_transfer_statement_view,
    build_delivery_statement_common_context, build_delivery_statement_constructor_params,
    build_delivery_statement_product, build_delivery_statement_receipt_params,
    build_unchained_lnp22_statement_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::run_delivery_statements_conformance;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance_fixtures::{
    DeliveryStatementsConformanceDepsOverrides, DeliveryStatementsConformanceParamsOverrides,
    DeliveryStatementsConformancePayloadOverrides,
    DeliveryStatementsConformanceSuccessReturnOverrides, DeliveryStatementsRegressionCaseOverrides,
    build_delivery_statements_conformance_deps, build_delivery_statements_conformance_params,
    build_delivery_statements_conformance_payload,
    build_delivery_statements_conformance_success_return,
    build_delivery_statements_regression_case, mock_run_delivery_statements_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed::arb_malformed_delivery_statement_product;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed_proofs::{
    arb_malformed_delivery_proof_product, arb_mismatched_delivery_statement_proof_pair,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proofs::{
    AlternativeDConjunctiveMintProofViewOverrides,
    AlternativeDConjunctiveTransferProofViewOverrides, DeliveryProofConstructorParamsOverrides,
    DeliveryProofReceiptParamsOverrides, Lnp22VeProofViewOverrides,
    RelatedDeliveryStatementProofPairOverrides, SchnorrBn254G2FirstMessageMintProofViewOverrides,
    SchnorrBn254G2FirstMessageTransferProofViewOverrides, SchnorrG2DirectMintProofViewOverrides,
    SchnorrG2DirectTransferProofViewOverrides, build_alternative_d_conjunctive_mint_proof_view,
    build_alternative_d_conjunctive_transfer_proof_view, build_delivery_proof_constructor_params,
    build_delivery_proof_product, build_delivery_proof_receipt_params, build_lnp22_ve_proof_view,
    build_related_delivery_statement_proof_pair,
    build_schnorr_bn254_g2_first_message_mint_proof_view,
    build_schnorr_bn254_g2_first_message_transfer_proof_view,
    build_schnorr_g2_direct_mint_proof_view, build_schnorr_g2_direct_transfer_proof_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_proofs::{
    arb_delivery_proof_product, arb_delivery_proof_product_for_form,
    arb_related_delivery_statement_proof_pair, arb_related_delivery_statement_proof_pair_for_form,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_statements::{
    arb_delivery_statement_product, arb_delivery_statement_product_for_form,
};
