//! Chain-forms member identifier, classical-launch `Base` `evm` and post-quantum `Chain_PQ` `pq` identity, word-layout, statement-transcript, and explicit-nonce signed-intent form descriptors, chain-canonical transcript boundary products, stage plan parameters, and static member declarations over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!
//! This leaf family-port folder owns the concrete-independent selection, form-descriptor, chain-canonical transcript product, plan-parameter, and static declaration surface of `chain-forms-port`, with zero process-boundary, concrete, vendor, or algebraic-capability types on the port.
//! It binds `SecretWrapper` and `KMAC256` `KeyedDigest` fingerprinting from [`boundary_wrappers::secret_wrapper`], move-only `SingleUseWrapper` custody expectations from [`boundary_wrappers::single_use_wrapper`], and `20`-byte EVM versus `64`-byte `Chain_PQ` (`LC04`) `PrincipalId` and `EntitlementId` forms from [`protocol_products::deployment_identity`].
//! It further binds Option C1 `CT-MERKLE-512-4K-V1` and deployment-scoped `MerkleRoot` commitments from [`protocol_products::merkle_commitment`], `uint16` `SignatureSchemeId` and `ML-DSA-87` `PqKeyCommitment` / `DidDocumentAnchor` forms from [`protocol_products::key_commitment`], and `AlgebraicCapabilityChoice`, `CredentialForm`, and `IdentityScope` forms from [`protocol_products::credential_forms`].
//! For transcripts and intents, it binds recipient registration `PopStatementFormDescriptor` forms from [`protocol_products::envelope_and_pop_forms`], `ChainedSchnorr`, `UnchainedLnp22`, and `AlternativeDConjunctive` (`S32`) `DeliveryStatementFormDescriptor` forms from [`protocol_products::delivery_statements`], `CAIP-2` (`BS32`) explicit-`IntentNonce` (`LC-13`, `X33`) forms from [`protocol_products::intent_and_voucher_forms`], and `SuiteChainFormsIdentifier` from [`protocol_products::compatibility_suite`].
//!
//! Requirements:
//! - `CR-09`
//! - `LC-13`
//! - `LC04`
//! - `BS32`
//! - `BS33`
//! - `S32`
//! - `X33`
//!
//! Architectural surface and owned types (with zero shared prefix or suffix across every closed enum's variants):
//! - Width, word-layout, domain-separation, and product-ceiling constants:
//!   - Reused upstream framing, identity, commitment, and intent constants: `ENCODING_VERSION_TAG_BYTES` (`1`, leading `u8` additive encoding-version discriminant), `EVM_PRINCIPAL_ID_BYTES` (`20`), `EVM_UINT256_ENTITLEMENT_ID_BYTES` (`32`), `BYTES64_IDENTIFIER_BYTES` (`64`), `PRODUCT_DIGEST_HEADER_BYTES` (`2`), `PRODUCT_DIGEST_LENGTH_PREFIX_BYTES` (`4`), `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`), and `ProductKeyedDigestParams` from [`protocol_products::deployment_identity`]; `MERKLE_ROOT_BYTE_LENGTH` (`64`) from [`protocol_products::merkle_commitment`]; `ML_DSA_87_SIGNATURE_BYTES` (`4_627`) from [`protocol_products::key_commitment`]; and `EIP712_HASH_BYTES` (`32`), `MIN_INTENT_CALL_PAYLOAD_BYTES` (`1`), `MAX_INTENT_CALL_PAYLOAD_BYTES` (`1_572_864`), `SIGNED_INTENT_DOMAIN_TAG`, and `CHAIN_PQ_SIGN_INTENT_WALLET_METHOD` (`"ct_signIntent"`) from [`protocol_products::intent_and_voucher_forms`].
//!   - Canonical word-layout and transcript-digest widths (`BS33`, `LC04`): `EVM_WORD_BYTES` (`32`, `256`-bit big-endian canonical EVM word width on `Base`), `PQ_QRVM_WORD_BYTES` (`64`, `512`-bit big-endian canonical `QRVM` stack/ABI word width on `Chain_PQ`), `EVM_TRANSCRIPT_DIGEST_BYTES` (`32`, `256`-bit `keccak256` transcript, `EIP-712` signing, and `evm` `unsigned_txid` digest width), and `PQ_TRANSCRIPT_DIGEST_BYTES` (`64`, `512`-bit `cSHAKE256-512` transcript, `Chain_PQ` `unsigned_intent_digest`, `pq` `unsigned_txid`, and `Alternative D` `shared_t3_context_digest` width).
//!   - Domain-separation and `KMAC256` customization tags: `CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG` (`b"CT-CHAIN-STATEMENT-TR-V1"`, `24` bytes isolating delivery and recipient PoP transcripts), `CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG` (`b"CT-CHAIN-INTENT-TR-V1"`, `21` bytes isolating unsigned intent signing and `X33` `txid` transcripts), `CHAIN_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION` (`b"chaintorrent.chain-forms.encoding-chunk.v1"`), and `CHAIN_FORMS_KEYED_DIGEST_CUSTOMIZATION` (`b"chaintorrent.chain-forms.digest.v1"`, folding encodings above `32_768` bytes in `32_768`-byte chunks within `SecretWrapper`'s `65_536`-byte context ceiling from [`boundary_wrappers::secret_wrapper`]).
//!   - Canonical wire and `1`-byte-versioned product byte ceilings (multiples of `32` and `64` bounding untrusted pre-parse allocation strictly below `4 MiB` while enclosing `366_369`-byte `Alternative D` transfer statements with fixed metadata headers and paired `1_572_864`-byte `Chain_PQ` `txMaxSize` `call_payload` plus `1_573_504`-byte `canonical_unsigned_transcript_bytes` slices): `MIN_STATEMENT_TRANSCRIPT_WIRE_BYTES` (`64`), `MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES` (`524_288`), `MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES` (`526_336`), `MIN_INTENT_TRANSCRIPT_WIRE_BYTES` (`64`), `MAX_INTENT_TRANSCRIPT_WIRE_BYTES` (`1_573_504`), and `MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES` (`3_148_416`).
//! - Closed domain, encoding-version, member-selection, word-layout, and transcript-kind identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, total lowercase snake-case `const fn name(self) -> &'static str`, boundary text admission `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused so zeroed memory and ABI zero-padding never alias a valid variant), and boundary wire-code admission `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named two-arm `*AdmissionReturn` (`Result<Self, ChainFormsDeclarationError>`):
//!   - `ChainFormsDomain` (`ChainFormsDomainAdmissionReturn`; `Domain`, `EncodingVersion`, `MemberIdentifier`, `WordLayout`, `IdentityForm`, `StatementTranscriptKind`, `DeliveryTranscriptForm`, `PopTranscriptForm`, `StatementTranscriptForm`, `IntentTranscriptForm`, `OperationKind`, spellings `"domain"` through `"chain_forms_operation_kind"`, wire codes `1_u8..=11_u8`) typing unknown-spelling and unknown-wire-code refusals without carrying closed-set domain names as text.
//!   - `ChainFormsEncodingVersion` (`ChainFormsEncodingVersionAdmissionReturn`; `V1`, spelling `"v1"`, wire code `1_u8`) identifying the additive private canonical encoding version prepended ahead of `ChainStatementTranscriptProduct` and `ChainIntentTranscriptProduct` frames.
//!   - `ChainFormsIdentifier` (`ChainFormsIdentifierAdmissionReturn`; `Evm`, `Pq`, spellings `"evm"` and `"pq"`, wire codes `1_u8` and `2_u8`), exposing bijective `const fn to_suite_chain_forms(self) -> SuiteChainFormsIdentifier` and `const fn from_suite_chain_forms(suite_id: SuiteChainFormsIdentifier) -> Self` over [`protocol_products::compatibility_suite`]:
//!     - Form and layout projections: `const fn word_layout(self) -> ChainWordLayout`, `const fn identity_form(self) -> ChainIdentityFormDescriptor`, `const fn principal_form(self) -> PrincipalIdFormDescriptor`, `const fn entitlement_form(self) -> EntitlementIdFormDescriptor`, `const fn caip2_namespace(self) -> Caip2ChainNamespace`, `const fn signed_intent_form(self) -> SignedIntentFormDescriptor`, `const fn intent_transcript_form(self) -> ChainIntentTranscriptFormDescriptor`, and `const fn claim_voucher_form(self) -> ClaimVoucherFormDescriptor`.
//!     - Capability and signer predicates: `const fn admits_capability_choice(self, capability_choice: AlgebraicCapabilityChoice) -> bool` (refusing standalone classical `Bls12_381` and `Bn254` on `Pq`), `const fn admits_compatibility_statement_form(self, statement_form: CompatibilityStatementFormDescriptor) -> bool`, and `const fn admits_intent_signer_scheme(self, scheme_id: SignatureSchemeId, action_kind: IntentActionKind) -> bool` (enforcing `ML-DSA-87`-only authority on `RotatePqKeyCommitment` across both chains and across all `Pq` actions per `BS32` and `X33`).
//!   - `ChainWordLayout` (`ChainWordLayoutAdmissionReturn`; `EvmWords256`, `PqWords512`, spellings `"evm_words_256"` and `"pq_words_512"`, wire codes `1_u8` and `2_u8`), exposing `const fn word_bytes(self) -> usize` (`32` vs `64`), `const fn transcript_digest_bytes(self) -> usize` (`32` vs `64`), `const fn chain_forms_identifier(self) -> ChainFormsIdentifier`, and `const fn is_word_aligned(self, byte_length: usize) -> bool` via overflow-free `byte_length >= self.word_bytes()` and `byte_length.checked_rem(self.word_bytes()) == Some(0)` (`BS33`).
//!   - `StatementTranscriptKind` (`StatementTranscriptKindAdmissionReturn`; `DeliverySettlement`, `RecipientPopRegistration`, spellings `"delivery_settlement"` and `"recipient_pop_registration"`, wire codes `1_u8` and `2_u8`).
//!   - `ChainFormsOperationKind` (`ChainFormsOperationKindAdmissionReturn`; `DerivePrincipal`, `EncodeStatementTranscript`, `EncodeUnsignedIntentTranscript`, `AssembleSignedIntent`, `ExtractSignedIntentTranscript`, spellings `"derive_principal"`, `"encode_statement_transcript"`, `"encode_unsigned_intent_transcript"`, `"assemble_signed_intent"`, `"extract_signed_intent_transcript"`, wire codes `1_u8..=5_u8`).
//! - Closed bounded form descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), computable strictly from member selection, input form descriptors, and plan parameters with zero runtime payload values, each exposing `ALL` in strictly ascending `Ord` and `wire_code` order, `const fn name(self) -> &'static str`, `try_from_name(name: &str)` (`TryFrom<&str>`), distinct nonzero `const fn wire_code(self) -> u8` (`0_u8` reserved and refused), and `try_from_wire_code(wire_code: u8)` (`TryFrom<u8>`) returning its named two-arm `*AdmissionReturn` (`Result<Self, ChainFormsDeclarationError>`):
//!   - `ChainIdentityFormDescriptor` (`ChainIdentityFormDescriptorAdmissionReturn`; `EvmBytes20`, `PqBytes64Native`, spellings `"chain_identity_evm_bytes20_account"` and `"chain_identity_pq_bytes64_native_account"`, wire codes `1_u8` and `2_u8`), exposing `chain_forms_identifier`, `word_layout`, `output_principal_form` (`EvmBytes20` `20` B vs `ProtocolBytes64` `64` B `LC04`), `output_entitlement_form` (`EvmUint256` `32` B vs `ProtocolBytes64` `64` B), `principal_byte_width`, `requires_handshake_key_commitment_slot` (`true` on `EvmBytes20`, `false` on `PqBytes64Native`), `required_pq_anchor_form` (`PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor`), and `admits_did_anchor_form`.
//!   - `ChainDeliveryTranscriptFormDescriptor` (`ChainDeliveryTranscriptFormDescriptorAdmissionReturn`; `EvmChainedSchnorr` at `1_u8`, `EvmUnchainedLnp22` at `2_u8`, `EvmAlternativeDConjunctive` at `3_u8`, `PqUnchainedLnp22` at `4_u8`, `PqAlternativeDConjunctive` at `5_u8`, spellings `"delivery_transcript_*"`, wire codes `1_u8..=5_u8`), omitting any standalone classical `Pq` Schnorr variant so standalone pairing authority on `Chain_PQ` is unrepresentable (`CR-09`, `LC04`, `BS33`, `S32`):
//!     Exposes `chain_forms_identifier`, `word_layout`, `principal_form`, `entitlement_form`, `statement_version` (`ChainedSchnorr`, `UnchainedLnp22`, `AlternativeDConjunctive`), `carries_shared_t3_context_digest` (`true` on `*AlternativeDConjunctive`, `S32`), `admits_statement_form`, and `resolve(chain_forms: ChainFormsIdentifier, statement_form: DeliveryStatementFormDescriptor) -> ChainDeliveryTranscriptFormResolveReturn`, inheriting algebra, purpose, and `shared_t3_context_digest` presence from the `delivery_statement` input slot and word/addressing layout from `ChainFormsIdentifier`.
//!   - `ChainPopTranscriptFormDescriptor` (`ChainPopTranscriptFormDescriptorAdmissionReturn`; `EvmClassicalSchnorr` at `1_u8`, `EvmMlweT1ShortKey` at `2_u8`, `EvmAlternativeDDual` at `3_u8`, `PqMlweT1ShortKey` at `4_u8`, `PqAlternativeDDual` at `5_u8`, spellings `"pop_transcript_*"`, wire codes `1_u8..=5_u8`), exposing `chain_forms_identifier`, `word_layout`, `principal_form`, `admits_pop_form`, and `resolve(chain_forms: ChainFormsIdentifier, pop_form: PopStatementFormDescriptor) -> ChainPopTranscriptFormResolveReturn` refusing off-chain `Q17g` pairwise device-pairing PoPs and standalone classical `Pq` PoPs.
//!   - `ChainStatementTranscriptFormDescriptor` (`ChainStatementTranscriptFormDescriptorAdmissionReturn`; `Delivery(ChainDeliveryTranscriptFormDescriptor)` at wire codes `1_u8..=5_u8` and `RecipientPop(ChainPopTranscriptFormDescriptor)` at wire codes `6_u8..=10_u8`, `ALL` of length `10`), exposing `kind`, `chain_forms_identifier`, `word_layout`, `principal_form`, `delivery_form`, and `pop_form`.
//!   - `ChainIntentTranscriptFormDescriptor` (`ChainIntentTranscriptFormDescriptorAdmissionReturn`; `EvmEip712` at `1_u8` and `PqMlDsa87` at `2_u8`, spellings `"intent_transcript_evm_eip712_unsigned"` and `"intent_transcript_pq_ml_dsa_87_unsigned"`), exposing `for_chain_forms`, `chain_forms_identifier`, `word_layout`, `principal_form`, `caip2_namespace` (`Eip155` vs `ChainPq`, `BS32`), `signed_intent_form` (`EvmEip712` vs `PqNativeMlDsa87`), `signing_digest_bytes` (`32` vs `64`), `txid_bytes` (`32` vs `64`), and `admits_signer_scheme` (`LC-13`, `BS32`, `BS33`, `X33`).
//! - Family-owned chain-canonical transcript boundary product wrappers (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`), each keeping `form_descriptor` and `1`-byte `ChainFormsEncodingVersion::V1`-prefixed deterministic big-endian fixed-slot / `u32`-length-prefixed `encoding: Vec<u8>` private (sized via checked `usize::checked_add` and `u32::try_from` with strict non-canonical padding and trailing-byte rejection, `BS33`):
//!   - `ChainStatementTranscriptProduct` (`ChainStatementTranscriptConstructorParams`, `ChainStatementTranscriptReceiptParams`, `ChainStatementTranscriptTryNewReturn`, `ChainStatementTranscriptDecodeReceiptReturn`, `ChainFormsKeyedDigestReturn`), constructed exclusively via `try_new`, read exclusively via `decode_receipt`, and fingerprinted via chunk-folded `keyed_digest(&self, params: ProductKeyedDigestParams<'_>)` over `SecretWrapper::keyed_digest`:
//!     - Delivery metadata and per-form views (exposing strictly form-declared fields with zero `Option` digest placeholders): `DeliveryTranscriptMetadataView` (`chain_id`, `suite_id`, `statement_form`, `verifier_form`, `credential_form`, `identity_scope`, `purpose`, `entitlement_contract`, `asset_root_scheme`, `asset_root`, `parameter_set_digest`, `source_entitlement`, `target_entitlement`, `old_interval`, `new_interval`, `author_principal`, `recipient_principal`, `recipient_pq_key_commitment`, `expiry_unix_seconds`).
//!     - Closed `ChainStatementTranscriptView` variants: `EvmChainedSchnorr(EvmStandardDeliveryTranscriptView)`, `EvmUnchainedLnp22(EvmStandardDeliveryTranscriptView)`, `EvmAlternativeDConjunctive(EvmConjunctiveDeliveryTranscriptView)` (binding non-zero `shared_t3_context_digest: [u8; 64]`, `S32`), `PqUnchainedLnp22(PqUnchainedDeliveryTranscriptView)`, `PqAlternativeDConjunctive(PqConjunctiveDeliveryTranscriptView)` (binding non-zero `shared_t3_context_digest: [u8; 64]`, `S32`), `EvmRecipientPop(EvmRecipientPopTranscriptView)`, and `PqRecipientPop(PqRecipientPopTranscriptView)`.
//!   - `ChainIntentTranscriptProduct` (`ChainIntentTranscriptConstructorParams`, `ChainIntentTranscriptReceiptParams`, `ChainIntentTranscriptTryNewReturn`, `ChainIntentTranscriptDecodeReceiptReturn`, `ChainFormsKeyedDigestReturn`), holding zero signature, signer-scheme, or signer-key-commitment bytes so `unsigned_txid` and replay keying remain strictly signature-byte-independent (`X33`):
//!     - Closed `ChainIntentTranscriptView` variants: `EvmEip712(EvmIntentTranscriptView)` (`caip2_chain_id`, `target_contract`, `acting_identity`, `action_kind`, `intent_nonce`, `expires_at_unix_seconds`, `call_payload`, `eip712_domain_separator`, `eip712_struct_hash`, `eip712_signing_digest`, `unsigned_txid`, `canonical_unsigned_transcript_bytes`) and `PqMlDsa87(PqIntentTranscriptView)` (replacing EIP-712 `32`-byte digests with `64`-byte `unsigned_intent_digest` and `64`-byte `unsigned_txid`, `LC04`, `BS32`, `BS33`, `X33`).
//!     - Exposes `form_descriptor`, `target_signed_intent_single_use_form(&self, declared_byte_length: usize) -> SingleUseFormDescriptor` (`SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::SignedIntent, declared_byte_length }` from [`boundary_wrappers::single_use_wrapper`]), `decode_receipt`, and chunk-folded `keyed_digest`.
//! - Stage plan parameters, operation slot descriptors, and static member declarations (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) consumed by `chain-forms-port/acceptance` and `plan-orchestrator`:
//!   - Closed optional-expectation descriptors (with zero `Option` fields): `HashCardFormExpectation` (`Unconstrained`, `Required(DeploymentHashCardFormDescriptor)`), `ContentTermsFormExpectation` (`Unconstrained`, `Required(ContentTermsFormDescriptor)`), `PaymentAssetFormExpectation` (`Unconstrained`, `Required(PaymentAssetIdFormDescriptor)`), and `DeploymentAllocationSlotExpectation` (`Absent`, `SingleUseAllocation(DeploymentIdFormDescriptor)`).
//!   - `ChainFormsPlanParams` (`expected_chain_forms`, `expected_caip2_namespace`, `expected_word_layout`, `expected_principal_form`, `expected_entitlement_form`, `release_compatibility_form`, `expected_settlement_tier_floor`, `expected_hash_card_form`, `expected_content_terms_form`, `expected_payment_asset_form`, `expected_claim_voucher_form`) with explicit constructor `ChainFormsPlanParams::for_identifier` and `validate(&self) -> ChainFormsPlanParamsValidateReturn`.
//!   - Operation input/output slot form descriptors: `ChainIdentityInputForms` (`EvmBytes20`, `PqBytes64Native`), `ChainStatementInputForms` (`DeliveryStatement`, `RecipientPopRegistration`), `ChainUnsignedIntentInputForms`, `ChainIntentSignerCommitmentForm` (`Handshake(HandshakeKeyCommitmentFormDescriptor)`, `PqAnchor(PqKeyCommitmentFormDescriptor)`), `ChainAssembleIntentInputForms`, `ChainFormsOperationInputForms`, and `ChainFormsOperationOutputForms`.
//!   - Effect, crash-repetition, and inner-selection metadata (each exposing `ALL`): `ChainFormsEffectPosture` (`PureStatelessTransform`, `performs_irreversible_effect == false`, zero finality mode), `ChainFormsCrashRepetition` (`PureDeterministicIdempotent`), and `ChainFormsInnerSelections` (`None`, zero inner family selections and zero dependency on signature concretes).
//!   - Static member declaration `ChainFormsDeclaration` (`EVM_CHAIN_FORMS_DECLARATION` and `PQ_CHAIN_FORMS_DECLARATION`) declaring accepted input slot forms and cross-slot capability/width/`CAIP-2`/`IntentCounter`/`ML-DSA-87`-authority relations as strictly ascending `&'static [...]` `const` tables with zero repeated elements, `PureStatelessTransform` effect posture, `PureDeterministicIdempotent` crash repetition, `can_raise_post_admission_refusal: true`, `ChainFormsDeclaration::for_identifier`, and `ChainFormsDeclaration::validate(&self) -> ChainFormsDeclarationValidateReturn`.
//! - Uniquely owned thread-safe error `ChainFormsDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes) covering boundary identifier/wire-code refusals, versioned framing/padding/trailing-byte refusals, form/width/word-alignment/`CAIP-2`/`X33`/`S32` invariant refusals, and upstream callee errors surfaced intact via `Error::source`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, `Option`-override builders (`*Overrides`, `build_*`) for every owned struct, `proptest` multi-sample form-builder strategies across all `10` `ChainStatementTranscriptFormDescriptor` and `2` `ChainIntentTranscriptFormDescriptor` variants and declared bounds, shrinking malformed-encoding generators, four-slot conformance runner `run_chain_forms_declaration_conformance` replaying persisted regression fixtures before seeded cases, and coverage-guided fuzz target `fuzz/fuzz_targets/declaration.rs`.
//!
//! Branches (`ChainFormsDomain::name`, `ChainFormsEncodingVersion::name`, `ChainFormsIdentifier::name`, `ChainWordLayout::name`, `StatementTranscriptKind::name`, `ChainFormsOperationKind::name`, and `wire_code`):
//! - `BRANCH-DOMAIN-IDENTIFIER-SPELLING-AND-WIRE-CODE`:
//!   Condition: any closed variant of `ChainFormsDomain` (`11` variants), `ChainFormsEncodingVersion` (`V1`), `ChainFormsIdentifier` (`Evm`, `Pq`), `ChainWordLayout` (`EvmWords256`, `PqWords512`), `StatementTranscriptKind` (`DeliverySettlement`, `RecipientPopRegistration`), or `ChainFormsOperationKind` (`5` variants) is queried via `name(self)` or `wire_code(self)`.
//!   Decision: exhaustive `match` with zero wildcard arms maps each variant to its distinct canonical lowercase snake-case `&'static str` spelling (`"evm"` and `"pq"` on `ChainFormsIdentifier`) or distinct nonzero `u8` wire code (`1_u8..=N`).
//!   Dependency: none.
//!   Outcome: returns the variant's exact `&'static str` spelling or nonzero `u8` wire code.
//!
//! Branches (`try_from_name`, `TryFrom<&str>`, `try_from_wire_code`, and `TryFrom<u8>` across closed identifiers):
//! - `BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-NAME`:
//!   Condition: boundary `name: &str` equals a declared variant's `name()` spelling in the target closed identifier enum.
//!   Decision: compares `name` against every member in `<Identifier>::ALL` via `<Identifier>::name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-NAME`:
//!   Condition: boundary `name: &str` matches no member in `<Identifier>::ALL` (including empty, uppercase, whitespace-padded, or unknown spellings).
//!   Decision: fails closed at the text intake boundary with the target identifier's `ChainFormsDomain` tag.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(ChainFormsDeclarationError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-DOMAIN-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` equals a declared variant's nonzero `wire_code()` in the target closed identifier enum.
//!   Decision: compares `wire_code` against every member in `<Identifier>::ALL` via `<Identifier>::wire_code`.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-DOMAIN-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE`:
//!   Condition: boundary `wire_code: u8` matches no member in `<Identifier>::ALL` (including reserved `0_u8` and out-of-range codes).
//!   Decision: fails closed at the wire intake boundary with the target identifier's `ChainFormsDomain` tag.
//!   Dependency: `<Identifier>::wire_code`.
//!   Outcome: returns `Err(ChainFormsDeclarationError::UnknownWireCode { domain, wire_code })`.
//!
//! Branches (`ChainFormsIdentifier` projections and capability/signer predicates):
//! - `BRANCH-MEMBER-IDENTIFIER-SUITE-AND-FORM-PROJECTIONS`:
//!   Condition: `ChainFormsIdentifier::Evm` or `ChainFormsIdentifier::Pq` is projected via `to_suite_chain_forms`, `from_suite_chain_forms`, `word_layout`, `identity_form`, `principal_form`, `entitlement_form`, `caip2_namespace`, `signed_intent_form`, `intent_transcript_form`, or `claim_voucher_form`.
//!   Decision: exhaustive `match` maps `Evm` bijectively to `(SuiteChainFormsIdentifier::Evm, ChainWordLayout::EvmWords256, ChainIdentityFormDescriptor::EvmBytes20, PrincipalIdFormDescriptor::EvmBytes20, EntitlementIdFormDescriptor::EvmUint256, Caip2ChainNamespace::Eip155, SignedIntentFormDescriptor::EvmEip712, ChainIntentTranscriptFormDescriptor::EvmEip712, ClaimVoucherFormDescriptor::BaseDualSigned)` and `Pq` bijectively to `(SuiteChainFormsIdentifier::ChainPq, ChainWordLayout::PqWords512, ChainIdentityFormDescriptor::PqBytes64Native, PrincipalIdFormDescriptor::ProtocolBytes64, EntitlementIdFormDescriptor::ProtocolBytes64, Caip2ChainNamespace::ChainPq, SignedIntentFormDescriptor::PqNativeMlDsa87, ChainIntentTranscriptFormDescriptor::PqMlDsa87, ClaimVoucherFormDescriptor::PqPureMlDsa87)` (`LC04`, `BS32`, `BS33`).
//!   Dependency: `SuiteChainFormsIdentifier` from [`protocol_products::compatibility_suite`], `PrincipalIdFormDescriptor` and `EntitlementIdFormDescriptor` from [`protocol_products::deployment_identity`], and `Caip2ChainNamespace`, `SignedIntentFormDescriptor`, and `ClaimVoucherFormDescriptor` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns the exact bijective identifier or form descriptor.
//! - `BRANCH-MEMBER-IDENTIFIER-CAPABILITY-AND-STATEMENT-ADMISSION`:
//!   Condition: `admits_capability_choice(self, capability_choice)` or `admits_compatibility_statement_form(self, statement_form)` is evaluated on `Evm` or `Pq`.
//!   Decision: exhaustive `match` admits all `5` `AlgebraicCapabilityChoice` variants and all `3` `CompatibilityStatementFormDescriptor` variants on `Evm`, while on `Pq` delegating capability admission to `SuiteChainFormsIdentifier::ChainPq.admits_capability_choice(capability_choice)` and refusing `CompatibilityStatementFormDescriptor::ClassicalPairingLaunch` so standalone classical pairing suites never enter `Chain_PQ`.
//!   Dependency: `SuiteChainFormsIdentifier::admits_capability_choice` and `CompatibilityStatementFormDescriptor` from [`protocol_products::compatibility_suite`], and `AlgebraicCapabilityChoice` from [`protocol_products::credential_forms`].
//!   Outcome: returns `true` when admitted for the selected chain-forms member and `false` otherwise.
//! - `BRANCH-MEMBER-IDENTIFIER-SIGNER-SCHEME-ROTATION-OR-PQ-GUARD`:
//!   Condition: `admits_intent_signer_scheme(self, scheme_id, action_kind)` is evaluated where `self == ChainFormsIdentifier::Pq` or `action_kind == IntentActionKind::RotatePqKeyCommitment`.
//!   Decision: delegates authority verification to `SignatureSchemeId::has_pq_rotation_and_migration_authority`, admitting `SignatureSchemeId::MlDsa87` alone and refusing `Secp256k1` and all non-`ML-DSA-87` schemes (`0` classical or non-`ML-DSA-87` rotation/migration or `Chain_PQ` native intent authority, `BS32`, `X33`).
//!   Dependency: `SignatureSchemeId::has_pq_rotation_and_migration_authority` from [`protocol_products::key_commitment`] and `IntentActionKind` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `true` for `SignatureSchemeId::MlDsa87` and `false` for all other `7` signature schemes.
//! - `BRANCH-MEMBER-IDENTIFIER-SIGNER-SCHEME-EVM-DEVICE-REGISTRY`:
//!   Condition: `admits_intent_signer_scheme(self, scheme_id, action_kind)` is evaluated where `self == ChainFormsIdentifier::Evm` and `action_kind != IntentActionKind::RotatePqKeyCommitment`.
//!   Decision: exhaustive `match` over all `8` `SignatureSchemeId` variants admits device-registry account signers on `Base` `ERC-1271` / `EIP-712` intents (`LC-13`).
//!   Dependency: `SignatureSchemeId` from [`protocol_products::key_commitment`] and `IntentActionKind` from [`protocol_products::intent_and_voucher_forms`].
//!   Outcome: returns `true`.
//!
//! Branches (`ChainWordLayout` projections and `ChainWordLayout::is_word_aligned`):
//! - `BRANCH-WORD-LAYOUT-WIDTH-PROJECTIONS`:
//!   Condition: `ChainWordLayout::EvmWords256` or `ChainWordLayout::PqWords512` is queried via `word_bytes`, `transcript_digest_bytes`, or `chain_forms_identifier`.
//!   Decision: exhaustive `match` maps `EvmWords256` to `(EVM_WORD_BYTES = 32, EVM_TRANSCRIPT_DIGEST_BYTES = 32, ChainFormsIdentifier::Evm)` and `PqWords512` to `(PQ_QRVM_WORD_BYTES = 64, PQ_TRANSCRIPT_DIGEST_BYTES = 64, ChainFormsIdentifier::Pq)` (`BS33`).
//!   Dependency: none.
//!   Outcome: returns the exact `usize` byte width or `ChainFormsIdentifier`.
//! - `BRANCH-WORD-LAYOUT-ALIGNMENT-CHECK`:
//!   Condition: `is_word_aligned(self, byte_length)` is evaluated for any `byte_length: usize`.
//!   Decision: verifies `byte_length >= self.word_bytes()` and `byte_length.checked_rem(self.word_bytes()) == Some(0)` without bare `%` arithmetic (`BS33`).
//!   Dependency: `ChainWordLayout::word_bytes` and `usize::checked_rem`.
//!   Outcome: returns `true` solely for positive exact word multiples (`32`-byte multiples on `EvmWords256`; `64`-byte multiples on `PqWords512`) and `false` for `0` or unaligned byte lengths.
//!
//! Branches (`ChainIdentityFormDescriptor`, `ChainDeliveryTranscriptFormDescriptor`, `ChainPopTranscriptFormDescriptor`, `ChainStatementTranscriptFormDescriptor`, and `ChainIntentTranscriptFormDescriptor`):
//! - `BRANCH-FORM-DESCRIPTOR-SPELLING-WIRE-CODE-AND-ADMISSION`:
//!   Condition: any closed form-descriptor enum is queried via `name`, `wire_code`, `try_from_name` (`TryFrom<&str>`), or `try_from_wire_code` (`TryFrom<u8>`).
//!   Decision: exhaustive `match` returns each variant's distinct lowercase snake-case `&'static str` spelling or nonzero `u8` wire code (`1_u8..=5_u8` on delivery/PoP, `1_u8..=10_u8` on `ChainStatementTranscriptFormDescriptor`, `1_u8..=2_u8` on identity/intent), and boundary intake admits matching spellings/codes or fails closed with `UnknownIdentifierName` or `UnknownWireCode` (including `0_u8`).
//!   Dependency: `<FormDescriptor>::name` and `<FormDescriptor>::wire_code`.
//!   Outcome: returns the exact `&'static str` / `u8`, `Ok(descriptor)` on known inputs, or `Err(ChainFormsDeclarationError::UnknownIdentifierName { .. })` / `Err(ChainFormsDeclarationError::UnknownWireCode { .. })` on unrecognized inputs.
//! - `BRANCH-FORM-DESCRIPTOR-LAYOUT-AND-SLOT-PROJECTIONS`:
//!   Condition: any closed form descriptor is queried for its chain-forms member, word layout, principal/entitlement widths, `CAIP-2` namespace, `DeliveryStatementVersion`, `shared_t3_context_digest` presence, target `SignedIntentFormDescriptor`, or compatibility predicate (`admits_did_anchor_form`, `admits_statement_form`, `admits_pop_form`, `admits_signer_scheme`).
//!   Decision: exhaustive `match` projects fixed deterministic properties from the closed descriptor variant alone without reading payload bytes (`LC04`, `BS32`, `BS33`, `S32`, `X33`).
//!   Dependency: `ChainFormsIdentifier` projections, `DeliveryStatementFormDescriptor` from [`protocol_products::delivery_statements`], and `PopStatementFormDescriptor` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns the exact projected identifier, `usize` width, `Option` sub-descriptor, or `bool`.
//! - `BRANCH-DELIVERY-TRANSCRIPT-FORM-RESOLVE-CLASSICAL-ON-PQ-REFUSED`:
//!   Condition: `ChainDeliveryTranscriptFormDescriptor::resolve(chain_forms, statement_form)` is called with `chain_forms == ChainFormsIdentifier::Pq` and `!chain_forms.admits_capability_choice(statement_form.capability_choice())` (`ChainedSchnorrBls12_381*` or `ChainedSchnorrBn254*`).
//!   Decision: refuses standalone classical pairing delivery-statement forms on `Chain_PQ` (`CR-09`, `S32`).
//!   Dependency: `ChainFormsIdentifier::admits_capability_choice` and `DeliveryStatementFormDescriptor::capability_choice` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `Err(ChainFormsDeclarationError::UnsupportedStatementFormForChain { chain_forms, statement_form })`.
//! - `BRANCH-DELIVERY-TRANSCRIPT-FORM-RESOLVE-ADMITTED`:
//!   Condition: `ChainDeliveryTranscriptFormDescriptor::resolve(chain_forms, statement_form)` is called with an admitted `(chain_forms, statement_form)` pair across `Evm` (`ChainedSchnorr`, `UnchainedLnp22`, `AlternativeDConjunctive`) or `Pq` (`UnchainedLnp22`, `AlternativeDConjunctive`).
//!   Decision: exhaustive `match` over `(chain_forms, statement_form.statement_version())` selects the unique `ChainDeliveryTranscriptFormDescriptor`.
//!   Dependency: `ChainFormsIdentifier::admits_capability_choice` and `DeliveryStatementFormDescriptor::statement_version` from [`protocol_products::delivery_statements`].
//!   Outcome: returns `Ok(ChainDeliveryTranscriptFormDescriptor)`.
//! - `BRANCH-POP-TRANSCRIPT-FORM-RESOLVE-PAIRWISE-REFUSED`:
//!   Condition: `ChainPopTranscriptFormDescriptor::resolve(chain_forms, pop_form)` is called with an off-chain `Q17g` pairwise device-pairing PoP form (`MlKem1024PairwiseDeviceBinding` or `MlKem1024P384PairwiseDeviceBinding`).
//!   Decision: checks `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra` over `pop_form.envelope_algebra()` and refuses pairwise device-pairing PoPs from on-chain recipient key registration transcripts.
//!   Dependency: `PopStatementFormDescriptor::envelope_algebra` and `EnvelopeAlgebraIdentifier::is_recipient_delivery_algebra` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(ChainFormsDeclarationError::PairwisePopDisallowedOnChain { pop_form })`.
//! - `BRANCH-POP-TRANSCRIPT-FORM-RESOLVE-CLASSICAL-ON-PQ-REFUSED`:
//!   Condition: `ChainPopTranscriptFormDescriptor::resolve(chain_forms, pop_form)` is called with `chain_forms == ChainFormsIdentifier::Pq` and `pop_form` equal to `SchnorrBls12_381Pop` or `SchnorrBn254Pop`.
//!   Decision: refuses standalone classical pairing recipient PoPs on `Chain_PQ`.
//!   Dependency: `PopStatementFormDescriptor::envelope_algebra` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(ChainFormsDeclarationError::UnsupportedPopFormForChain { chain_forms, pop_form })`.
//! - `BRANCH-POP-TRANSCRIPT-FORM-RESOLVE-ADMITTED`:
//!   Condition: `ChainPopTranscriptFormDescriptor::resolve(chain_forms, pop_form)` is called with a recipient delivery PoP form admitted on `chain_forms`.
//!   Decision: exhaustive `match` maps `(Evm, Schnorr*)` to `EvmClassicalSchnorr`, `(Evm, Mlwe*T1ShortKeyPop)` to `EvmMlweT1ShortKey`, `(Evm, AlternativeDDualPop)` to `EvmAlternativeDDual`, `(Pq, Mlwe*T1ShortKeyPop)` to `PqMlweT1ShortKey`, and `(Pq, AlternativeDDualPop)` to `PqAlternativeDDual`.
//!   Dependency: `PopStatementFormDescriptor::envelope_algebra` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(ChainPopTranscriptFormDescriptor)`.
//!
//! Branches (`ChainStatementTranscriptProduct::try_new`, `form_descriptor`, and `decode_receipt`):
//! - `BRANCH-STATEMENT-TRANSCRIPT-ENCODE-FORM-OR-SOURCE-MISMATCH`:
//!   Condition: `params.form_descriptor != params.view.form_descriptor()`, or the inner `statement_form` (with `verifier_form`, `credential_form`, `identity_scope`, and `purpose`) or `source_pop_form` fails `admits_statement_form`, `statement_form.admits_purpose(purpose)`, or `admits_pop_form`.
//!   Decision: refuses mismatched transcript form descriptors, disallowed `DeliveryPurpose` (including `Grant` under `IdentityScope::Entitlement`), off-chain `Q17g` pairwise PoPs, or classical pairing forms on `Chain_PQ` ahead of byte serialization (`CR-09`, `S32`).
//!   Dependency: `ChainStatementTranscriptView::form_descriptor`, `ChainDeliveryTranscriptFormDescriptor::admits_statement_form`, `DeliveryStatementFormDescriptor::admits_purpose` from [`protocol_products::delivery_statements`], and `ChainPopTranscriptFormDescriptor::admits_pop_form`.
//!   Outcome: returns `Err(ChainFormsDeclarationError::StatementTranscriptFormMismatch { .. })`, `Err(ChainFormsDeclarationError::UnsupportedStatementFormForChain { .. })`, `Err(ChainFormsDeclarationError::PurposeDisallowedForStatementForm { .. })`, `Err(ChainFormsDeclarationError::PairwisePopDisallowedOnChain { .. })`, or `Err(ChainFormsDeclarationError::UnsupportedPopFormForChain { .. })`.
//! - `BRANCH-STATEMENT-TRANSCRIPT-ENCODE-FIELD-OR-ALIGNMENT-REFUSAL`:
//!   Condition: descriptor and source form match, and `chain_id == 0`, `expiry_unix_seconds == 0` (on delivery forms), any upstream `CompatibilitySuiteId`, `PrincipalId`, `EntitlementId`, `IntervalIndex`, `ParameterSetDigest`, or `InitialMlDsa87Anchor` `PqKeyCommitment` fails `decode_receipt` under the chain's addressing widths (`20`/`32` B on `evm`; `64`/`64` B on `pq`, `LC04`), purpose entitlement/interval (`checked_add(1)`)/principal transitions fail, `transcript_digest` or `Alternative D` `shared_t3_context_digest` (`S32`) is all-zero, or `canonical_transcript_bytes` is all-zero, outside `MIN_STATEMENT_TRANSCRIPT_WIRE_BYTES..=MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES`, or fails `word_layout.is_word_aligned(len)` (`BS33`).
//!   Decision: enforces chain-addressing widths, non-zero commitments/digests, checked delivery-interval transitions, and `32`-byte `evm` / `64`-byte `pq` `QRVM` word alignment before constructing the product encoding.
//!   Dependency: `CompatibilitySuiteId::decode_receipt`, `PrincipalId::decode_receipt`, `EntitlementId::decode_receipt`, `IntervalIndex::decode_receipt`, and `ParameterSetDigest::decode_receipt` from [`protocol_products::deployment_identity`]; `MerkleRoot::scheme_id` from [`protocol_products::merkle_commitment`]; `PqKeyCommitment::decode_receipt` from [`protocol_products::key_commitment`]; `ChainWordLayout::is_word_aligned`; and `u64::checked_add`.
//!   Outcome: returns `Err(ChainFormsDeclarationError)` naming the violated upstream product, transition, zero-digest, length-bound, or `TranscriptNotWordAligned` invariant.
//! - `BRANCH-STATEMENT-TRANSCRIPT-ENCODE-VALID`:
//!   Condition: descriptor, source form, chain-addressing widths, purpose transitions, non-zero digests (including `shared_t3_context_digest` on `AlternativeDConjunctive`), and word-aligned `canonical_transcript_bytes` all validate.
//!   Decision: serializes `[ChainFormsEncodingVersion::V1.wire_code(), ..CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG, ..big_endian_fields, u32be(wire_len), ..canonical_transcript_bytes]` using checked `usize::checked_add` and `u32::try_from` within `MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES` (`BS33`).
//!   Dependency: `ChainFormsEncodingVersion::wire_code`, `usize::checked_add`, and `u32::try_from`.
//!   Outcome: returns `Ok(ChainStatementTranscriptProduct)` holding private `form_descriptor` and `V1`-prefixed canonical `encoding`.
//! - `BRANCH-STATEMENT-TRANSCRIPT-INSPECT-FORM`:
//!   Condition: `ChainStatementTranscriptProduct::form_descriptor(&self)` is called.
//!   Decision: returns the closed `ChainStatementTranscriptFormDescriptor` without decoding `self.encoding`.
//!   Dependency: none.
//!   Outcome: returns `ChainStatementTranscriptFormDescriptor` by value.
//! - `BRANCH-STATEMENT-TRANSCRIPT-DECODE-FORM-OR-VERSION-REFUSAL`:
//!   Condition: `self.form_descriptor != params.accepted_form`, `self.encoding.is_empty()`, or `ChainFormsEncodingVersion::try_from_wire_code(self.encoding[0])` fails (`0_u8` or `2_u8..=u8::MAX`).
//!   Decision: refuses mismatched descriptors, empty buffers, or unsupported leading version wire tags ahead of field parsing.
//!   Dependency: `ChainFormsEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(ChainFormsDeclarationError::StatementTranscriptFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`, `Err(ChainFormsDeclarationError::EmptyProductEncoding)`, or `Err(ChainFormsDeclarationError::UnsupportedEncodingVersion { wire_code })`.
//! - `BRANCH-STATEMENT-TRANSCRIPT-DECODE-WIRE-OR-INVARIANT-REFUSAL`:
//!   Condition: `self.form_descriptor == params.accepted_form` with leading `ChainFormsEncodingVersion::V1`, and `self.encoding.len() > MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES`, the `CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG` prefix or fixed/length-prefixed slice framing is truncated or leaves trailing bytes (`BS33`), any embedded wire code is unrecognized or contradicts `params.accepted_form`, any upstream product or `LC04`/`S32`/`BS33` word-alignment invariant fails, or canonical `V1`-prefixed re-encoding differs from `self.encoding`.
//!   Decision: receipt conformance check rejects malformed, unaligned, non-canonical, or domain-invalid statement transcripts.
//!   Dependency: closed identifier/form `try_from_wire_code` calls, `CompatibilitySuiteId::try_new`, `PrincipalId::try_new`, `EntitlementId::try_new`, `IntervalIndex::try_new`, `ParameterSetDigest::try_new`, `MerkleRoot::try_new`, `PqKeyCommitment::try_new`, `ChainWordLayout::is_word_aligned`, and `ChainStatementTranscriptProduct::try_new`.
//!   Outcome: returns `Err(ChainFormsDeclarationError)` naming the framing, wire-code, invariant, or `NonCanonicalReencoding` refusal.
//! - `BRANCH-STATEMENT-TRANSCRIPT-DECODE-VALID`:
//!   Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `ChainFormsEncodingVersion::V1`, and all framing, upstream product, word-alignment, `S32` `shared_t3_context_digest`, and canonical re-encoding checks pass.
//!   Decision: reconstructs the exact `ChainStatementTranscriptView` variant exposing strictly the properties `params.accepted_form` declares.
//!   Dependency: upstream `protocol_products` `try_new` constructors and `ChainWordLayout::is_word_aligned`.
//!   Outcome: returns `Ok(ChainStatementTranscriptView)`.
//!
//! Branches (`ChainIntentTranscriptProduct::try_new`, `form_descriptor`, `target_signed_intent_single_use_form`, and `decode_receipt`):
//! - `BRANCH-INTENT-TRANSCRIPT-ENCODE-FORM-OR-NAMESPACE-REFUSAL`:
//!   Condition: `params.form_descriptor != params.view.form_descriptor()`, or `caip2_chain_id.namespace() != params.form_descriptor.caip2_namespace()` (`Eip155` vs `ChainPq`, `BS32`).
//!   Decision: refuses mismatched intent-transcript form descriptors or cross-namespace `CAIP-2` chain IDs ahead of serialization.
//!   Dependency: `ChainIntentTranscriptView::form_descriptor`, `Caip2ChainId::namespace` from [`protocol_products::intent_and_voucher_forms`], and `ChainIntentTranscriptFormDescriptor::caip2_namespace`.
//!   Outcome: returns `Err(ChainFormsDeclarationError::IntentTranscriptFormMismatch { .. })` or `Err(ChainFormsDeclarationError::Caip2NamespaceMismatch { .. })`.
//! - `BRANCH-INTENT-TRANSCRIPT-ENCODE-FIELD-OR-ALIGNMENT-REFUSAL`:
//!   Condition: descriptor and `CAIP-2` namespace match, and `caip2_chain_id.chain_id() == 0`, `target_contract` or `acting_identity` fails `PrincipalId::decode_receipt` under `params.form_descriptor.principal_form()` (`20` B vs `64` B `LC04`), `intent_nonce.replay_mode() != ReplayKeyingModeIdentifier::IntentCounter` (`X33`), `expires_at_unix_seconds == 0`, `call_payload.len()` lies outside `MIN_INTENT_CALL_PAYLOAD_BYTES..=MAX_INTENT_CALL_PAYLOAD_BYTES`, any `EIP-712` / `unsigned_intent_digest` / `unsigned_txid` digest is all-zero, or `canonical_unsigned_transcript_bytes` is all-zero, outside `MIN_INTENT_TRANSCRIPT_WIRE_BYTES..=MAX_INTENT_TRANSCRIPT_WIRE_BYTES`, or fails `word_layout.is_word_aligned(len)` (`BS33`).
//!   Decision: enforces `LC-13`, `LC04`, `BS32`, `BS33`, and `X33` explicit-nonce signature-byte-independent unsigned intent invariants prior to encoding.
//!   Dependency: `PrincipalId::decode_receipt` from [`protocol_products::deployment_identity`], `ReplayKeyingModeIdentifier` from [`protocol_products::key_commitment`], `Caip2ChainId::chain_id` and `IntentNonce::replay_mode` from [`protocol_products::intent_and_voucher_forms`], and `ChainWordLayout::is_word_aligned`.
//!   Outcome: returns `Err(ChainFormsDeclarationError)` naming the principal-width, replay-mode, call-payload, zero-digest, length-bound, or `TranscriptNotWordAligned` refusal.
//! - `BRANCH-INTENT-TRANSCRIPT-ENCODE-VALID`:
//!   Condition: descriptor, `CAIP-2` namespace, `PrincipalId` widths, `IntentCounter` explicit `IntentNonce`, call-payload bounds, non-zero signing and `unsigned_txid` digests, and word-aligned `canonical_unsigned_transcript_bytes` all validate.
//!   Decision: serializes `[ChainFormsEncodingVersion::V1.wire_code(), ..CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG, ..unsigned_big_endian_fields, u32be(call_len), ..call_payload, u32be(wire_len), ..canonical_unsigned_transcript_bytes]` with zero signature or signer-commitment fields using checked `usize::checked_add` and `u32::try_from` within `MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES` (`BS33`, `X33`).
//!   Dependency: `ChainFormsEncodingVersion::wire_code`, `usize::checked_add`, and `u32::try_from`.
//!   Outcome: returns `Ok(ChainIntentTranscriptProduct)` holding private `form_descriptor` and `V1`-prefixed signature-free canonical `encoding`.
//! - `BRANCH-INTENT-TRANSCRIPT-INSPECT-AND-SINGLE-USE-PROJECTION`:
//!   Condition: `ChainIntentTranscriptProduct::form_descriptor(&self)` or `target_signed_intent_single_use_form(&self, declared_byte_length)` is called.
//!   Decision: returns `self.form_descriptor` directly or maps `declared_byte_length` onto `SingleUseFormDescriptor::PublicUnscoped { material_kind: PublicSingleUseMaterialKind::SignedIntent, declared_byte_length }` without decoding `self.encoding`.
//!   Dependency: `SingleUseFormDescriptor` and `PublicSingleUseMaterialKind::SignedIntent` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `ChainIntentTranscriptFormDescriptor` or `SingleUseFormDescriptor`.
//! - `BRANCH-INTENT-TRANSCRIPT-DECODE-FORM-OR-VERSION-REFUSAL`:
//!   Condition: `self.form_descriptor != params.accepted_form`, `self.encoding.is_empty()`, or `ChainFormsEncodingVersion::try_from_wire_code(self.encoding[0])` fails (`0_u8` or `2_u8..=u8::MAX`).
//!   Decision: refuses mismatched descriptors, empty buffers, or unsupported leading version wire tags ahead of field parsing.
//!   Dependency: `ChainFormsEncodingVersion::try_from_wire_code`.
//!   Outcome: returns `Err(ChainFormsDeclarationError::IntentTranscriptFormMismatch { expected_form: params.accepted_form, actual_form: self.form_descriptor })`, `Err(ChainFormsDeclarationError::EmptyProductEncoding)`, or `Err(ChainFormsDeclarationError::UnsupportedEncodingVersion { wire_code })`.
//! - `BRANCH-INTENT-TRANSCRIPT-DECODE-WIRE-OR-INVARIANT-REFUSAL`:
//!   Condition: `self.form_descriptor == params.accepted_form` with leading `ChainFormsEncodingVersion::V1`, and `self.encoding.len() > MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES`, the `CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG` prefix or length-prefixed slices are truncated or leave trailing bytes (`BS33`), any embedded wire code (`Caip2ChainNamespace`, `PrincipalIdFormDescriptor`, `IntentActionKind`, `ReplayKeyingModeIdentifier`) is unrecognized or disagrees with `params.accepted_form`, any `LC-13`/`LC04`/`BS32`/`BS33`/`X33` invariant fails, or canonical `V1`-prefixed re-encoding differs from `self.encoding`.
//!   Decision: receipt conformance check rejects malformed, unaligned, cross-namespace, non-canonical, or domain-invalid unsigned intent transcripts.
//!   Dependency: `Caip2ChainNamespace::try_from_wire_code`, `Caip2ChainId::try_new`, `IntentActionKind::try_from_wire_code`, and `IntentNonce::try_new` from [`protocol_products::intent_and_voucher_forms`]; `PrincipalIdFormDescriptor::try_from_wire_code` and `PrincipalId::try_new` from [`protocol_products::deployment_identity`]; `ReplayKeyingModeIdentifier::try_from_wire_code` from [`protocol_products::key_commitment`]; `ChainWordLayout::is_word_aligned`; and `ChainIntentTranscriptProduct::try_new`.
//!   Outcome: returns `Err(ChainFormsDeclarationError)` naming the framing, wire-code, invariant, or `NonCanonicalReencoding` refusal.
//! - `BRANCH-INTENT-TRANSCRIPT-DECODE-VALID`:
//!   Condition: `self.form_descriptor == params.accepted_form`, `self.encoding[0]` is `ChainFormsEncodingVersion::V1`, and all framing, `CAIP-2`, `PrincipalId`, `IntentNonce`, non-zero digest, word-alignment, and canonical re-encoding checks succeed.
//!   Decision: reconstructs `ChainIntentTranscriptView::EvmEip712` or `ChainIntentTranscriptView::PqMlDsa87` exposing strictly the properties `params.accepted_form` declares.
//!   Dependency: `Caip2ChainId::try_new`, `PrincipalId::try_new`, `IntentNonce::try_new`, and `ChainWordLayout::is_word_aligned`.
//!   Outcome: returns `Ok(ChainIntentTranscriptView)`.
//!
//! Branches (`ChainStatementTranscriptProduct::keyed_digest` and `ChainIntentTranscriptProduct::keyed_digest`):
//! - `BRANCH-PRODUCT-KEYED-DIGEST-CONTEXT-OR-OVERFLOW-REFUSAL`:
//!   Condition: `params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`), or checked transcript length arithmetic (`usize::checked_add`, `u32::try_from`) overflows.
//!   Decision: refuses oversized caller context or length overflow prior to sponge evaluation.
//!   Dependency: `usize::checked_add` and `u32::try_from`.
//!   Outcome: returns `Err(ChainFormsDeclarationError::DigestContextExceedsMaximum { actual_bytes: params.context.len(), max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES })` or `Err(ChainFormsDeclarationError::DigestTranscriptLengthOverflow { context_bytes: params.context.len(), encoding_bytes: self.encoding.len() })`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SECRET-WRAPPER-REFUSAL`:
//!   Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES`, and `params.secret.keyed_digest(KeyedDigestParams { digest_key: params.digest_key, customization, context })` rejects empty or oversized `digest_key`.
//!   Decision: propagates the underlying `SecretWrapperError` unchanged without exposing secret or private encoding bytes.
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(ChainFormsDeclarationError::SecretWrapper(error))`.
//! - `BRANCH-PRODUCT-KEYED-DIGEST-SUCCESS`:
//!   Condition: `params.context.len() <= MAX_PRODUCT_DIGEST_CONTEXT_BYTES` and `params.digest_key` satisfies `SecretWrapper::keyed_digest` bounds.
//!   Decision: folds `self.encoding` in `32_768`-byte chunks under `CHAIN_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION` and hashes `[product_tag, form_descriptor.wire_code(), u32le(context.len()), ..context, u32le(encoding.len()), ..folded_digest]` under `CHAIN_FORMS_KEYED_DIGEST_CUSTOMIZATION` via `SecretWrapper::keyed_digest`.
//!   Dependency: `SecretWrapper::keyed_digest` from [`boundary_wrappers::secret_wrapper`], `usize::checked_add`, and `u32::try_from`.
//!   Outcome: returns `Ok(KeyedDigest)`.
//!
//! Branches (`ChainFormsPlanParams::for_identifier` and `ChainFormsPlanParams::validate`):
//! - `BRANCH-PLAN-PARAMS-CONSTRUCT-FOR-IDENTIFIER`:
//!   Condition: `ChainFormsPlanParams::for_identifier(params)` is called with explicit `(identifier, release_compatibility_form, expected_settlement_tier_floor, expected_hash_card_form, expected_content_terms_form, expected_payment_asset_form)`.
//!   Decision: derives `expected_caip2_namespace`, `expected_word_layout`, `expected_principal_form`, `expected_entitlement_form`, and `expected_claim_voucher_form` deterministically from `identifier` with zero hidden production defaults.
//!   Dependency: `ChainFormsIdentifier` projections.
//!   Outcome: returns `ChainFormsPlanParams`.
//! - `BRANCH-PLAN-PARAMS-VALIDATE-INCONSISTENT`:
//!   Condition: `ChainFormsPlanParams::validate(&self)` is called where `expected_caip2_namespace`, `expected_word_layout`, `expected_principal_form`, `expected_entitlement_form`, or `expected_claim_voucher_form` disagrees with `self.expected_chain_forms`.
//!   Decision: refuses internally contradictory stage plan parameters prior to DAG fold admission.
//!   Dependency: `ChainFormsIdentifier` projections.
//!   Outcome: returns `Err(ChainFormsDeclarationError::InconsistentPlanParams { identifier: self.expected_chain_forms })`.
//! - `BRANCH-PLAN-PARAMS-VALIDATE-VALID`:
//!   Condition: all projected namespace, word-layout, principal, entitlement, and voucher-form fields on `self` match `self.expected_chain_forms`.
//!   Decision: confirms stage plan-parameter internal consistency for fold and receipt checks.
//!   Dependency: `ChainFormsIdentifier` projections and `ReleaseCompatibilitySetFormDescriptor` from [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Ok(ChainFormsPlanParamsValidatedSuccessReturn { identifier: self.expected_chain_forms })`.
//!
//! Branches (`ChainFormsDeclaration::for_identifier` and `ChainFormsDeclaration::validate`):
//! - `BRANCH-MEMBER-DECLARATION-FOR-IDENTIFIER`:
//!   Condition: `ChainFormsDeclaration::for_identifier(identifier)` is called for `ChainFormsIdentifier::Evm` or `ChainFormsIdentifier::Pq`.
//!   Decision: exhaustive `match` returns `EVM_CHAIN_FORMS_DECLARATION` (`20` B `EvmBytes20` identity, `32` B `EvmWords256` layout, `eip155` `EvmEip712` intents, `ChainedSchnorr` / `UnchainedLnp22` / `AlternativeDConjunctive` transcripts) or `PQ_CHAIN_FORMS_DECLARATION` (`64` B `ProtocolBytes64` `LC04` identity, `64` B `PqWords512` `BS33` layout, `chainpq` `PqNativeMlDsa87` `BS32` intents, `UnchainedLnp22` / `AlternativeDConjunctive` `S32` transcripts), each with `PureStatelessTransform`, `PureDeterministicIdempotent`, `ChainFormsInnerSelections::None`, and `can_raise_post_admission_refusal: true`.
//!   Dependency: `ChainFormsIdentifier` projections.
//!   Outcome: returns the canonical `ChainFormsDeclaration` for `identifier`.
//! - `BRANCH-MEMBER-DECLARATION-VALIDATE-INCONSISTENT`:
//!   Condition: `ChainFormsDeclaration::validate(&self)` is evaluated on a declaration whose slot forms, word layout, `CAIP-2` namespace, effect posture, crash repetition, inner selections, or post-admission refusal flag differs from `ChainFormsDeclaration::for_identifier(self.identifier)`.
//!   Decision: refuses tampered or non-canonical member declarations before fold or receipt acceptance.
//!   Dependency: `ChainFormsDeclaration::for_identifier`.
//!   Outcome: returns `Err(ChainFormsDeclarationError::InconsistentDeclaration { identifier: self.identifier })`.
//! - `BRANCH-MEMBER-DECLARATION-VALIDATE-VALID`:
//!   Condition: `self` equals `ChainFormsDeclaration::for_identifier(self.identifier)`.
//!   Decision: admits the verified static member declaration.
//!   Dependency: `ChainFormsDeclaration::for_identifier`.
//!   Outcome: returns `Ok(ChainFormsDeclarationValidatedSuccessReturn { identifier: self.identifier })`.
//!
//! Branches (`Display` and `std::error::Error::source` across `ChainFormsDeclarationError` and `#[cfg(any(test, feature = "test-support"))]` `ChainFormsDeclarationConformanceError`):
//! - `BRANCH-DECLARATION-ERROR-DISPLAY-AND-SOURCE-NONE`:
//!   Condition: a domain-local `ChainFormsDeclarationError` variant (or `ChainFormsDeclarationConformanceError` variant without a wrapped error) is formatted via `std::fmt::Display` or queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` renders secret-free diagnostic metadata from closed-set `name()` spellings and scalar bounds and returns `None` from `Error::source`.
//!   Dependency: closed identifier/form `name()` methods and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message (`std::fmt::Result`) or returns `None`.
//! - `BRANCH-DECLARATION-ERROR-SOURCE-UPSTREAM`:
//!   Condition: an upstream-wrapping `ChainFormsDeclarationError` variant (`SecretWrapper`, `SingleUseWrapper`, `DeploymentIdentity`, `MerkleCommitment`, `KeyCommitment`, `CredentialForms`, `EnvelopeForms`, `DeliveryStatements`, `IntentAndVoucherForms`, or `CompatibilitySuite`) is queried via `std::error::Error::source`.
//!   Decision: exhaustive `match` surfaces the carried upstream error reference intact without erasing type recovery.
//!   Dependency: upstream error types from [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::deployment_identity`], [`protocol_products::merkle_commitment`], [`protocol_products::key_commitment`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`protocol_products::delivery_statements`], [`protocol_products::intent_and_voucher_forms`], and [`protocol_products::compatibility_suite`].
//!   Outcome: returns `Some(source)` referencing the underlying upstream error.
//!
//! Branches (`run_chain_forms_declaration_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-DECLARATION-CONFORMANCE-VALID-OR-REGRESSION-FAILURE`:
//!   Condition: any persisted regression case (replayed ahead of seeded `proptest` generation) or any multi-sample form-builder instance across all `10` `ChainStatementTranscriptFormDescriptor` and `2` `ChainIntentTranscriptFormDescriptor` variants fails `try_new` or `decode_receipt` round-trip equality.
//!   Decision: shrinks and records the failing valid-form counterexample and halts conformance verification immediately.
//!   Dependency: `ChainStatementTranscriptProduct::try_new`, `ChainStatementTranscriptProduct::decode_receipt`, `ChainIntentTranscriptProduct::try_new`, and `ChainIntentTranscriptProduct::decode_receipt`.
//!   Outcome: returns `Err(ChainFormsDeclarationConformanceError::ValidSampleRejected { .. })`.
//! - `BRANCH-DECLARATION-CONFORMANCE-MALFORMED-SAMPLE-ACCEPTED`:
//!   Condition: any persisted malformed regression fixture or shrinking malformed-encoding generator sample under a valid form descriptor unexpectedly passes `ChainStatementTranscriptProduct::decode_receipt` or `ChainIntentTranscriptProduct::decode_receipt`.
//!   Decision: shrinks and reports the unrefused malformed encoding immediately.
//!   Dependency: `ChainStatementTranscriptProduct::decode_receipt` and `ChainIntentTranscriptProduct::decode_receipt`.
//!   Outcome: returns `Err(ChainFormsDeclarationConformanceError::MalformedSampleAccepted { .. })`.
//! - `BRANCH-DECLARATION-CONFORMANCE-SUCCESS`:
//!   Condition: every replayed persisted regression fixture and every seeded `proptest` valid-form and malformed-encoding sample across all closed descriptor variants and declared bounds passes its expected receipt-decoder conformance check.
//!   Decision: tallies verified cases via checked `usize::checked_add` and returns the conformance summary.
//!   Dependency: `ChainStatementTranscriptProduct::decode_receipt`, `ChainIntentTranscriptProduct::decode_receipt`, and `usize::checked_add`.
//!   Outcome: returns `Ok(ChainFormsDeclarationConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across all closed identifiers, form descriptors, plan parameters, slot bundles, and static declaration metadata):
//! - `BRANCH-CLOSED-SET-ORDER`:
//!   Condition: closed-set members in `declaration` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration and `wire_code` order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: every `ALL` slice is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod descriptors;
mod descriptors_composite_and_intent;
mod digest_and_wire;
mod error_fmt;
mod identifiers;
mod identifiers_layout_and_ops;
mod intent_transcript;
mod interface;
mod interface_error;
mod interface_plan_and_decl;
mod interface_products;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_declaration_and_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_intent;
#[cfg(any(test, feature = "test-support"))]
mod mock_malformed;
#[cfg(any(test, feature = "test-support"))]
mod mock_plan_and_decl;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest;
#[cfg(any(test, feature = "test-support"))]
mod mock_proptest_intent;
mod plan_and_declaration;
mod statement_transcript;
mod statement_transcript_decode;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_closed_set_order;
#[cfg(test)]
mod test_conformance_and_errors;
#[cfg(test)]
mod test_descriptors_and_plan;
#[cfg(test)]
mod test_intent_transcript;
#[cfg(test)]
mod test_statement_transcript;

pub use self::interface::{
    CHAIN_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION, CHAIN_FORMS_KEYED_DIGEST_CUSTOMIZATION,
    CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG, CHAIN_STATEMENT_TRANSCRIPT_DOMAIN_TAG,
    ChainDeliveryTranscriptFormDescriptor, ChainDeliveryTranscriptFormDescriptorAdmissionReturn,
    ChainDeliveryTranscriptFormResolveReturn, ChainFormsDomain, ChainFormsDomainAdmissionReturn,
    ChainFormsEncodingVersion, ChainFormsEncodingVersionAdmissionReturn, ChainFormsIdentifier,
    ChainFormsIdentifierAdmissionReturn, ChainFormsOperationKind,
    ChainFormsOperationKindAdmissionReturn, ChainIdentityFormDescriptor,
    ChainIdentityFormDescriptorAdmissionReturn, ChainIntentTranscriptFormDescriptor,
    ChainIntentTranscriptFormDescriptorAdmissionReturn, ChainPopTranscriptFormDescriptor,
    ChainPopTranscriptFormDescriptorAdmissionReturn, ChainPopTranscriptFormResolveReturn,
    ChainStatementTranscriptFormDescriptor, ChainStatementTranscriptFormDescriptorAdmissionReturn,
    ChainWordLayout, ChainWordLayoutAdmissionReturn, EVM_TRANSCRIPT_DIGEST_BYTES, EVM_WORD_BYTES,
    MAX_CHAIN_INTENT_TRANSCRIPT_ENCODED_BYTES, MAX_CHAIN_STATEMENT_TRANSCRIPT_ENCODED_BYTES,
    MAX_INTENT_TRANSCRIPT_WIRE_BYTES, MAX_STATEMENT_TRANSCRIPT_WIRE_BYTES,
    MIN_INTENT_TRANSCRIPT_WIRE_BYTES, MIN_STATEMENT_TRANSCRIPT_WIRE_BYTES, PQ_QRVM_WORD_BYTES,
    PQ_TRANSCRIPT_DIGEST_BYTES, StatementTranscriptKind, StatementTranscriptKindAdmissionReturn,
};
pub use self::interface_error::ChainFormsDeclarationError;
#[cfg(any(test, feature = "test-support"))]
pub use self::interface_error::{
    ChainFormsDeclarationConformanceCheck, ChainFormsDeclarationConformanceDeps,
    ChainFormsDeclarationConformanceError, ChainFormsDeclarationConformanceFn,
    ChainFormsDeclarationConformanceParams, ChainFormsDeclarationConformancePayload,
    ChainFormsDeclarationConformanceReturn, ChainFormsDeclarationConformanceSuccessReturn,
    ChainFormsDeclarationProductSample, ChainFormsDeclarationRegressionCase,
    ChainIntentTranscriptProductStrategy, ChainStatementTranscriptProductStrategy,
};
pub use self::interface_plan_and_decl::{
    ChainAssembleIntentInputForms, ChainExtractIntentInputForms, ChainFormsCrashRepetition,
    ChainFormsDeclaration, ChainFormsDeclarationValidateReturn,
    ChainFormsDeclarationValidatedSuccessReturn, ChainFormsEffectPosture,
    ChainFormsInnerSelections, ChainFormsOperationInputForms, ChainFormsOperationOutputForms,
    ChainFormsPlanConstructorParams, ChainFormsPlanParams, ChainFormsPlanParamsValidateReturn,
    ChainFormsPlanParamsValidatedSuccessReturn, ChainIdentityInputForms,
    ChainIntentSignerCommitmentForm, ChainStatementInputForms, ChainUnsignedIntentInputForms,
    ContentTermsFormExpectation, DeliveryStatementInputForms, DeploymentAllocationSlotExpectation,
    EvmIdentityInputForms, HashCardFormExpectation, PaymentAssetFormExpectation,
    PqIdentityInputForms, RecipientPopInputForms,
};
pub use self::interface_products::{
    ChainFormsKeyedDigestReturn, ChainIntentTranscriptConstructorParams,
    ChainIntentTranscriptDecodeReceiptReturn, ChainIntentTranscriptProduct,
    ChainIntentTranscriptReceiptParams, ChainIntentTranscriptTryNewReturn,
    ChainIntentTranscriptView, ChainStatementTranscriptConstructorParams,
    ChainStatementTranscriptDecodeReceiptReturn, ChainStatementTranscriptProduct,
    ChainStatementTranscriptReceiptParams, ChainStatementTranscriptTryNewReturn,
    ChainStatementTranscriptView, DeliveryTranscriptMetadataView,
    EvmConjunctiveDeliveryTranscriptView, EvmIntentTranscriptView, EvmRecipientPopTranscriptView,
    EvmStandardDeliveryTranscriptView, PqConjunctiveDeliveryTranscriptView, PqIntentTranscriptView,
    PqRecipientPopTranscriptView, PqUnchainedDeliveryTranscriptView,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    ChainStatementTranscriptConstructorParamsOverrides,
    ChainStatementTranscriptReceiptParamsOverrides, DeliveryTranscriptMetadataViewOverrides,
    EvmConjunctiveDeliveryTranscriptViewOverrides, EvmStandardDeliveryTranscriptViewOverrides,
    PqConjunctiveDeliveryTranscriptViewOverrides, PqUnchainedDeliveryTranscriptViewOverrides,
    build_chain_statement_transcript_constructor_params, build_chain_statement_transcript_product,
    build_chain_statement_transcript_receipt_params, build_delivery_transcript_metadata_view,
    build_evm_conjunctive_delivery_transcript_view, build_evm_standard_delivery_transcript_view,
    build_pq_conjunctive_delivery_transcript_view, build_pq_unchained_delivery_transcript_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::run_chain_forms_declaration_conformance;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_declaration_and_conformance::{
    ChainFormsDeclarationConformanceDepsOverrides, ChainFormsDeclarationConformanceParamsOverrides,
    ChainFormsDeclarationConformancePayloadOverrides,
    ChainFormsDeclarationConformanceSuccessReturnOverrides, ChainFormsDeclarationOverrides,
    ChainFormsDeclarationRegressionCaseOverrides,
    ChainFormsDeclarationValidatedSuccessReturnOverrides, build_chain_forms_declaration,
    build_chain_forms_declaration_conformance_deps,
    build_chain_forms_declaration_conformance_params,
    build_chain_forms_declaration_conformance_payload,
    build_chain_forms_declaration_conformance_success_return,
    build_chain_forms_declaration_regression_case,
    build_chain_forms_declaration_validated_success_return,
    mock_run_chain_forms_declaration_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_intent::{
    ChainIntentTranscriptConstructorParamsOverrides, ChainIntentTranscriptReceiptParamsOverrides,
    EvmIntentTranscriptViewOverrides, EvmRecipientPopTranscriptViewOverrides,
    PqIntentTranscriptViewOverrides, PqRecipientPopTranscriptViewOverrides,
    build_chain_intent_transcript_constructor_params, build_chain_intent_transcript_product,
    build_chain_intent_transcript_receipt_params, build_evm_intent_transcript_view,
    build_evm_recipient_pop_transcript_view, build_pq_intent_transcript_view,
    build_pq_recipient_pop_transcript_view,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_malformed::{
    arb_malformed_chain_intent_transcript_product, arb_malformed_chain_statement_transcript_product,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_plan_and_decl::{
    ChainAssembleIntentInputFormsOverrides, ChainExtractIntentInputFormsOverrides,
    ChainFormsPlanConstructorParamsOverrides, ChainFormsPlanParamsOverrides,
    ChainFormsPlanParamsValidatedSuccessReturnOverrides, ChainUnsignedIntentInputFormsOverrides,
    DeliveryStatementInputFormsOverrides, EvmIdentityInputFormsOverrides,
    PqIdentityInputFormsOverrides, RecipientPopInputFormsOverrides,
    build_chain_assemble_intent_input_forms, build_chain_extract_intent_input_forms,
    build_chain_forms_plan_constructor_params, build_chain_forms_plan_params,
    build_chain_forms_plan_params_validated_success_return,
    build_chain_unsigned_intent_input_forms, build_delivery_statement_input_forms,
    build_evm_identity_input_forms, build_pq_identity_input_forms, build_recipient_pop_input_forms,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest::{
    arb_chain_statement_transcript_product, arb_chain_statement_transcript_product_for_form,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_proptest_intent::{
    arb_chain_intent_transcript_product, arb_chain_intent_transcript_product_for_form,
};
pub use self::plan_and_declaration::{EVM_CHAIN_FORMS_DECLARATION, PQ_CHAIN_FORMS_DECLARATION};
