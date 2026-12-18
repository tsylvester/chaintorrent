//! Static `CT-MERKLE-512-4K-V1` member declaration (`4 KiB` leaves, `3.125%` outboard, Option C1 universal `Public`, `Keyed`, and `Absent` plaintext-root disclosure modes, raw `bytes64` digests, and `SHAKE256` extendable-output derivation) over [`crate::settings`], [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::merkle_commitment`], and [`hashing_port::declaration`].
//!
//! This concrete-declaration folder sits above [`crate::settings`] with zero process-boundary or sibling-concrete dependencies and binds `CT_MERKLE_MEMBER_IDENTIFIER` (`HashingIdentifier::CtMerkle`, canonical spelling `"ct_merkle"`) and optional admitted `CtMerkleSettings` tokens from [`crate::settings`] to the protocol-fixed `CT-MERKLE-512-4K-V1` geometry, Option H1 `cSHAKE256-512` and `KMAC256` customization strings, `FIPS 202` `SHAKE256` extendable-output sponge modes, secret and single-use slot-form bounds over [`boundary_wrappers::secret_wrapper`] and [`boundary_wrappers::single_use_wrapper`], Merkle commitment vocabulary from [`protocol_products::merkle_commitment`], and validated `HashingMemberDeclaration` metadata from [`hashing_port::declaration`].
//! Rationale: [`hashing_port::declaration`] keeps concrete `Keccak-f[1600]` sponge primitives, leaf/parent framing tags, and Option H1 customization strings off the family port surface while the package-internal tree engine (`pub(crate)`) consumes this declaration alongside `boundary-wrappers` and `protocol-products` without importing `hashing-port`, so concentrating `CT-MERKLE-512-4K-V1`'s fixed constants, closed tree-compression and sponge-mode descriptors, boundary-wrapper slot-form admissions, and validated `HashingMemberDeclaration` assembly here gives pre-fold declaration-graph walks, `hashing-port` fold and receipt acceptance, sibling `concrete-hashing-ct-merkle` folders, `settings-catalogue`, and composition roots a single source of truth with zero vendor type leakage.
//!
//! Requirements:
//! - `CR-02`
//! - `CR-11`
//!
//! Architectural surface and owned types:
//! - Fixed identity, geometry, framing, customization, and capacity constants (reusing `CT_MERKLE_MEMBER_IDENTIFIER` from [`crate::settings`], `MIN_SECRET_BYTE_LENGTH` from [`boundary_wrappers::secret_wrapper`], `MIN_SINGLE_USE_BYTE_LENGTH` from [`boundary_wrappers::single_use_wrapper`], scheme widths and payload ceilings from [`protocol_products::merkle_commitment`], and family capacity ceilings from [`hashing_port::declaration`]):
//!   - Identity and security-tier constants: `CT_MERKLE_COMMITMENT_SCHEME_ID` (`CommitmentSchemeId::CtMerkle512_4kV1`, canonical spelling `"ct_merkle_512_4k_v1"`, wire code `1_u8`) and `CT_MERKLE_SECURITY_TIER` (`HashingSecurityTier::PostQuantumCategory5`, canonical spelling `"post_quantum_category_5"`, wire code `1_u8`, Category 5 `256`-bit collision and `512`-bit preimage strength).
//!   - Tree, digest, and secret geometry widths: `CT_MERKLE_LEAF_BYTES` (`CT_MERKLE_512_4K_LEAF_BYTES`, `4_096`), `CT_MERKLE_CHAINING_VALUE_BYTES` (`CT_MERKLE_512_CHAINING_VALUE_BYTES`, `64`, matching `MERKLE_ROOT_BYTE_LENGTH` and `BYTES64_DIGEST_BYTE_LENGTH`), `CT_MERKLE_PARENT_NODE_BYTES` (`CT_MERKLE_512_PARENT_NODE_BYTES`, `128`, yielding `3.125%` outboard overhead, `1_416`-byte `16 KiB`-piece proofs inside `4 MiB` objects, and `5_256`-byte single-leaf audit payloads on `9`-level `4 KiB`-leaf interior leaves), `CT_MERKLE_VERIFICATION_SECRET_BYTES` (`VERIFICATION_SECRET_BYTE_LENGTH`, `32`), `CT_MERKLE_DERIVED_TREE_KEY_BYTES` (`64`, `512`-bit Option H1 `KMAC256` derived tree key width), and `CT_MERKLE_CHALLENGE_NONCE_BYTES` (`CUSTODY_CHALLENGE_NONCE_BYTES`, `32`).
//!   - Leaf and parent domain-separation framing bytes: `CT_MERKLE_LEAF_NODE_DOMAIN_BYTE` (`0x00_u8`), `CT_MERKLE_PARENT_NODE_DOMAIN_BYTE` (`0x01_u8`), `CT_MERKLE_NON_ROOT_FLAG_BYTE` (`0x00_u8`), and `CT_MERKLE_IS_ROOT_FLAG_BYTE` (`0x01_u8`) framing `CV_leaf(i, b_root, B) = H_mode(0x00 || b_root || u64le(i) || u32le(|B|) || B)` and `CV_parent(b_root, CV_L, CV_R) = H_mode(0x01 || b_root || CV_L || CV_R)` with `b_root = 0x01 || u64le(total_byte_length)` at the root node (including `0`-byte root-leaf `CV_leaf(0, 0x01 || u64le(0), b"")` and single-leaf `<= 4_096`-byte objects) and `b_root = 0x00` internally.
//!   - Option H1 `NIST SP 800-185` customization strings: `CT_MERKLE_CSHAKE_FUNCTION_NAME` (`b""`, empty `cSHAKE256` function-name `N`), `CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION` (`b"CT-MERKLE-512-4K-V1"`, `cSHAKE256-512` customization `S` for unkeyed Option C1 `Public`, `Ciphertext`, `Sidecar`, and `ClaimSet` commitments and `KMAC256` keyed node compression), and `CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION` (`b"plaintext-root-v1"`, `KMAC256` customization `S` deriving `K = KMAC256(verification_secret, b"", 512, b"plaintext-root-v1")` under `PlaintextRootDisclosureMode::Keyed`).
//!   - Declared capacity ceilings: `CT_MERKLE_MAX_PUBLIC_INPUT_BYTES` (`MAX_HASHING_PUBLIC_INPUT_BYTES`, `16_777_216`), `CT_MERKLE_MAX_SECRET_INPUT_BYTES` (`MAX_HASHING_SECRET_INPUT_BYTES`, `65_536`), `CT_MERKLE_MAX_SINGLE_USE_INPUT_BYTES` (`MAX_HASHING_SINGLE_USE_INPUT_BYTES`, `65_536`), `CT_MERKLE_MAX_VERIFIED_SLICE_BYTES` (`MAX_VERIFIED_SLICE_BYTES`, `1_048_576`), `CT_MERKLE_MAX_OUTBOARD_BYTES` (`MAX_OUTBOARD_PAYLOAD_BYTES`, `2_096_128`), `CT_MERKLE_MAX_SLICE_PROOF_BYTES` (`MAX_SLICE_PROOF_BYTES`, `524_288`), `CT_MERKLE_MAX_CHALLENGE_LEAF_BYTES` (`MAX_CHALLENGE_LEAF_BYTES`, `4_096`), `CT_MERKLE_MAX_CHALLENGE_PATH_BYTES` (`MAX_CHALLENGE_PATH_BYTES`, `16_384`), `CT_MERKLE_MAX_DOMAIN_TAG_BYTES` (`MAX_HASHING_DOMAIN_TAG_BYTES`, `256`), `CT_MERKLE_MAX_XOF_OUTPUT_BYTES` (`MAX_HASHING_XOF_OUTPUT_BYTES`, `262_144`), and `CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES` (`MAX_HASHING_SECRET_XOF_OUTPUT_BYTES`, `262_144`).
//! - Closed tree-compression, sponge-mode, and identifier-category descriptors (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, each exposing `ALL` in strictly ascending `Ord` declaration order and total canonical spelling `name(self) -> &'static str`):
//!   - `CtMerkleDeclarationIdentifierCategory` (`TreeCompressionMode`, `SpongeMode`; `ALL: [Self; 2]`, `name` `"tree_compression_mode"` / `"sponge_mode"`).
//!   - `CtMerkleTreeCompressionMode` (`UnkeyedCshake256_512`, `KeyedKmac256_512`, `AbsentSentinel`; `ALL: [Self; 3]`, `name` `"unkeyed_cshake256_512"` / `"keyed_kmac256_512"` / `"absent_sentinel"`, `requires_verification_secret(self) -> bool` returning `true` strictly on `KeyedKmac256_512`, `try_from_name(name: &str) -> CtMerkleTreeCompressionModeAdmitReturn`, and `TryFrom<&str, Error = CtMerkleDeclarationError>` where `CtMerkleTreeCompressionModeAdmitReturn = Result<CtMerkleTreeCompressionMode, CtMerkleDeclarationError>`).
//!   - `CtMerkleSpongeMode` (`UncustomizedShake256`, `DomainSeparatedCshake256`; `ALL: [Self; 2]`, `name` `"uncustomized_shake256"` / `"domain_separated_cshake256"`, `from_customization_mode(mode: HashingCustomizationMode) -> Self` mapping `Uncustomized` onto `FIPS 202` `SHAKE256` and `DomainSeparated` onto `NIST SP 800-185` `cSHAKE256`, `try_from_name(name: &str) -> CtMerkleSpongeModeAdmitReturn`, and `TryFrom<&str, Error = CtMerkleDeclarationError>` where `CtMerkleSpongeModeAdmitReturn = Result<CtMerkleSpongeMode, CtMerkleDeclarationError>`).
//! - Sealed static member declaration and boundary-wrapper slot-form admission surface (implementing zero `Default` trait in production code):
//!   - `CtMerkleDeclarationConstructorParams { pub member_declaration_params: HashingMemberDeclarationConstructorParams, pub admitted_settings: Option<CtMerkleSettings> }` (`Clone`, `Debug`, `PartialEq`, `Eq`) and `CtMerkleDeclarationTryNewReturn = Result<CtMerkleDeclaration, CtMerkleDeclarationError>`.
//!   - `CtMerkleDeclaration` (`Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`) holding private `member_declaration: HashingMemberDeclaration`, private `admitted_settings: Option<CtMerkleSettings>`, and private `verification_secret_form: SecretFormDescriptor` fixed to `SecretFormDescriptor::VerificationSecret { declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES }` (`SecretMaterialKind::VerificationSecret`, `SecretCustodyClass::MemoryOnly` from [`boundary_wrappers::secret_wrapper`]):
//!     - Exposes `CtMerkleDeclaration::canonical_member_declaration_params() -> HashingMemberDeclarationConstructorParams` assembling `CT_MERKLE_MEMBER_IDENTIFIER`, `CT_MERKLE_COMMITMENT_SCHEME_ID`, `CT_MERKLE_SECURITY_TIER`, complete ordered `BTreeSet`s over `MerkleObjectRole::ALL`, `PlaintextRootDisclosureMode::ALL`, `MerkleCodecKind::ALL`, `HashingByteInputRole::ALL`, `HashingCustomizationMode::ALL`, and `HashingCrossSlotRelation::ALL`, and the seven `CT_MERKLE_MAX_*` family capacity ceilings.
//!     - Exposes `CtMerkleDeclaration::try_new(params: CtMerkleDeclarationConstructorParams) -> CtMerkleDeclarationTryNewReturn` delegating structural admission to `HashingMemberDeclaration::try_new` and enforcing exact `CT-MERKLE-512-4K-V1` identity, scheme, Category 5 tier, universal Option C1 capability sets, and `CT_MERKLE_MAX_*` capacity ceilings, fixing empty `BTreeSet<HashingInnerSelection>`, `HashingEffectProfile::PureInProcessDeterministic`, `HashingCrashRepetition::SafeDeterministicReplay`, and `HashingPostAdmissionRefusalBehavior::CanRaisePreEffectValueRefusalOnly`.
//!     - Exposes `member_declaration(&self) -> &HashingMemberDeclaration`, `into_member_declaration(self) -> HashingMemberDeclaration`, `admitted_settings(&self) -> Option<CtMerkleSettings>`, and `verification_secret_form(&self) -> SecretFormDescriptor`.
//!     - Exposes tree-compression resolution and boundary-wrapper slot-form admissions:
//!       - `ResolveCtMerkleTreeCompressionParams { pub object_role: MerkleObjectRole, pub disclosure_mode: Option<PlaintextRootDisclosureMode> }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `CtMerkleTreeCompressionReturn = Result<CtMerkleTreeCompressionMode, CtMerkleDeclarationError>`, and `resolve_tree_compression_mode(&self, params: ResolveCtMerkleTreeCompressionParams) -> CtMerkleTreeCompressionReturn`.
//!       - `AdmitCtMerkleVerificationSecretFormParams { pub secret_form: SecretFormDescriptor }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `CtMerkleVerificationSecretFormReturn = Result<SecretFormDescriptor, CtMerkleDeclarationError>`, and `admit_verification_secret_form(&self, params: AdmitCtMerkleVerificationSecretFormParams) -> CtMerkleVerificationSecretFormReturn`.
//!       - `AdmitCtMerkleSecretInputFormParams { pub input_form: HashingSecretInputForm }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `CtMerkleSecretInputFormReturn = Result<SecretFormDescriptor, CtMerkleDeclarationError>`, and `admit_secret_input_form(&self, params: AdmitCtMerkleSecretInputFormParams) -> CtMerkleSecretInputFormReturn` (enforcing `MIN_SECRET_BYTE_LENGTH..=CT_MERKLE_MAX_SECRET_INPUT_BYTES` over `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`]).
//!       - `AdmitCtMerkleSingleUseInputFormParams { pub input_form: HashingSingleUseInputForm }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `CtMerkleAdmittedSingleUseForm { pub single_use_form: SingleUseFormDescriptor, pub scope: SingleUseScope, pub payload_kind: SingleUsePayloadKind }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), `CtMerkleSingleUseInputFormReturn = Result<CtMerkleAdmittedSingleUseForm, CtMerkleDeclarationError>`, and `admit_single_use_input_form(&self, params: AdmitCtMerkleSingleUseInputFormParams) -> CtMerkleSingleUseInputFormReturn` (enforcing `MIN_SINGLE_USE_BYTE_LENGTH..=CT_MERKLE_MAX_SINGLE_USE_INPUT_BYTES` and projecting `SingleUseScope` and `SingleUsePayloadKind` from [`boundary_wrappers::single_use_wrapper`]).
//!       - `AdmitCtMerkleSecretOutputFormParams { pub operation_kind: HashingOperationKind, pub output_form: HashingSecretXofOutputForm }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `CtMerkleSecretOutputFormReturn = Result<SecretFormDescriptor, CtMerkleDeclarationError>`, and `admit_secret_output_form(&self, params: AdmitCtMerkleSecretOutputFormParams) -> CtMerkleSecretOutputFormReturn` (enforcing `CT_MERKLE_SECURITY_TIER`, exact `CT_MERKLE_CHAINING_VALUE_BYTES` (`64`) secret output width on `HashingOperationKind::DigestBytes64`, `MIN_SECRET_BYTE_LENGTH..=CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES` width on `HashingOperationKind::ExpandXof`, and refusing Merkle tree operation kinds).
//! - Secret-free uniquely owned thread-safe error `CtMerkleDeclarationError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, `Send + Sync + 'static`, reusing `HashingDeclarationSetField` and `HashingBoundedField` from [`hashing_port::declaration`], with zero shared prefix or suffix across variants):
//!   - Family and identifier admissions: `HashingDeclaration(HashingDeclarationError)`, `UnrecognizedIdentifierName { category: CtMerkleDeclarationIdentifierCategory, unrecognized_name: String }`, `MemberIdentifierMismatch { expected: HashingIdentifier, actual: HashingIdentifier }`, `CommitmentSchemeMismatch { expected: CommitmentSchemeId, actual: CommitmentSchemeId }`, `SecurityTierMismatch { expected: HashingSecurityTier, actual: HashingSecurityTier }`, `IncompleteCapabilitySet { field: HashingDeclarationSetField, expected_count: usize, actual_count: usize }`, and `CapacityCeilingMismatch { field: HashingBoundedField, expected_bytes: usize, actual_bytes: usize }`.
//!   - Tree-compression and boundary-wrapper slot-form refusals: `PlaintextRoleMissingDisclosureMode`, `NonPlaintextRoleCarriesDisclosureMode { object_role: MerkleObjectRole, unexpected_disclosure_mode: PlaintextRootDisclosureMode }`, `InvalidVerificationSecretForm { expected: SecretFormDescriptor, actual: SecretFormDescriptor }`, `SecretInputBytesOutOfRange { min_bytes: usize, max_bytes: usize, actual_bytes: usize }`, `SingleUseInputBytesOutOfRange { min_bytes: usize, max_bytes: usize, actual_bytes: usize }`, `UnsupportedSecretOutputOperation { operation_kind: HashingOperationKind }`, and `SecretOutputBytesOutOfRange { operation_kind: HashingOperationKind, min_bytes: usize, max_bytes: usize, actual_bytes: usize }`.
//! - Primary four-slot trusted declaration function:
//!   - `DeclareCtMerkleMemberDeps {}` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, fieldless collaborator struct holding zero port handles under least authority), `DeclareCtMerkleMemberParams { pub member_identifier: HashingIdentifier }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `DeclareCtMerkleMemberPayload { pub admitted_settings: Option<CtMerkleSettings> }` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`), `DeclareCtMerkleMemberSuccessReturn { pub declaration: CtMerkleDeclaration }` (`Clone`, `Debug`, `PartialEq`, `Eq`), `DeclareCtMerkleMemberReturn = Result<DeclareCtMerkleMemberSuccessReturn, CtMerkleDeclarationError>`, and `DeclareCtMerkleMemberFn = fn(&DeclareCtMerkleMemberDeps, DeclareCtMerkleMemberParams, DeclareCtMerkleMemberPayload) -> DeclareCtMerkleMemberReturn`.
//!   - `declare_ct_merkle_member(deps: &DeclareCtMerkleMemberDeps, params: DeclareCtMerkleMemberParams, payload: DeclareCtMerkleMemberPayload) -> DeclareCtMerkleMemberReturn`, executing inside a structured `tracing` span carrying `member = CT_MERKLE_MEMBER_IDENTIFIER.name()`, enforcing `params.member_identifier == CT_MERKLE_MEMBER_IDENTIFIER`, assembling canonical `CT-MERKLE-512-4K-V1` declaration parameters via `CtMerkleDeclaration::canonical_member_declaration_params`, sealing `CtMerkleDeclaration` via `CtMerkleDeclaration::try_new`, and emitting secret-free structured `tracing` events carrying closed identifier spellings (`member`, `scheme`, `security_tier`, and `settings_bound`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Builders (`#[derive(Default)]` strictly on `*Overrides` structs):
//!     - `CtMerkleDeclarationConstructorParamsOverrides` (`pub member_declaration_params: Option<HashingMemberDeclarationConstructorParams>`, `pub admitted_settings: Option<Option<CtMerkleSettings>>`) + `build_ct_merkle_declaration_constructor_params` (defaulting `member_declaration_params` to `CtMerkleDeclaration::canonical_member_declaration_params()` and `admitted_settings` to `Some(build_ct_merkle_settings(Default::default()))` from [`crate::settings`]) + `build_ct_merkle_declaration` (constructing a real `CtMerkleDeclaration` via `CtMerkleDeclaration::try_new`).
//!     - `ResolveCtMerkleTreeCompressionParamsOverrides` (`pub object_role: Option<MerkleObjectRole>`, `pub disclosure_mode: Option<Option<PlaintextRootDisclosureMode>>`) + `build_resolve_ct_merkle_tree_compression_params` (defaulting to `MerkleObjectRole::Plaintext` and `Some(PlaintextRootDisclosureMode::Public)`).
//!     - `AdmitCtMerkleVerificationSecretFormParamsOverrides` (`pub secret_form: Option<SecretFormDescriptor>`) + `build_admit_ct_merkle_verification_secret_form_params` (defaulting to `SecretFormDescriptor::VerificationSecret { declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES }`).
//!     - `AdmitCtMerkleSecretInputFormParamsOverrides` (`pub input_form: Option<HashingSecretInputForm>`) + `build_admit_ct_merkle_secret_input_form_params` (defaulting via `build_hashing_secret_input_form` from [`hashing_port::declaration`]).
//!     - `AdmitCtMerkleSingleUseInputFormParamsOverrides` (`pub input_form: Option<HashingSingleUseInputForm>`) + `build_admit_ct_merkle_single_use_input_form_params` (defaulting via `build_hashing_single_use_input_form` from [`hashing_port::declaration`]) and `CtMerkleAdmittedSingleUseFormOverrides` (`pub single_use_form: Option<SingleUseFormDescriptor>`, `pub scope: Option<SingleUseScope>`, `pub payload_kind: Option<SingleUsePayloadKind>`) + `build_ct_merkle_admitted_single_use_form`.
//!     - `AdmitCtMerkleSecretOutputFormParamsOverrides` (`pub operation_kind: Option<HashingOperationKind>`, `pub output_form: Option<HashingSecretXofOutputForm>`) + `build_admit_ct_merkle_secret_output_form_params` (defaulting to `HashingOperationKind::DigestBytes64` and a `CT_MERKLE_SECURITY_TIER` `CT_MERKLE_CHAINING_VALUE_BYTES`-byte `HashingSecretXofOutputForm`).
//!     - `DeclareCtMerkleMemberDepsOverrides` + `build_declare_ct_merkle_member_deps`, `DeclareCtMerkleMemberParamsOverrides` (`pub member_identifier: Option<HashingIdentifier>`) + `build_declare_ct_merkle_member_params` (defaulting to `CT_MERKLE_MEMBER_IDENTIFIER`), `DeclareCtMerkleMemberPayloadOverrides` (`pub admitted_settings: Option<Option<CtMerkleSettings>>`) + `build_declare_ct_merkle_member_payload` (defaulting to `Some(build_ct_merkle_settings(Default::default()))`), and `DeclareCtMerkleMemberSuccessReturnOverrides` (`pub declaration: Option<CtMerkleDeclaration>`) + `build_declare_ct_merkle_member_success_return`.
//!   - Standalone function mock: `mock_declare_ct_merkle_member` implementing `DeclareCtMerkleMemberFn` with identical signature and zero extra parameters, returning `Ok(build_declare_ct_merkle_member_success_return(Default::default()))`.
//!
//! Branches (`CtMerkleDeclarationIdentifierCategory`, `CtMerkleTreeCompressionMode`, and `CtMerkleSpongeMode` `name`, `try_from_name`, `TryFrom<&str>`, `requires_verification_secret`, `from_customization_mode`, and canonical `Ord` and `ALL` ordering):
//! - `BRANCH-CLOSED-SET-SPELLING-AND-ORDER`: Condition: `name` is called on any closed variant of `CtMerkleDeclarationIdentifierCategory`, `CtMerkleTreeCompressionMode`, or `CtMerkleSpongeMode`, `CtMerkleTreeCompressionMode::requires_verification_secret` or `CtMerkleSpongeMode::from_customization_mode` is evaluated, or closed-set and ordered values (`CtMerkleDeclarationIdentifierCategory`, `CtMerkleTreeCompressionMode`, `CtMerkleSpongeMode`, `CtMerkleAdmittedSingleUseForm`, `CtMerkleDeclaration`) are compared through `PartialOrd` or `Ord` or collected into `BTreeSet`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical snake-case `&'static str` spelling (`requires_verification_secret` returning `true` strictly on `KeyedKmac256_512`; `from_customization_mode` mapping `HashingCustomizationMode::Uncustomized` onto `UncustomizedShake256` and `HashingCustomizationMode::DomainSeparated` onto `DomainSeparatedCshake256`), and derived `Ord` orders every closed set strictly in ascending `ALL` declaration order.
//!   Dependency: none.
//!   Outcome: returns the variant's canonical `&'static str` spelling, `bool`, `CtMerkleSpongeMode`, or `std::cmp::Ordering` with every `ALL` slice strictly ascending.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` passed to `CtMerkleTreeCompressionMode::try_from_name` or `CtMerkleSpongeMode::try_from_name` (or `TryFrom<&str>`) matches `variant.name()` for a variant in the target identifier's `ALL` slice.
//!   Decision: compares `name` against `Self::name` across `Self::ALL`.
//!   Dependency: `CtMerkleTreeCompressionMode::name` or `CtMerkleSpongeMode::name`.
//!   Outcome: returns `Ok(variant)`.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` passed to `CtMerkleTreeCompressionMode::try_from_name` or `CtMerkleSpongeMode::try_from_name` (or `TryFrom<&str>`) matches no spelling in the target identifier's `ALL` slice.
//!   Decision: exhausts `Self::ALL` without match and fails closed with the target's `CtMerkleDeclarationIdentifierCategory` (`TreeCompressionMode` or `SpongeMode`).
//!   Dependency: `CtMerkleTreeCompressionMode::name` or `CtMerkleSpongeMode::name`.
//!   Outcome: returns `Err(CtMerkleDeclarationError::UnrecognizedIdentifierName { category, unrecognized_name: name.to_owned() })`.
//!
//! Branches (`CtMerkleDeclaration::canonical_member_declaration_params`, `try_new`, `member_declaration`, `into_member_declaration`, `admitted_settings`, and `verification_secret_form`):
//! - `BRANCH-DECLARATION-TRY-NEW-FAMILY-REFUSAL`: Condition: `CtMerkleDeclaration::try_new` receives `params.member_declaration_params` violating a family-level `HashingMemberDeclaration::try_new` invariant (Option C1 `Public` or `ClaimSet` scheme restriction, an empty capability `BTreeSet`, or a `0` or over-ceiling byte capacity bound).
//!   Decision: delegates family-level structural admission to `HashingMemberDeclaration::try_new` ahead of concrete pin checks and propagates any `HashingDeclarationError` unchanged.
//!   Dependency: `HashingMemberDeclaration::try_new`.
//!   Outcome: returns `Err(CtMerkleDeclarationError::HashingDeclaration(error))`.
//! - `BRANCH-DECLARATION-TRY-NEW-IDENTITY-OR-TIER-MISMATCH`: Condition: `params.member_declaration_params` passes `HashingMemberDeclaration::try_new`, and `identifier != CT_MERKLE_MEMBER_IDENTIFIER`, `commitment_scheme_id != CT_MERKLE_COMMITMENT_SCHEME_ID`, or `security_tier != CT_MERKLE_SECURITY_TIER`.
//!   Decision: enforces protocol-fixed `HashingIdentifier::CtMerkle`, `CommitmentSchemeId::CtMerkle512_4kV1`, and `HashingSecurityTier::PostQuantumCategory5` ahead of capability-set and capacity-ceiling checks.
//!   Dependency: `HashingMemberDeclaration::try_new`, `HashingMemberDeclaration::identifier`, `HashingMemberDeclaration::commitment_scheme_id`, `HashingMemberDeclaration::security_tier`.
//!   Outcome: returns `Err(CtMerkleDeclarationError::MemberIdentifierMismatch { expected, actual })`, `Err(CtMerkleDeclarationError::CommitmentSchemeMismatch { expected, actual })`, or `Err(CtMerkleDeclarationError::SecurityTierMismatch { expected, actual })`.
//! - `BRANCH-DECLARATION-TRY-NEW-INCOMPLETE-CAPABILITY-SET`: Condition: `params.member_declaration_params` passes `HashingMemberDeclaration::try_new` with `CtMerkle`, `CtMerkle512_4kV1`, and `PostQuantumCategory5`, and any capability `BTreeSet` (`accepted_object_roles`, `accepted_disclosure_modes`, `accepted_codec_kinds`, `accepted_byte_input_roles`, `accepted_customization_modes`, or `cross_slot_relations`) omits one or more closed variants required by `CT-MERKLE-512-4K-V1`.
//!   Decision: compares each capability `BTreeSet` against its complete closed universe (`MerkleObjectRole::ALL`, `PlaintextRootDisclosureMode::ALL`, `MerkleCodecKind::ALL`, `HashingByteInputRole::ALL`, `HashingCustomizationMode::ALL`, `HashingCrossSlotRelation::ALL`) and refuses narrowed capability sets naming the offending `HashingDeclarationSetField`.
//!   Dependency: `HashingMemberDeclaration::try_new`.
//!   Outcome: returns `Err(CtMerkleDeclarationError::IncompleteCapabilitySet { field, expected_count, actual_count })`.
//! - `BRANCH-DECLARATION-TRY-NEW-CAPACITY-CEILING-MISMATCH`: Condition: `params.member_declaration_params` passes `HashingMemberDeclaration::try_new` with matching identity, commitment scheme, Category 5 tier, and complete capability sets, and any of the seven byte capacity ceilings differs from its protocol-fixed `CT_MERKLE_MAX_*` bound.
//!   Decision: compares `max_public_input_bytes`, `max_secret_input_bytes`, `max_single_use_input_bytes`, `max_verified_slice_bytes`, `max_domain_tag_bytes`, `max_xof_output_bytes`, and `max_secret_xof_output_bytes` against `CT_MERKLE_MAX_*` and refuses mismatched ceilings naming the offending `HashingBoundedField`.
//!   Dependency: `HashingMemberDeclaration::try_new`.
//!   Outcome: returns `Err(CtMerkleDeclarationError::CapacityCeilingMismatch { field, expected_bytes, actual_bytes })`.
//! - `BRANCH-DECLARATION-TRY-NEW-VALID-AND-ACCESSORS`: Condition: `CtMerkleDeclaration::canonical_member_declaration_params` is queried, or `CtMerkleDeclaration::try_new` receives `params.member_declaration_params` matching all `CT-MERKLE-512-4K-V1` identity, commitment-scheme, Category 5 tier, universal Option C1 capability-set, and `CT_MERKLE_MAX_*` capacity-ceiling invariants (with `params.admitted_settings` either `None` or `Some(CtMerkleSettings)`).
//!   Decision: seals the validated `HashingMemberDeclaration` (`PureInProcessDeterministic`, `SafeDeterministicReplay`, `CanRaisePreEffectValueRefusalOnly`, empty `inner_selections`), `params.admitted_settings`, and `SecretFormDescriptor::VerificationSecret { declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES }`, projected deterministically through `member_declaration`, `into_member_declaration`, `admitted_settings`, and `verification_secret_form`.
//!   Dependency: `HashingMemberDeclaration::try_new`, `CtMerkleSettings::member_identifier`.
//!   Outcome: returns `HashingMemberDeclarationConstructorParams` or `Ok(CtMerkleDeclaration)` exposing exact `CT-MERKLE-512-4K-V1` projections.
//!
//! Branches (`CtMerkleDeclaration::resolve_tree_compression_mode`, `admit_verification_secret_form`, `admit_secret_input_form`, `admit_single_use_input_form`, and `admit_secret_output_form`):
//! - `BRANCH-RESOLVE-TREE-COMPRESSION-PLAINTEXT-DISCLOSURE`: Condition: `CtMerkleDeclaration::resolve_tree_compression_mode` receives `params.object_role == MerkleObjectRole::Plaintext` paired with `Some(PlaintextRootDisclosureMode::Public)`, `Some(PlaintextRootDisclosureMode::Keyed)`, or `Some(PlaintextRootDisclosureMode::Absent)`.
//!   Decision: exhaustive `match` maps `Public` onto `CtMerkleTreeCompressionMode::UnkeyedCshake256_512`, `Keyed` onto `CtMerkleTreeCompressionMode::KeyedKmac256_512`, and `Absent` onto `CtMerkleTreeCompressionMode::AbsentSentinel`.
//!   Dependency: none.
//!   Outcome: returns `Ok(CtMerkleTreeCompressionMode)` for the declared Option C1 plaintext-root disclosure mode.
//! - `BRANCH-RESOLVE-TREE-COMPRESSION-NON-PLAINTEXT-UNKEYED`: Condition: `CtMerkleDeclaration::resolve_tree_compression_mode` receives `MerkleObjectRole::Ciphertext`, `MerkleObjectRole::Sidecar`, or `MerkleObjectRole::ClaimSet` paired with `params.disclosure_mode == None`.
//!   Decision: exhaustive `match` assigns unkeyed `cSHAKE256-512` tree compression to non-plaintext Merkle object roles.
//!   Dependency: none.
//!   Outcome: returns `Ok(CtMerkleTreeCompressionMode::UnkeyedCshake256_512)`.
//! - `BRANCH-RESOLVE-TREE-COMPRESSION-ROLE-DISCLOSURE-MISMATCH`: Condition: `CtMerkleDeclaration::resolve_tree_compression_mode` receives `MerkleObjectRole::Plaintext` with `params.disclosure_mode == None`, or `MerkleObjectRole::Ciphertext`, `MerkleObjectRole::Sidecar`, or `MerkleObjectRole::ClaimSet` with `params.disclosure_mode == Some(unexpected_disclosure_mode)`.
//!   Decision: refuses missing disclosure mode on `Plaintext` and unexpected disclosure mode on non-plaintext object roles without hidden defaults.
//!   Dependency: none.
//!   Outcome: returns `Err(CtMerkleDeclarationError::PlaintextRoleMissingDisclosureMode)` or `Err(CtMerkleDeclarationError::NonPlaintextRoleCarriesDisclosureMode { object_role, unexpected_disclosure_mode })`.
//! - `BRANCH-ADMIT-VERIFICATION-SECRET-FORM-VALID`: Condition: `CtMerkleDeclaration::admit_verification_secret_form` receives `params.secret_form` with `material_kind() == SecretMaterialKind::VerificationSecret`, `custody_class() == SecretCustodyClass::MemoryOnly`, and `declared_byte_length() == CT_MERKLE_VERIFICATION_SECRET_BYTES` (`32`).
//!   Decision: verifies exact `32`-byte `MemoryOnly` `VerificationSecret` descriptor agreement against `self.verification_secret_form`.
//!   Dependency: `SecretFormDescriptor::material_kind`, `SecretFormDescriptor::custody_class`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Ok(params.secret_form)`.
//! - `BRANCH-ADMIT-VERIFICATION-SECRET-FORM-REFUSED`: Condition: `CtMerkleDeclaration::admit_verification_secret_form` receives `params.secret_form` whose `material_kind()`, `custody_class()`, or `declared_byte_length()` differs from `SecretFormDescriptor::VerificationSecret { declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES }`.
//!   Decision: rejects non-`VerificationSecret` material kinds or byte widths unequal to `CT_MERKLE_VERIFICATION_SECRET_BYTES` (`32`).
//!   Dependency: `SecretFormDescriptor::material_kind`, `SecretFormDescriptor::custody_class`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(CtMerkleDeclarationError::InvalidVerificationSecretForm { expected: self.verification_secret_form, actual: params.secret_form })`.
//! - `BRANCH-ADMIT-SECRET-INPUT-FORM-VALID`: Condition: `CtMerkleDeclaration::admit_secret_input_form` receives `params.input_form` whose `secret_form.declared_byte_length()` lies in `MIN_SECRET_BYTE_LENGTH..=self.member_declaration.max_secret_input_bytes()` (`1..=65_536`).
//!   Decision: admits the `SecretWrapper` input form descriptor within `CT-MERKLE-512-4K-V1`'s secret-input capacity ceiling.
//!   Dependency: `SecretFormDescriptor::declared_byte_length`, `HashingMemberDeclaration::max_secret_input_bytes`.
//!   Outcome: returns `Ok(params.input_form.secret_form)`.
//! - `BRANCH-ADMIT-SECRET-INPUT-FORM-OUT-OF-RANGE`: Condition: `CtMerkleDeclaration::admit_secret_input_form` receives `params.input_form` whose `secret_form.declared_byte_length()` is `0` or exceeds `self.member_declaration.max_secret_input_bytes()` (`65_536`).
//!   Decision: refuses zero-width or over-ceiling secret-input descriptors.
//!   Dependency: `SecretFormDescriptor::declared_byte_length`, `HashingMemberDeclaration::max_secret_input_bytes`.
//!   Outcome: returns `Err(CtMerkleDeclarationError::SecretInputBytesOutOfRange { min_bytes: MIN_SECRET_BYTE_LENGTH, max_bytes: self.member_declaration.max_secret_input_bytes(), actual_bytes })`.
//! - `BRANCH-ADMIT-SINGLE-USE-INPUT-FORM-VALID`: Condition: `CtMerkleDeclaration::admit_single_use_input_form` receives `params.input_form` whose `single_use_form.declared_byte_length()` lies in `MIN_SINGLE_USE_BYTE_LENGTH..=self.member_declaration.max_single_use_input_bytes()` (`1..=65_536`).
//!   Decision: admits the `SingleUseWrapper` input form descriptor within `CT-MERKLE-512-4K-V1`'s single-use capacity ceiling and projects its `SingleUseScope` and `SingleUsePayloadKind`.
//!   Dependency: `SingleUseFormDescriptor::declared_byte_length`, `SingleUseFormDescriptor::scope`, `SingleUseFormDescriptor::payload_kind`, `HashingMemberDeclaration::max_single_use_input_bytes`.
//!   Outcome: returns `Ok(CtMerkleAdmittedSingleUseForm { single_use_form, scope, payload_kind })`.
//! - `BRANCH-ADMIT-SINGLE-USE-INPUT-FORM-OUT-OF-RANGE`: Condition: `CtMerkleDeclaration::admit_single_use_input_form` receives `params.input_form` whose `single_use_form.declared_byte_length()` is `0` or exceeds `self.member_declaration.max_single_use_input_bytes()` (`65_536`).
//!   Decision: refuses zero-width or over-ceiling single-use input descriptors.
//!   Dependency: `SingleUseFormDescriptor::declared_byte_length`, `HashingMemberDeclaration::max_single_use_input_bytes`.
//!   Outcome: returns `Err(CtMerkleDeclarationError::SingleUseInputBytesOutOfRange { min_bytes: MIN_SINGLE_USE_BYTE_LENGTH, max_bytes: self.member_declaration.max_single_use_input_bytes(), actual_bytes })`.
//! - `BRANCH-ADMIT-SECRET-OUTPUT-FORM-TIER-OR-OPERATION-REFUSED`: Condition: `CtMerkleDeclaration::admit_secret_output_form` receives `params.output_form.security_tier != CT_MERKLE_SECURITY_TIER`, or `params.operation_kind` is `CommitMerkle`, `ExtractVerifiedSlice`, `VerifySliceProof`, `AnswerCustodyChallenge`, or `AuditCustodyResponse`.
//!   Decision: checks `params.output_form.security_tier == CT_MERKLE_SECURITY_TIER` ahead of exhaustive `match` on `params.operation_kind`, refusing non-Category-5 output forms and Merkle tree operation kinds that never emit `HashingSecretXofOutputProduct`.
//!   Dependency: none.
//!   Outcome: returns `Err(CtMerkleDeclarationError::SecurityTierMismatch { expected: CT_MERKLE_SECURITY_TIER, actual: params.output_form.security_tier })` or `Err(CtMerkleDeclarationError::UnsupportedSecretOutputOperation { operation_kind: params.operation_kind })`.
//! - `BRANCH-ADMIT-SECRET-OUTPUT-FORM-BYTES-OUT-OF-RANGE`: Condition: `CtMerkleDeclaration::admit_secret_output_form` receives `params.output_form.security_tier == CT_MERKLE_SECURITY_TIER`, and either `params.operation_kind == HashingOperationKind::DigestBytes64` with `declared_byte_length() != CT_MERKLE_CHAINING_VALUE_BYTES` (`64`), or `params.operation_kind == HashingOperationKind::ExpandXof` with `declared_byte_length()` outside `MIN_SECRET_BYTE_LENGTH..=self.member_declaration.max_secret_xof_output_bytes()` (`1..=262_144`).
//!   Decision: enforces exact `64`-byte width on secret `DigestBytes64` outputs and `1..=262_144`-byte width on secret `ExpandXof` streams.
//!   Dependency: `SecretFormDescriptor::declared_byte_length`, `HashingMemberDeclaration::max_secret_xof_output_bytes`.
//!   Outcome: returns `Err(CtMerkleDeclarationError::SecretOutputBytesOutOfRange { operation_kind, min_bytes, max_bytes, actual_bytes })`.
//! - `BRANCH-ADMIT-SECRET-OUTPUT-FORM-VALID`: Condition: `CtMerkleDeclaration::admit_secret_output_form` receives `params.output_form.security_tier == CT_MERKLE_SECURITY_TIER` and either `HashingOperationKind::DigestBytes64` with `declared_byte_length() == CT_MERKLE_CHAINING_VALUE_BYTES` (`64`) or `HashingOperationKind::ExpandXof` with `declared_byte_length()` in `MIN_SECRET_BYTE_LENGTH..=self.member_declaration.max_secret_xof_output_bytes()` (`1..=262_144`).
//!   Decision: admits the `SecretWrapper`-custodied digest or extendable-output form descriptor.
//!   Dependency: `SecretFormDescriptor::declared_byte_length`, `HashingMemberDeclaration::max_secret_xof_output_bytes`.
//!   Outcome: returns `Ok(params.output_form.output_secret_form)`.
//!
//! Branches (`declare_ct_merkle_member`):
//! - `BRANCH-DECLARE-MEMBER-IDENTIFIER-MISMATCH`: Condition: `params.member_identifier != CT_MERKLE_MEMBER_IDENTIFIER` (such as `HashingIdentifier::Blake3Bao`).
//!   Decision: enters the `declare_ct_merkle_member` `tracing` span carrying `member = CT_MERKLE_MEMBER_IDENTIFIER.name()`, refuses the mismatched member identifier ahead of constructing `CtMerkleDeclaration`, and emits a secret-free structured refusal event carrying expected and actual canonical `HashingIdentifier::name` spellings.
//!   Dependency: `HashingIdentifier::name`.
//!   Outcome: returns `Err(CtMerkleDeclarationError::MemberIdentifierMismatch { expected: CT_MERKLE_MEMBER_IDENTIFIER, actual: params.member_identifier })`.
//! - `BRANCH-DECLARE-MEMBER-SUCCESS`: Condition: `params.member_identifier == CT_MERKLE_MEMBER_IDENTIFIER` with `payload.admitted_settings` either `None` (pre-settings declaration-graph inspection) or `Some(settings)` (binding the validated zero-setting `CtMerkleSettings` token from [`crate::settings`]).
//!   Decision: enters the `declare_ct_merkle_member` `tracing` span carrying `member = CT_MERKLE_MEMBER_IDENTIFIER.name()`, assembles canonical `CT-MERKLE-512-4K-V1` declaration parameters via `CtMerkleDeclaration::canonical_member_declaration_params`, validates and seals `CtMerkleDeclaration` via `CtMerkleDeclaration::try_new`, emits a secret-free structured event carrying `member`, `scheme = CT_MERKLE_COMMITMENT_SCHEME_ID.name()`, `security_tier = CT_MERKLE_SECURITY_TIER.name()`, and `settings_bound = payload.admitted_settings.is_some()`, and wraps the declaration in `DeclareCtMerkleMemberSuccessReturn`.
//!   Dependency: `HashingIdentifier::name`, `CommitmentSchemeId::name`, `HashingSecurityTier::name`, `CtMerkleDeclaration::canonical_member_declaration_params`, `CtMerkleDeclaration::try_new`.
//!   Outcome: returns `Ok(DeclareCtMerkleMemberSuccessReturn { declaration })`.
//!
//! Branches (`CtMerkleDeclarationError` `std::fmt::Display` and `std::error::Error::source`):
//! - `BRANCH-ERROR-DISPLAY-AND-SOURCE-SECRET-FREE`: Condition: `std::fmt::Display::fmt` or `std::error::Error::source` is invoked on any variant of `CtMerkleDeclarationError`.
//!   Decision: exhaustive `match` in `Display::fmt` renders canonical identifier spellings (`CtMerkleDeclarationIdentifierCategory::name`, `HashingIdentifier::name`, `CommitmentSchemeId::name`, `HashingSecurityTier::name`, `HashingDeclarationSetField::name`, `HashingBoundedField::name`, `MerkleObjectRole::name`, `PlaintextRootDisclosureMode::name`, `HashingOperationKind::name`), form-descriptor summaries (`SecretFormDescriptor::fmt`), non-secret byte bounds, or delegated `HashingDeclarationError` text with zero raw secret bytes, while `Error::source` returns `Some(inner)` strictly on `CtMerkleDeclarationError::HashingDeclaration(inner)` and `None` on every local variant.
//!   Dependency: `HashingDeclarationError::fmt`, `SecretFormDescriptor::fmt`, closed identifier `name` methods, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a deterministic secret-free diagnostic message (`std::fmt::Result`) or returns `Option<&(dyn std::error::Error + 'static)>`.

use std::collections::BTreeSet;

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use hashing_port::declaration::{
    HashingBoundedField, HashingByteInputRole, HashingCrossSlotRelation, HashingCustomizationMode,
    HashingDeclarationSetField, HashingMemberDeclaration,
    HashingMemberDeclarationConstructorParams,
};
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleObjectRole, PlaintextRootDisclosureMode,
};

use crate::settings::{CT_MERKLE_MEMBER_IDENTIFIER, CtMerkleSettings};

mod identifiers_and_error;
mod interface;
#[cfg(any(test, feature = "test-support"))]
mod mock;
mod slot_admissions;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_admissions_and_declare;
#[cfg(test)]
mod test_declaration;
#[cfg(test)]
mod test_declaration_sets_and_ceilings;
#[cfg(test)]
mod test_tree_and_slot_admissions;

pub use self::interface::{
    AdmitCtMerkleSecretInputFormParams, AdmitCtMerkleSecretOutputFormParams,
    AdmitCtMerkleSingleUseInputFormParams, AdmitCtMerkleVerificationSecretFormParams,
    CT_MERKLE_CHAINING_VALUE_BYTES, CT_MERKLE_CHALLENGE_NONCE_BYTES,
    CT_MERKLE_COMMITMENT_SCHEME_ID, CT_MERKLE_CSHAKE_FUNCTION_NAME,
    CT_MERKLE_DERIVED_TREE_KEY_BYTES, CT_MERKLE_IS_ROOT_FLAG_BYTE,
    CT_MERKLE_KEYED_PLAINTEXT_CUSTOMIZATION, CT_MERKLE_LEAF_BYTES, CT_MERKLE_LEAF_NODE_DOMAIN_BYTE,
    CT_MERKLE_MAX_CHALLENGE_LEAF_BYTES, CT_MERKLE_MAX_CHALLENGE_PATH_BYTES,
    CT_MERKLE_MAX_DOMAIN_TAG_BYTES, CT_MERKLE_MAX_OUTBOARD_BYTES, CT_MERKLE_MAX_PUBLIC_INPUT_BYTES,
    CT_MERKLE_MAX_SECRET_INPUT_BYTES, CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES,
    CT_MERKLE_MAX_SINGLE_USE_INPUT_BYTES, CT_MERKLE_MAX_SLICE_PROOF_BYTES,
    CT_MERKLE_MAX_VERIFIED_SLICE_BYTES, CT_MERKLE_MAX_XOF_OUTPUT_BYTES,
    CT_MERKLE_NON_ROOT_FLAG_BYTE, CT_MERKLE_PARENT_NODE_BYTES, CT_MERKLE_PARENT_NODE_DOMAIN_BYTE,
    CT_MERKLE_SECURITY_TIER, CT_MERKLE_UNKEYED_TREE_CUSTOMIZATION,
    CT_MERKLE_VERIFICATION_SECRET_BYTES, CtMerkleAdmittedSingleUseForm, CtMerkleDeclaration,
    CtMerkleDeclarationConstructorParams, CtMerkleDeclarationError,
    CtMerkleDeclarationIdentifierCategory, CtMerkleDeclarationTryNewReturn,
    CtMerkleSecretInputFormReturn, CtMerkleSecretOutputFormReturn,
    CtMerkleSingleUseInputFormReturn, CtMerkleSpongeMode, CtMerkleSpongeModeAdmitReturn,
    CtMerkleTreeCompressionMode, CtMerkleTreeCompressionModeAdmitReturn,
    CtMerkleTreeCompressionReturn, CtMerkleVerificationSecretFormReturn, DeclareCtMerkleMemberDeps,
    DeclareCtMerkleMemberFn, DeclareCtMerkleMemberParams, DeclareCtMerkleMemberPayload,
    DeclareCtMerkleMemberReturn, DeclareCtMerkleMemberSuccessReturn,
    ResolveCtMerkleTreeCompressionParams,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitCtMerkleSecretInputFormParamsOverrides, AdmitCtMerkleSecretOutputFormParamsOverrides,
    AdmitCtMerkleSingleUseInputFormParamsOverrides,
    AdmitCtMerkleVerificationSecretFormParamsOverrides, CtMerkleAdmittedSingleUseFormOverrides,
    CtMerkleDeclarationConstructorParamsOverrides, DeclareCtMerkleMemberDepsOverrides,
    DeclareCtMerkleMemberParamsOverrides, DeclareCtMerkleMemberPayloadOverrides,
    DeclareCtMerkleMemberSuccessReturnOverrides, ResolveCtMerkleTreeCompressionParamsOverrides,
    build_admit_ct_merkle_secret_input_form_params,
    build_admit_ct_merkle_secret_output_form_params,
    build_admit_ct_merkle_single_use_input_form_params,
    build_admit_ct_merkle_verification_secret_form_params,
    build_ct_merkle_admitted_single_use_form, build_ct_merkle_declaration,
    build_ct_merkle_declaration_constructor_params, build_declare_ct_merkle_member_deps,
    build_declare_ct_merkle_member_params, build_declare_ct_merkle_member_payload,
    build_declare_ct_merkle_member_success_return, build_resolve_ct_merkle_tree_compression_params,
    mock_declare_ct_merkle_member,
};

impl CtMerkleDeclaration {
    /// Assembles the canonical `CT-MERKLE-512-4K-V1` [`HashingMemberDeclarationConstructorParams`] with complete
    /// Option C1 capability `BTreeSet`s and protocol-fixed `CT_MERKLE_MAX_*` capacity ceilings.
    #[must_use]
    pub fn canonical_member_declaration_params() -> HashingMemberDeclarationConstructorParams {
        HashingMemberDeclarationConstructorParams {
            identifier: CT_MERKLE_MEMBER_IDENTIFIER,
            commitment_scheme_id: CT_MERKLE_COMMITMENT_SCHEME_ID,
            security_tier: CT_MERKLE_SECURITY_TIER,
            accepted_object_roles: BTreeSet::from(MerkleObjectRole::ALL),
            accepted_disclosure_modes: BTreeSet::from(PlaintextRootDisclosureMode::ALL),
            accepted_codec_kinds: BTreeSet::from(MerkleCodecKind::ALL),
            accepted_byte_input_roles: BTreeSet::from(HashingByteInputRole::ALL),
            accepted_customization_modes: BTreeSet::from(HashingCustomizationMode::ALL),
            cross_slot_relations: BTreeSet::from(HashingCrossSlotRelation::ALL),
            max_public_input_bytes: CT_MERKLE_MAX_PUBLIC_INPUT_BYTES,
            max_secret_input_bytes: CT_MERKLE_MAX_SECRET_INPUT_BYTES,
            max_single_use_input_bytes: CT_MERKLE_MAX_SINGLE_USE_INPUT_BYTES,
            max_verified_slice_bytes: CT_MERKLE_MAX_VERIFIED_SLICE_BYTES,
            max_domain_tag_bytes: CT_MERKLE_MAX_DOMAIN_TAG_BYTES,
            max_xof_output_bytes: CT_MERKLE_MAX_XOF_OUTPUT_BYTES,
            max_secret_xof_output_bytes: CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES,
        }
    }

    /// Delegates family-level validation to [`HashingMemberDeclaration::try_new`] and enforces protocol-fixed
    /// `CT-MERKLE-512-4K-V1` identity, commitment scheme, Category 5 tier, complete Option C1 capability sets, and
    /// `CT_MERKLE_MAX_*` capacity ceilings.
    pub fn try_new(
        params: CtMerkleDeclarationConstructorParams,
    ) -> CtMerkleDeclarationTryNewReturn {
        let member_declaration =
            HashingMemberDeclaration::try_new(params.member_declaration_params)
                .map_err(CtMerkleDeclarationError::HashingDeclaration)?;

        if member_declaration.identifier() != CT_MERKLE_MEMBER_IDENTIFIER {
            return Err(CtMerkleDeclarationError::MemberIdentifierMismatch {
                expected: CT_MERKLE_MEMBER_IDENTIFIER,
                actual: member_declaration.identifier(),
            });
        }
        if let Some(settings) = params.admitted_settings
            && settings.member_identifier() != CT_MERKLE_MEMBER_IDENTIFIER
        {
            return Err(CtMerkleDeclarationError::MemberIdentifierMismatch {
                expected: CT_MERKLE_MEMBER_IDENTIFIER,
                actual: settings.member_identifier(),
            });
        }
        if member_declaration.commitment_scheme_id() != CT_MERKLE_COMMITMENT_SCHEME_ID {
            return Err(CtMerkleDeclarationError::CommitmentSchemeMismatch {
                expected: CT_MERKLE_COMMITMENT_SCHEME_ID,
                actual: member_declaration.commitment_scheme_id(),
            });
        }
        if member_declaration.security_tier() != CT_MERKLE_SECURITY_TIER {
            return Err(CtMerkleDeclarationError::SecurityTierMismatch {
                expected: CT_MERKLE_SECURITY_TIER,
                actual: member_declaration.security_tier(),
            });
        }

        for (field, expected_count, actual_count, is_complete) in [
            (
                HashingDeclarationSetField::ObjectRoles,
                MerkleObjectRole::ALL.len(),
                member_declaration.accepted_object_roles().len(),
                *member_declaration.accepted_object_roles()
                    == BTreeSet::from(MerkleObjectRole::ALL),
            ),
            (
                HashingDeclarationSetField::DisclosureModes,
                PlaintextRootDisclosureMode::ALL.len(),
                member_declaration.accepted_disclosure_modes().len(),
                *member_declaration.accepted_disclosure_modes()
                    == BTreeSet::from(PlaintextRootDisclosureMode::ALL),
            ),
            (
                HashingDeclarationSetField::CodecKinds,
                MerkleCodecKind::ALL.len(),
                member_declaration.accepted_codec_kinds().len(),
                *member_declaration.accepted_codec_kinds() == BTreeSet::from(MerkleCodecKind::ALL),
            ),
            (
                HashingDeclarationSetField::ByteInputRoles,
                HashingByteInputRole::ALL.len(),
                member_declaration.accepted_byte_input_roles().len(),
                *member_declaration.accepted_byte_input_roles()
                    == BTreeSet::from(HashingByteInputRole::ALL),
            ),
            (
                HashingDeclarationSetField::CustomizationModes,
                HashingCustomizationMode::ALL.len(),
                member_declaration.accepted_customization_modes().len(),
                *member_declaration.accepted_customization_modes()
                    == BTreeSet::from(HashingCustomizationMode::ALL),
            ),
            (
                HashingDeclarationSetField::CrossSlotRelations,
                HashingCrossSlotRelation::ALL.len(),
                member_declaration.cross_slot_relations().len(),
                *member_declaration.cross_slot_relations()
                    == BTreeSet::from(HashingCrossSlotRelation::ALL),
            ),
        ] {
            if !is_complete {
                return Err(CtMerkleDeclarationError::IncompleteCapabilitySet {
                    field,
                    expected_count,
                    actual_count,
                });
            }
        }

        for (field, expected_bytes, actual_bytes) in [
            (
                HashingBoundedField::MaxPublicInputBytes,
                CT_MERKLE_MAX_PUBLIC_INPUT_BYTES,
                member_declaration.max_public_input_bytes(),
            ),
            (
                HashingBoundedField::MaxSecretInputBytes,
                CT_MERKLE_MAX_SECRET_INPUT_BYTES,
                member_declaration.max_secret_input_bytes(),
            ),
            (
                HashingBoundedField::MaxSingleUseInputBytes,
                CT_MERKLE_MAX_SINGLE_USE_INPUT_BYTES,
                member_declaration.max_single_use_input_bytes(),
            ),
            (
                HashingBoundedField::MaxVerifiedSliceBytes,
                CT_MERKLE_MAX_VERIFIED_SLICE_BYTES,
                member_declaration.max_verified_slice_bytes(),
            ),
            (
                HashingBoundedField::MaxDomainTagBytes,
                CT_MERKLE_MAX_DOMAIN_TAG_BYTES,
                member_declaration.max_domain_tag_bytes(),
            ),
            (
                HashingBoundedField::MaxXofOutputBytes,
                CT_MERKLE_MAX_XOF_OUTPUT_BYTES,
                member_declaration.max_xof_output_bytes(),
            ),
            (
                HashingBoundedField::MaxSecretXofOutputBytes,
                CT_MERKLE_MAX_SECRET_XOF_OUTPUT_BYTES,
                member_declaration.max_secret_xof_output_bytes(),
            ),
        ] {
            if actual_bytes != expected_bytes {
                return Err(CtMerkleDeclarationError::CapacityCeilingMismatch {
                    field,
                    expected_bytes,
                    actual_bytes,
                });
            }
        }

        Ok(Self {
            member_declaration,
            admitted_settings: params.admitted_settings,
            verification_secret_form: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: CT_MERKLE_VERIFICATION_SECRET_BYTES,
            },
        })
    }

    /// Borrows the validated family-level [`HashingMemberDeclaration`].
    #[must_use]
    pub const fn member_declaration(&self) -> &HashingMemberDeclaration {
        &self.member_declaration
    }

    /// Consumes this declaration and returns the validated [`HashingMemberDeclaration`].
    #[must_use]
    pub fn into_member_declaration(self) -> HashingMemberDeclaration {
        self.member_declaration
    }

    /// Returns the optional validated [`CtMerkleSettings`] token bound to this declaration.
    #[must_use]
    pub const fn admitted_settings(&self) -> Option<CtMerkleSettings> {
        self.admitted_settings
    }

    /// Returns the fixed `32`-byte `MemoryOnly` [`SecretFormDescriptor::VerificationSecret`] descriptor.
    #[must_use]
    pub const fn verification_secret_form(&self) -> SecretFormDescriptor {
        self.verification_secret_form
    }
}

/// Seals and returns the static `CT-MERKLE-512-4K-V1` [`CtMerkleDeclaration`] for
/// [`crate::settings::CT_MERKLE_MEMBER_IDENTIFIER`], optionally binding a validated [`CtMerkleSettings`] token.
///
/// # Examples
///
/// ```
/// // Covers: CR-02, CR-11, BRANCH-DECLARE-MEMBER-SUCCESS, BRANCH-DECLARE-MEMBER-IDENTIFIER-MISMATCH
/// // Contract: declare_ct_merkle_member seals canonical CT-MERKLE-512-4K-V1 declarations for HashingIdentifier::CtMerkle (with or without admitted_settings) and refuses mismatched member identifiers.
/// // Arrange: fieldless DeclareCtMerkleMemberDeps, CtMerkle and Blake3Bao params, unbound payload, and validated CtMerkleSettings payload.
/// // Act: invoke declare_ct_merkle_member across unbound, settings-bound, and mismatched-identifier inputs.
/// // Assert: CtMerkle calls return canonical PostQuantumCategory5 declarations preserving admitted_settings, and Blake3Bao returns MemberIdentifierMismatch.
/// use concrete_hashing_ct_merkle::declaration::{
///     CT_MERKLE_COMMITMENT_SCHEME_ID, CT_MERKLE_SECURITY_TIER, CtMerkleDeclarationError,
///     DeclareCtMerkleMemberDeps, DeclareCtMerkleMemberParams, DeclareCtMerkleMemberPayload,
///     declare_ct_merkle_member,
/// };
/// use concrete_hashing_ct_merkle::settings::{
///     CT_MERKLE_MEMBER_IDENTIFIER, CtMerkleSettings, CtMerkleSettingsConstructorParams,
/// };
/// use hashing_port::declaration::HashingIdentifier;
///
/// // Arrange
/// let deps = DeclareCtMerkleMemberDeps {};
/// let ct_params = DeclareCtMerkleMemberParams {
///     member_identifier: CT_MERKLE_MEMBER_IDENTIFIER,
/// };
/// let wrong_params = DeclareCtMerkleMemberParams {
///     member_identifier: HashingIdentifier::Blake3Bao,
/// };
/// let settings = CtMerkleSettings::try_new(CtMerkleSettingsConstructorParams {
///     raw_settings: serde_json::json!({}),
/// })
/// .expect("empty JSON object is valid CtMerkleSettings");
///
/// // Act
/// let unbound = declare_ct_merkle_member(
///     &deps,
///     ct_params,
///     DeclareCtMerkleMemberPayload {
///         admitted_settings: None,
///     },
/// )?;
/// let bound = declare_ct_merkle_member(
///     &deps,
///     ct_params,
///     DeclareCtMerkleMemberPayload {
///         admitted_settings: Some(settings),
///     },
/// )?;
/// let mismatch = declare_ct_merkle_member(
///     &deps,
///     wrong_params,
///     DeclareCtMerkleMemberPayload {
///         admitted_settings: None,
///     },
/// );
///
/// // Assert
/// assert_eq!(
///     unbound.declaration.member_declaration().commitment_scheme_id(),
///     CT_MERKLE_COMMITMENT_SCHEME_ID
/// );
/// assert_eq!(
///     bound.declaration.member_declaration().security_tier(),
///     CT_MERKLE_SECURITY_TIER
/// );
/// assert_eq!(unbound.declaration.admitted_settings(), None);
/// assert_eq!(bound.declaration.admitted_settings(), Some(settings));
/// assert_eq!(
///     mismatch,
///     Err(CtMerkleDeclarationError::MemberIdentifierMismatch {
///         expected: HashingIdentifier::CtMerkle,
///         actual: HashingIdentifier::Blake3Bao,
///     })
/// );
/// # Ok::<(), CtMerkleDeclarationError>(())
/// ```
pub fn declare_ct_merkle_member(
    deps: &DeclareCtMerkleMemberDeps,
    params: DeclareCtMerkleMemberParams,
    payload: DeclareCtMerkleMemberPayload,
) -> DeclareCtMerkleMemberReturn {
    let _deps = deps;
    let span = tracing::info_span!(
        "declare_ct_merkle_member",
        member = CT_MERKLE_MEMBER_IDENTIFIER.name(),
    );
    let _entered = span.enter();

    if params.member_identifier != CT_MERKLE_MEMBER_IDENTIFIER {
        tracing::warn!(
            expected_member = CT_MERKLE_MEMBER_IDENTIFIER.name(),
            actual_member = params.member_identifier.name(),
            "refused CT-Merkle member declaration due to member identifier mismatch"
        );
        return Err(CtMerkleDeclarationError::MemberIdentifierMismatch {
            expected: CT_MERKLE_MEMBER_IDENTIFIER,
            actual: params.member_identifier,
        });
    }

    let settings_bound = payload.admitted_settings.is_some();
    let declaration = match CtMerkleDeclaration::try_new(CtMerkleDeclarationConstructorParams {
        member_declaration_params: CtMerkleDeclaration::canonical_member_declaration_params(),
        admitted_settings: payload.admitted_settings,
    }) {
        Ok(declaration) => declaration,
        Err(refusal) => {
            tracing::warn!(
                member = CT_MERKLE_MEMBER_IDENTIFIER.name(),
                refusal = %refusal,
                "refused CT-Merkle member declaration construction"
            );
            return Err(refusal);
        }
    };

    tracing::info!(
        member = CT_MERKLE_MEMBER_IDENTIFIER.name(),
        scheme = CT_MERKLE_COMMITMENT_SCHEME_ID.name(),
        security_tier = CT_MERKLE_SECURITY_TIER.name(),
        settings_bound = settings_bound,
        "declared static CT-MERKLE-512-4K-V1 hashing member"
    );
    Ok(DeclareCtMerkleMemberSuccessReturn { declaration })
}
