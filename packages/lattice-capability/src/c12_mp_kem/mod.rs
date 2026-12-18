//! Reusable `[MP12]` `C12-MP` credential KEM algebraic capability over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::credential_forms`], [`protocol_products::capsule_and_key_forms`], [`crate::ntt_ring`], [`crate::discrete_gaussian`], and [`crate::mp12_trapdoor`].
//!
//! This algebraic-capability folder sits inside `lattice-capability` strictly below post-quantum (`concrete-kem-c12-mp-cat5`, `concrete-kem-c12-mp-cat3`, `concrete-proof-lnp22-ve-cat5`, `concrete-proof-lnp22-ve-cat3`) and `Alternative D` (`concrete-kem-dual-c12-bls12-381`, `concrete-proof-dual-lnp22-schnorr-bls12-381`) concrete packages and `adapter-chain-pq` (excluded from shared-product, `*-port`, and workflow-orchestrator packages), carrying zero `pairing-capability` or process-boundary port dependency and never sending raw algebraic values across a family boundary outside an owning product wrapper's canonical encoding.
//!
//! Algebraic, constant-time, and custody rationales:
//! - Structured `[MP12]` (`E78`) `Module-LWE` at `CyclotomicDegree::Primary256` (`d = 256`) and `module_rank >= 3` (`X30`, `S36`, `E93`, `E94`):
//!   rank-1 and rank-2 NTRU-like operators (`A = [1 | h]`, `X30`) leave zero residual kernel rank once one short rerandomization vector is published, allowing Extended-Euclidean basis completion to recover a full master trapdoor.
//!   Requiring `ν >= 3` over Hermite-normal-form `A_0 = [I_ν | A'_bar | A_{gad}] ∈ R_p^{ν × μ_0}` (`μ_0 = ν * (2 + τ)`) keeps residual kernel rank `μ_0 - ν >= 9` and reduces capsule confidentiality directly to plain `Module-LWE` across both `FiveModEight` CRT-lifted primes (`E93`) and `IncompleteNttNative` primes (`E94`), while fixing `d = 256` supplies `256`-bit (`1` bit/coeff, `E93`) or `512`-bit (`2` bits/coeff, `E94`) post-quantum Fujisaki–Okamoto ephemeral seed entropy.
//! - `I_ν`-prefix `a_head` credential compression (`S44`, `E93`, `E94`):
//!   because `A_0` begins with `I_ν` and every valid full credential `e = (a_head, a_tail, b_1, b_2) ∈ R^{μ_0 + 2}` satisfies `‖a_head‖_∞ <= max_a_head_linf <= (p - 1) / 2`, `A * e ≡ u (mod p)` fixes `a_head = (u - A_{rest} * e_{rest}) mod^± p ∈ R^ν` (`A_{rest} = [A'_bar | A_{gad} | A_1]`) uniquely with zero mod-`p` wraparound.
//!   Credentials, mint/transfer witnesses, and downstream recipient envelopes store only the `μ - ν` non-identity polynomials `e_{rest} = (a_tail, b_1, b_2)` and reconstruct `a_head` deterministically on demand.
//! - Unbounded `∞`-hop 1D integer coset `reissue` with exact `Z`-invariant preservation (`R09`, `S19`, `S36`, `S37`, `S45`, `E93`, `E94`):
//!   under `Mp12HintColumnKind::ErasedRzLinearHint` (`z_pub = (z_top, 2, m_2)` with `R_Z` erased at setup), sampling `r ← D_{Z^{256}, σ_sale / 2, -b_1 / 2}` via `IDiscreteGaussianCapability::sample_coset_polynomial` and updating `e' = e + r * z_pub = (a + r * z_top, b_1 + 2 * r, b_2 + r * m_2)` renders `b'_1 ∼ D_{(b_1 mod 2) + 2 Z^{256}, σ_sale, 0}` memoryless of prior resales while keeping exact integer polynomials `Φ_1(e) = 2 * a - z_top * b_1 ∈ R^{μ_0}` and `Φ_2(e) = m_2 * b_1 - 2 * b_2 ∈ R` identically constant over `Z` across `∞` hops.
//!   Under `Mp12HintColumnKind::PlantedBezoutHint` (`d_pub = (d_tilde, 1 + f * g, f)` with self-adjoint `g_d = ∑_j σ_{-1}(d_j) * d_j` and `z_{rand}, g` erased at setup), `Q30` cyclotomic slot projection `-⟨d_pub, e⟩_R(ζ_k) / g_d(ζ_k)` rounded via `sample_coset_polynomial` along the isometric negacyclic basis `[d_pub, X * d_pub, ..., X^{255} * d_pub]` (`DLP14` Lemma 2) updates `e' = e + r * d_pub` memorylessly while keeping `w_⊥(e) = g_d * e - d_pub * ⟨d_pub, e⟩_R ∈ R^{μ_0 + 2}` identically constant over `Z` across `∞` hops.
//! - `SHAKE256` `G_FO` derandomized encapsulation, `0`-byte `FO` capsule check, and `512`-bit `KMAC256` shared-secret derivation (`CR-08`, `R01`, `E93`, `E94`):
//!   derandomizing `(s, x_0, x_1, x') := G_FO(pp_binding_digest ‖ capsule_context ‖ μ)` via `tiny-keccak` `SHAKE256` into a bounded noise box ensures that re-executing deterministic `G_FO` from `μ_hat` during `check_capsule` and `decapsulate` and comparing `(c_a_bytes, c_u_bytes)` in constant time (`subtle::ConstantTimeEq`) rejects malformed capsules in `0` extra sidecar bytes while guaranteeing every valid holder recovers the identical `64`-byte (`C12_MP_ENCAPSULATED_KEY_BYTES`) `K = KMAC256(μ_hat, framed_context, 512, b"ct.kem.encaps.v1")` (`SecretMaterialKind::DerivedKeyMaterial`, `SecretCustodyClass::MemoryOnly`).
//! - `CD-08` identity-scope grant gating and pre-effect single-use move recovery:
//!   pure-PQ `C12-MP` forms (`CredentialForm::C12MpCat5Asset`, `CredentialForm::C12MpCat3Asset`) bind `IdentityScope::Asset`, whereas `CredentialForm::AlternativeDDualEntitlement` invokes `C12-MP` as the post-quantum half of `Alternative D` under `IdentityScope::Entitlement` (`Theorem 2.1`, `S27`, `S45`).
//!   `C12MpReissuePurpose::HolderAssistedGrant` enforces `IdentityScope::admits_holder_assisted_grant` (and `SingleUseWrapper::admit_holder_assisted_grant` / `SingleUseCommitMode::HolderAssistedGrantEmission` on single-use credential wrappers) ahead of consumption, refusing `IdentityScope::Entitlement` fail-closed and returning every move-only `SingleUseWrapper` unconsumed by move inside typed recovery errors.
//!
//! Requirements:
//! - `CD-08`
//! - `CR-08`
//! - `E93`
//! - `E94`
//! - `R09`
//!
//! Architectural surface and owned types:
//! - Bounds, framing tags, and verified preset constants (`E78`, `E93`, `E94`):
//!   `MIN_C12_MP_RANK` (`3`, excluding rank-1/rank-2 NTRU kernel collapse `X30`), `MAX_C12_MP_RANK` (`63`),
//!   `C12_MP_FO_SEED_BYTES_1BIT` (`32`, `256`-bit `1`-bit/coeff `FO` message seed across `d = 256`),
//!   `C12_MP_FO_SEED_BYTES_2BIT` (`64`, `512`-bit `2`-bit/coeff `FO` message seed across `d = 256`),
//!   `C12_MP_PP_BINDING_DIGEST_BYTES` (`64`, `512`-bit `SHAKE256` transcript binding digest over canonical public parameters),
//!   `MAX_CAPSULE_CONTEXT_BYTE_LENGTH` (`65_536`), `MIN_CREDENTIAL_SECRET_PACK_BOUND` (`2_048`, ensuring `required_bits >= 12` so `d = 256`, `ν >= 3` `e_{rest}` packs within `MIN_C12_MP_CREDENTIAL_E_REST_BYTES..=MAX_C12_MP_CREDENTIAL_E_REST_BYTES`),
//!   `MIN_COSET_PERTURBATION_PACK_BOUND` (`128`, ensuring `required_bits >= 8` so `d = 256` `coset_perturbation_r` packs within `MIN_C12_MP_COSET_PERTURBATION_R_BYTES..=MAX_C12_MP_COSET_PERTURBATION_R_BYTES`),
//!   `MIN_CAPSULE_CA_BIT_WIDTH` (`12`), `MIN_CAPSULE_CU_BIT_WIDTH` (`4`, `32 * 4 = 128 == MIN_C12_MP_CAPSULE_C_U_BYTES`),
//!   `BEZOUT_REISSUE_Q30_SHIFT` (`30`), `PACKED_MATRIX_A_MAGIC` (`*b"CTC12MA1"`), `PACKED_HINT_ZPUB_MAGIC` (`*b"CTC12HZ1"`),
//!   `C12_MP_G_FO_DOMAIN` (`b"CT-C12-MP-G-FO-V1"`), and `C12_MP_KMAC_CUSTOMIZATION` (`b"ct.kem.encaps.v1"`).
//! - Closed identifiers and bounded noise descriptor (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each parameterless closed set exposing `ALL` in strictly ascending `Ord` and `tag` order (`1_u8..=N_u8`), `const fn name(self) -> &'static str`, `const fn tag(self) -> u8`, `try_from_name(name: &str)`, and `TryFrom<&str>`:
//!   - `C12MpSecurityCategory` (`Cat3`, `Cat5`, spellings `"cat3"` and `"cat5"`, tags `1_u8` and `2_u8`, admission return `C12MpSecurityCategoryTryFromNameReturn`) with `const fn admits_credential_form(self, credential_form: CredentialForm) -> bool` admitting `CredentialForm::C12MpCat3Asset` under `Cat3`, admitting `CredentialForm::C12MpCat5Asset` and `CredentialForm::AlternativeDDualEntitlement` under `Cat5`, and refusing all non-lattice pairing forms.
//!   - `C12MpPresetProfile` (`Cat3SubgaussianFo`, `Cat3CauchySchwarzZeroError`, `Cat5SubgaussianFo`, `Cat5CauchySchwarzZeroError`, `Cat3NttPlantedBezoutZeroError`, `Cat5NttPlantedBezoutZeroError`, spellings `"cat3_subgaussian_fo"`..=`"cat5_ntt_planted_bezout_zero_error"`, tags `1_u8..=6_u8`, admission return `C12MpPresetProfileTryFromNameReturn`):
//!     Exposes `const fn security_category(self) -> C12MpSecurityCategory`, `const fn hint_kind(self) -> Mp12HintColumnKind`, `const fn default_credential_form(self) -> CredentialForm`, and `to_parameter_descriptor(self) -> C12MpParameterDescriptorTryNewReturn` across the four `E93` `FiveModEight` (`C12_CAT3_STAT_P`, `C12_CAT3_CS_P`, `C12_CAT5_STAT_P`, `C12_CAT5_CS_P`) and two `E94` `IncompleteNttNative` (`CT_MLWE_CAT3_NTT_P`, `CT_MLWE_CAT5_NTT_P`) Core-SVP BKZ verified profiles.
//!   - `C12MpCapsuleNoiseKind` (`UniformSecretGaussianNoise`, `Cbd2SecretAndNoise`, spellings `"uniform_secret_gaussian_noise"` and `"cbd2_secret_and_noise"`, tags `1_u8` and `2_u8`, admission return `C12MpCapsuleNoiseKindTryFromNameReturn`, `const fn fo_seed_byte_length(self) -> usize`, `const fn message_bits_per_coeff(self) -> u32`), paired with `C12MpCapsuleNoiseDistribution` (`UniformSecretGaussianNoise { x0_width: GaussianWidth, x1_width: GaussianWidth }`, `Cbd2SecretAndNoise`) exposing `kind(&self) -> C12MpCapsuleNoiseKind`, `fo_seed_byte_length(&self) -> usize`, and `message_bits_per_coeff(&self) -> u32`.
//!   - `C12MpReissuePurpose` (`TransferOrResale`, `HolderAssistedGrant`, spellings `"transfer_or_resale"` and `"holder_assisted_grant"`, tags `1_u8` and `2_u8`, admission return `C12MpReissuePurposeTryFromNameReturn`) with `const fn commit_mode(self) -> SingleUseCommitMode` mapping `TransferOrResale` to `SingleUseCommitMode::OutputEmission` and `HolderAssistedGrant` to `SingleUseCommitMode::HolderAssistedGrantEmission` (`CD-08`).
//!   - `C12MpComponentKind` (`MatrixA`, `TargetSyndromeU`, `PublicHintZPub`, `IssuanceTrapdoorT0`, `CredentialERest`, `CosetPerturbationR`, `CapsuleC0Base`, `CapsuleC0Hint`, `CapsuleCA`, `CapsuleCU`, `EncapsulatedKey`, spellings `"matrix_a"`..=`"encapsulated_key"`, tags `1_u8..=11_u8`, admission return `C12MpComponentKindTryFromNameReturn`) typing all component byte-length, bit-width, header, and zero-material refusals without holding closed-set names as text.
//! - Validated descriptors, public parameter/capsule bundles, and zeroize-on-drop secret credential/witness/key value objects:
//!   - `C12MpCapsuleCompression` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, constructed exclusively via `C12MpCapsuleCompression::try_new(params: C12MpCapsuleCompressionConstructorParams) -> C12MpCapsuleCompressionTryNewReturn`, exposing `c0_base_bits(&self) -> u32`, `c0_hint_bits(&self) -> u32`, `cu_bits(&self) -> u32`, `packed_c_a_byte_length(&self) -> usize`, and `packed_c_u_byte_length(&self) -> usize`) and `C12MpInvariantBounds` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, constructed exclusively via `C12MpInvariantBounds::try_new(params: C12MpInvariantBoundsConstructorParams) -> C12MpInvariantBoundsTryNewReturn`, exposing `max_a_head_linf`, `max_credential_linf`, `max_credential_l2_squared`, `max_b1_l2_squared`, `max_phi1_l2_squared`, `max_phi2_l2_squared`, `max_w_perp_l2_squared`, and `max_coset_r_linf`).
//!   - `C12MpParameterDescriptor` (`Clone`, `Debug`, `PartialEq`, `Eq`, constructed exclusively via `C12MpParameterDescriptor::try_new(params: C12MpParameterDescriptorConstructorParams) -> C12MpParameterDescriptorTryNewReturn`, enforcing `CyclotomicDegree::Primary256`, `module_rank` in `3..=63`, lattice-backed `CredentialForm` matching `C12MpSecurityCategory`, `Mp12TrapdoorCapability` smoothing/perturbation width inequalities, `2 * reissue_width == sale_width` under `ErasedRzLinearHint`, `max_a_head_linf <= (p - 1) / 2`, and packed byte lengths within `MIN_C12_MP_*_BYTES..=MAX_C12_MP_*_BYTES` of [`protocol_products::credential_forms`] and [`protocol_products::capsule_and_key_forms`]):
//!     Exposes its validated parameter accessors (including `credential_form`, `identity_scope`, `hint_kind`, and `invariant_bounds`) alongside precomputed read-only projection getters `credential_secret_pack_bound`, `coset_perturbation_pack_bound`, `packed_matrix_a_byte_length`, `packed_syndrome_u_byte_length`, `packed_credential_e_rest_byte_length`, `packed_coset_r_byte_length`, and `packed_trapdoor_t0_byte_length`.
//!   - `C12MpPublicHint` (`Clone`, `Debug`, `PartialEq`, `Eq`, enumerating `ErasedRz(Mp12ErasedRzHintBundle)` and `PlantedBezout(Mp12PlantedBezoutHintBundle)` with zero `R_Z` or `z_{rand}` retention, exposing `kind(&self) -> Mp12HintColumnKind`, `as_hint_bundle_ref(&self) -> Mp12HintBundleRef<'_>`, and `a1_columns(&self) -> &[Vec<RingPolynomial>]`).
//!   - `PackedC12MpPublicParameters` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`, `{ matrix_a_bytes, target_syndrome_u_bytes, public_hint_z_pub_bytes }`) and `C12MpPublicParameters` (`Clone`, `Debug`, `PartialEq`, `Eq`, constructed exclusively via `C12MpPublicParameters::try_new(params: C12MpPublicParametersConstructorParams) -> C12MpPublicParametersTryNewReturn`, exposing `descriptor`, `credential_form`, `identity_scope`, `parity_matrix`, `public_hint`, `target_syndrome_u`, `packed_components`, and `pp_binding_digest`).
//!   - `C12MpIssuanceSecret` (`!Copy`, `Clone`, private `Mp12TrapdoorSecret` `T_0` scrubbed on `Drop`, constructed exclusively via `C12MpIssuanceSecret::try_new(params: C12MpIssuanceSecretConstructorParams) -> C12MpIssuanceSecretTryNewReturn`, exposing `descriptor`, `credential_form`, `identity_scope`, and `trapdoor`).
//!   - `C12MpCredential` (`!Copy`, `Clone`, compact `I_ν`-omitted `e_rest = (a_tail, b_1, b_2)` of length `μ - ν` scrubbed on `Drop`, constructed exclusively via `C12MpCredential::try_new(params: C12MpCredentialConstructorParams) -> C12MpCredentialTryNewReturn`, exposing `descriptor`, `e_rest`, `a_tail`, `b1`, and `b2`), `C12MpEvaluatedInvariants` (`ErasedRz { phi1, phi2, b1_l2_squared, phi1_l2_squared, phi2_l2_squared }` or `PlantedBezout { w_perp, w_perp_l2_squared }`, scrubbed on `Drop`, exposing `hint_kind`), and `C12MpReconstructedCredential` (`!Copy`, `Clone`, full `e = (a_head, a_tail, b_1, b_2) ∈ R^μ` plus `C12MpEvaluatedInvariants` and norms scrubbed on `Drop`, constructed exclusively via `C12MpReconstructedCredential::try_new`).
//!   - `C12MpMintWitness` (`WitnessOrigin::MintIssuance`, constructed via `C12MpMintWitness::try_new(params: C12MpMintWitnessConstructorParams) -> C12MpMintWitnessTryNewReturn` at untrusted boundaries or infallibly from an already-validated `C12MpCredential` via `C12MpMintWitness::from_credential(params: C12MpMintWitnessFromCredentialParams) -> Self`, exposing `origin`, `descriptor`, and `credential`) and `C12MpTransferWitness` (`WitnessOrigin::TransferReissue`, constructed exclusively via `C12MpTransferWitness::try_new(params: C12MpTransferWitnessConstructorParams) -> C12MpTransferWitnessTryNewReturn`, exposing `origin`, `descriptor`, `credential`, and `coset_perturbation_r`):
//!     `C12MpIssuanceSecret`, `C12MpCredential`, `C12MpEvaluatedInvariants`, `C12MpReconstructedCredential`, `C12MpMintWitness`, and `C12MpTransferWitness` all redact secret polynomial coefficients in `Debug`/`Display` and implement `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`.
//!   - `PackedC12MpCapsule` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Hash`, `{ c_a_bytes, c_u_bytes }`) and `C12MpCapsule` (`Clone`, `Debug`, `PartialEq`, `Eq`, `O(1)` supply-independent `(c_a, c_u)` plus canonical non-zero `(c_a_bytes, c_u_bytes)` within `MIN_C12_MP_CAPSULE_*_BYTES..=MAX_C12_MP_CAPSULE_*_BYTES`, constructed exclusively via `C12MpCapsule::try_new(params: C12MpCapsuleConstructorParams) -> C12MpCapsuleTryNewReturn`, exposing `descriptor`, `capsule_form`, `c_a`, `c_u`, `packed_components`, `c_a_bytes`, and `c_u_bytes`).
//!   - `C12MpEncapsulatedKey` (`!Copy`, `Clone`, `64`-byte `C12_MP_ENCAPSULATED_KEY_BYTES` `SecretMaterialKind::DerivedKeyMaterial` `SecretWrapper` under `EncapsulatedKeyFormDescriptor`, constructed exclusively via `C12MpEncapsulatedKey::try_new`, exposing `descriptor`, `form_descriptor`, `key_material`, `into_secret_wrapper`, and `into_single_use_wrapper`, rendering form-descriptor metadata alone in `Debug`/`Display`, and implementing `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, `Eq`).
//! - Cohesive algebraic-capability trait `IC12MpKemCapability: Send + Sync` (implemented by `C12MpKemEngine<R, G, T>` generic over `R: ILatticeRingCapability`, `G: IDiscreteGaussianCapability`, and `T: IMp12TrapdoorCapability`, constructed via `C12MpKemEngine::new(params: C12MpKemEngineConstructorParams<R, G, T>) -> C12MpKemEngine<R, G, T>`) exposing fixed 3-arity methods `(&self, params, payload) -> <Method>Return` with checked integer arithmetic and zero numeric `as` casts:
//!   - Parameter-set setup, `I_ν` `a_head` reconstruction, credential check, issuance, and `∞`-hop 1D coset reissuance: `setup`, `reconstruct_a_head`, `check_credential`, `issue`, `reissue`, and `reissue_single_use_credential`;
//!   - `SHAKE256` `G_FO` derandomized `O(1)` encapsulation, `0`-byte `FO` capsule well-formedness check, and `512`-bit `KMAC256` decapsulation: `encapsulate`, `check_capsule`, and `decapsulate`;
//!   - Canonical boundary-component serialization and single-use borrow inspection matching [`protocol_products::credential_forms`] and [`protocol_products::capsule_and_key_forms`] byte bounds, material kinds, and single-use scopes: `pack_public_parameters`, `unpack_public_parameters`, `pack_capsule`, `unpack_capsule`, `pack_issuance_secret`, `unpack_issuance_secret`, `pack_single_use_issuance_secret`, `inspect_single_use_issuance_secret`, `pack_credential_e_rest`, `unpack_credential_e_rest`, `pack_single_use_credential_e_rest`, `inspect_single_use_credential_e_rest`, `pack_mint_witness`, `unpack_mint_witness`, `pack_transfer_witness`, and `unpack_transfer_witness`.
//! - Secret-free uniquely owned thread-safe error `C12MpKemError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, zero `Arc`/`Rc` handles, zero raw secret bytes, and zero shared prefix or suffix across variants):
//!   - Local closed-set, descriptor, scope, invariant, and `FO` check variants: `UnknownSecurityCategoryName`, `UnknownPresetProfileName`, `UnknownCapsuleNoiseKindName`, `UnknownReissuePurposeName`, `UnknownComponentKindName`, `Primary256DegreeRequired`, `RankOutOfBounds`, `NonLatticeCredentialForm`, `CategoryCredentialFormMismatch`, `HintKindMismatch`, `ReissueWidthMismatch`, `CapsuleBitWidthOutOfBounds`, `ComponentByteLengthOutOfBounds`, `ZeroComponentMaterial`, `InvariantThresholdInvalid`, `ParameterDescriptorMismatch`, `IdentityScopeMismatch`, `HolderAssistedGrantRefusedForScope`, `SingleUseCoinNotSecret`, `SeedByteLengthOutOfBounds`, `EmptyDomainTag`, `DomainTagExceedsMaximum`, `ContextExceedsMaximum`, `PackedHeaderInvalid`, `PolynomialCountMismatch`, `AHeadInfinityBoundExceeded`, `CredentialSyndromeMismatch`, `CredentialNormBoundExceeded`, `InvariantNormBoundExceeded`, `ReissueInvariantDrift`, and `FoCapsuleCheckFailed`;
//!   - Intact collaborator variants: `LatticeRing(LatticeRingError)`, `DiscreteGaussian(DiscreteGaussianError)`, `Mp12Trapdoor(Mp12TrapdoorError)`, `CredentialForms(CredentialFormsError)`, `CapsuleAndKeyForms(CapsuleAndKeyFormsError)`, `SecretWrapper(SecretWrapperError)`, and `SingleUseWrapper(SingleUseWrapperError)`;
//!   - Move-only pre-effect single-use recovery errors:
//!     `C12MpSingleUseCoinError` (omitting `Clone` and `Copy`, `Send + Sync + 'static`, constructed infallibly via `C12MpSingleUseCoinError::new(params: C12MpSingleUseCoinErrorConstructorParams) -> Self` over `{ reason: C12MpKemError, unconsumed_coin: SingleUseWrapper }`, exposing `reason(&self) -> &C12MpKemError` and `into_unconsumed_coin(self) -> SingleUseWrapper`);
//!     `C12MpReissueRecoveryError` (omitting `Clone` and `Copy`, `Send + Sync + 'static`, constructed infallibly via `C12MpReissueRecoveryError::new(params: C12MpReissueRecoveryErrorConstructorParams) -> Self` over `{ reason: C12MpKemError, unconsumed: RecoveredReissueInputs }`, exposing `reason(&self) -> &C12MpKemError` and `into_unconsumed(self) -> RecoveredReissueInputs` carrying `{ single_use_credential: SingleUseWrapper, reissue_coin: SingleUseWrapper }`).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`, owned-object `<Type>Overrides` (`Default`, hand-implemented without `T: Default` on generic structs) and `build_*` builders for every owned struct, value object, constructor/operation params, payload, recovery carrier/error, and success-return type (handing borrowed references, move-only single-use values where non-defaultable, and generic capability handles ahead of `overrides` in field order),
//!   including `C12MpMintWitnessFromCredentialParamsOverrides` / `build_c12_mp_mint_witness_from_credential_params`, `RecoveredReissueInputsOverrides` / `build_recovered_reissue_inputs`, `C12MpSingleUseCoinErrorConstructorParamsOverrides` / `build_c12_mp_single_use_coin_error_constructor_params` / `build_c12_mp_single_use_coin_error`, and `C12MpReissueRecoveryErrorConstructorParamsOverrides` / `build_c12_mp_reissue_recovery_error_constructor_params` / `build_c12_mp_reissue_recovery_error`;
//!   plus reusable four-slot algebraic conformance runner `run_c12_mp_kem_conformance` generic over `C: IC12MpKemCapability` (`C12MpKemConformanceReturn = Result<C12MpKemConformanceSuccessReturn, C12MpKemConformanceError>`) over `C12MpKemConformanceDeps<'_, C>`, `C12MpKemConformanceParams`, `C12MpKemConformancePayload`, `C12MpKemConformanceRegressionCase`, and closed `C12MpKemConformanceCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`).
//!
//! Branches (`C12MpSecurityCategory`, `C12MpPresetProfile`, `C12MpCapsuleNoiseKind`, `C12MpCapsuleNoiseDistribution`, `C12MpReissuePurpose`, and `C12MpComponentKind` metadata, projections, and boundary admission):
//! - `BRANCH-CLOSED-IDENTIFIER-METADATA`: Condition: any closed variant of `C12MpSecurityCategory`, `C12MpPresetProfile`, `C12MpCapsuleNoiseKind`, `C12MpCapsuleNoiseDistribution`, `C12MpReissuePurpose`, or `C12MpComponentKind` is queried for `name`, `tag`, `admits_credential_form`, `security_category`, `hint_kind`, `default_credential_form`, `fo_seed_byte_length`, `message_bits_per_coeff`, `kind`, or `commit_mode`.
//!   Decision: exhaustive `match` maps each variant to its canonical lowercase snake-case `&'static str` spelling, nonzero `u8` tag (`1_u8..=N_u8`), lattice `CredentialForm` category admission (`Cat3` admitting `C12MpCat3Asset`; `Cat5` admitting `C12MpCat5Asset` and `AlternativeDDualEntitlement`; pairing-only forms returning `false`), `FO` seed width (`32` or `64` B), message bit width (`1` or `2`), or `SingleUseCommitMode` (`OutputEmission` vs `HolderAssistedGrantEmission`).
//!   Dependency: `CredentialForm::capability_choice` and `AlgebraicCapabilityChoice::uses_lattice_algebra` from [`protocol_products::credential_forms`].
//!   Outcome: returns the matched static spelling, `u8` tag, `bool`, `usize`, `u32`, or closed identifier value.
//! - `BRANCH-CLOSED-IDENTIFIER-NAME-KNOWN`: Condition: boundary `name` matches one canonical spelling in `ALL` of `C12MpSecurityCategory`, `C12MpPresetProfile`, `C12MpCapsuleNoiseKind`, `C12MpReissuePurpose`, or `C12MpComponentKind`.
//!   Decision: total spelling scan matches the unique variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)` for `name`.
//! - `BRANCH-CLOSED-IDENTIFIER-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in the target identifier's `ALL` slice.
//!   Decision: spelling scan exhausts `ALL` without match and fails closed with the identifier's typed refusal variant.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Err(C12MpKemError)` (`UnknownSecurityCategoryName`, `UnknownPresetProfileName`, `UnknownCapsuleNoiseKindName`, `UnknownReissuePurposeName`, or `UnknownComponentKindName`).
//!
//! Branches (`C12MpCapsuleCompression::try_new`, `C12MpInvariantBounds::try_new`, `C12MpParameterDescriptor::try_new`, and `C12MpPresetProfile::to_parameter_descriptor`):
//! - `BRANCH-CAPSULE-COMPRESSION-BIT-OR-BYTE-OUT-OF-BOUNDS`: Condition: `C12MpCapsuleCompression::try_new` receives `c0_base_bits` or `c0_hint_bits` outside `MIN_CAPSULE_CA_BIT_WIDTH..=params.modulus_bits`, `cu_bits` outside `MIN_CAPSULE_CU_BIT_WIDTH..=params.modulus_bits`, or checked `d = 256` packed byte totals `(params.base_columns * 32 * c0_base_bits) + (2 * 32 * c0_hint_bits)` outside `MIN_C12_MP_CAPSULE_C_A_BYTES..=MAX_C12_MP_CAPSULE_C_A_BYTES` (`4_096..=131_072`) or `32 * cu_bits` outside `MIN_C12_MP_CAPSULE_C_U_BYTES..=MAX_C12_MP_CAPSULE_C_U_BYTES` (`128..=4_096`).
//!   Decision: validates per-subvector bit widths first (`CapsuleC0Base`, `CapsuleC0Hint`, `CapsuleCU`) followed by checked `usize` packed capsule byte bounds (`CapsuleCA`, `CapsuleCU`).
//!   Dependency: none.
//!   Outcome: returns `Err(C12MpKemError::CapsuleBitWidthOutOfBounds { .. })` or `Err(C12MpKemError::ComponentByteLengthOutOfBounds { .. })`.
//! - `BRANCH-CAPSULE-COMPRESSION-VALID`: Condition: `c0_base_bits`, `c0_hint_bits`, and `cu_bits` lie within their bit bounds and produce packed `(c_a, c_u)` byte lengths within `MIN_C12_MP_CAPSULE_*_BYTES..=MAX_C12_MP_CAPSULE_*_BYTES`.
//!   Decision: admits the capsule rounding/bit-packing descriptor with precomputed `packed_c_a_byte_length` and `packed_c_u_byte_length`.
//!   Dependency: none.
//!   Outcome: returns `Ok(C12MpCapsuleCompression)`.
//! - `BRANCH-INVARIANT-BOUNDS-INVALID`: Condition: `C12MpInvariantBounds::try_new` receives `max_a_head_linf == 0`, `max_a_head_linf > (params.modulus - 1) / 2`, `max_credential_linf < max_a_head_linf`, `max_credential_linf > MAX_SECRET_PACKED_BOUND`, `max_coset_r_linf == 0`, `max_coset_r_linf > MAX_SECRET_PACKED_BOUND`, or any zero `u128` squared L2 bound (`max_credential_l2_squared`, `max_b1_l2_squared`, `max_phi1_l2_squared`, `max_phi2_l2_squared`, or `max_w_perp_l2_squared`).
//!   Decision: rejects wraparound-prone `a_head` bounds `> (p - 1) / 2` or degenerate zero/over-ceiling norm thresholds.
//!   Dependency: none.
//!   Outcome: returns `Err(C12MpKemError::InvariantThresholdInvalid { .. })`.
//! - `BRANCH-INVARIANT-BOUNDS-VALID`: Condition: all `L_∞` and squared `L_2` thresholds in `C12MpInvariantBounds::try_new` are positive, ordered (`1 <= max_a_head_linf <= (p - 1) / 2`, `max_a_head_linf <= max_credential_linf <= MAX_SECRET_PACKED_BOUND`), and within `SecretWrapper` packing limits.
//!   Decision: admits the exact integer `∞`-hop norm bound bundle.
//!   Dependency: none.
//!   Outcome: returns `Ok(C12MpInvariantBounds)`.
//! - `BRANCH-PARAM-DESCRIPTOR-DEGREE-RANK-OR-FORM-INVALID`: Condition: `C12MpParameterDescriptor::try_new` receives `gadget_descriptor.degree() != CyclotomicDegree::Primary256`, `gadget_descriptor.module_rank()` outside `MIN_C12_MP_RANK..=MAX_C12_MP_RANK` (`3..=63`), `!credential_form.capability_choice().uses_lattice_algebra()`, or `!security_category.admits_credential_form(credential_form)`.
//!   Decision: checks `Primary256` degree, `ν >= 3` NTRU-exclusion rank bound (`X30`), lattice-backed `CredentialForm`, and `C12MpSecurityCategory` alignment in order.
//!   Dependency: `Mp12GadgetDescriptor::degree`, `Mp12GadgetDescriptor::module_rank`, `CredentialForm::capability_choice`, `C12MpSecurityCategory::admits_credential_form`.
//!   Outcome: returns `Err(C12MpKemError)` (`Primary256DegreeRequired`, `RankOutOfBounds`, `NonLatticeCredentialForm`, or `CategoryCredentialFormMismatch`).
//! - `BRANCH-PARAM-DESCRIPTOR-WIDTH-HINT-OR-PACK-INVALID`: Condition: degree, rank, and `CredentialForm` validate, and `trapdoor_distribution` or `rz_distribution` exceeds `MAX_TRAPDOOR_COEFF_ABS_BOUND`, `gadget_width` fails `σ_G^2 >= b^2 + 1`, `issuance_target_width` fails `s_0^2 > σ_G^2 + 16`, `ErasedRzLinearHint` fails `2 * reissue_width == sale_width`, `PlantedBezoutHint` weights or trial budget fall out of bounds, `invariant_bounds.max_a_head_linf > (p - 1) / 2`, or packed `matrix_a`, `syndrome_u`, `e_rest`, or `coset_perturbation_r` byte lengths fall outside `MIN_C12_MP_*_BYTES..=MAX_C12_MP_*_BYTES`.
//!   Decision: validates trapdoor/perturbation/reissue width relations, hint-specific parameters, `mod^± p` `a_head` injectivity ceiling, and exact packed byte lengths against [`protocol_products::credential_forms`] and [`protocol_products::capsule_and_key_forms`] bounds.
//!   Dependency: `Mp12TrapdoorDistribution::coefficient_tail_bound`, `GaussianWidth::numerator`, `GaussianWidth::denominator`.
//!   Outcome: returns `Err(C12MpKemError)` (`Mp12Trapdoor`, `ReissueWidthMismatch`, `InvariantThresholdInvalid`, or `ComponentByteLengthOutOfBounds`).
//! - `BRANCH-PARAM-DESCRIPTOR-AND-PRESETS-VALID`: Condition: all degree, rank, `CredentialForm`, width, hint, `a_head` ceiling, and component byte-length invariants in `C12MpParameterDescriptor::try_new` hold (including across all `6` `C12MpPresetProfile::ALL` presets in `to_parameter_descriptor`).
//!   Decision: constructs `C12MpParameterDescriptor` with precomputed packing bounds and exact component byte lengths.
//!   Dependency: `PrimeRingDescriptor::try_new`, `Mp12GadgetDescriptor::try_new`, `GaussianWidth::try_new`, `C12MpCapsuleCompression::try_new`, `C12MpInvariantBounds::try_new`.
//!   Outcome: returns `Ok(C12MpParameterDescriptor)`.
//!
//! Branches (`C12MpPublicParameters::try_new`, `C12MpIssuanceSecret::try_new`, `C12MpCredential::try_new`, `C12MpReconstructedCredential::try_new`, `C12MpMintWitness::try_new`, `C12MpTransferWitness::try_new`, `C12MpCapsule::try_new`, `C12MpEncapsulatedKey::try_new`, `into_single_use_wrapper`, zeroization, redaction, and recovery errors):
//! - `BRANCH-PUBLIC-PARAMS-OR-CAPSULE-INVALID`: Condition: `C12MpPublicParameters::try_new` receives `parity_matrix` or `public_hint` disagreeing with `descriptor` (`Mp12GadgetDescriptor` or `Mp12HintColumnKind`), `target_syndrome_u` with length `!= ν` or mismatched `PrimeRingDescriptor`, or any all-zero or out-of-bounds packed public component slice; or `C12MpCapsule::try_new` receives `c_a.len() != μ`, any mismatched `PrimeRingDescriptor`, or all-zero / out-of-bounds `(c_a_bytes, c_u_bytes)`.
//!   Decision: validates descriptor, hint kind, vector lengths, ring descriptors, non-zero byte content, and `MIN_C12_MP_*_BYTES..=MAX_C12_MP_*_BYTES` bounds before admitting public parameter or capsule bundles.
//!   Dependency: `Mp12PublicParityMatrix::descriptor`, `RingPolynomial::ring`.
//!   Outcome: returns `Err(C12MpKemError)` (`ParameterDescriptorMismatch`, `HintKindMismatch`, `PolynomialCountMismatch`, `ZeroComponentMaterial`, `ComponentByteLengthOutOfBounds`, or `LatticeRing`).
//! - `BRANCH-PUBLIC-PARAMS-AND-CAPSULE-VALID`: Condition: all structural, ring, non-zero, and byte-length invariants hold on `C12MpPublicParameters::try_new` or `C12MpCapsule::try_new`.
//!   Decision: `C12MpPublicParameters::try_new` computes the canonical `64`-byte `SHAKE256` `pp_binding_digest` over `(descriptor, matrix_a_bytes, target_syndrome_u_bytes, public_hint_z_pub_bytes)` and stores validated components; `C12MpCapsule::try_new` binds `CapsuleFormDescriptor::from_credential_form(descriptor.credential_form())` and stores `(c_a, c_u, packed_components)`.
//!   Dependency: `tiny_keccak::Shake::v256`, `CapsuleFormDescriptor::from_credential_form` from [`protocol_products::capsule_and_key_forms`].
//!   Outcome: returns `Ok(C12MpPublicParameters)` or `Ok(C12MpCapsule)`.
//! - `BRANCH-SECRET-VALUE-CONSTRUCTORS-INVALID`: Condition: `C12MpIssuanceSecret::try_new` receives `trapdoor` mismatching `descriptor`'s `Mp12GadgetDescriptor` or `Mp12TrapdoorDistribution`; `C12MpCredential::try_new`, `C12MpReconstructedCredential::try_new`, `C12MpMintWitness::try_new`, or `C12MpTransferWitness::try_new` receives wrong polynomial count (`!= μ - ν` or `!= μ`), wrong `CyclotomicDegree`, mismatched descriptor, all-zero `e_rest` / `coset_perturbation_r`, or `|r_i| > max_coset_r_linf`; or `C12MpEncapsulatedKey::try_new` receives `key_material` whose `material_kind() != SecretMaterialKind::DerivedKeyMaterial`, `declared_byte_length() != C12_MP_ENCAPSULATED_KEY_BYTES` (`64`), or bytes are all-zero.
//!   Decision: scrubs rejected secret polynomial vectors in place via `zeroize::Zeroize` (or drops rejected `SecretWrapper`s) before returning a secret-free `C12MpKemError`.
//!   Dependency: `SignedPolynomial::degree`, `SecretWrapper::form_descriptor`, `SecretWrapper::expose_secret_bytes`, `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes rejected secret inputs and returns `Err(C12MpKemError)`.
//! - `BRANCH-SECRET-VALUE-CONSTRUCTORS-AND-SINGLE-USE-KEY-VALID`: Condition: all descriptor, count, degree, `SecretMaterialKind::DerivedKeyMaterial`, `64`-byte width, and non-zero secret invariants hold (and on `C12MpEncapsulatedKey::into_single_use_wrapper`, `SingleUseWrapper::try_new` wraps `key_material` under `descriptor.identity_scope().to_single_use_form_descriptor(secret_form)`).
//!   Decision: moves validated secret polynomials or `SecretWrapper` directly into zeroize-on-drop custody without copying, or transitions `C12MpEncapsulatedKey` into scoped move-only `SingleUseWrapper` custody (`SingleUseWrapperError` surfaced intact if refused).
//!   Dependency: `IdentityScope::to_single_use_form_descriptor` from [`protocol_products::credential_forms`], `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(C12MpIssuanceSecret)`, `Ok(C12MpCredential)`, `Ok(C12MpReconstructedCredential)`, `Ok(C12MpMintWitness)`, `Ok(C12MpTransferWitness)`, `Ok(C12MpEncapsulatedKey)`, or `C12MpSingleUseKeyReturn`.
//! - `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ`: Condition: `C12MpIssuanceSecret`, `C12MpCredential`, `C12MpEvaluatedInvariants`, `C12MpReconstructedCredential`, `C12MpMintWitness`, `C12MpTransferWitness`, or `C12MpEncapsulatedKey` is formatted via `Debug`/`Display`, drops, or is compared under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: `Debug`/`Display` render non-secret `CredentialForm`, `WitnessOrigin`, `EncapsulatedKeyFormDescriptor`, or polynomial arity metadata alone with zero secret coefficients or key bytes; `Drop` scrubs all private polynomial and invariant buffers via `zeroize::Zeroize`; and test-only `ct_eq`/`eq` compare metadata and coefficients/bytes in constant time without early secret-dependent branching.
//!   Dependency: `zeroize::Zeroize::zeroize`, `subtle::ConstantTimeEq::ct_eq`, `SecretWrapper::ct_eq`.
//!   Outcome: writes secret-free diagnostics, zeroes released memory on drop, or returns constant-time equality result.
//! - `BRANCH-ERRORS-AND-PRE-EFFECT-SINGLE-USE-RECOVERY`: Condition: `C12MpKemError`, `C12MpSingleUseCoinError`, or `C12MpReissueRecoveryError` is formatted via `Debug`/`Display`, queried via `std::error::Error::source` or `reason`, or consumed via `into_unconsumed_coin` / `into_unconsumed` (or compared under `#[cfg(any(test, feature = "test-support"))]`).
//!   Decision: `C12MpKemError` formats canonical identifier spellings, counts, and bounds with zero raw secrets and delegates `source` across all `7` collaborator variants (`None` on local variants); `C12MpSingleUseCoinError` and `C12MpReissueRecoveryError` render form-descriptor-only diagnostics, return `Some(&self.reason)` from `source`, and move out unconsumed `SingleUseWrapper` or `RecoveredReissueInputs { single_use_credential, reissue_coin }` intact.
//!   Dependency: `SingleUseWrapper::fmt`, `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes secret-free diagnostics, surfaces the underlying typed error reference, or recovers unconsumed single-use inputs by move.
//!
//! Branches (`C12MpKemEngine::new` and `setup`):
//! - `BRANCH-ENGINE-NEW`: Condition: caller supplies `C12MpKemEngineConstructorParams { ring_capability, gaussian_capability, trapdoor_capability }`.
//!   Decision: constructs deterministic `IC12MpKemCapability` implementation over the injected `ILatticeRingCapability`, `IDiscreteGaussianCapability`, and `IMp12TrapdoorCapability` collaborators.
//!   Dependency: none.
//!   Outcome: returns `C12MpKemEngine<R, G, T>`.
//! - `BRANCH-SETUP-COIN-OR-BOUNDS-REFUSAL-RECOVERED`: Condition: `payload.setup_coin.form_descriptor().payload_kind() != SingleUsePayloadKind::Secret`, `payload.setup_coin.form_descriptor().declared_byte_length()` falls outside `MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH` (`32..=1024`), `payload.domain_tag` is empty or exceeds `MAX_DOMAIN_TAG_BYTE_LENGTH` (`256`), `payload.transcript_context.len() > MAX_CAPSULE_CONTEXT_BYTE_LENGTH` (`65_536`), or an inner `IMp12TrapdoorCapability` or `ILatticeRingCapability` call fails prior to `setup_coin` commit.
//!   Decision: checks secret coin payload kind, seed byte length, `domain_tag` bounds, and `transcript_context` ceiling ahead of sponge initialization, scrubs any transient `T_0`, `R_Z` / `z_{rand}`, or sub-seed buffers on inner failure, and preserves `payload.setup_coin` unconsumed inside `C12MpSingleUseCoinError`.
//!   Dependency: `SingleUseWrapper::form_descriptor`, `SingleUseFormDescriptor::payload_kind`, `SingleUseFormDescriptor::declared_byte_length`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(C12MpSingleUseCoinError)` carrying `reason: C12MpKemError` and unconsumed `payload.setup_coin` by move.
//! - `BRANCH-SETUP-ERASED-RZ-SUCCESS-COMMITTED`: Condition: coin and framing inputs validate, `params.descriptor.hint_kind() == Mp12HintColumnKind::ErasedRzLinearHint`, and all collaborator calls succeed.
//!   Decision: derives domain-separated `SHAKE256` sub-seeds from `payload.setup_coin.expose_secret_bytes()`, runs `IMp12TrapdoorCapability::gen_trap` for `(A_0, T_0)` and `IMp12TrapdoorCapability::generate_erased_rz_hint_columns` (immediately erasing `R_Z`), verifies `verify_hint_kernel_relation`, samples unbiased non-zero `u ∈ R_p^ν`, packs `C12MpPublicParameters` and `C12MpIssuanceSecret` (`T_0` with zero `R_Z`), commits `payload.setup_coin` via `SingleUseCommitMode::OutputEmission`, and scrubs sub-seed buffers.
//!   Dependency: `SingleUseWrapper::expose_secret_bytes`, `SingleUseWrapper::commit`, `tiny_keccak::Shake::v256`, `IMp12TrapdoorCapability::gen_trap`, `IMp12TrapdoorCapability::generate_erased_rz_hint_columns`, `IMp12TrapdoorCapability::verify_hint_kernel_relation`, `zeroize::Zeroize::zeroize`.
//!   Outcome: erases `R_Z`, commits `payload.setup_coin`, and returns `Ok(SetupC12MpSuccessReturn { public_parameters, issuance_secret, commit_receipt })`.
//! - `BRANCH-SETUP-PLANTED-BEZOUT-SUCCESS-COMMITTED`: Condition: coin and framing inputs validate, `params.descriptor.hint_kind() == Mp12HintColumnKind::PlantedBezoutHint`, and all collaborator calls succeed.
//!   Decision: derives domain-separated `SHAKE256` sub-seeds from `payload.setup_coin.expose_secret_bytes()`, runs `IMp12TrapdoorCapability::gen_trap` for `(A_0, T_0)` and `IMp12TrapdoorCapability::plant_bezout_hint_columns` (immediately erasing `z_{rand}` and `g`), verifies `verify_hint_kernel_relation`, samples unbiased non-zero `u ∈ R_p^ν`, packs `C12MpPublicParameters` and `C12MpIssuanceSecret`, commits `payload.setup_coin` via `SingleUseCommitMode::OutputEmission`, and scrubs sub-seed buffers.
//!   Dependency: `SingleUseWrapper::expose_secret_bytes`, `SingleUseWrapper::commit`, `tiny_keccak::Shake::v256`, `IMp12TrapdoorCapability::gen_trap`, `IMp12TrapdoorCapability::plant_bezout_hint_columns`, `IMp12TrapdoorCapability::verify_hint_kernel_relation`, `zeroize::Zeroize::zeroize`.
//!   Outcome: erases `z_{rand}` and `g`, commits `payload.setup_coin`, and returns `Ok(SetupC12MpSuccessReturn { public_parameters, issuance_secret, commit_receipt })`.
//!
//! Branches (`C12MpKemEngine::reconstruct_a_head` and `check_credential`):
//! - `BRANCH-RECONSTRUCT-AHEAD-DESCRIPTOR-OR-BOUND-REFUSAL`: Condition: `*payload.public_parameters.descriptor() != *payload.credential.descriptor()`, an inner `ILatticeRingCapability` call fails, or reconstructed `a_head = (u - A_{rest} * e_{rest}) mod^± p ∈ R^ν` satisfies `a_head_linf > descriptor.invariant_bounds().max_a_head_linf`.
//!   Decision: checks descriptor equality first, evaluates `(u - A_{rest} * e_{rest}) mod p` in the NTT domain and center-lifts into `[-(p - 1)/2, (p - 1)/2]`, scrubs temporary polynomials, and refuses wraparound-prone `a_head_linf > max_a_head_linf`.
//!   Dependency: `ILatticeRingCapability`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(C12MpKemError)` (`ParameterDescriptorMismatch`, `LatticeRing`, or `AHeadInfinityBoundExceeded`).
//! - `BRANCH-RECONSTRUCT-AHEAD-SUCCESS`: Condition: descriptors match and `a_head_linf <= descriptor.invariant_bounds().max_a_head_linf <= (p - 1) / 2`.
//!   Decision: assembles full `e = (a_head, a_tail, b_1, b_2) ∈ R^μ`, evaluates exact integer `∞`-hop invariants (`Φ_1(e) = 2 * a - z_top * b_1` and `Φ_2(e) = m_2 * b_1 - 2 * b_2` under `ErasedRzLinearHint`; `w_⊥(e) = g_d * e - d_pub * ⟨d_pub, e⟩_R` under `PlantedBezoutHint`), and computes exact integer norms via `ILatticeRingCapability::vector_norms`.
//!   Dependency: `ILatticeRingCapability`, `C12MpReconstructedCredential::try_new`.
//!   Outcome: returns `Ok(ReconstructAHeadSuccessReturn { reconstructed })`.
//! - `BRANCH-CHECK-CREDENTIAL-SYNDROME-OR-NORM-REFUSAL`: Condition: `reconstruct_a_head` fails, `(A * e)[row_index] != u[row_index]` in `R_p` at the lowest offending `row_index`, `(credential_linf, credential_l2_squared)` exceeds `(max_credential_linf, max_credential_l2_squared)`, or the evaluated `∞`-hop invariant squared `L_2` norms (`b1_l2_squared`, `phi1_l2_squared`, `phi2_l2_squared`, or `w_perp_l2_squared`) exceed `descriptor.invariant_bounds()`.
//!   Decision: runs `reconstruct_a_head`, verifies `A * e ≡ u (mod p)` across `0..ν`, checks full-credential `L_∞` and squared `L_2` bounds, checks exact `∞`-hop invariant bounds, and scrubs `reconstructed` before returning on any violation.
//!   Dependency: `C12MpKemEngine::reconstruct_a_head`, `ILatticeRingCapability`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(C12MpKemError)` (`ParameterDescriptorMismatch`, `AHeadInfinityBoundExceeded`, `CredentialSyndromeMismatch`, `CredentialNormBoundExceeded`, `InvariantNormBoundExceeded`, or `LatticeRing`).
//! - `BRANCH-CHECK-CREDENTIAL-VALID`: Condition: `reconstruct_a_head`, `A * e ≡ u (mod p)` across `0..ν`, full-credential norm thresholds, and exact `∞`-hop invariant bounds all pass.
//!   Decision: confirms public validity and `∞`-hop resalability of the compact `I_ν`-omitted credential.
//!   Dependency: `C12MpKemEngine::reconstruct_a_head`, `ILatticeRingCapability`.
//!   Outcome: returns `Ok(CheckCredentialSuccessReturn { reconstructed })`.
//!
//! Branches (`C12MpKemEngine::issue`, `reissue`, and `reissue_single_use_credential`):
//! - `BRANCH-ISSUE-REFUSAL-RECOVERED`: Condition: `*payload.public_parameters.descriptor() != *payload.issuance_secret.descriptor()`, `payload.public_parameters.parity_matrix().seed_a_bar() != payload.issuance_secret.trapdoor().seed_a_bar()`, `payload.issuance_coin` is not `SingleUsePayloadKind::Secret` of length `32..=1024`, `domain_tag` / `transcript_context` fails length bounds, or preimage sampling / `check_credential` fails prior to `issuance_coin` commit.
//!   Decision: validates all descriptor, `seed_a_bar`, and coin/framing bounds ahead of sampling, scrubs any transient `(a, b_1, b_2)` and sub-seed buffers on failure, and returns `payload.issuance_coin` unconsumed inside `C12MpSingleUseCoinError`.
//!   Dependency: `SingleUseWrapper::form_descriptor`, `Mp12PublicParityMatrix::seed_a_bar`, `Mp12TrapdoorSecret::seed_a_bar`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(C12MpSingleUseCoinError)` carrying `reason: C12MpKemError` and unconsumed `payload.issuance_coin` by move.
//! - `BRANCH-ISSUE-SUCCESS-COMMITTED`: Condition: descriptor, `seed_a_bar`, and coin/framing bounds hold and preimage sampling plus `check_credential` succeed.
//!   Decision: derives domain-separated sub-seeds from `payload.issuance_coin.expose_secret_bytes()`, samples `(b_1, b_2) ← D_{R^2, σ_sale, 0}` and `a ← IMp12TrapdoorCapability::sample_d` on `(u - A_1 * [b_1; b_2]) mod p` (under `ErasedRzLinearHint`) or `(a, b_1, b_2) ← IMp12TrapdoorCapability::sample_d_extended` on `u` (under `PlantedBezoutHint`), omits `a_head` to form `e_{rest} = (a_tail, b_1, b_2)`, verifies round-trip `check_credential`, commits `payload.issuance_coin` (`SingleUseCommitMode::OutputEmission`), and scrubs `a_head` and sub-seeds.
//!   Dependency: `SingleUseWrapper::expose_secret_bytes`, `SingleUseWrapper::commit`, `IDiscreteGaussianCapability`, `IMp12TrapdoorCapability`, `ILatticeRingCapability`, `C12MpKemEngine::check_credential`, `zeroize::Zeroize::zeroize`.
//!   Outcome: commits `payload.issuance_coin` and returns `Ok(IssueCredentialSuccessReturn { credential, mint_witness, commit_receipt })`.
//! - `BRANCH-REISSUE-SCOPE-GRANT-OR-INPUT-REFUSAL-RECOVERED`: Condition: `params.identity_scope != payload.public_parameters.identity_scope()`, `params.purpose == C12MpReissuePurpose::HolderAssistedGrant` and `!params.identity_scope.admits_holder_assisted_grant()` (`IdentityScope::Entitlement`, `CD-08`), `*payload.public_parameters.descriptor() != *payload.credential.descriptor()`, `payload.reissue_coin` is not `SingleUsePayloadKind::Secret` of length `32..=1024`, `domain_tag` / `transcript_context` fails bounds, input `check_credential` fails, or reissued `e'` fails `check_credential` or exact invariant conservation.
//!   Decision: enforces `IdentityScope` alignment and `CD-08` holder-assisted grant refusal ahead of secret access, validates coin bounds and input `check_credential` before sampling, scrubs working polynomials on any failure, and returns `payload.reissue_coin` unconsumed inside `C12MpSingleUseCoinError`.
//!   Dependency: `IdentityScope::admits_holder_assisted_grant` from [`protocol_products::credential_forms`], `SingleUseWrapper::form_descriptor`, `C12MpKemEngine::check_credential`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(C12MpSingleUseCoinError)` (`IdentityScopeMismatch`, `HolderAssistedGrantRefusedForScope`, `SingleUseCoinNotSecret`, `SeedByteLengthOutOfBounds`, or credential/invariant refusal) preserving `payload.reissue_coin` by move.
//! - `BRANCH-REISSUE-ERASED-RZ-SUCCESS-COMMITTED`: Condition: `params.identity_scope` and `CD-08` grant gate hold on `ErasedRzLinearHint`, coin/framing bounds and input `check_credential` pass, and 1D coset `reissue` produces `e'` satisfying `check_credential` with exact `Φ_1(e') == Φ_1(e)` and `Φ_2(e') == Φ_2(e)`.
//!   Decision: constructs `256` `RationalCosetCenter`s `-b_{1, i} / 2`, samples `r ← D_{Z^{256}, σ_sale / 2, -b_1 / 2}` via `IDiscreteGaussianCapability::sample_coset_polynomial`, computes `e' = e + r * z_pub = (a + r * z_top, b_1 + 2 * r, b_2 + r * m_2)` (`R09`), verifies constant-time exact integer equality of `(Φ_1, Φ_2)` alongside `check_credential`, commits `payload.reissue_coin` (`SingleUseCommitMode::OutputEmission`), and scrubs intermediate polynomials.
//!   Dependency: `RationalCosetCenter::try_new`, `IDiscreteGaussianCapability::sample_coset_polynomial`, `ILatticeRingCapability`, `C12MpKemEngine::check_credential`, `subtle::ConstantTimeEq::ct_eq`, `SingleUseWrapper::commit`, `zeroize::Zeroize::zeroize`.
//!   Outcome: commits `payload.reissue_coin` and returns `Ok(ReissueCredentialSuccessReturn { credential, transfer_witness, commit_receipt })`.
//! - `BRANCH-REISSUE-PLANTED-BEZOUT-SUCCESS-COMMITTED`: Condition: `params.identity_scope` and `CD-08` grant gate hold on `PlantedBezoutHint`, coin/framing bounds and input `check_credential` pass, and 1D-module coset `reissue` produces `e'` satisfying `check_credential` with exact `w_⊥(e') == w_⊥(e)`.
//!   Decision: projects `-⟨d_pub, e⟩_R(ζ_k) / g_d(ζ_k)` across the `128` conjugate root pairs in `Q30` fixed-point into `256` `RationalCosetCenter`s (`denominator = 1 << 30`), samples `r ← D_{Z^{256}, σ_reissue, c}` via `IDiscreteGaussianCapability::sample_coset_polynomial`, computes `e' = e + r * d_pub` (`R09`, `E94`), verifies constant-time exact integer equality `w_⊥(e') == w_⊥(e)` alongside `check_credential`, commits `payload.reissue_coin` (`SingleUseCommitMode::OutputEmission`), and scrubs intermediate polynomials.
//!   Dependency: `RationalCosetCenter::try_new`, `IDiscreteGaussianCapability::sample_coset_polynomial`, `ILatticeRingCapability`, `C12MpKemEngine::check_credential`, `subtle::ConstantTimeEq::ct_eq`, `SingleUseWrapper::commit`, `zeroize::Zeroize::zeroize`.
//!   Outcome: commits `payload.reissue_coin` and returns `Ok(ReissueCredentialSuccessReturn { credential, transfer_witness, commit_receipt })`.
//! - `BRANCH-REISSUE-SINGLE-USE-CREDENTIAL-REFUSAL-RECOVERED`: Condition: on `reissue_single_use_credential`, `params.identity_scope != payload.public_parameters.identity_scope()`, `params.purpose == C12MpReissuePurpose::HolderAssistedGrant` fails `params.identity_scope.admits_holder_assisted_grant()` or `payload.single_use_credential.admit_holder_assisted_grant()` (`CD-08`), non-consuming `inspect_single_use_credential_e_rest` fails, or inner `reissue` fails prior to wrapper consumption.
//!   Decision: validates scope, `SingleUseWrapper::admit_holder_assisted_grant`, non-consuming receipt inspection, input `check_credential`, and `reissue` ahead of committing `payload.single_use_credential`, returning both move-only wrappers intact inside `C12MpReissueRecoveryError`.
//!   Dependency: `IdentityScope::admits_holder_assisted_grant`, `SingleUseWrapper::admit_holder_assisted_grant`, `C12MpKemEngine::inspect_single_use_credential_e_rest`, `C12MpKemEngine::reissue`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(C12MpReissueRecoveryError)` carrying `reason: C12MpKemError` and `RecoveredReissueInputs { single_use_credential, reissue_coin }` by move.
//! - `BRANCH-REISSUE-SINGLE-USE-CREDENTIAL-SUCCESS-COMMITTED`: Condition: on `reissue_single_use_credential`, scope/grant checks, non-consuming credential inspection, and 1D coset `reissue` all succeed.
//!   Decision: commits `payload.single_use_credential` via `SingleUseWrapper::commit` under `params.purpose.commit_mode()` (`OutputEmission` on `TransferOrResale`; `HolderAssistedGrantEmission` on `HolderAssistedGrant`) alongside `payload.reissue_coin` (`OutputEmission`), scrubbing the spent credential on drop.
//!   Dependency: `C12MpReissuePurpose::commit_mode`, `C12MpKemEngine::inspect_single_use_credential_e_rest`, `C12MpKemEngine::reissue`, `SingleUseWrapper::commit`, `zeroize::Zeroize::zeroize`.
//!   Outcome: consumes and scrubs both single-use inputs and returns `Ok(ReissueSingleUseCredentialSuccessReturn { credential, transfer_witness, credential_commit_receipt, coin_commit_receipt })`.
//!
//! Branches (`C12MpKemEngine::encapsulate`, `check_capsule`, and `decapsulate`):
//! - `BRANCH-ENCAPSULATE-COIN-OR-BOUNDS-REFUSAL-RECOVERED`: Condition: `payload.encapsulation_coin.form_descriptor().payload_kind() != SingleUsePayloadKind::Secret`, `payload.encapsulation_coin.form_descriptor().declared_byte_length()` falls outside `32..=1024`, `payload.domain_tag` is empty or `> 256` bytes, `payload.capsule_context.len() > MAX_CAPSULE_CONTEXT_BYTE_LENGTH` (`65_536`), or an inner sampler/ring/capsule/key construction fails prior to `encapsulation_coin` commit.
//!   Decision: validates coin and framing bounds ahead of sponge initialization, scrubs transient `μ`, `(s, x_0, x_1, x')`, and `K` buffers on failure, and returns `payload.encapsulation_coin` unconsumed inside `C12MpSingleUseCoinError`.
//!   Dependency: `SingleUseWrapper::form_descriptor`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(C12MpSingleUseCoinError)` carrying `reason: C12MpKemError` and unconsumed `payload.encapsulation_coin` by move.
//! - `BRANCH-ENCAPSULATE-SUCCESS-COMMITTED`: Condition: coin, `domain_tag`, and `capsule_context` bounds hold and deterministic `G_FO` expansion plus `KMAC256` derivation succeed.
//!   Decision: derives zeroize-on-drop `FO` seed `μ` (`32` B on `UniformSecretGaussianNoise`, `64` B on `Cbd2SecretAndNoise`) from `payload.encapsulation_coin.expose_secret_bytes()`, expands `(s, x_0, x_1, x') := G_FO(pp_binding_digest ‖ capsule_context ‖ μ)` via `tiny_keccak::Shake::v256` and `IDiscreteGaussianCapability`, and computes `c_{0, 0} = (A_0^T * s + x_0) mod p`, `c_{0, 1} = (A_1^T * s + x_1) mod p`, and `c_u = (u^T * s + x' + encode(μ)) mod p` in the NTT domain.
//!   Compresses and bit-packs `O(1)` supply-independent `C12MpCapsule`, derives `64`-byte `K = KMAC256(μ, framed_context, 512, b"ct.kem.encaps.v1")` into `C12MpEncapsulatedKey` (`SecretMaterialKind::DerivedKeyMaterial`), scrubs `μ` and `(s, x_0, x_1, x')`, and commits `payload.encapsulation_coin` (`SingleUseCommitMode::OutputEmission`).
//!   Dependency: `SingleUseWrapper::expose_secret_bytes`, `SingleUseWrapper::commit`, `tiny_keccak::Shake::v256`, `tiny_keccak::Kmac::v256`, `IDiscreteGaussianCapability`, `ILatticeRingCapability`, `C12MpCapsule::try_new`, `C12MpEncapsulatedKey::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: commits `payload.encapsulation_coin` and returns `Ok(EncapsulateC12MpSuccessReturn { capsule, encapsulated_key, commit_receipt })`.
//! - `BRANCH-CHECK-CAPSULE-AND-DECAPSULATE-PRECONDITION-REFUSAL`: Condition: on `check_capsule` or `decapsulate`, `public_parameters`, `credential`, and `capsule` disagree on `C12MpParameterDescriptor`, `payload.capsule_context.len() > MAX_CAPSULE_CONTEXT_BYTE_LENGTH` (`65_536`), or `check_credential` rejects `payload.credential`.
//!   Decision: checks descriptor equality across all three operands and `capsule_context` length ceiling first, then runs `check_credential` to reconstruct and verify `e = (a_head, e_{rest})` ahead of capsule evaluation.
//!   Dependency: `C12MpKemEngine::check_credential`.
//!   Outcome: returns `Err(C12MpKemError)` (`ParameterDescriptorMismatch`, `ContextExceedsMaximum`, or the `check_credential` refusal).
//! - `BRANCH-FO-CAPSULE-CHECK-FAILED`: Condition: preconditions and `check_credential` succeed on `check_capsule` or `decapsulate`, noisy inner product `w = (c_u - ⟨e, c_a⟩) mod^± p` decodes candidate `μ_hat`, and `0`-byte `FO` deterministic re-encapsulation `G_FO(pp_binding_digest ‖ capsule_context ‖ μ_hat)` yields `(c_a_expected_bytes, c_u_expected_bytes)` failing constant-time `subtle::ConstantTimeEq::ct_eq` against `(capsule.c_a_bytes(), capsule.c_u_bytes())`.
//!   Decision: compares expected and received packed capsule slices in constant time, scrubs `μ_hat` and re-encapsulation buffers via `zeroize::Zeroize`, and rejects the malformed or out-of-box capsule without deriving `K`.
//!   Dependency: `ILatticeRingCapability`, `tiny_keccak::Shake::v256`, `IDiscreteGaussianCapability`, `subtle::ConstantTimeEq::ct_eq`, `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `μ_hat` and returns `Err(C12MpKemError::FoCapsuleCheckFailed)`.
//! - `BRANCH-CHECK-CAPSULE-VALID`: Condition: preconditions, `check_credential`, and constant-time `0`-byte `FO` re-encapsulation byte comparison succeed on `check_capsule`.
//!   Decision: scrubs `μ_hat` and re-encapsulation buffers in place without deriving or exposing shared-secret bytes.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(CheckCapsuleSuccessReturn { verified_capsule_bytes })`.
//! - `BRANCH-DECAPSULATE-VALID`: Condition: preconditions, `check_credential`, and constant-time `0`-byte `FO` re-encapsulation byte comparison succeed on `decapsulate`.
//!   Decision: derives `64`-byte `K = KMAC256(μ_hat, framed_context, 512, b"ct.kem.encaps.v1")` via `tiny_keccak::Kmac::v256` into `C12MpEncapsulatedKey` (`SecretMaterialKind::DerivedKeyMaterial`, `SecretCustodyClass::MemoryOnly`), and scrubs `μ_hat` and staging buffers via `zeroize::Zeroize`.
//!   Dependency: `tiny_keccak::Kmac::v256`, `C12MpEncapsulatedKey::try_new`, `subtle::ConstantTimeEq::ct_eq`, `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `μ_hat` and returns `Ok(DecapsulateC12MpSuccessReturn { encapsulated_key })`.
//!
//! Branches (`pack_public_parameters`, `unpack_public_parameters`, `pack_capsule`, `unpack_capsule`, and secret/single-use `issuance_secret`, `credential_e_rest`, `mint_witness`, and `transfer_witness` packing and borrow inspection):
//! - `BRANCH-PACK-AND-UNPACK-PUBLIC-COMPONENTS-INVALID`: Condition: on `unpack_public_parameters` or `unpack_capsule` (or `pack_*` on collaborator error), any byte slice violates `MIN_C12_MP_*_BYTES..=MAX_C12_MP_*_BYTES`, is all-zero, carries an invalid `PACKED_MATRIX_A_MAGIC` or `PACKED_HINT_ZPUB_MAGIC` header or mismatched descriptor / `Mp12HintColumnKind`, fails `ILatticeRingCapability` unpacking, or fails `IMp12TrapdoorCapability::verify_hint_kernel_relation`.
//!   Decision: enforces byte-length bounds and non-zero content first, validates canonical magic headers and descriptor alignment, unpacks polynomials, and checks `A * z_pub ≡ 0 (mod p)` / `A * d_pub ≡ 0 (mod p)` before admitting untrusted public parameters or capsules.
//!   Dependency: `IMp12TrapdoorCapability::expand_a_bar_prime`, `IMp12TrapdoorCapability::verify_hint_kernel_relation`, `ILatticeRingCapability`.
//!   Outcome: returns `Err(C12MpKemError)` (`ComponentByteLengthOutOfBounds`, `ZeroComponentMaterial`, `PackedHeaderInvalid`, `HintKindMismatch`, `ParameterDescriptorMismatch`, `LatticeRing`, or `Mp12Trapdoor`).
//! - `BRANCH-PACK-AND-UNPACK-PUBLIC-COMPONENTS-VALID`: Condition: public parameter or capsule components satisfy all header, ring, kernel-relation, non-zero, and `MIN_C12_MP_*_BYTES..=MAX_C12_MP_*_BYTES` invariants.
//!   Decision: serializes `(seed_a_bar, A_{gad}, A_1)` under `PACKED_MATRIX_A_MAGIC`, `u` via `pack_u64le_coeffs`, `z_pub` / `d_pub` under `PACKED_HINT_ZPUB_MAGIC`, and compressed `(c_a, c_u)` via `pack_bit_packed_polynomial`, or losslessly reconstructs `C12MpPublicParameters` / `C12MpCapsule`.
//!   Dependency: `IMp12TrapdoorCapability::expand_a_bar_prime`, `IMp12TrapdoorCapability::verify_hint_kernel_relation`, `ILatticeRingCapability`, `C12MpPublicParameters::try_new`, `C12MpCapsule::try_new`.
//!   Outcome: returns `Ok(PackPublicParametersSuccessReturn)`, `Ok(UnpackPublicParametersSuccessReturn)`, `Ok(PackCapsuleSuccessReturn)`, or `Ok(UnpackCapsuleSuccessReturn)`.
//! - `BRANCH-PACK-UNPACK-AND-INSPECT-SECRET-COMPONENTS-INVALID`: Condition: on secret or single-use packing, unpacking, or non-consuming borrow inspection of `issuance_secret`, `credential_e_rest`, `mint_witness`, or `transfer_witness`, `SecretMaterialKind` disagrees with expected custody (`IssuanceSecret`, `DecryptedCredential`, or `ProtocolWitness`), `SingleUseWrapper::inspect_for_receipt` rejects a mismatched `SingleUseFormDescriptor`, byte length falls outside `MIN_C12_MP_{TRAPDOOR_T0,CREDENTIAL_E_REST,COSET_PERTURBATION_R}_BYTES..=MAX_C12_MP_*_BYTES`, secret bytes are all-zero, or collaborator packing/unpacking fails.
//!   Decision: checks wrapper form descriptors, byte bounds, and non-zero content without consuming any `SingleUseWrapper`, scrubs all temporary decode buffers via `zeroize::Zeroize`, and surfaces the typed refusal.
//!   Dependency: `SecretWrapper::form_descriptor`, `SingleUseWrapper::inspect_for_receipt`, `IMp12TrapdoorCapability`, `ILatticeRingCapability`, `zeroize::Zeroize::zeroize`.
//!   Outcome: leaves any `SingleUseWrapper` unconsumed, zeroizes staging state, and returns `Err(C12MpKemError)`.
//! - `BRANCH-PACK-UNPACK-AND-INSPECT-SECRET-COMPONENTS-VALID`: Condition: all `SecretMaterialKind`, `IdentityScope::to_single_use_form_descriptor`, non-zero, and `MIN_C12_MP_*_BYTES..=MAX_C12_MP_*_BYTES` invariants hold across secret or single-use `issuance_secret`, `credential_e_rest`, `mint_witness`, or `transfer_witness` serialization/inspection.
//!   Decision: delegates `T_0` packing/inspection to `IMp12TrapdoorCapability` and constant-time biased polynomial packing/unpacking of `e_{rest}` and `coset_perturbation_r` to `ILatticeRingCapability::pack_secret_polynomials` / `unpack_secret_polynomials`, wrapping single-use outputs via `SingleUseWrapper::try_new` and scrubbing all staging buffers.
//!   Dependency: `IdentityScope::to_single_use_form_descriptor`, `SingleUseWrapper::try_new`, `SingleUseWrapper::inspect_for_receipt`, `IMp12TrapdoorCapability`, `ILatticeRingCapability`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns the packed `SecretWrapper` / `SingleUseWrapper` or unpacked `C12MpIssuanceSecret`, `C12MpCredential`, `C12MpMintWitness`, or `C12MpTransferWitness` (leaving borrowed `SingleUseWrapper` inputs unconsumed).
//!
//! Branches (`run_c12_mp_kem_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-VIOLATION`: Condition: tested `C: IC12MpKemCapability` violates any `C12MpKemConformanceCheck` law (`SetupHintKernelAndRzErasure`, `INuAHeadReconstructionAndCheckCredential`, `MultiHopCosetReissueExactInvariants`, `Cd08EntitlementGrantRefusalAndAssetAdmission`, `FoCrossHolderSharedKeyAgreementAndTamperRejection`, `SingleUsePreEffectMoveRecoveryAndCommit`, or `BoundaryComponentPackingAndRedactionSafety`) across persisted regression cases, boundary extremes, or deterministic `SHAKE256`-seeded samples over `E93` `ErasedRzLinearHint` and `E94` `PlantedBezoutHint` parameter descriptors.
//!   Decision: conformance runner halts at the violated law and records the offending check, descriptor parameters, and sample index in `C12MpKemConformanceError`.
//!   Dependency: `IC12MpKemCapability` methods, `build_secret_wrapper`, `build_single_use_wrapper`.
//!   Outcome: returns `Err(C12MpKemConformanceError)`.
//! - `BRANCH-CONFORMANCE-SUCCESS`: Condition: tested `C: IC12MpKemCapability` satisfies all `7` `C12MpKemConformanceCheck` laws across persisted regression cases, boundary extremes, and deterministic `SHAKE256`-seeded multi-holder and multi-hop samples.
//!   Decision: all setup/`R_Z`-erasure, `I_ν` `a_head` reconstruction, multi-hop 1D coset `reissue` (`R09`), `CD-08` grant scope gating, `0`-byte `FO` cross-holder `KMAC256` agreement and capsule tamper rejection (`CR-08`, `E93`, `E94`), single-use pre-effect move recovery, and boundary-component packing/redaction checks complete without discrepancy.
//!   Dependency: `IC12MpKemCapability` methods, `build_secret_wrapper`, `build_single_use_wrapper`.
//!   Outcome: returns `Ok(C12MpKemConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across `C12MpSecurityCategory`, `C12MpPresetProfile`, `C12MpCapsuleNoiseKind`, `C12MpCapsuleNoiseDistribution`, `C12MpReissuePurpose`, `C12MpComponentKind`, and `#[cfg(any(test, feature = "test-support"))]` `C12MpKemConformanceCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `C12MpSecurityCategory`, `C12MpPresetProfile`, `C12MpCapsuleNoiseKind`, `C12MpCapsuleNoiseDistribution`, `C12MpReissuePurpose`, `C12MpComponentKind`, or `C12MpKemConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration (and `tag` on parameterless closed sets) order matching its `ALL` slice or parameterized `GaussianWidth` tuple.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod bounds_and_compression;
mod capability_impl;
mod capsule_packing;
mod check_credential_ops;
mod component_headers;
mod component_packing;
mod cyclotomic_bezout_q30;
mod descriptors;
mod error_fmt;
mod fo_kem;
mod fo_kem_ops;
mod identifiers;
mod interface;
mod interface_capability;
mod interface_containers;
mod interface_error;
mod interface_ops;
mod interface_packing;
mod issue_and_reissue;
mod presets;
mod public_bundles;
mod reconstructed_credential;
mod reissue_ops;
mod secret_component_packing;
mod secret_containers;
mod secret_witnesses_and_key;
mod setup_and_check;

pub use interface::{
    BEZOUT_REISSUE_Q30_SHIFT, C12_MP_FO_SEED_BYTES_1BIT, C12_MP_FO_SEED_BYTES_2BIT,
    C12_MP_G_FO_DOMAIN, C12_MP_KMAC_CUSTOMIZATION, C12_MP_PP_BINDING_DIGEST_BYTES, C12MpCapsule,
    C12MpCapsuleCompression, C12MpCapsuleCompressionConstructorParams,
    C12MpCapsuleCompressionTryNewReturn, C12MpCapsuleConstructorParams,
    C12MpCapsuleNoiseDistribution, C12MpCapsuleNoiseKind, C12MpCapsuleNoiseKindTryFromNameReturn,
    C12MpCapsuleTryNewReturn, C12MpComponentKind, C12MpComponentKindTryFromNameReturn,
    C12MpCredential, C12MpCredentialConstructorParams, C12MpCredentialTryNewReturn,
    C12MpEncapsulatedKey, C12MpEncapsulatedKeyConstructorParams, C12MpEncapsulatedKeyTryNewReturn,
    C12MpEvaluatedInvariants, C12MpInvariantBounds, C12MpInvariantBoundsConstructorParams,
    C12MpInvariantBoundsTryNewReturn, C12MpIssuanceSecret, C12MpIssuanceSecretConstructorParams,
    C12MpIssuanceSecretTryNewReturn, C12MpKemError, C12MpMintWitness,
    C12MpMintWitnessConstructorParams, C12MpMintWitnessFromCredentialParams,
    C12MpMintWitnessTryNewReturn, C12MpParameterDescriptor,
    C12MpParameterDescriptorConstructorParams, C12MpParameterDescriptorTryNewReturn,
    C12MpPresetProfile, C12MpPresetProfileTryFromNameReturn, C12MpPublicHint,
    C12MpPublicParameters, C12MpPublicParametersConstructorParams,
    C12MpPublicParametersTryNewReturn, C12MpReconstructedCredential,
    C12MpReconstructedCredentialConstructorParams, C12MpReconstructedCredentialTryNewReturn,
    C12MpReissuePurpose, C12MpReissuePurposeTryFromNameReturn, C12MpReissueRecoveryError,
    C12MpReissueRecoveryErrorConstructorParams, C12MpSecurityCategory,
    C12MpSecurityCategoryTryFromNameReturn, C12MpSingleUseCoinError,
    C12MpSingleUseCoinErrorConstructorParams, C12MpSingleUseKeyReturn, C12MpTransferWitness,
    C12MpTransferWitnessConstructorParams, C12MpTransferWitnessTryNewReturn, MAX_C12_MP_RANK,
    MAX_CAPSULE_CONTEXT_BYTE_LENGTH, MIN_C12_MP_RANK, MIN_CAPSULE_CA_BIT_WIDTH,
    MIN_CAPSULE_CU_BIT_WIDTH, MIN_COSET_PERTURBATION_PACK_BOUND, MIN_CREDENTIAL_SECRET_PACK_BOUND,
    PACKED_HINT_ZPUB_MAGIC, PACKED_MATRIX_A_MAGIC, PackedC12MpCapsule, PackedC12MpPublicParameters,
    RecoveredReissueInputs,
};
pub use interface_ops::{
    C12MpKemEngine, C12MpKemEngineConstructorParams, CheckCapsuleParams, CheckCapsulePayload,
    CheckCapsuleReturn, CheckCapsuleSuccessReturn, CheckCredentialParams, CheckCredentialPayload,
    CheckCredentialReturn, CheckCredentialSuccessReturn, DecapsulateC12MpParams,
    DecapsulateC12MpPayload, DecapsulateC12MpReturn, DecapsulateC12MpSuccessReturn,
    EncapsulateC12MpParams, EncapsulateC12MpPayload, EncapsulateC12MpReturn,
    EncapsulateC12MpSuccessReturn, IC12MpKemCapability, InspectSingleUseCredentialERestParams,
    InspectSingleUseCredentialERestPayload, InspectSingleUseCredentialERestReturn,
    InspectSingleUseCredentialERestSuccessReturn, InspectSingleUseIssuanceSecretParams,
    InspectSingleUseIssuanceSecretPayload, InspectSingleUseIssuanceSecretReturn,
    InspectSingleUseIssuanceSecretSuccessReturn, IssueCredentialParams, IssueCredentialPayload,
    IssueCredentialReturn, IssueCredentialSuccessReturn, PackCapsuleParams, PackCapsulePayload,
    PackCapsuleReturn, PackCapsuleSuccessReturn, PackCredentialERestParams,
    PackCredentialERestPayload, PackCredentialERestReturn, PackCredentialERestSuccessReturn,
    PackIssuanceSecretParams, PackIssuanceSecretPayload, PackIssuanceSecretReturn,
    PackIssuanceSecretSuccessReturn, PackMintWitnessParams, PackMintWitnessPayload,
    PackMintWitnessReturn, PackMintWitnessSuccessReturn, PackPublicParametersParams,
    PackPublicParametersPayload, PackPublicParametersReturn, PackPublicParametersSuccessReturn,
    PackSingleUseCredentialERestParams, PackSingleUseCredentialERestPayload,
    PackSingleUseCredentialERestReturn, PackSingleUseCredentialERestSuccessReturn,
    PackSingleUseIssuanceSecretParams, PackSingleUseIssuanceSecretPayload,
    PackSingleUseIssuanceSecretReturn, PackSingleUseIssuanceSecretSuccessReturn,
    PackTransferWitnessParams, PackTransferWitnessPayload, PackTransferWitnessReturn,
    PackTransferWitnessSuccessReturn, ReconstructAHeadParams, ReconstructAHeadPayload,
    ReconstructAHeadReturn, ReconstructAHeadSuccessReturn, ReissueCredentialParams,
    ReissueCredentialPayload, ReissueCredentialReturn, ReissueCredentialSuccessReturn,
    ReissueSingleUseCredentialParams, ReissueSingleUseCredentialPayload,
    ReissueSingleUseCredentialReturn, ReissueSingleUseCredentialSuccessReturn, SetupC12MpParams,
    SetupC12MpPayload, SetupC12MpReturn, SetupC12MpSuccessReturn, UnpackCapsuleParams,
    UnpackCapsulePayload, UnpackCapsuleReturn, UnpackCapsuleSuccessReturn,
    UnpackCredentialERestParams, UnpackCredentialERestPayload, UnpackCredentialERestReturn,
    UnpackCredentialERestSuccessReturn, UnpackIssuanceSecretParams, UnpackIssuanceSecretPayload,
    UnpackIssuanceSecretReturn, UnpackIssuanceSecretSuccessReturn, UnpackMintWitnessParams,
    UnpackMintWitnessPayload, UnpackMintWitnessReturn, UnpackMintWitnessSuccessReturn,
    UnpackPublicParametersParams, UnpackPublicParametersPayload, UnpackPublicParametersReturn,
    UnpackPublicParametersSuccessReturn, UnpackTransferWitnessParams, UnpackTransferWitnessPayload,
    UnpackTransferWitnessReturn, UnpackTransferWitnessSuccessReturn,
};

#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_kem_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_kem_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock_packing_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock_secrets_and_recovery;
#[cfg(any(test, feature = "test-support"))]
mod mock_witness_packing_ops;

#[cfg(any(test, feature = "test-support"))]
pub use mock::{
    C12MpCapsuleCompressionConstructorParamsOverrides, C12MpCapsuleConstructorParamsOverrides,
    C12MpCredentialConstructorParamsOverrides, C12MpEncapsulatedKeyConstructorParamsOverrides,
    C12MpInvariantBoundsConstructorParamsOverrides, C12MpIssuanceSecretConstructorParamsOverrides,
    C12MpKemEngineConstructorParamsOverrides, C12MpMintWitnessConstructorParamsOverrides,
    C12MpMintWitnessFromCredentialParamsOverrides,
    C12MpParameterDescriptorConstructorParamsOverrides,
    C12MpPublicParametersConstructorParamsOverrides,
    C12MpReconstructedCredentialConstructorParamsOverrides,
    C12MpReissueRecoveryErrorConstructorParamsOverrides,
    C12MpSingleUseCoinErrorConstructorParamsOverrides,
    C12MpTransferWitnessConstructorParamsOverrides, PackedC12MpCapsuleOverrides,
    PackedC12MpPublicParametersOverrides, RecoveredReissueInputsOverrides, build_c12_mp_capsule,
    build_c12_mp_capsule_compression, build_c12_mp_capsule_compression_constructor_params,
    build_c12_mp_capsule_constructor_params, build_c12_mp_credential,
    build_c12_mp_credential_constructor_params, build_c12_mp_encapsulated_key,
    build_c12_mp_encapsulated_key_constructor_params, build_c12_mp_invariant_bounds,
    build_c12_mp_invariant_bounds_constructor_params, build_c12_mp_issuance_secret,
    build_c12_mp_issuance_secret_constructor_params, build_c12_mp_kem_engine,
    build_c12_mp_kem_engine_constructor_params, build_c12_mp_mint_witness,
    build_c12_mp_mint_witness_constructor_params, build_c12_mp_mint_witness_from_credential_params,
    build_c12_mp_parameter_descriptor, build_c12_mp_parameter_descriptor_constructor_params,
    build_c12_mp_public_parameters, build_c12_mp_public_parameters_constructor_params,
    build_c12_mp_reconstructed_credential,
    build_c12_mp_reconstructed_credential_constructor_params, build_c12_mp_reissue_recovery_error,
    build_c12_mp_reissue_recovery_error_constructor_params, build_c12_mp_single_use_coin_error,
    build_c12_mp_single_use_coin_error_constructor_params, build_c12_mp_transfer_witness,
    build_c12_mp_transfer_witness_constructor_params, build_packed_c12_mp_capsule,
    build_packed_c12_mp_public_parameters, build_recovered_reissue_inputs,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock_conformance::{
    C12MpKemConformanceCheck, C12MpKemConformanceDeps, C12MpKemConformanceDepsOverrides,
    C12MpKemConformanceError, C12MpKemConformanceParams, C12MpKemConformanceParamsOverrides,
    C12MpKemConformancePayload, C12MpKemConformancePayloadOverrides,
    C12MpKemConformanceRegressionCase, C12MpKemConformanceRegressionCaseOverrides,
    C12MpKemConformanceReturn, C12MpKemConformanceSuccessReturn,
    C12MpKemConformanceSuccessReturnOverrides, build_c12_mp_kem_conformance_deps,
    build_c12_mp_kem_conformance_params, build_c12_mp_kem_conformance_payload,
    build_c12_mp_kem_conformance_regression_case, build_c12_mp_kem_conformance_success_return,
    run_c12_mp_kem_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock_ops::{
    CheckCapsuleParamsOverrides, CheckCapsulePayloadOverrides, CheckCapsuleSuccessReturnOverrides,
    CheckCredentialParamsOverrides, CheckCredentialPayloadOverrides,
    CheckCredentialSuccessReturnOverrides, DecapsulateC12MpParamsOverrides,
    DecapsulateC12MpPayloadOverrides, DecapsulateC12MpSuccessReturnOverrides,
    EncapsulateC12MpParamsOverrides, EncapsulateC12MpPayloadOverrides,
    EncapsulateC12MpSuccessReturnOverrides, IssueCredentialParamsOverrides,
    IssueCredentialPayloadOverrides, IssueCredentialSuccessReturnOverrides,
    ReconstructAHeadParamsOverrides, ReconstructAHeadPayloadOverrides,
    ReconstructAHeadSuccessReturnOverrides, ReissueCredentialParamsOverrides,
    ReissueCredentialPayloadOverrides, ReissueCredentialSuccessReturnOverrides,
    ReissueSingleUseCredentialParamsOverrides, ReissueSingleUseCredentialPayloadOverrides,
    ReissueSingleUseCredentialSuccessReturnOverrides, SetupC12MpParamsOverrides,
    SetupC12MpPayloadOverrides, SetupC12MpSuccessReturnOverrides, build_check_capsule_params,
    build_check_capsule_payload, build_check_capsule_success_return, build_check_credential_params,
    build_check_credential_payload, build_check_credential_success_return,
    build_decapsulate_c12_mp_params, build_decapsulate_c12_mp_payload,
    build_decapsulate_c12_mp_success_return, build_encapsulate_c12_mp_params,
    build_encapsulate_c12_mp_payload, build_encapsulate_c12_mp_success_return,
    build_issue_credential_params, build_issue_credential_payload,
    build_issue_credential_success_return, build_reconstruct_a_head_params,
    build_reconstruct_a_head_payload, build_reconstruct_a_head_success_return,
    build_reissue_credential_params, build_reissue_credential_payload,
    build_reissue_credential_success_return, build_reissue_single_use_credential_params,
    build_reissue_single_use_credential_payload,
    build_reissue_single_use_credential_success_return, build_setup_c12_mp_params,
    build_setup_c12_mp_payload, build_setup_c12_mp_success_return,
};
#[cfg(any(test, feature = "test-support"))]
pub use mock_packing_ops::{
    InspectSingleUseCredentialERestParamsOverrides,
    InspectSingleUseCredentialERestPayloadOverrides,
    InspectSingleUseCredentialERestSuccessReturnOverrides,
    InspectSingleUseIssuanceSecretParamsOverrides, InspectSingleUseIssuanceSecretPayloadOverrides,
    InspectSingleUseIssuanceSecretSuccessReturnOverrides, PackCapsuleParamsOverrides,
    PackCapsulePayloadOverrides, PackCapsuleSuccessReturnOverrides,
    PackCredentialERestParamsOverrides, PackCredentialERestPayloadOverrides,
    PackCredentialERestSuccessReturnOverrides, PackIssuanceSecretParamsOverrides,
    PackIssuanceSecretPayloadOverrides, PackIssuanceSecretSuccessReturnOverrides,
    PackMintWitnessParamsOverrides, PackMintWitnessPayloadOverrides,
    PackMintWitnessSuccessReturnOverrides, PackPublicParametersParamsOverrides,
    PackPublicParametersPayloadOverrides, PackPublicParametersSuccessReturnOverrides,
    PackSingleUseCredentialERestParamsOverrides, PackSingleUseCredentialERestPayloadOverrides,
    PackSingleUseCredentialERestSuccessReturnOverrides, PackSingleUseIssuanceSecretParamsOverrides,
    PackSingleUseIssuanceSecretPayloadOverrides, PackSingleUseIssuanceSecretSuccessReturnOverrides,
    PackTransferWitnessParamsOverrides, PackTransferWitnessPayloadOverrides,
    PackTransferWitnessSuccessReturnOverrides, UnpackCapsuleParamsOverrides,
    UnpackCapsulePayloadOverrides, UnpackCapsuleSuccessReturnOverrides,
    UnpackCredentialERestParamsOverrides, UnpackCredentialERestPayloadOverrides,
    UnpackCredentialERestSuccessReturnOverrides, UnpackIssuanceSecretParamsOverrides,
    UnpackIssuanceSecretPayloadOverrides, UnpackIssuanceSecretSuccessReturnOverrides,
    UnpackMintWitnessParamsOverrides, UnpackMintWitnessPayloadOverrides,
    UnpackMintWitnessSuccessReturnOverrides, UnpackPublicParametersParamsOverrides,
    UnpackPublicParametersPayloadOverrides, UnpackPublicParametersSuccessReturnOverrides,
    UnpackTransferWitnessParamsOverrides, UnpackTransferWitnessPayloadOverrides,
    UnpackTransferWitnessSuccessReturnOverrides, build_inspect_single_use_credential_e_rest_params,
    build_inspect_single_use_credential_e_rest_payload,
    build_inspect_single_use_credential_e_rest_success_return,
    build_inspect_single_use_issuance_secret_params,
    build_inspect_single_use_issuance_secret_payload,
    build_inspect_single_use_issuance_secret_success_return, build_pack_capsule_params,
    build_pack_capsule_payload, build_pack_capsule_success_return,
    build_pack_credential_e_rest_params, build_pack_credential_e_rest_payload,
    build_pack_credential_e_rest_success_return, build_pack_issuance_secret_params,
    build_pack_issuance_secret_payload, build_pack_issuance_secret_success_return,
    build_pack_mint_witness_params, build_pack_mint_witness_payload,
    build_pack_mint_witness_success_return, build_pack_public_parameters_params,
    build_pack_public_parameters_payload, build_pack_public_parameters_success_return,
    build_pack_single_use_credential_e_rest_params,
    build_pack_single_use_credential_e_rest_payload,
    build_pack_single_use_credential_e_rest_success_return,
    build_pack_single_use_issuance_secret_params, build_pack_single_use_issuance_secret_payload,
    build_pack_single_use_issuance_secret_success_return, build_pack_transfer_witness_params,
    build_pack_transfer_witness_payload, build_pack_transfer_witness_success_return,
    build_unpack_capsule_params, build_unpack_capsule_payload, build_unpack_capsule_success_return,
    build_unpack_credential_e_rest_params, build_unpack_credential_e_rest_payload,
    build_unpack_credential_e_rest_success_return, build_unpack_issuance_secret_params,
    build_unpack_issuance_secret_payload, build_unpack_issuance_secret_success_return,
    build_unpack_mint_witness_params, build_unpack_mint_witness_payload,
    build_unpack_mint_witness_success_return, build_unpack_public_parameters_params,
    build_unpack_public_parameters_payload, build_unpack_public_parameters_success_return,
    build_unpack_transfer_witness_params, build_unpack_transfer_witness_payload,
    build_unpack_transfer_witness_success_return,
};

#[cfg(test)]
mod test;
#[cfg(test)]
mod test_component_packing;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_containers_and_errors;
#[cfg(test)]
mod test_descriptors_and_presets;
#[cfg(test)]
mod test_issue_and_reissue;
#[cfg(test)]
mod test_kem_and_packing;
#[cfg(test)]
mod test_setup_issue_reissue;
