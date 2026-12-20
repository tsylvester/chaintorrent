//! Reusable `test-support` owned-object `Overrides`, `build_*` builders, and real `FIPS 204` `ML-DSA-87` contract keypair fixtures for [`super`] (`CR-03`, `E93`).

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use entropy_port::call::{
    EntropyCallDeps, EntropyCallDepsOverrides, EntropyCallFn, EntropyMemberMap,
    build_entropy_call_deps, call_entropy,
};
use entropy_port::declaration::{
    EntropyDeclaration, EntropyDeclarationConstructorParamsOverrides, EntropyDrawBounds,
    EntropyDrawBoundsConstructorParams, EntropyHandleScope, EntropyHandleScopeConstructorParams,
    EntropyIdentifier, build_entropy_declaration,
};
use entropy_port::port_substitute::{
    EntropyPortSubstitute, EntropyPortSubstituteConstructorParamsOverrides,
    EntropySubstituteInitialState, build_entropy_port_substitute,
};
use fips204::ml_dsa_87::KG;
use fips204::traits::{KeyGen, SerDes};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::KEY_COMMITMENT_DOMAIN_TAG;
use signature_port::call::SignatureContractKeypairFixture;
use signature_port::declaration::{
    MlDsa87SigningKeyForm, SigningKeyConstructorParams, SigningKeyFormDescriptor, SigningKeyView,
    VerifyingKeyConstructorParams, VerifyingKeyFormDescriptor, VerifyingKeyProduct,
    VerifyingKeyView,
};

use crate::declaration::{
    ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES, ML_DSA_87_INNER_ENTROPY_IDENTIFIER,
    ML_DSA_87_KEY_USAGE_ISOLATION, ML_DSA_87_SCHEME_ID, ML_DSA_87_SEED_SIGNING_KEY_BYTES,
    MlDsa87Declaration, MlDsa87DeclarationParams,
};
use crate::settings::{MlDsa87Settings, MlDsa87SettingsParamsOverrides, build_ml_dsa_87_settings};

use super::interface::{
    MlDsa87SignatureConcrete, MlDsa87SignatureConcreteConstructorParams,
    MlDsa87SignatureConcreteDeps,
};

/// Deterministic default `64`-bit seed used strictly by `mock.rs` builders when wiring a `32..=32`-scoped `EntropyPortSubstitute` (`CR-03`).
pub const DEFAULT_ML_DSA_87_ENTROPY_SUBSTITUTE_SEED: u64 = 0x5EED_0870_F195_2041_u64;

const FIXTURE_COMMITMENT_DIGEST_KEY: &[u8; 32] = b"concrete-sig-ml-dsa-87.fixture.k";

fn build_default_scoped_entropy_declaration() -> EntropyDeclaration {
    let base = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        identifier: Some(ML_DSA_87_INNER_ENTROPY_IDENTIFIER),
        ..EntropyDeclarationConstructorParamsOverrides::default()
    });
    let declaration = MlDsa87Declaration::new(MlDsa87DeclarationParams {});
    declaration
        .scope_inner_entropy_declaration(&base)
        .expect("default Os EntropyDeclaration encloses 32..=32 hedged signing draw bounds")
}

fn build_default_entropy_call_deps() -> EntropyCallDeps {
    let scoped_decl = build_default_scoped_entropy_declaration();
    let exact_bounds = EntropyDrawBounds::try_new(EntropyDrawBoundsConstructorParams {
        min_draw_byte_length: ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES,
        max_draw_byte_length: ML_DSA_87_HEDGED_SIGNING_ENTROPY_BYTES,
    })
    .expect("32..=32 EntropyDrawBounds is valid");
    let handle_scope = EntropyHandleScope::try_new(EntropyHandleScopeConstructorParams {
        member_draw_bounds: scoped_decl.draw_bounds(),
        holder_draw_bounds: exact_bounds,
    })
    .expect("32..=32 handle scope is enclosed by scoped Os declaration");
    let substitute: EntropyPortSubstitute =
        build_entropy_port_substitute(EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(scoped_decl),
            handle_scope: Some(handle_scope),
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy {
                seed: DEFAULT_ML_DSA_87_ENTROPY_SUBSTITUTE_SEED,
            }),
        });
    let mut members = EntropyMemberMap::new();
    members.insert(EntropyIdentifier::Os, Arc::new(substitute));
    build_entropy_call_deps(members, EntropyCallDepsOverrides::default())
}

/// Optional field overrides for [`build_ml_dsa_87_signature_concrete_deps`] (`CR-03`).
#[derive(Clone, Default)]
pub struct MlDsa87SignatureConcreteDepsOverrides {
    /// Optional replacement `entropy-port` member table (defaults to a deterministic `32..=32`-scoped `EntropyPortSubstitute` wired under `EntropyIdentifier::Os`).
    pub entropy_deps: Option<EntropyCallDeps>,
    /// Optional replacement `entropy-port` family-call function pointer (defaults to `entropy_port::call::call_entropy`).
    pub call_entropy: Option<EntropyCallFn>,
}

impl fmt::Debug for MlDsa87SignatureConcreteDepsOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsa87SignatureConcreteDepsOverrides")
            .field("entropy_deps", &self.entropy_deps)
            .field("has_call_entropy_override", &self.call_entropy.is_some())
            .finish()
    }
}

/// Builds valid [`MlDsa87SignatureConcreteDeps`] defaulting to a deterministic `32..=32`-scoped `EntropyPortSubstitute` under `EntropyIdentifier::Os` and `entropy_port::call::call_entropy` (`CR-03`).
#[must_use]
pub fn build_ml_dsa_87_signature_concrete_deps(
    overrides: MlDsa87SignatureConcreteDepsOverrides,
) -> MlDsa87SignatureConcreteDeps {
    MlDsa87SignatureConcreteDeps {
        entropy_deps: overrides
            .entropy_deps
            .unwrap_or_else(build_default_entropy_call_deps),
        call_entropy: overrides.call_entropy.unwrap_or(call_entropy),
    }
}

/// Optional field overrides for [`build_ml_dsa_87_signature_concrete_constructor_params`] and [`build_ml_dsa_87_signature_concrete`] (`CR-03`).
#[derive(Clone, Debug, Default)]
pub struct MlDsa87SignatureConcreteConstructorParamsOverrides {
    /// Optional replacement narrow collaborator bundle.
    pub deps: Option<MlDsa87SignatureConcreteDeps>,
    /// Optional replacement sealed zero-setting [`MlDsa87Settings`].
    pub settings: Option<MlDsa87Settings>,
    /// Optional replacement inner `entropy-port` [`EntropyDeclaration`] (defaults to a `32..=32`-scoped `Os` declaration).
    pub inner_entropy_declaration: Option<EntropyDeclaration>,
}

/// Builds valid [`MlDsa87SignatureConcreteConstructorParams`] defaulting `deps`, `settings`, and `32..=32`-scoped `Os` `inner_entropy_declaration` (`CR-03`).
#[must_use]
pub fn build_ml_dsa_87_signature_concrete_constructor_params(
    overrides: MlDsa87SignatureConcreteConstructorParamsOverrides,
) -> MlDsa87SignatureConcreteConstructorParams {
    MlDsa87SignatureConcreteConstructorParams {
        deps:
            overrides.deps.unwrap_or_else(|| {
                build_ml_dsa_87_signature_concrete_deps(
                    MlDsa87SignatureConcreteDepsOverrides::default(),
                )
            }),
        settings: overrides
            .settings
            .unwrap_or_else(|| build_ml_dsa_87_settings(MlDsa87SettingsParamsOverrides)),
        inner_entropy_declaration: overrides
            .inner_entropy_declaration
            .unwrap_or_else(build_default_scoped_entropy_declaration),
    }
}

/// Builds a real validated [`MlDsa87SignatureConcrete`] instance via [`MlDsa87SignatureConcrete::try_new`] (`CR-03`, `E93`).
#[must_use]
pub fn build_ml_dsa_87_signature_concrete(
    overrides: MlDsa87SignatureConcreteConstructorParamsOverrides,
) -> MlDsa87SignatureConcrete {
    MlDsa87SignatureConcrete::try_new(build_ml_dsa_87_signature_concrete_constructor_params(
        overrides,
    ))
    .expect("built MlDsa87SignatureConcreteConstructorParams satisfy 32..=32 inner entropy bounds")
}

fn fixture_seed_for_key_form(
    key_form: MlDsa87SigningKeyForm,
) -> [u8; ML_DSA_87_SEED_SIGNING_KEY_BYTES] {
    let base: u8 = match key_form {
        MlDsa87SigningKeyForm::IdentitySeed => 0x11,
        MlDsa87SigningKeyForm::IdentityExpanded => 0x22,
        MlDsa87SigningKeyForm::PqAnchorSeed => 0x33,
        MlDsa87SigningKeyForm::PqAnchorExpanded => 0x44,
    };
    let mut seed = [0_u8; ML_DSA_87_SEED_SIGNING_KEY_BYTES];
    for (idx, slot) in seed.iter_mut().enumerate() {
        let idx_byte = u8::try_from(idx).unwrap_or(0_u8);
        *slot = base.wrapping_add(idx_byte.wrapping_mul(0x13));
    }
    seed
}

fn derive_fixture_key_commitment(
    declaration: &MlDsa87Declaration,
    public_key_bytes: &[u8],
) -> [u8; BYTES64_IDENTIFIER_BYTES] {
    let preimage = declaration
        .frame_verifying_key_commitment_preimage(public_key_bytes)
        .expect("2,592-byte ML-DSA-87 public key frames into a valid commitment preimage");
    let wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::EntropyDraw {
            declared_byte_length: FIXTURE_COMMITMENT_DIGEST_KEY.len(),
        },
        secret_bytes: FIXTURE_COMMITMENT_DIGEST_KEY.to_vec(),
    })
    .expect("32-byte fixture commitment digest key is valid");
    let digest = wrapper
        .keyed_digest(KeyedDigestParams {
            digest_key: FIXTURE_COMMITMENT_DIGEST_KEY,
            customization: KEY_COMMITMENT_DOMAIN_TAG,
            context: &preimage,
        })
        .expect("KMAC256 fixture commitment digest succeeds");
    digest.bytes
}

/// Derives real deterministic `FIPS 204` `ML-DSA-87` keypairs across all four [`MlDsa87SigningKeyForm::ALL`] variants without exposing any `fips204` vendor types (`CR-03`, `E93`).
#[must_use]
pub fn build_ml_dsa_87_contract_keypair_fixtures()
-> BTreeMap<SigningKeyFormDescriptor, SignatureContractKeypairFixture> {
    let declaration = MlDsa87Declaration::new(MlDsa87DeclarationParams {});
    let mut fixtures = BTreeMap::new();
    for key_form in MlDsa87SigningKeyForm::ALL {
        let seed = fixture_seed_for_key_form(key_form);
        let (pk, sk) = KG::keygen_from_seed(&seed);
        let public_key_bytes = pk.into_bytes().to_vec();
        let key_commitment = derive_fixture_key_commitment(&declaration, &public_key_bytes);
        let raw_key_bytes = match key_form {
            MlDsa87SigningKeyForm::IdentitySeed | MlDsa87SigningKeyForm::PqAnchorSeed => {
                seed.to_vec()
            }
            MlDsa87SigningKeyForm::IdentityExpanded | MlDsa87SigningKeyForm::PqAnchorExpanded => {
                sk.into_bytes().to_vec()
            }
        };
        let descriptor = key_form.into_form_descriptor();
        let signing_key_material = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: descriptor.raw_key_secret_form_descriptor(),
            secret_bytes: raw_key_bytes,
        })
        .expect("real ML-DSA-87 signing key matches declared raw secret form");
        let signing_key_params = SigningKeyConstructorParams {
            form_descriptor: descriptor,
            view: SigningKeyView {
                scheme_id: ML_DSA_87_SCHEME_ID,
                usage_isolation: ML_DSA_87_KEY_USAGE_ISOLATION,
                public_key_commitment: key_commitment,
                composite_component_commitments: None,
                signing_key_material,
            },
        };
        let verifying_key = VerifyingKeyProduct::try_new(VerifyingKeyConstructorParams {
            form_descriptor: VerifyingKeyFormDescriptor::MlDsa87,
            view: VerifyingKeyView {
                scheme_id: ML_DSA_87_SCHEME_ID,
                usage_isolation: ML_DSA_87_KEY_USAGE_ISOLATION,
                key_commitment,
                composite_component_commitments: None,
                public_key_bytes,
            },
        })
        .expect("real ML-DSA-87 verifying key matches VerifyingKeyFormDescriptor::MlDsa87");
        fixtures.insert(
            descriptor,
            SignatureContractKeypairFixture {
                signing_key_params,
                verifying_key,
            },
        );
    }
    fixtures
}
