//! Construction (`try_new`), read-only metadata projections, and secret-free `Debug` for [`super::C12MpCat5Kem`].

use std::sync::{Arc, Mutex};

use boundary_wrappers::single_use_wrapper::SingleUseScope;
use entropy_port::declaration::EntropyDeclaration;
use entropy_port::error::{
    EntropyDisposition, EntropyError, EntropyRefusalDetail, EntropyRefusalParams,
};
use hashing_port::declaration::HashingMemberDeclaration;
use hashing_port::error::{
    HashingError, HashingErrorConstructorParams, HashingErrorOrigin, HashingRecoverableDisposition,
    HashingRecoverableRefusalDetail,
};
use kdf_port::declaration::KdfMemberDeclaration;
use kdf_port::error::{
    KdfError, KdfPreEffectDisposition, KdfUnconsumedInputs, KdfUnselectedIdentifierErrorParams,
};
use kem_port::declaration::{KemIdentifier, KemMemberDeclaration, KemOperation};
use lattice_capability::c12_mp_kem::{C12MpKemEngine, C12MpKemEngineConstructorParams};
use lattice_capability::discrete_gaussian::{
    DiscreteGaussianEngine, DiscreteGaussianEngineConstructorParams,
};
use lattice_capability::mp12_trapdoor::{Mp12TrapdoorEngine, Mp12TrapdoorEngineConstructorParams};
use lattice_capability::ntt_ring::{LatticeRingEngine, LatticeRingEngineConstructorParams};
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, SuiteKemConstructionIdentifier,
};
use protocol_products::credential_forms::{CredentialForm, IdentityScope};

use crate::declaration::{C12MpCat5Declaration, C12MpCat5InnerSelections};
use crate::error::{C12MpCat5AlgebraicReason, C12MpCat5Error, C12MpCat5RefusalDetail};
use crate::settings::C12MpCat5Settings;

use super::interface::{
    C12MpCat5Kem, C12MpCat5KemConstructReturn, C12MpCat5KemConstructorParams,
    C12MpCat5ParameterProfile,
};

impl C12MpCat5Kem {
    /// Validates inner `entropy-port`, `hashing-port`, and `kdf-port` declarations and collaborator wiring, resolves the Category 5 `C12-MP` parameter descriptor, and seals the private structured-lattice capability stack (`CD-08`, `CR-08`, `E93`, `E94`).
    pub fn try_new(params: C12MpCat5KemConstructorParams) -> C12MpCat5KemConstructReturn {
        let scoped_entropy_declaration = params
            .declaration
            .admit_inner_entropy_declaration(&params.entropy_declaration)
            .map_err(C12MpCat5Error::from)?;
        let entropy_member = params.declaration.inner_selections().entropy_member();
        if !params
            .entropy_call_deps
            .members
            .contains_key(&entropy_member)
        {
            return Err(C12MpCat5Error::from(EntropyError::from_refusal_detail(
                EntropyRefusalParams {
                    disposition: EntropyDisposition::PreEffectFailure,
                    detail: EntropyRefusalDetail::UnselectedIdentifier {
                        identifier: entropy_member,
                    },
                },
            )));
        }

        let _ = params
            .declaration
            .admit_inner_hashing_declaration(&params.hashing_declaration)
            .map_err(C12MpCat5Error::from)?;
        let hashing_member = params.declaration.inner_selections().hashing_member();
        let Some(wired_hashing) = params.hashing_call_deps.members.get(&hashing_member) else {
            return Err(C12MpCat5Error::from(HashingError::new(
                HashingErrorConstructorParams {
                    origin: HashingErrorOrigin::PreEffectRefusal {
                        disposition: HashingRecoverableDisposition::PreEffectFailure,
                        detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                            identifier: hashing_member,
                        },
                        unconsumed_single_use_inputs: Vec::new(),
                    },
                },
            )));
        };
        let _ = params
            .declaration
            .admit_inner_hashing_declaration(&wired_hashing.declaration)
            .map_err(C12MpCat5Error::from)?;
        if wired_hashing.declaration != params.hashing_declaration {
            return Err(C12MpCat5Error::from(HashingError::new(
                HashingErrorConstructorParams {
                    origin: HashingErrorOrigin::PreEffectRefusal {
                        disposition: HashingRecoverableDisposition::PreEffectFailure,
                        detail: HashingRecoverableRefusalDetail::UnselectedIdentifier {
                            identifier: wired_hashing.declaration.identifier(),
                        },
                        unconsumed_single_use_inputs: Vec::new(),
                    },
                },
            )));
        }

        let _ = params
            .declaration
            .admit_inner_kdf_declaration(&params.kdf_declaration)
            .map_err(C12MpCat5Error::from)?;
        let kdf_member = params.declaration.inner_selections().kdf_member();
        if !params.kdf_call_deps.members.contains_key(&kdf_member) {
            return Err(C12MpCat5Error::from(KdfError::unselected_identifier(
                KdfUnselectedIdentifierErrorParams {
                    disposition: KdfPreEffectDisposition::PreEffectFailure,
                    identifier: kdf_member,
                    domain_profile: None,
                    stage_key: None,
                    unconsumed_inputs: KdfUnconsumedInputs::empty(),
                },
            )));
        }

        let parameter_descriptor = params
            .parameter_profile
            .to_preset_profile()
            .to_parameter_descriptor()
            .map_err(|_| {
                C12MpCat5Error::from(C12MpCat5RefusalDetail::AlgebraicInvariant {
                    operation: KemOperation::Setup,
                    reason: C12MpCat5AlgebraicReason::ParameterSetGeometry,
                })
            })?;

        let ring = LatticeRingEngine::new(LatticeRingEngineConstructorParams);
        let gaussian = DiscreteGaussianEngine::new(DiscreteGaussianEngineConstructorParams);
        let trapdoor = Mp12TrapdoorEngine::new(Mp12TrapdoorEngineConstructorParams {
            ring_capability: ring,
            gaussian_capability: gaussian,
        });
        let engine = C12MpKemEngine::new(C12MpKemEngineConstructorParams {
            ring_capability: ring,
            gaussian_capability: gaussian,
            trapdoor_capability: trapdoor,
        });

        Ok(Self {
            declaration: params.declaration,
            parameter_profile: params.parameter_profile,
            scoped_entropy_declaration,
            entropy_call_deps: params.entropy_call_deps,
            hashing_declaration: params.hashing_declaration,
            hashing_call_deps: params.hashing_call_deps,
            kdf_declaration: params.kdf_declaration,
            kdf_call_deps: params.kdf_call_deps,
            parameter_descriptor,
            engine,
            verified_pp_cache: Arc::new(Mutex::new(Vec::new())),
        })
    }

    /// Returns the validated zero-setting [`C12MpCat5Settings`] value.
    #[must_use]
    pub const fn settings(&self) -> C12MpCat5Settings {
        self.declaration.settings()
    }

    /// Borrows the validated [`C12MpCat5Declaration`].
    #[must_use]
    pub const fn declaration(&self) -> &C12MpCat5Declaration {
        &self.declaration
    }

    /// Borrows the canonical [`KemMemberDeclaration`] for `KemIdentifier::C12MpCat5`.
    #[must_use]
    pub const fn kem_declaration(&self) -> &KemMemberDeclaration {
        self.declaration.kem_declaration()
    }

    /// Borrows the validated [`C12MpCat5InnerSelections`].
    #[must_use]
    pub const fn inner_selections(&self) -> &C12MpCat5InnerSelections {
        self.declaration.inner_selections()
    }

    /// Returns `KemIdentifier::C12MpCat5`.
    #[must_use]
    pub const fn member_identifier(&self) -> KemIdentifier {
        self.declaration.member_identifier()
    }

    /// Returns the sealed Category 5 [`C12MpCat5ParameterProfile`].
    #[must_use]
    pub const fn parameter_profile(&self) -> C12MpCat5ParameterProfile {
        self.parameter_profile
    }

    /// Returns `IdentityScope::Asset` (`CD-08`).
    #[must_use]
    pub const fn identity_scope(&self) -> IdentityScope {
        self.declaration.identity_scope()
    }

    /// Returns `CredentialForm::C12MpCat5Asset`.
    #[must_use]
    pub const fn credential_form(&self) -> CredentialForm {
        self.declaration.credential_form()
    }

    /// Returns `SingleUseScope::AssetScope` (`CD-08`).
    #[must_use]
    pub const fn single_use_scope(&self) -> SingleUseScope {
        self.declaration.single_use_scope()
    }

    /// Returns `SuiteKemConstructionIdentifier::C12Mp`.
    #[must_use]
    pub const fn kem_construction(&self) -> SuiteKemConstructionIdentifier {
        self.declaration.kem_construction()
    }

    /// Returns `CompatibilityStatementFormDescriptor::PurePostQuantumLattice`.
    #[must_use]
    pub const fn compatibility_statement_form(&self) -> CompatibilityStatementFormDescriptor {
        self.declaration.compatibility_statement_form()
    }

    /// Borrows the narrowed `32..=512`-byte inner [`EntropyDeclaration`].
    #[must_use]
    pub const fn scoped_entropy_declaration(&self) -> &EntropyDeclaration {
        &self.scoped_entropy_declaration
    }

    /// Borrows the validated inner [`HashingMemberDeclaration`].
    #[must_use]
    pub const fn hashing_declaration(&self) -> &HashingMemberDeclaration {
        &self.hashing_declaration
    }

    /// Borrows the validated inner [`KdfMemberDeclaration`].
    #[must_use]
    pub const fn kdf_declaration(&self) -> &KdfMemberDeclaration {
        &self.kdf_declaration
    }
}

impl std::fmt::Debug for C12MpCat5Kem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("C12MpCat5Kem")
            .field("member_identifier", &self.member_identifier().name())
            .field("parameter_profile", &self.parameter_profile.name())
            .field("identity_scope", &self.identity_scope().name())
            .field("credential_form", &self.credential_form().name())
            .field(
                "scoped_entropy_declaration",
                &self.scoped_entropy_declaration,
            )
            .field("hashing_declaration", &self.hashing_declaration)
            .field("kdf_declaration", &self.kdf_declaration)
            .finish()
    }
}
