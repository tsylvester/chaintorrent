//! Validated constructors, read-only accessors, form projections, and move destructuring for [`ForegroundIngestInput`] and [`DeploymentBootstrapInput`] in [`super`].

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseWrapper,
};
use protocol_products::capsule_and_key_forms::AES_256_PIECE_GROUP_KEY_BYTES;
use protocol_products::compatibility_suite::{
    AES_CTR_64_IV_BYTES, AES_CTR_96_IV_BYTES, CompatibilityStatementProduct,
    HashCardUpstreamAttestationView, ReleaseCompatibilitySetProduct, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::SingleUseDeploymentId;
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleCodecKind, MerkleObjectRole, MerkleOutboardForm,
    MerkleOutboardProduct, MerkleRootForm, MerkleRootProduct,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexProduct, PieceGeometryProduct};

use crate::declaration::{
    DeploymentBootstrapInputForm, DeploymentBootstrapInputFormConstructorParams,
    FirstFinderBootstrapOrigin, FirstFinderRandomnessPolicy, MAX_FIRST_FINDER_TARBALL_BYTES,
    MIN_FIRST_FINDER_TARBALL_BYTES,
};
use crate::error::{
    MAX_RECOVERED_PIECE_GROUP_KEYS, NonEmptyRecoveredPieceGroupKeys,
    NonEmptyRecoveredPieceGroupKeysConstructorParams,
};

use super::interface_error::FirstFinderStagePortValidationError;
use super::interface_identifiers::{
    MAX_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS, MAX_UPSTREAM_PACKAGE_KEY_BYTES,
    MIN_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS,
};
use super::interface_inputs::{
    DeploymentBootstrapInput, DeploymentBootstrapInputConstructorParams,
    DeploymentBootstrapInputParts, DeploymentBootstrapInputReturn, ForegroundIngestInput,
    ForegroundIngestInputConstructorParams, ForegroundIngestInputReturn,
};

pub(super) fn validate_upstream_package_key(
    key: &str,
) -> Result<(), FirstFinderStagePortValidationError> {
    let byte_length = key.len();
    if key.trim().is_empty() || byte_length > MAX_UPSTREAM_PACKAGE_KEY_BYTES {
        return Err(
            FirstFinderStagePortValidationError::InvalidUpstreamPackageKey {
                byte_length,
                max_bytes: MAX_UPSTREAM_PACKAGE_KEY_BYTES,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_universal_plaintext_root(
    root: &MerkleRootProduct,
) -> Result<MerkleCodecKind, FirstFinderStagePortValidationError> {
    let actual_form = root.form();
    match actual_form {
        MerkleRootForm::PlaintextPublic { codec_kind } => Ok(codec_kind),
        MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::Sidecar { .. }
        | MerkleRootForm::ClaimSet { .. } => {
            Err(FirstFinderStagePortValidationError::NonUniversalPlaintextRoot { actual_form })
        }
    }
}

pub(super) fn validate_tarball_byte_length(
    actual_bytes: u64,
) -> Result<(), FirstFinderStagePortValidationError> {
    if !(MIN_FIRST_FINDER_TARBALL_BYTES..=MAX_FIRST_FINDER_TARBALL_BYTES).contains(&actual_bytes) {
        return Err(
            FirstFinderStagePortValidationError::TarballByteLengthOutOfBounds {
                actual_bytes,
                min_bytes: MIN_FIRST_FINDER_TARBALL_BYTES,
                max_bytes: MAX_FIRST_FINDER_TARBALL_BYTES,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_bootstrap_root_pair(
    ciphertext_root: &MerkleRootProduct,
    sidecar_root: &MerkleRootProduct,
) -> Result<CommitmentSchemeId, FirstFinderStagePortValidationError> {
    let ciphertext_scheme = match ciphertext_root.form() {
        MerkleRootForm::Ciphertext { scheme_id, .. } => scheme_id,
        actual_form @ (MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::Sidecar { .. }
        | MerkleRootForm::ClaimSet { .. }) => {
            return Err(
                FirstFinderStagePortValidationError::InvalidBootstrapMerkleRoot {
                    expected_role: MerkleObjectRole::Ciphertext,
                    actual_form,
                },
            );
        }
    };
    let sidecar_scheme = match sidecar_root.form() {
        MerkleRootForm::Sidecar { scheme_id, .. } => scheme_id,
        actual_form @ (MerkleRootForm::PlaintextPublic { .. }
        | MerkleRootForm::PlaintextKeyed { .. }
        | MerkleRootForm::PlaintextAbsent { .. }
        | MerkleRootForm::Ciphertext { .. }
        | MerkleRootForm::ClaimSet { .. }) => {
            return Err(
                FirstFinderStagePortValidationError::InvalidBootstrapMerkleRoot {
                    expected_role: MerkleObjectRole::Sidecar,
                    actual_form,
                },
            );
        }
    };
    if ciphertext_scheme != sidecar_scheme {
        return Err(
            FirstFinderStagePortValidationError::BootstrapCommitmentSchemeDisagreement {
                ciphertext_scheme,
                sidecar_scheme,
            },
        );
    }
    Ok(ciphertext_scheme)
}

fn validate_memory_only_secret(
    secret: &SecretWrapper,
    expected_kind: SecretMaterialKind,
) -> Result<(), FirstFinderStagePortValidationError> {
    let actual_form = secret.form_descriptor();
    if actual_form.material_kind() != expected_kind
        || actual_form.custody_class() != SecretCustodyClass::MemoryOnly
    {
        return Err(
            FirstFinderStagePortValidationError::InvalidTransientSecret {
                expected_kind,
                actual_form,
            },
        );
    }
    Ok(())
}

impl ForegroundIngestInput {
    /// Validates and constructs a [`ForegroundIngestInput`] (`FF-01`, `FF-02`).
    pub fn try_new(params: ForegroundIngestInputConstructorParams) -> ForegroundIngestInputReturn {
        validate_upstream_package_key(&params.upstream_package_key)?;
        let expected_codec = validate_universal_plaintext_root(&params.plaintext_root)?;
        if let Some(ref outboard) = params.plaintext_outboard {
            let actual_form = outboard.form();
            match actual_form {
                MerkleOutboardForm::PlaintextPublic { codec_kind }
                    if codec_kind == expected_codec => {}
                MerkleOutboardForm::PlaintextPublic { .. }
                | MerkleOutboardForm::PlaintextKeyed { .. }
                | MerkleOutboardForm::Ciphertext { .. }
                | MerkleOutboardForm::Sidecar { .. } => {
                    return Err(
                        FirstFinderStagePortValidationError::PlaintextOutboardFormDisagreement {
                            expected_codec,
                            actual_form,
                        },
                    );
                }
            }
        }
        match &params.upstream_attestation {
            HashCardUpstreamAttestationView::RecordedAbsence => {}
            HashCardUpstreamAttestationView::SignedSourceStatement(view) => {
                if view.attestation_scheme != SignatureSchemeId::EcdsaP256 {
                    return Err(
                        FirstFinderStagePortValidationError::InvalidUpstreamAttestationScheme {
                            presence: params.upstream_attestation.presence(),
                            actual_scheme: Some(view.attestation_scheme),
                        },
                    );
                }
            }
        }
        validate_tarball_byte_length(params.tarball_byte_length)?;
        Ok(Self {
            upstream_package_key: params.upstream_package_key,
            plaintext_root: params.plaintext_root,
            plaintext_outboard: params.plaintext_outboard,
            upstream_attestation: params.upstream_attestation,
            tarball_byte_length: params.tarball_byte_length,
        })
    }

    /// Borrows the validated opaque upstream package alias key.
    #[must_use]
    pub fn upstream_package_key(&self) -> &str {
        self.upstream_package_key.as_str()
    }

    /// Borrows the universal `CT-MERKLE-512-4K-V1` plaintext root product.
    #[must_use]
    pub const fn plaintext_root(&self) -> &MerkleRootProduct {
        &self.plaintext_root
    }

    /// Borrows the optional pre-computed plaintext Merkle outboard product.
    #[must_use]
    pub const fn plaintext_outboard(&self) -> Option<&MerkleOutboardProduct> {
        self.plaintext_outboard.as_ref()
    }

    /// Borrows the upstream npm release-attestation view.
    #[must_use]
    pub const fn upstream_attestation(&self) -> &HashCardUpstreamAttestationView {
        &self.upstream_attestation
    }

    /// Returns the validated tarball byte length.
    #[must_use]
    pub const fn tarball_byte_length(&self) -> u64 {
        self.tarball_byte_length
    }

    /// Projects the plaintext root's closed [`MerkleRootForm`].
    #[must_use]
    pub const fn plaintext_root_form(&self) -> MerkleRootForm {
        self.plaintext_root.form()
    }

    /// Projects the upstream attestation's [`UpstreamAttestationPresence`].
    #[must_use]
    pub const fn upstream_attestation_presence(&self) -> UpstreamAttestationPresence {
        self.upstream_attestation.presence()
    }

    /// Projects the optional attestation [`SignatureSchemeId`] (`Some(EcdsaP256)` or `None`).
    #[must_use]
    pub const fn attestation_scheme(&self) -> Option<SignatureSchemeId> {
        match &self.upstream_attestation {
            HashCardUpstreamAttestationView::RecordedAbsence => None,
            HashCardUpstreamAttestationView::SignedSourceStatement(view) => {
                Some(view.attestation_scheme)
            }
        }
    }
}

impl DeploymentBootstrapInput {
    /// Validates and constructs a move-only [`DeploymentBootstrapInput`] (`FF-03`, `FF-04`, `FF-05`, `FF-09`, `CR-05`).
    pub fn try_new(
        params: DeploymentBootstrapInputConstructorParams,
    ) -> DeploymentBootstrapInputReturn {
        let release_form = params.admitted_release_set.form_descriptor();
        let statement_form = params.compatibility_statement.form_descriptor();
        if !release_form.admits_statement_form(statement_form) {
            return Err(
                FirstFinderStagePortValidationError::ReleaseSetDisallowsStatementForm {
                    release_form,
                    statement_form,
                },
            );
        }

        let geometry_form = params.piece_geometry.form();
        let expected_layout = geometry_form.counter_layout();
        let expected_iv_bytes = match expected_layout {
            CounterLayout::SixtyFourIvSixtyFour => AES_CTR_64_IV_BYTES,
            CounterLayout::NinetySixIvThirtyTwo => AES_CTR_96_IV_BYTES,
        };
        let actual_iv_form = params.payload_cipher_iv.form_descriptor();
        let expected_iv_form = SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PayloadCipherIv,
            declared_byte_length: expected_iv_bytes,
        };
        if actual_iv_form != expected_iv_form {
            return Err(
                FirstFinderStagePortValidationError::InvalidPayloadCipherIvForm {
                    expected_bytes: expected_iv_bytes,
                    actual_form: actual_iv_form,
                },
            );
        }

        let Some(first_group_index) = params.group_indices.first() else {
            return Err(
                FirstFinderStagePortValidationError::GroupIndexListOutOfBounds {
                    actual_count: 0,
                    max_count: MAX_RECOVERED_PIECE_GROUP_KEYS,
                },
            );
        };
        if params.group_indices.len() > MAX_RECOVERED_PIECE_GROUP_KEYS {
            return Err(
                FirstFinderStagePortValidationError::GroupIndexListOutOfBounds {
                    actual_count: params.group_indices.len(),
                    max_count: MAX_RECOVERED_PIECE_GROUP_KEYS,
                },
            );
        }
        let geometry_encoding = geometry_form.wire_encoding();
        for group_index in &params.group_indices {
            let group_index_encoding = group_index.form().wire_encoding();
            if group_index_encoding != geometry_encoding {
                return Err(
                    FirstFinderStagePortValidationError::PieceGeometryGroupIndexDisagreement {
                        geometry_encoding,
                        group_index_encoding,
                    },
                );
            }
        }
        let group_index_form = first_group_index.form();

        let piece_group_keys = NonEmptyRecoveredPieceGroupKeys::try_new(
            NonEmptyRecoveredPieceGroupKeysConstructorParams {
                piece_group_keys: params.piece_group_keys,
            },
        )
        .map_err(|err| FirstFinderStagePortValidationError::ErrorValidation(Box::new(err)))?;
        if piece_group_keys.len() != params.group_indices.len() {
            return Err(
                FirstFinderStagePortValidationError::PieceGroupKeyCountDisagreement {
                    expected_count: params.group_indices.len(),
                    actual_count: piece_group_keys.len(),
                },
            );
        }
        for key in piece_group_keys.as_slice() {
            let actual_layout = key.form_descriptor().counter_layout();
            if actual_layout != expected_layout {
                return Err(
                    FirstFinderStagePortValidationError::PieceGroupKeyCounterLayoutDisagreement {
                        expected_layout,
                        actual_layout,
                    },
                );
            }
        }
        let Some(first_piece_group_key) = piece_group_keys.as_slice().first() else {
            return Err(
                FirstFinderStagePortValidationError::PieceGroupKeyCountDisagreement {
                    expected_count: params.group_indices.len(),
                    actual_count: 0,
                },
            );
        };
        let piece_group_key_form = first_piece_group_key.form_descriptor();

        let _scheme_id =
            validate_bootstrap_root_pair(&params.ciphertext_root, &params.sidecar_root)?;

        validate_memory_only_secret(&params.entropy_draw, SecretMaterialKind::EntropyDraw)?;
        validate_memory_only_secret(&params.cipher_state, SecretMaterialKind::CipherState)?;
        let uses_lattice = statement_form.uses_lattice_algebra();
        match (uses_lattice, params.trapdoor_intermediate.as_ref()) {
            (true, Some(trapdoor)) => {
                validate_memory_only_secret(
                    trapdoor,
                    SecretMaterialKind::TrapdoorSetupIntermediate,
                )?;
            }
            (false, None) => {}
            (true, None) => {
                return Err(
                    FirstFinderStagePortValidationError::TrapdoorIntermediatePolicyDisagreement {
                        uses_lattice: true,
                        has_trapdoor_intermediate: false,
                    },
                );
            }
            (false, Some(_)) => {
                return Err(
                    FirstFinderStagePortValidationError::TrapdoorIntermediatePolicyDisagreement {
                        uses_lattice: false,
                        has_trapdoor_intermediate: true,
                    },
                );
            }
        }

        let closure_count = params.dependency_closure_asset_roots.len();
        match params.origin {
            FirstFinderBootstrapOrigin::DirectOnMiss => {
                if closure_count != 0 {
                    return Err(
                        FirstFinderStagePortValidationError::DependencyClosureRootsDisagreement {
                            origin: params.origin,
                            actual_count: closure_count,
                            max_count: 0,
                        },
                    );
                }
            }
            FirstFinderBootstrapOrigin::ExplicitPublisherDependencyClosure => {
                if !(MIN_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS
                    ..=MAX_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS)
                    .contains(&closure_count)
                {
                    return Err(
                        FirstFinderStagePortValidationError::DependencyClosureRootsDisagreement {
                            origin: params.origin,
                            actual_count: closure_count,
                            max_count: MAX_BOOTSTRAP_DEPENDENCY_CLOSURE_ASSETS,
                        },
                    );
                }
            }
        }
        for root in &params.dependency_closure_asset_roots {
            let actual_form = root.form();
            match actual_form {
                MerkleRootForm::PlaintextPublic { .. } => {}
                MerkleRootForm::PlaintextKeyed { .. }
                | MerkleRootForm::PlaintextAbsent { .. }
                | MerkleRootForm::Ciphertext { .. }
                | MerkleRootForm::Sidecar { .. }
                | MerkleRootForm::ClaimSet { .. } => {
                    return Err(
                        FirstFinderStagePortValidationError::NonUniversalDependencyClosureRoot {
                            actual_form,
                        },
                    );
                }
            }
        }

        let form_descriptor =
            DeploymentBootstrapInputForm::try_new(DeploymentBootstrapInputFormConstructorParams {
                origin: params.origin,
                compatibility_statement_form: statement_form,
                deployment_id_form: params.deployment_id_allocation.form_descriptor(),
                deployment_id_single_use_form: params
                    .deployment_id_allocation
                    .single_use_form_descriptor(),
                piece_geometry_form: geometry_form,
                group_index_form,
                ciphertext_root_form: params.ciphertext_root.form(),
                sidecar_root_form: params.sidecar_root.form(),
                randomness_policy: params.randomness_policy,
                piece_group_key_form,
                entropy_draw_secret_form: params.entropy_draw.form_descriptor(),
                piece_group_key_secret_form: SecretFormDescriptor::PieceGroupKey {
                    declared_byte_length: AES_256_PIECE_GROUP_KEY_BYTES,
                },
                cipher_state_secret_form: params.cipher_state.form_descriptor(),
                trapdoor_intermediate_secret_form: params
                    .trapdoor_intermediate
                    .as_ref()
                    .map(SecretWrapper::form_descriptor),
            })
            .map_err(|err| FirstFinderStagePortValidationError::Declaration(Box::new(err)))?;

        Ok(Self {
            origin: params.origin,
            compatibility_statement: params.compatibility_statement,
            admitted_release_set: params.admitted_release_set,
            deployment_id_allocation: params.deployment_id_allocation,
            payload_cipher_iv: params.payload_cipher_iv,
            piece_geometry: params.piece_geometry,
            group_indices: params.group_indices,
            ciphertext_root: params.ciphertext_root,
            sidecar_root: params.sidecar_root,
            randomness_policy: params.randomness_policy,
            entropy_draw: params.entropy_draw,
            cipher_state: params.cipher_state,
            trapdoor_intermediate: params.trapdoor_intermediate,
            piece_group_keys,
            dependency_closure_asset_roots: params.dependency_closure_asset_roots,
            form_descriptor,
        })
    }

    /// Returns the bootstrap trigger origin.
    #[must_use]
    pub const fn origin(&self) -> FirstFinderBootstrapOrigin {
        self.origin
    }

    /// Borrows the compatibility statement product.
    #[must_use]
    pub const fn compatibility_statement(&self) -> &CompatibilityStatementProduct {
        &self.compatibility_statement
    }

    /// Borrows the admitted release compatibility set product.
    #[must_use]
    pub const fn admitted_release_set(&self) -> &ReleaseCompatibilitySetProduct {
        &self.admitted_release_set
    }

    /// Borrows the move-only single-use deployment ID allocation.
    #[must_use]
    pub const fn deployment_id_allocation(&self) -> &SingleUseDeploymentId {
        &self.deployment_id_allocation
    }

    /// Borrows the move-only single-use payload cipher IV wrapper.
    #[must_use]
    pub const fn payload_cipher_iv(&self) -> &SingleUseWrapper {
        &self.payload_cipher_iv
    }

    /// Borrows the piece-geometry product.
    #[must_use]
    pub const fn piece_geometry(&self) -> &PieceGeometryProduct {
        &self.piece_geometry
    }

    /// Borrows the validated group-index products.
    #[must_use]
    pub fn group_indices(&self) -> &[GroupIndexProduct] {
        self.group_indices.as_slice()
    }

    /// Borrows the ciphertext Merkle root product.
    #[must_use]
    pub const fn ciphertext_root(&self) -> &MerkleRootProduct {
        &self.ciphertext_root
    }

    /// Borrows the sidecar Merkle root product.
    #[must_use]
    pub const fn sidecar_root(&self) -> &MerkleRootProduct {
        &self.sidecar_root
    }

    /// Returns the validated randomness policy.
    #[must_use]
    pub const fn randomness_policy(&self) -> FirstFinderRandomnessPolicy {
        self.randomness_policy
    }

    /// Borrows the memory-only entropy draw secret.
    #[must_use]
    pub const fn entropy_draw(&self) -> &SecretWrapper {
        &self.entropy_draw
    }

    /// Borrows the memory-only cipher state secret.
    #[must_use]
    pub const fn cipher_state(&self) -> &SecretWrapper {
        &self.cipher_state
    }

    /// Borrows the optional memory-only trapdoor setup intermediate secret.
    #[must_use]
    pub const fn trapdoor_intermediate(&self) -> Option<&SecretWrapper> {
        self.trapdoor_intermediate.as_ref()
    }

    /// Borrows the validated non-empty move-only piece-group keys.
    #[must_use]
    pub const fn piece_group_keys(&self) -> &NonEmptyRecoveredPieceGroupKeys {
        &self.piece_group_keys
    }

    /// Borrows the validated dependency-closure asset roots.
    #[must_use]
    pub fn dependency_closure_asset_roots(&self) -> &[MerkleRootProduct] {
        self.dependency_closure_asset_roots.as_slice()
    }

    /// Returns the validated [`DeploymentBootstrapInputForm`] descriptor.
    #[must_use]
    pub const fn form_descriptor(&self) -> DeploymentBootstrapInputForm {
        self.form_descriptor
    }

    /// Consumes `self` by move and projects all validated fields into [`DeploymentBootstrapInputParts`].
    #[must_use]
    pub fn into_parts(self) -> DeploymentBootstrapInputParts {
        DeploymentBootstrapInputParts {
            origin: self.origin,
            compatibility_statement: self.compatibility_statement,
            admitted_release_set: self.admitted_release_set,
            deployment_id_allocation: self.deployment_id_allocation,
            payload_cipher_iv: self.payload_cipher_iv,
            piece_geometry: self.piece_geometry,
            group_indices: self.group_indices,
            ciphertext_root: self.ciphertext_root,
            sidecar_root: self.sidecar_root,
            randomness_policy: self.randomness_policy,
            entropy_draw: self.entropy_draw,
            cipher_state: self.cipher_state,
            trapdoor_intermediate: self.trapdoor_intermediate,
            piece_group_keys: self.piece_group_keys,
            dependency_closure_asset_roots: self.dependency_closure_asset_roots,
        }
    }
}
