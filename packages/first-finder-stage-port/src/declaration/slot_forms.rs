//! Validated constructors and read-only accessors for foreground ingest and deployment bootstrap input slot forms in [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind,
};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::capsule_and_key_forms::PieceGroupKeyFormDescriptor;
use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::DeploymentIdFormDescriptor;
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{
    MerkleObjectRole, MerkleRootForm, PlaintextRootDisclosureMode,
};
use protocol_products::piece_geometry::{GroupIndexForm, PieceGeometryForm};

use super::interface_error::FirstFinderStageDeclarationError;
use super::interface_forms::{
    DeploymentBootstrapInputForm, DeploymentBootstrapInputFormConstructorParams,
    DeploymentBootstrapInputFormReturn, ForegroundIngestInputForm,
    ForegroundIngestInputFormConstructorParams, ForegroundIngestInputFormReturn,
};
use super::interface_identifiers::{
    ContentByteLimitPolicy, FirstFinderBootstrapOrigin, FirstFinderRandomnessPolicy,
    MAX_FIRST_FINDER_FRAME_BYTES, MAX_FIRST_FINDER_MEDIA_TYPE_BYTES,
    MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES, OpaqueContentMediaType,
    OpaqueContentMediaTypeConstructorParams, OpaqueContentMediaTypeReturn,
};

pub(super) fn validate_streaming_frame_bounds(
    max_verified_slice_bytes: usize,
    max_frame_bytes: usize,
) -> Result<(), FirstFinderStageDeclarationError> {
    if max_verified_slice_bytes == 0
        || max_verified_slice_bytes > MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES
        || max_frame_bytes == 0
        || max_frame_bytes > MAX_FIRST_FINDER_FRAME_BYTES
        || max_verified_slice_bytes > max_frame_bytes
    {
        return Err(
            FirstFinderStageDeclarationError::InvalidStreamingFrameBounds {
                max_verified_slice_bytes,
                max_frame_bytes,
                slice_ceiling_bytes: MAX_FIRST_FINDER_VERIFIED_SLICE_BYTES,
                frame_ceiling_bytes: MAX_FIRST_FINDER_FRAME_BYTES,
            },
        );
    }
    Ok(())
}

fn is_valid_rfc6838_restricted_name(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    bytes.all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'&' | b'-' | b'^' | b'_' | b'.' | b'+'
            )
    })
}

impl ContentByteLimitPolicy {
    /// Returns `true` iff `byte_length` (`0`-byte objects valid) is admitted by `self`.
    #[must_use]
    pub const fn admits_object_bytes(self, byte_length: u64) -> bool {
        match self {
            Self::Unbounded => true,
            Self::Bounded { max_object_bytes } => byte_length <= max_object_bytes.get(),
        }
    }

    /// Returns `true` iff `self` is monotonically equal to or narrower than `parent`.
    #[must_use]
    pub const fn is_within_policy(self, parent: Self) -> bool {
        match (self, parent) {
            (Self::Unbounded, Self::Unbounded) | (Self::Bounded { .. }, Self::Unbounded) => true,
            (Self::Unbounded, Self::Bounded { .. }) => false,
            (
                Self::Bounded {
                    max_object_bytes: child,
                },
                Self::Bounded {
                    max_object_bytes: limit,
                },
            ) => child.get() <= limit.get(),
        }
    }

    /// Returns the optional inclusive upper bound for `Bounded` policies, or `None` for `Unbounded`.
    #[must_use]
    pub const fn max_object_bytes(self) -> Option<NonZeroU64> {
        match self {
            Self::Unbounded => None,
            Self::Bounded { max_object_bytes } => Some(max_object_bytes),
        }
    }
}

impl OpaqueContentMediaType {
    /// Validates bounded opaque RFC 6838 `type/subtype` syntax without semantic branching (`FF-01`, `FF-02`).
    pub fn try_new(
        params: OpaqueContentMediaTypeConstructorParams,
    ) -> OpaqueContentMediaTypeReturn {
        let byte_length = params.media_type.len();
        if byte_length == 0 || byte_length > MAX_FIRST_FINDER_MEDIA_TYPE_BYTES {
            return Err(FirstFinderStageDeclarationError::InvalidOpaqueMediaType {
                byte_length,
                max_bytes: MAX_FIRST_FINDER_MEDIA_TYPE_BYTES,
            });
        }
        let valid_syntax = match params.media_type.split_once('/') {
            Some((type_part, subtype_part)) => {
                !subtype_part.contains('/')
                    && is_valid_rfc6838_restricted_name(type_part)
                    && is_valid_rfc6838_restricted_name(subtype_part)
            }
            None => false,
        };
        if !valid_syntax {
            return Err(FirstFinderStageDeclarationError::InvalidOpaqueMediaType {
                byte_length,
                max_bytes: MAX_FIRST_FINDER_MEDIA_TYPE_BYTES,
            });
        }
        Ok(Self {
            media_type: params.media_type,
        })
    }

    /// Borrows the validated opaque RFC 6838 media-type string without interpreting its semantics.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.media_type.as_str()
    }
}

fn validate_memory_only_transient_secret(
    expected_kind: SecretMaterialKind,
    actual_form: SecretFormDescriptor,
) -> Result<(), FirstFinderStageDeclarationError> {
    if actual_form.material_kind() != expected_kind
        || actual_form.custody_class() != SecretCustodyClass::MemoryOnly
    {
        return Err(
            FirstFinderStageDeclarationError::NonMemoryOnlyTransientSecret {
                expected_kind,
                actual_form,
            },
        );
    }
    Ok(())
}

impl ForegroundIngestInputForm {
    /// Validates and constructs a [`ForegroundIngestInputForm`] (`FF-01`, `FF-02`).
    pub fn try_new(
        params: ForegroundIngestInputFormConstructorParams,
    ) -> ForegroundIngestInputFormReturn {
        if params.plaintext_root_form.role() != MerkleObjectRole::Plaintext
            || params.plaintext_root_form.disclosure_mode()
                != Some(PlaintextRootDisclosureMode::Public)
        {
            return Err(
                FirstFinderStageDeclarationError::NonUniversalPlaintextRootForm {
                    actual_form: params.plaintext_root_form,
                },
            );
        }

        let valid_attestation_pairing = match params.upstream_attestation_presence {
            UpstreamAttestationPresence::SignedSourceStatement => {
                params.attestation_scheme == Some(SignatureSchemeId::EcdsaP256)
            }
            UpstreamAttestationPresence::RecordedAbsence => params.attestation_scheme.is_none(),
        };
        if !valid_attestation_pairing {
            return Err(
                FirstFinderStageDeclarationError::InvalidAttestationSchemePairing {
                    presence: params.upstream_attestation_presence,
                    scheme_id: params.attestation_scheme,
                },
            );
        }

        validate_streaming_frame_bounds(params.max_verified_slice_bytes, params.max_frame_bytes)?;

        Ok(Self {
            plaintext_root_form: params.plaintext_root_form,
            upstream_attestation_presence: params.upstream_attestation_presence,
            attestation_scheme: params.attestation_scheme,
            content_byte_limit_policy: params.content_byte_limit_policy,
            max_verified_slice_bytes: params.max_verified_slice_bytes,
            max_frame_bytes: params.max_frame_bytes,
        })
    }

    /// Returns the validated universal `PlaintextPublic` [`MerkleRootForm`].
    #[must_use]
    pub const fn plaintext_root_form(self) -> MerkleRootForm {
        self.plaintext_root_form
    }

    /// Returns the declared [`UpstreamAttestationPresence`].
    #[must_use]
    pub const fn upstream_attestation_presence(self) -> UpstreamAttestationPresence {
        self.upstream_attestation_presence
    }

    /// Returns the validated optional attestation [`SignatureSchemeId`].
    #[must_use]
    pub const fn attestation_scheme(self) -> Option<SignatureSchemeId> {
        self.attestation_scheme
    }

    /// Returns the adapter-configured logical `u64` [`ContentByteLimitPolicy`].
    #[must_use]
    pub const fn content_byte_limit_policy(self) -> ContentByteLimitPolicy {
        self.content_byte_limit_policy
    }

    /// Returns the validated streaming verified-slice byte ceiling (`<= 1 MiB`).
    #[must_use]
    pub const fn max_verified_slice_bytes(self) -> usize {
        self.max_verified_slice_bytes
    }

    /// Returns the validated wire/IPC frame byte ceiling (`<= 2 MiB`).
    #[must_use]
    pub const fn max_frame_bytes(self) -> usize {
        self.max_frame_bytes
    }
}

impl DeploymentBootstrapInputForm {
    /// Validates and constructs a [`DeploymentBootstrapInputForm`] (`FF-04`, `FF-05`, `FF-09`, `CR-05`).
    pub fn try_new(
        params: DeploymentBootstrapInputFormConstructorParams,
    ) -> DeploymentBootstrapInputFormReturn {
        let expected_single_use = params.deployment_id_form.single_use_form_descriptor();
        if params.deployment_id_single_use_form != expected_single_use {
            return Err(
                FirstFinderStageDeclarationError::DeploymentIdSingleUseFormMismatch {
                    expected_form: expected_single_use,
                    actual_form: params.deployment_id_single_use_form,
                },
            );
        }

        let ciphertext_scheme = match params.ciphertext_root_form {
            MerkleRootForm::Ciphertext { scheme_id, .. } => scheme_id,
            MerkleRootForm::PlaintextPublic { .. }
            | MerkleRootForm::PlaintextKeyed { .. }
            | MerkleRootForm::PlaintextAbsent { .. }
            | MerkleRootForm::Sidecar { .. }
            | MerkleRootForm::ClaimSet { .. } => {
                return Err(
                    FirstFinderStageDeclarationError::InvalidCiphertextOrSidecarRootForm {
                        expected_role: MerkleObjectRole::Ciphertext,
                        actual_form: params.ciphertext_root_form,
                    },
                );
            }
        };

        let sidecar_scheme = match params.sidecar_root_form {
            MerkleRootForm::Sidecar { scheme_id, .. } => scheme_id,
            MerkleRootForm::PlaintextPublic { .. }
            | MerkleRootForm::PlaintextKeyed { .. }
            | MerkleRootForm::PlaintextAbsent { .. }
            | MerkleRootForm::Ciphertext { .. }
            | MerkleRootForm::ClaimSet { .. } => {
                return Err(
                    FirstFinderStageDeclarationError::InvalidCiphertextOrSidecarRootForm {
                        expected_role: MerkleObjectRole::Sidecar,
                        actual_form: params.sidecar_root_form,
                    },
                );
            }
        };

        if ciphertext_scheme != sidecar_scheme {
            return Err(
                FirstFinderStageDeclarationError::CommitmentSchemeDisagreement {
                    ciphertext_scheme,
                    sidecar_scheme,
                },
            );
        }

        let geometry_encoding = params.piece_geometry_form.wire_encoding();
        let group_index_encoding = params.group_index_form.wire_encoding();
        if group_index_encoding != geometry_encoding {
            return Err(
                FirstFinderStageDeclarationError::GeometryWireEncodingMismatch {
                    geometry_encoding,
                    group_index_encoding,
                },
            );
        }

        let geometry_layout = params.piece_geometry_form.counter_layout();
        let key_layout = params.piece_group_key_form.counter_layout();
        if key_layout != geometry_layout {
            return Err(
                FirstFinderStageDeclarationError::PieceGroupKeyCounterLayoutMismatch {
                    geometry_layout,
                    key_layout,
                },
            );
        }

        match params.randomness_policy {
            FirstFinderRandomnessPolicy::CsprngOnly => {}
        }

        validate_memory_only_transient_secret(
            SecretMaterialKind::EntropyDraw,
            params.entropy_draw_secret_form,
        )?;
        validate_memory_only_transient_secret(
            SecretMaterialKind::PieceGroupKey,
            params.piece_group_key_secret_form,
        )?;
        validate_memory_only_transient_secret(
            SecretMaterialKind::CipherState,
            params.cipher_state_secret_form,
        )?;

        let uses_lattice = params.compatibility_statement_form.uses_lattice_algebra();
        match (uses_lattice, params.trapdoor_intermediate_secret_form) {
            (true, Some(trapdoor_form)) => {
                validate_memory_only_transient_secret(
                    SecretMaterialKind::TrapdoorSetupIntermediate,
                    trapdoor_form,
                )?;
            }
            (false, None) => {}
            (true, None) => {
                return Err(
                    FirstFinderStageDeclarationError::TrapdoorIntermediatePolicyMismatch {
                        uses_lattice: true,
                        has_trapdoor_form: false,
                    },
                );
            }
            (false, Some(_)) => {
                return Err(
                    FirstFinderStageDeclarationError::TrapdoorIntermediatePolicyMismatch {
                        uses_lattice: false,
                        has_trapdoor_form: true,
                    },
                );
            }
        }

        Ok(Self {
            origin: params.origin,
            compatibility_statement_form: params.compatibility_statement_form,
            deployment_id_form: params.deployment_id_form,
            deployment_id_single_use_form: params.deployment_id_single_use_form,
            piece_geometry_form: params.piece_geometry_form,
            group_index_form: params.group_index_form,
            ciphertext_root_form: params.ciphertext_root_form,
            sidecar_root_form: params.sidecar_root_form,
            randomness_policy: params.randomness_policy,
            piece_group_key_form: params.piece_group_key_form,
            entropy_draw_secret_form: params.entropy_draw_secret_form,
            piece_group_key_secret_form: params.piece_group_key_secret_form,
            cipher_state_secret_form: params.cipher_state_secret_form,
            trapdoor_intermediate_secret_form: params.trapdoor_intermediate_secret_form,
        })
    }

    /// Returns the bootstrap trigger origin.
    #[must_use]
    pub const fn origin(self) -> FirstFinderBootstrapOrigin {
        self.origin
    }

    /// Returns the compatibility statement form descriptor.
    #[must_use]
    pub const fn compatibility_statement_form(self) -> CompatibilityStatementFormDescriptor {
        self.compatibility_statement_form
    }

    /// Returns the registry deployment identifier form descriptor.
    #[must_use]
    pub const fn deployment_id_form(self) -> DeploymentIdFormDescriptor {
        self.deployment_id_form
    }

    /// Returns the validated single-use deployment identifier form descriptor.
    #[must_use]
    pub const fn deployment_id_single_use_form(self) -> SingleUseFormDescriptor {
        self.deployment_id_single_use_form
    }

    /// Returns the piece-geometry form descriptor.
    #[must_use]
    pub const fn piece_geometry_form(self) -> PieceGeometryForm {
        self.piece_geometry_form
    }

    /// Returns the group-index form descriptor.
    #[must_use]
    pub const fn group_index_form(self) -> GroupIndexForm {
        self.group_index_form
    }

    /// Returns the ciphertext Merkle root form descriptor.
    #[must_use]
    pub const fn ciphertext_root_form(self) -> MerkleRootForm {
        self.ciphertext_root_form
    }

    /// Returns the sidecar Merkle root form descriptor.
    #[must_use]
    pub const fn sidecar_root_form(self) -> MerkleRootForm {
        self.sidecar_root_form
    }

    /// Returns the randomness policy.
    #[must_use]
    pub const fn randomness_policy(self) -> FirstFinderRandomnessPolicy {
        self.randomness_policy
    }

    /// Returns the symmetric piece-group key form descriptor.
    #[must_use]
    pub const fn piece_group_key_form(self) -> PieceGroupKeyFormDescriptor {
        self.piece_group_key_form
    }

    /// Returns the memory-only entropy draw secret descriptor.
    #[must_use]
    pub const fn entropy_draw_secret_form(self) -> SecretFormDescriptor {
        self.entropy_draw_secret_form
    }

    /// Returns the memory-only piece-group key secret descriptor.
    #[must_use]
    pub const fn piece_group_key_secret_form(self) -> SecretFormDescriptor {
        self.piece_group_key_secret_form
    }

    /// Returns the memory-only cipher state secret descriptor.
    #[must_use]
    pub const fn cipher_state_secret_form(self) -> SecretFormDescriptor {
        self.cipher_state_secret_form
    }

    /// Returns the optional memory-only trapdoor intermediate secret descriptor.
    #[must_use]
    pub const fn trapdoor_intermediate_secret_form(self) -> Option<SecretFormDescriptor> {
        self.trapdoor_intermediate_secret_form
    }
}
