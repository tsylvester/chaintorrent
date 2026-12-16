//! Constructors, projections, and accessors for [`super::ScopedRelativePath`], [`super::FilesystemTargetPath`], [`super::FilesystemWritePayload`], and [`super::FilesystemSingleUseToken`].

use boundary_wrappers::secret_wrapper::{SecretCustodyClass, SecretWrapper};
use boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor;
use protocol_products::deployment_identity::{DeploymentId, PrincipalId};
use protocol_products::merkle_commitment::MerkleRoot;

use crate::declaration::{
    AtomicWriteFormDescriptor, FilesystemHolderScope, FilesystemPathFormDescriptor,
    FilesystemPathFormKind, MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MAX_PATH_SEGMENT_BYTE_LENGTH,
    MAX_RELATIVE_PATH_DEPTH, MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH, MIN_PATH_SEGMENT_BYTE_LENGTH,
    MerkleShardRelativePath, PayloadPersistenceClass,
};

use super::interface::{
    FilesystemPortError, FilesystemSingleUseToken, FilesystemTargetPath,
    FilesystemTargetPathParams, FilesystemTargetPathReturn, FilesystemTargetPathSpec,
    FilesystemWriteContent, FilesystemWritePayload, FilesystemWritePayloadParams,
    FilesystemWritePayloadReturn, RESERVED_STAGING_DIRECTORY_SEGMENT, ScopedRelativePath,
    ScopedRelativePathParams, ScopedRelativePathReturn,
};

impl ScopedRelativePath {
    /// Validates UTF-8 byte bounds (`1..=1_024`), canonical `'/'` separators, segment widths (`1..=255`), depth (`1..=16`), zero `.`/`..` traversals, zero trailing `'.'` or `' '` characters, and `"tmp"` staging-directory disjointness (`SI-05`).
    pub fn try_new(params: ScopedRelativePathParams) -> ScopedRelativePathReturn {
        let actual_bytes = params.raw_relative_path.len();
        if !(MIN_PATH_SEGMENT_BYTE_LENGTH..=MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH)
            .contains(&actual_bytes)
        {
            return Err(FilesystemPortError::RelativePathByteLengthOutOfBounds {
                actual_bytes,
                min_bytes: MIN_PATH_SEGMENT_BYTE_LENGTH,
                max_bytes: MAX_SCOPED_RELATIVE_PATH_BYTE_LENGTH,
            });
        }
        if params.raw_relative_path.starts_with('/') || params.raw_relative_path.ends_with('/') {
            return Err(
                FilesystemPortError::RelativePathContainsForbiddenCharacter {
                    offending_byte: b'/',
                },
            );
        }
        for byte in params.raw_relative_path.bytes() {
            if byte == b'\\' || byte == b':' || byte == 0_u8 || byte <= 0x1F_u8 || byte == 0x7F_u8 {
                return Err(
                    FilesystemPortError::RelativePathContainsForbiddenCharacter {
                        offending_byte: byte,
                    },
                );
            }
        }

        let mut segments = Vec::new();
        for segment in params.raw_relative_path.split('/') {
            if segment.is_empty() {
                return Err(FilesystemPortError::EmptyRelativePathSegment);
            }
            if segment.len() > MAX_PATH_SEGMENT_BYTE_LENGTH {
                return Err(FilesystemPortError::RelativePathSegmentExceedsMaximum {
                    actual_bytes: segment.len(),
                    max_bytes: MAX_PATH_SEGMENT_BYTE_LENGTH,
                });
            }
            if segment == "." || segment == ".." {
                return Err(FilesystemPortError::RelativePathTraversalSegment);
            }
            if segment.ends_with('.') || segment.ends_with(' ') {
                return Err(FilesystemPortError::RelativePathTrailingDotOrSpace);
            }
            segments.push(segment.to_owned());
        }

        let segment_count = segments.len();
        let Ok(depth) = u8::try_from(segment_count) else {
            return Err(FilesystemPortError::RelativePathDepthExceedsMaximum {
                actual_depth: segment_count,
                max_depth: usize::from(MAX_RELATIVE_PATH_DEPTH),
            });
        };
        if depth > MAX_RELATIVE_PATH_DEPTH {
            return Err(FilesystemPortError::RelativePathDepthExceedsMaximum {
                actual_depth: segment_count,
                max_depth: usize::from(MAX_RELATIVE_PATH_DEPTH),
            });
        }
        if segments
            .first()
            .is_some_and(|first| first.eq_ignore_ascii_case(RESERVED_STAGING_DIRECTORY_SEGMENT))
        {
            return Err(FilesystemPortError::RelativePathCollidesWithStagingDirectory);
        }

        Ok(Self {
            raw_relative_path: params.raw_relative_path,
            segments,
            depth,
        })
    }

    /// Borrows the canonical `'/'`-separated relative path string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw_relative_path
    }

    /// Borrows the validated path segments slice.
    #[must_use]
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// Returns the validated relative path depth (`1..=16`).
    #[must_use]
    pub const fn depth(&self) -> u8 {
        self.depth
    }

    /// Returns the UTF-8 byte length of this relative path (`1..=1_024`).
    #[must_use]
    pub fn byte_length(&self) -> usize {
        self.raw_relative_path.len()
    }
}

impl std::fmt::Display for ScopedRelativePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.raw_relative_path)
    }
}

fn project_path_form_descriptor(spec: &FilesystemTargetPathSpec) -> FilesystemPathFormDescriptor {
    match spec {
        FilesystemTargetPathSpec::RootDirectory {
            holder_scope,
            includes_same_volume_staging_dir,
        } => FilesystemPathFormDescriptor::RootDirectory {
            holder_scope: *holder_scope,
            includes_same_volume_staging_dir: *includes_same_volume_staging_dir,
        },
        FilesystemTargetPathSpec::NamedRelativeEntry {
            holder_scope,
            max_relative_depth,
            ..
        } => FilesystemPathFormDescriptor::NamedRelativeEntry {
            holder_scope: *holder_scope,
            max_relative_depth: *max_relative_depth,
        },
        FilesystemTargetPathSpec::IdentityPartitioned {
            holder_scope,
            principal_id,
            optional_deployment_id,
            max_relative_depth,
            ..
        } => FilesystemPathFormDescriptor::IdentityPartitioned {
            holder_scope: *holder_scope,
            principal_form: principal_id.form_descriptor(),
            optional_deployment_form: optional_deployment_id
                .as_ref()
                .map(DeploymentId::form_descriptor),
            max_relative_depth: *max_relative_depth,
        },
        FilesystemTargetPathSpec::ContentAddressedMerkle {
            holder_scope,
            object_role,
            sharding_layout,
            merkle_root,
            ..
        } => FilesystemPathFormDescriptor::ContentAddressedMerkle {
            holder_scope: *holder_scope,
            object_role: *object_role,
            commitment_scheme: merkle_root.scheme_id(),
            sharding_layout: *sharding_layout,
        },
        FilesystemTargetPathSpec::SameVolumeStagingTemp {
            holder_scope,
            scope_kind,
            ..
        } => FilesystemPathFormDescriptor::SameVolumeStagingTemp {
            holder_scope: *holder_scope,
            scope_kind: *scope_kind,
        },
    }
}

impl FilesystemTargetPath {
    /// Projects and validates [`FilesystemPathFormDescriptor`], relative depth containment, and staging-key scope agreement (`SI-05`, `PR-04`).
    pub fn try_new(params: FilesystemTargetPathParams) -> FilesystemTargetPathReturn {
        let path_form_descriptor = project_path_form_descriptor(&params.spec)
            .validate()
            .map_err(FilesystemPortError::Declaration)?;

        match &params.spec {
            FilesystemTargetPathSpec::NamedRelativeEntry {
                max_relative_depth,
                relative_path,
                ..
            }
            | FilesystemTargetPathSpec::IdentityPartitioned {
                max_relative_depth,
                relative_path,
                ..
            } => {
                if relative_path.depth() > *max_relative_depth {
                    return Err(FilesystemPortError::RelativePathExceedsDeclaredFormDepth {
                        actual_depth: relative_path.depth(),
                        declared_max_depth: *max_relative_depth,
                    });
                }
            }
            FilesystemTargetPathSpec::SameVolumeStagingTemp {
                scope_kind,
                staging_key,
                ..
            } => {
                if staging_key.scope_kind() != *scope_kind {
                    return Err(FilesystemPortError::StagingKeyScopeMismatch {
                        expected_scope: *scope_kind,
                        actual_scope: staging_key.scope_kind(),
                    });
                }
            }
            FilesystemTargetPathSpec::RootDirectory { .. }
            | FilesystemTargetPathSpec::ContentAddressedMerkle { .. } => {}
        }

        Ok(Self {
            spec: params.spec,
            path_form_descriptor,
        })
    }

    /// Borrows the validated [`FilesystemTargetPathSpec`].
    #[must_use]
    pub const fn spec(&self) -> &FilesystemTargetPathSpec {
        &self.spec
    }

    /// Returns the least-authority [`FilesystemHolderScope`] confining this target path.
    #[must_use]
    pub const fn holder_scope(&self) -> FilesystemHolderScope {
        self.path_form_descriptor.holder_scope()
    }

    /// Returns the closed [`FilesystemPathFormKind`] discriminant of this target path.
    #[must_use]
    pub const fn path_form_kind(&self) -> FilesystemPathFormKind {
        self.path_form_descriptor.kind()
    }

    /// Returns the payload-independent [`FilesystemPathFormDescriptor`] projected from this target path.
    #[must_use]
    pub const fn path_form_descriptor(&self) -> FilesystemPathFormDescriptor {
        self.path_form_descriptor
    }

    /// Borrows the [`PrincipalId`] when `self.spec()` is `IdentityPartitioned` (`None` otherwise).
    #[must_use]
    pub const fn optional_principal_id(&self) -> Option<&PrincipalId> {
        match &self.spec {
            FilesystemTargetPathSpec::IdentityPartitioned { principal_id, .. } => {
                Some(principal_id)
            }
            FilesystemTargetPathSpec::RootDirectory { .. }
            | FilesystemTargetPathSpec::NamedRelativeEntry { .. }
            | FilesystemTargetPathSpec::ContentAddressedMerkle { .. }
            | FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => None,
        }
    }

    /// Returns the [`MerkleRoot`] when `self.spec()` is `ContentAddressedMerkle` (`None` otherwise).
    #[must_use]
    pub const fn optional_merkle_root(&self) -> Option<MerkleRoot> {
        match &self.spec {
            FilesystemTargetPathSpec::ContentAddressedMerkle { merkle_root, .. } => {
                Some(*merkle_root)
            }
            FilesystemTargetPathSpec::RootDirectory { .. }
            | FilesystemTargetPathSpec::NamedRelativeEntry { .. }
            | FilesystemTargetPathSpec::IdentityPartitioned { .. }
            | FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => None,
        }
    }

    /// Derives `Some(MerkleShardRelativePath)` on `ContentAddressedMerkle` (`PR-04`) and `None` on all other path variants.
    #[must_use]
    pub fn derive_merkle_shard_path(&self) -> Option<MerkleShardRelativePath> {
        match &self.spec {
            FilesystemTargetPathSpec::ContentAddressedMerkle {
                sharding_layout,
                merkle_root,
                ..
            } => Some(sharding_layout.derive_merkle_shard_path(merkle_root)),
            FilesystemTargetPathSpec::RootDirectory { .. }
            | FilesystemTargetPathSpec::NamedRelativeEntry { .. }
            | FilesystemTargetPathSpec::IdentityPartitioned { .. }
            | FilesystemTargetPathSpec::SameVolumeStagingTemp { .. } => None,
        }
    }
}

impl FilesystemWritePayload {
    /// Enforces `MAX_ATOMIC_WRITE_PAYLOAD_BYTES` on public/ciphertext buffers while preserving any [`SecretWrapper`] for receipt classification and pre-effect recovery.
    pub fn try_new(params: FilesystemWritePayloadParams) -> FilesystemWritePayloadReturn {
        let payload_byte_length = match &params.content {
            FilesystemWriteContent::PublicOrAtRestCiphertext(bytes) => {
                let actual_bytes = bytes.len();
                let Ok(byte_len_u64) = u64::try_from(actual_bytes) else {
                    return Err(FilesystemPortError::WritePayloadExceedsAbsoluteMaximum {
                        actual_bytes,
                        max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                    });
                };
                if byte_len_u64 > MAX_ATOMIC_WRITE_PAYLOAD_BYTES {
                    return Err(FilesystemPortError::WritePayloadExceedsAbsoluteMaximum {
                        actual_bytes,
                        max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                    });
                }
                byte_len_u64
            }
            FilesystemWriteContent::CustodyProtectedSecret(secret) => {
                let declared = secret.form_descriptor().declared_byte_length();
                let Ok(byte_len_u64) = u64::try_from(declared) else {
                    return Err(FilesystemPortError::WritePayloadExceedsAbsoluteMaximum {
                        actual_bytes: declared,
                        max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
                    });
                };
                byte_len_u64
            }
        };

        Ok(Self {
            write_form: params.write_form,
            content: params.content,
            payload_byte_length,
        })
    }

    /// Returns the declared [`AtomicWriteFormDescriptor`].
    #[must_use]
    pub const fn write_form(&self) -> AtomicWriteFormDescriptor {
        self.write_form
    }

    /// Borrows the secret-preserving [`FilesystemWriteContent`].
    #[must_use]
    pub const fn content(&self) -> &FilesystemWriteContent {
        &self.content
    }

    /// Returns the checked payload byte length (`0..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES`).
    #[must_use]
    pub const fn payload_byte_length(&self) -> u64 {
        self.payload_byte_length
    }

    /// Returns `true` when `self.content` matches `self.write_form.payload_persistence()` and carries non-`MemoryOnly` secret custody.
    #[must_use]
    pub fn matches_persistence_form(&self) -> bool {
        match (&self.content, self.write_form.payload_persistence()) {
            (
                FilesystemWriteContent::PublicOrAtRestCiphertext(_),
                PayloadPersistenceClass::PublicOrAtRestCiphertext,
            ) => true,
            (
                FilesystemWriteContent::CustodyProtectedSecret(secret),
                PayloadPersistenceClass::CustodyProtectedSecret { secret_form },
            ) => {
                secret.form_descriptor() == secret_form
                    && secret.form_descriptor().custody_class()
                        == SecretCustodyClass::CustodyProtected
            }
            (
                FilesystemWriteContent::PublicOrAtRestCiphertext(_),
                PayloadPersistenceClass::CustodyProtectedSecret { .. },
            )
            | (
                FilesystemWriteContent::CustodyProtectedSecret(_),
                PayloadPersistenceClass::PublicOrAtRestCiphertext,
            ) => false,
        }
    }

    /// Returns `true` when `self.payload_byte_length <= self.write_form.max_payload_bytes()`.
    #[must_use]
    pub const fn is_within_declared_max_bytes(&self) -> bool {
        self.payload_byte_length <= self.write_form.max_payload_bytes()
    }

    /// Consumes `self` and extracts `Some(SecretWrapper)` on `CustodyProtectedSecret` (`None` on `PublicOrAtRestCiphertext`).
    #[must_use]
    pub fn into_optional_secret_wrapper(self) -> Option<SecretWrapper> {
        match self.content {
            FilesystemWriteContent::PublicOrAtRestCiphertext(_) => None,
            FilesystemWriteContent::CustodyProtectedSecret(secret) => Some(secret),
        }
    }
}

impl FilesystemSingleUseToken {
    /// Projects the [`SingleUseFormDescriptor`] without consuming `self` or reading wrapped bytes.
    #[must_use]
    pub const fn single_use_form_descriptor(&self) -> SingleUseFormDescriptor {
        match self {
            Self::Wrapper(wrapper) => wrapper.form_descriptor(),
            Self::DeploymentAllocation(allocation) => allocation.single_use_form_descriptor(),
        }
    }
}
