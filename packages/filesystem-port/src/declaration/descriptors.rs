//! Deterministic Merkle shard projection, path-form validation, lease-fenced staging filename derivation, and atomic-write form descriptor validation for [`super`].

use boundary_wrappers::idempotency_primitives::{IdempotencyScopeKind, OutputSlotCustodyMode};
use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUsePayloadKind};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleObjectRole, MerkleRoot, MerkleRootForm,
};

use super::interface::{
    AtomicTargetReplacementPolicy, AtomicWriteFormDescriptor, AtomicWriteFormDescriptorParams,
    AtomicWriteFormDescriptorReturn, ContentShardingLayout, FilesystemDeclarationError,
    FilesystemHolderScope, FilesystemPathFormDescriptor, FilesystemPathFormKind,
    FilesystemPathFormValidationReturn, HEX_BYTES64_PATH_KEY_BYTE_LENGTH,
    HEX_SHARD_PREFIX_BYTE_LENGTH, MAX_ATOMIC_WRITE_PAYLOAD_BYTES, MAX_RELATIVE_PATH_DEPTH,
    MIN_ATOMIC_WRITE_MAX_BYTES, MIN_RELATIVE_PATH_DEPTH, MerkleShardRelativePath,
    PayloadPersistenceClass, PayloadPersistenceKind, PrincipalPermissionFormDescriptor,
    StagingTempKeyDescriptor, StagingTempKeyParams, StagingTempKeyReturn,
};

/// Lowercase ASCII hexadecimal nibble lookup table (`'0'..'9'`, `'a'..'f'`).
const LOWER_HEX_NIBBLES: [u8; 16] = *b"0123456789abcdef";

/// Encodes a single `u8` byte into its two lowercase ASCII hexadecimal bytes `[high, low]` without `as` casts or bare arithmetic.
fn byte_to_lower_hex_pair(byte: u8) -> [u8; HEX_SHARD_PREFIX_BYTE_LENGTH] {
    let high = LOWER_HEX_NIBBLES
        .get(usize::from(byte >> 4_u8))
        .copied()
        .unwrap_or(b'0');
    let low = LOWER_HEX_NIBBLES
        .get(usize::from(byte & 0x0F_u8))
        .copied()
        .unwrap_or(b'0');
    [high, low]
}

/// Appends lowercase ASCII hexadecimal characters for `bytes` onto `target`.
fn push_lower_hex_bytes(target: &mut String, bytes: &[u8]) {
    for &byte in bytes {
        let [high, low] = byte_to_lower_hex_pair(byte);
        target.push(char::from(high));
        target.push(char::from(low));
    }
}

impl ContentShardingLayout {
    /// Derives a deterministic [`MerkleShardRelativePath`] from a validated [`MerkleRoot`] (`PR-04`).
    #[must_use]
    pub fn derive_merkle_shard_path(self, root: &MerkleRoot) -> MerkleShardRelativePath {
        let raw_bytes = root.as_bytes();
        let [first_byte, second_byte, ..] = *raw_bytes;
        let first_prefix_hex = byte_to_lower_hex_pair(first_byte);
        let second_prefix_hex = match self {
            Self::TwoPrefixLevels => Some(byte_to_lower_hex_pair(second_byte)),
            Self::SinglePrefixTier => None,
        };
        let mut root_hex = String::with_capacity(HEX_BYTES64_PATH_KEY_BYTE_LENGTH);
        push_lower_hex_bytes(&mut root_hex, raw_bytes);
        MerkleShardRelativePath {
            layout: self,
            first_prefix_hex,
            second_prefix_hex,
            root_hex,
        }
    }
}

impl MerkleShardRelativePath {
    /// Returns the [`ContentShardingLayout`] governing this shard path.
    #[must_use]
    pub const fn layout(&self) -> ContentShardingLayout {
        self.layout
    }

    /// Borrows the two-character lowercase ASCII hex first shard directory (`root_hex[0..2]`).
    #[must_use]
    pub fn first_prefix_str(&self) -> &str {
        std::str::from_utf8(&self.first_prefix_hex).unwrap_or("")
    }

    /// Borrows the optional two-character lowercase ASCII hex second shard directory (`root_hex[2..4]`) on [`ContentShardingLayout::TwoPrefixLevels`].
    #[must_use]
    pub fn second_prefix_str(&self) -> Option<&str> {
        self.second_prefix_hex
            .as_ref()
            .and_then(|prefix| std::str::from_utf8(prefix).ok())
    }

    /// Borrows the full `128`-byte lowercase ASCII hex Merkle root key.
    #[must_use]
    pub fn root_hex(&self) -> &str {
        &self.root_hex
    }
}

impl FilesystemPathFormDescriptor {
    /// Projects this path form descriptor onto its closed [`FilesystemPathFormKind`] discriminant.
    #[must_use]
    pub const fn kind(self) -> FilesystemPathFormKind {
        match self {
            Self::RootDirectory { .. } => FilesystemPathFormKind::RootDirectory,
            Self::NamedRelativeEntry { .. } => FilesystemPathFormKind::NamedRelativeEntry,
            Self::IdentityPartitioned { .. } => FilesystemPathFormKind::IdentityPartitioned,
            Self::ContentAddressedMerkle { .. } => FilesystemPathFormKind::ContentAddressedMerkle,
            Self::SameVolumeStagingTemp { .. } => FilesystemPathFormKind::SameVolumeStagingTemp,
        }
    }

    /// Projects this path form descriptor onto its least-authority [`FilesystemHolderScope`].
    #[must_use]
    pub const fn holder_scope(self) -> FilesystemHolderScope {
        match self {
            Self::RootDirectory { holder_scope, .. }
            | Self::NamedRelativeEntry { holder_scope, .. }
            | Self::IdentityPartitioned { holder_scope, .. }
            | Self::ContentAddressedMerkle { holder_scope, .. }
            | Self::SameVolumeStagingTemp { holder_scope, .. } => holder_scope,
        }
    }

    /// Validates depth bounds, identity-partition scope confinement, `PR-04` content-addressed Merkle invariants, and non-`SagaRun` staging scopes.
    pub const fn validate(self) -> FilesystemPathFormValidationReturn {
        match self {
            Self::RootDirectory { .. } => Ok(self),
            Self::NamedRelativeEntry {
                max_relative_depth, ..
            } => {
                if max_relative_depth < MIN_RELATIVE_PATH_DEPTH {
                    return Err(FilesystemDeclarationError::PathDepthBelowMinimum {
                        actual_depth: max_relative_depth,
                    });
                }
                if max_relative_depth > MAX_RELATIVE_PATH_DEPTH {
                    return Err(FilesystemDeclarationError::PathDepthExceedsMaximum {
                        actual_depth: max_relative_depth,
                        max_depth: MAX_RELATIVE_PATH_DEPTH,
                    });
                }
                Ok(self)
            }
            Self::IdentityPartitioned {
                holder_scope,
                max_relative_depth,
                ..
            } => {
                if max_relative_depth < MIN_RELATIVE_PATH_DEPTH {
                    return Err(FilesystemDeclarationError::PathDepthBelowMinimum {
                        actual_depth: max_relative_depth,
                    });
                }
                if max_relative_depth > MAX_RELATIVE_PATH_DEPTH {
                    return Err(FilesystemDeclarationError::PathDepthExceedsMaximum {
                        actual_depth: max_relative_depth,
                        max_depth: MAX_RELATIVE_PATH_DEPTH,
                    });
                }
                match holder_scope {
                    FilesystemHolderScope::CustodyKeyringStore
                    | FilesystemHolderScope::ConfigurationStore
                    | FilesystemHolderScope::JobAndIdempotencyStore => Ok(self),
                    FilesystemHolderScope::PlaintextCasStore
                    | FilesystemHolderScope::CiphertextStore
                    | FilesystemHolderScope::IpcEndpointDirectory
                    | FilesystemHolderScope::LogsAndMetricsStore
                    | FilesystemHolderScope::TemporaryDirectory
                    | FilesystemHolderScope::ServiceLifecycleStore
                    | FilesystemHolderScope::PackageManagerConfigScope => Err(
                        FilesystemDeclarationError::IdentityPartitionDisallowedForScope {
                            holder_scope,
                        },
                    ),
                }
            }
            Self::ContentAddressedMerkle {
                holder_scope,
                object_role,
                commitment_scheme,
                sharding_layout,
            } => {
                if matches!(holder_scope, FilesystemHolderScope::PlaintextCasStore)
                    || matches!(object_role, MerkleObjectRole::Plaintext)
                {
                    let is_valid_plaintext_cas =
                        matches!(holder_scope, FilesystemHolderScope::PlaintextCasStore)
                            && matches!(object_role, MerkleObjectRole::Plaintext)
                            && matches!(commitment_scheme, CommitmentSchemeId::CtMerkle512_4kV1)
                            && matches!(sharding_layout, ContentShardingLayout::TwoPrefixLevels);
                    if is_valid_plaintext_cas {
                        return Ok(self);
                    }
                    return Err(
                        FilesystemDeclarationError::PlaintextCasRequiresCtMerkle512TwoLevel {
                            holder_scope,
                            object_role,
                            commitment_scheme,
                            sharding_layout,
                        },
                    );
                }
                match holder_scope {
                    FilesystemHolderScope::CiphertextStore => {
                        match (object_role, sharding_layout) {
                            (
                                MerkleObjectRole::Ciphertext | MerkleObjectRole::Sidecar,
                                ContentShardingLayout::SinglePrefixTier,
                            ) => Ok(self),
                            (
                                MerkleObjectRole::Ciphertext
                                | MerkleObjectRole::Sidecar
                                | MerkleObjectRole::ClaimSet
                                | MerkleObjectRole::Plaintext,
                                ContentShardingLayout::TwoPrefixLevels,
                            )
                            | (
                                MerkleObjectRole::ClaimSet | MerkleObjectRole::Plaintext,
                                ContentShardingLayout::SinglePrefixTier,
                            ) => Err(
                                FilesystemDeclarationError::InvalidCiphertextStoreMerklePathForm {
                                    object_role,
                                    sharding_layout,
                                },
                            ),
                        }
                    }
                    FilesystemHolderScope::ConfigurationStore
                    | FilesystemHolderScope::JobAndIdempotencyStore
                    | FilesystemHolderScope::PlaintextCasStore
                    | FilesystemHolderScope::IpcEndpointDirectory
                    | FilesystemHolderScope::LogsAndMetricsStore
                    | FilesystemHolderScope::TemporaryDirectory
                    | FilesystemHolderScope::CustodyKeyringStore
                    | FilesystemHolderScope::ServiceLifecycleStore
                    | FilesystemHolderScope::PackageManagerConfigScope => Err(
                        FilesystemDeclarationError::ContentAddressingDisallowedForScope {
                            holder_scope,
                        },
                    ),
                }
            }
            Self::SameVolumeStagingTemp { scope_kind, .. } => match scope_kind {
                IdempotencyScopeKind::SagaRun => {
                    Err(FilesystemDeclarationError::SagaRunScopeInvalidForStagingTemp)
                }
                IdempotencyScopeKind::StageExecution
                | IdempotencyScopeKind::InnerFamilyCall
                | IdempotencyScopeKind::SagaCompensation
                | IdempotencyScopeKind::SagaFinalizer => Ok(self),
            },
        }
    }
}

impl StagingTempKeyDescriptor {
    /// Derives deterministic separator-free `.tmp` and `.bak` single-segment filenames from a non-`SagaRun` `(StageIdempotencyKey, FencingToken)` grant.
    pub fn from_lease_grant(params: StagingTempKeyParams<'_>) -> StagingTempKeyReturn {
        let scope_kind = params.idempotency_key.scope_kind();
        match scope_kind {
            IdempotencyScopeKind::SagaRun => {
                return Err(FilesystemDeclarationError::SagaRunScopeInvalidForStagingTemp);
            }
            IdempotencyScopeKind::StageExecution
            | IdempotencyScopeKind::InnerFamilyCall
            | IdempotencyScopeKind::SagaCompensation
            | IdempotencyScopeKind::SagaFinalizer => {}
        }
        let mut stem = String::with_capacity(144);
        stem.push_str(scope_kind.name());
        stem.push('-');
        push_lower_hex_bytes(&mut stem, params.idempotency_key.correlation_id());
        stem.push('-');
        let digest_prefix = params
            .idempotency_key
            .stage_identity_digest()
            .get(..16)
            .unwrap_or(&[]);
        push_lower_hex_bytes(&mut stem, digest_prefix);
        stem.push_str("-f");
        stem.push_str(&params.fencing_token.sequence().to_string());

        let mut staging_temp_file_name = String::with_capacity(148);
        staging_temp_file_name.push_str(&stem);
        staging_temp_file_name.push_str(".tmp");

        let mut provisional_backup_file_name = stem;
        provisional_backup_file_name.push_str(".bak");

        Ok(Self {
            scope_kind,
            staging_temp_file_name,
            provisional_backup_file_name,
        })
    }

    /// Returns the non-`SagaRun` [`IdempotencyScopeKind`] of this staging filename descriptor.
    #[must_use]
    pub const fn scope_kind(&self) -> IdempotencyScopeKind {
        self.scope_kind
    }

    /// Borrows the single-segment separator-free `.tmp` staging filename.
    #[must_use]
    pub fn staging_temp_file_name(&self) -> &str {
        &self.staging_temp_file_name
    }

    /// Borrows the single-segment separator-free `.bak` provisional backup filename.
    #[must_use]
    pub fn provisional_backup_file_name(&self) -> &str {
        &self.provisional_backup_file_name
    }
}

impl PayloadPersistenceClass {
    /// Projects this persistence classification onto its closed [`PayloadPersistenceKind`] discriminant.
    #[must_use]
    pub const fn kind(self) -> PayloadPersistenceKind {
        match self {
            Self::PublicOrAtRestCiphertext => PayloadPersistenceKind::PublicOrAtRestCiphertext,
            Self::CustodyProtectedSecret { .. } => PayloadPersistenceKind::CustodyProtectedSecret,
        }
    }
}

impl AtomicWriteFormDescriptor {
    /// Validates permission posture, payload byte bounds, memory-only secret exclusion, custody-secret scope confinement, single-use byte ceilings, output-slot custody agreement, and `PR-04` content-addressed Merkle-root rules.
    pub fn try_new(params: AtomicWriteFormDescriptorParams) -> AtomicWriteFormDescriptorReturn {
        if params.target_permission.is_directory_posture() {
            return Err(FilesystemDeclarationError::DirectoryPermissionInvalidForAtomicFileWrite);
        }
        if !params
            .target_permission
            .is_admitted_for_holder_scope(params.holder_scope)
        {
            return Err(
                FilesystemDeclarationError::PermissionDisallowedForHolderScope {
                    holder_scope: params.holder_scope,
                    permission_form: params.target_permission,
                },
            );
        }
        if params.max_payload_bytes < MIN_ATOMIC_WRITE_MAX_BYTES
            || params.max_payload_bytes > MAX_ATOMIC_WRITE_PAYLOAD_BYTES
        {
            return Err(FilesystemDeclarationError::AtomicWriteMaxBytesOutOfBounds {
                actual_max_bytes: params.max_payload_bytes,
                min_bytes: MIN_ATOMIC_WRITE_MAX_BYTES,
                max_bytes: MAX_ATOMIC_WRITE_PAYLOAD_BYTES,
            });
        }
        match params.payload_persistence {
            PayloadPersistenceClass::CustodyProtectedSecret { secret_form } => {
                if secret_form.custody_class() == SecretCustodyClass::MemoryOnly {
                    return Err(
                        FilesystemDeclarationError::MemoryOnlySecretPersistenceRefused {
                            material_kind: secret_form.material_kind(),
                        },
                    );
                }
            }
            PayloadPersistenceClass::PublicOrAtRestCiphertext => {}
        }
        if let Some(single_use_form) = params.optional_single_use_input
            && let Some(secret_form) = single_use_form.secret_form()
            && secret_form.custody_class() == SecretCustodyClass::MemoryOnly
        {
            return Err(
                FilesystemDeclarationError::MemoryOnlySecretPersistenceRefused {
                    material_kind: secret_form.material_kind(),
                },
            );
        }
        if matches!(
            params.payload_persistence,
            PayloadPersistenceClass::CustodyProtectedSecret { .. }
        ) && !params
            .holder_scope
            .allows_custody_protected_secret_envelope()
        {
            return Err(
                FilesystemDeclarationError::CustodySecretEnvelopeDisallowedForScope {
                    holder_scope: params.holder_scope,
                },
            );
        }
        if let Some(single_use_form) = params.optional_single_use_input {
            let declared_byte_length = single_use_form.declared_byte_length();
            let exceeds = match u64::try_from(declared_byte_length) {
                Ok(declared_u64) => declared_u64 > params.max_payload_bytes,
                Err(_) => true,
            };
            if exceeds {
                return Err(
                    FilesystemDeclarationError::SingleUseByteLengthExceedsMaxPayload {
                        declared_byte_length,
                        max_payload_bytes: params.max_payload_bytes,
                    },
                );
            }
        }
        let expected_single_use = params.optional_single_use_input.is_some();
        let expected_encrypted = matches!(
            params.payload_persistence,
            PayloadPersistenceClass::CustodyProtectedSecret { .. }
        ) || params
            .optional_single_use_input
            .is_some_and(|form| form.payload_kind() == SingleUsePayloadKind::Secret);
        if params.settled_output_custody.is_single_use() != expected_single_use
            || params.settled_output_custody.is_encrypted_at_rest() != expected_encrypted
        {
            return Err(
                FilesystemDeclarationError::OutputCustodyDisagreesWithPersistence {
                    settled_output_custody: params.settled_output_custody,
                },
            );
        }
        match params.holder_scope {
            FilesystemHolderScope::PlaintextCasStore => match params.required_merkle_root_form {
                None => {
                    return Err(FilesystemDeclarationError::MissingRequiredMerkleRootForm {
                        holder_scope: params.holder_scope,
                    });
                }
                Some(form) => {
                    if form.role() != MerkleObjectRole::Plaintext
                        || form.scheme_id() != Some(CommitmentSchemeId::CtMerkle512_4kV1)
                    {
                        return Err(
                            FilesystemDeclarationError::InvalidPlaintextCasMerkleRootForm {
                                actual_form: form,
                            },
                        );
                    }
                }
            },
            FilesystemHolderScope::CiphertextStore => match params.required_merkle_root_form {
                None => {
                    return Err(FilesystemDeclarationError::MissingRequiredMerkleRootForm {
                        holder_scope: params.holder_scope,
                    });
                }
                Some(form) => match form.role() {
                    MerkleObjectRole::Ciphertext | MerkleObjectRole::Sidecar => {}
                    MerkleObjectRole::Plaintext | MerkleObjectRole::ClaimSet => {
                        return Err(
                            FilesystemDeclarationError::InvalidCiphertextStoreMerkleRootForm {
                                actual_form: form,
                            },
                        );
                    }
                },
            },
            FilesystemHolderScope::ConfigurationStore
            | FilesystemHolderScope::JobAndIdempotencyStore
            | FilesystemHolderScope::IpcEndpointDirectory
            | FilesystemHolderScope::LogsAndMetricsStore
            | FilesystemHolderScope::TemporaryDirectory
            | FilesystemHolderScope::CustodyKeyringStore
            | FilesystemHolderScope::ServiceLifecycleStore
            | FilesystemHolderScope::PackageManagerConfigScope => {
                if let Some(unexpected_form) = params.required_merkle_root_form {
                    return Err(
                        FilesystemDeclarationError::UnexpectedMerkleRootFormForNonContentScope {
                            holder_scope: params.holder_scope,
                            unexpected_form,
                        },
                    );
                }
            }
        }
        Ok(Self {
            holder_scope: params.holder_scope,
            target_permission: params.target_permission,
            replacement_policy: params.replacement_policy,
            payload_persistence: params.payload_persistence,
            optional_single_use_input: params.optional_single_use_input,
            required_merkle_root_form: params.required_merkle_root_form,
            settled_output_custody: params.settled_output_custody,
            max_payload_bytes: params.max_payload_bytes,
        })
    }

    /// Returns the least-authority [`FilesystemHolderScope`] confining this atomic write.
    #[must_use]
    pub const fn holder_scope(&self) -> FilesystemHolderScope {
        self.holder_scope
    }

    /// Returns the file-level [`PrincipalPermissionFormDescriptor`] applied to the committed target.
    #[must_use]
    pub const fn target_permission(&self) -> PrincipalPermissionFormDescriptor {
        self.target_permission
    }

    /// Returns the [`AtomicTargetReplacementPolicy`] governing target replacement or backup swap.
    #[must_use]
    pub const fn replacement_policy(&self) -> AtomicTargetReplacementPolicy {
        self.replacement_policy
    }

    /// Returns the [`PayloadPersistenceClass`] governing public/ciphertext vs custody-protected secret payloads.
    #[must_use]
    pub const fn payload_persistence(&self) -> PayloadPersistenceClass {
        self.payload_persistence
    }

    /// Returns the optional [`SingleUseFormDescriptor`] consumed by this atomic write.
    #[must_use]
    pub const fn optional_single_use_input(&self) -> Option<SingleUseFormDescriptor> {
        self.optional_single_use_input
    }

    /// Returns the required [`MerkleRootForm`] on content-addressed scopes (`None` elsewhere).
    #[must_use]
    pub const fn required_merkle_root_form(&self) -> Option<MerkleRootForm> {
        self.required_merkle_root_form
    }

    /// Returns the durable settlement [`OutputSlotCustodyMode`] for this atomic write.
    #[must_use]
    pub const fn settled_output_custody(&self) -> OutputSlotCustodyMode {
        self.settled_output_custody
    }

    /// Returns the maximum staged payload byte ceiling (`1..=MAX_ATOMIC_WRITE_PAYLOAD_BYTES`).
    #[must_use]
    pub const fn max_payload_bytes(&self) -> u64 {
        self.max_payload_bytes
    }
}
