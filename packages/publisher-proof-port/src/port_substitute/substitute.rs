//! Construction, deterministic fingerprinting, snapshot inspection, and mutable state controls for [`InMemoryPublisherProofPortSubstitute`].

use std::sync::Mutex;

use boundary_wrappers::secret_wrapper::{
    KeyedDigest, KeyedDigestParams, SecretFormDescriptor, SecretWrapper,
    SecretWrapperConstructorParams,
};
use protocol_products::deployment_identity::PrincipalId;
use protocol_products::merkle_commitment::{CtMerkle512Root, CtMerkle512RootConstructorParams};

use crate::declaration::{
    MAX_COVERED_VERSION_COUNT, MAX_OAUTH_TOKEN_BYTES, MAX_PACKAGE_NAME_BYTES,
    MAX_PACKAGE_NAMESPACE_BYTES, MAX_PROOF_VALIDITY_WINDOW_SECONDS, MAX_REPOSITORY_URI_BYTES,
    MAX_SIGSTORE_BUNDLE_BYTES, MIN_COVERED_VERSION_COUNT, MIN_OAUTH_TOKEN_BYTES,
    MIN_PACKAGE_NAME_BYTES, MIN_PACKAGE_NAMESPACE_BYTES, MIN_PROOF_VALIDITY_WINDOW_SECONDS,
    MIN_REPOSITORY_URI_BYTES, PublisherProofIdentifier, PublisherProofMemberDeclaration,
};

use super::interface::{
    InMemoryPublisherProofPortSubstitute, MAX_SUBSTITUTE_TIMESTAMP_SECONDS,
    MIN_SUBSTITUTE_TIMESTAMP_SECONDS, PUBLISHER_PROOF_SUBSTITUTE_BUNDLE_DIGEST_CUSTOMIZATION,
    PUBLISHER_PROOF_SUBSTITUTE_DIGEST_KEY, PUBLISHER_PROOF_SUBSTITUTE_OAUTH_TOKEN_CUSTOMIZATION,
    PublisherProofClaimSetOverride, PublisherProofClaimSetOverrideParams, PublisherProofPackageKey,
    PublisherProofPrincipalAuthorityKey, PublisherProofSubstituteBundleDigestReturn,
    PublisherProofSubstituteConstructorParams, PublisherProofSubstituteControlReturn,
    PublisherProofSubstituteError, PublisherProofSubstituteServiceMode,
    PublisherProofSubstituteSnapshot, PublisherProofSubstituteSnapshotReturn,
    PublisherProofSubstituteState, PublisherProofSubstituteTokenDigestReturn,
    PublisherProofSubstituteTryNewReturn,
};

fn validate_package_namespace(value: &str) -> Result<(), PublisherProofSubstituteError> {
    let bytes = value.as_bytes();
    if !(MIN_PACKAGE_NAMESPACE_BYTES..=MAX_PACKAGE_NAMESPACE_BYTES).contains(&bytes.len())
        || !bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return Err(PublisherProofSubstituteError::InvalidPackageNamespace {
            byte_length: bytes.len(),
        });
    }
    Ok(())
}

fn validate_package_name(value: &str) -> Result<(), PublisherProofSubstituteError> {
    let bytes = value.as_bytes();
    if !(MIN_PACKAGE_NAME_BYTES..=MAX_PACKAGE_NAME_BYTES).contains(&bytes.len())
        || !bytes.iter().all(|b| (0x21_u8..=0x7E_u8).contains(b))
    {
        return Err(PublisherProofSubstituteError::InvalidPackageName {
            byte_length: bytes.len(),
        });
    }
    Ok(())
}

fn validate_package_key(
    key: &PublisherProofPackageKey,
) -> Result<(), PublisherProofSubstituteError> {
    validate_package_namespace(&key.package_namespace)?;
    validate_package_name(&key.package_name)?;
    Ok(())
}

fn validate_repository_uri(value: &str) -> Result<(), PublisherProofSubstituteError> {
    let bytes = value.as_bytes();
    if !(MIN_REPOSITORY_URI_BYTES..=MAX_REPOSITORY_URI_BYTES).contains(&bytes.len())
        || !value.starts_with("https://")
        || !bytes.iter().all(|b| (0x21_u8..=0x7E_u8).contains(b))
    {
        return Err(PublisherProofSubstituteError::InvalidRepositoryUri {
            byte_length: bytes.len(),
        });
    }
    Ok(())
}

fn validate_covered_version_count(count: u32) -> Result<(), PublisherProofSubstituteError> {
    if !(MIN_COVERED_VERSION_COUNT..=MAX_COVERED_VERSION_COUNT).contains(&count) {
        return Err(
            PublisherProofSubstituteError::CoveredVersionCountOutOfBounds {
                actual_count: count,
                min_count: MIN_COVERED_VERSION_COUNT,
                max_count: MAX_COVERED_VERSION_COUNT,
            },
        );
    }
    Ok(())
}

fn validate_fixed_timestamp(
    timestamp_seconds: Option<u64>,
) -> Result<(), PublisherProofSubstituteError> {
    if let Some(actual_seconds) = timestamp_seconds
        && !(MIN_SUBSTITUTE_TIMESTAMP_SECONDS..=MAX_SUBSTITUTE_TIMESTAMP_SECONDS)
            .contains(&actual_seconds)
    {
        return Err(PublisherProofSubstituteError::InvalidFixedTimestamp {
            actual_seconds,
            min_seconds: MIN_SUBSTITUTE_TIMESTAMP_SECONDS,
            max_seconds: MAX_SUBSTITUTE_TIMESTAMP_SECONDS,
        });
    }
    Ok(())
}

fn validate_validity_window(
    window_seconds: Option<u64>,
) -> Result<(), PublisherProofSubstituteError> {
    if let Some(actual_seconds) = window_seconds
        && !(MIN_PROOF_VALIDITY_WINDOW_SECONDS..=MAX_PROOF_VALIDITY_WINDOW_SECONDS)
            .contains(&actual_seconds)
    {
        return Err(PublisherProofSubstituteError::ValidityWindowOutOfBounds {
            actual_seconds,
            min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
            max_seconds: MAX_PROOF_VALIDITY_WINDOW_SECONDS,
        });
    }
    Ok(())
}

impl InMemoryPublisherProofPortSubstitute {
    /// Validates every initial-state field against [`crate::declaration`] bounds and constructs a stateful in-memory substitute (`PC-01`, `PC-02`, `PC-03`).
    ///
    /// # Examples
    ///
    /// ```
    /// // Covers: PC-01, PC-03, BRANCH-SUBSTITUTE-TRY-NEW-ADMITTED, BRANCH-SUBSTITUTE-DECLARATION-AND-IDENTIFIER, BRANCH-SUBSTITUTE-CONTROL-OR-SNAPSHOT-SUCCESS
    /// // Contract: try_new constructs a healthy Provenance substitute with empty invocation history, exposes declaration/identifier without locking, and reflects mode updates in snapshot().
    /// // Arrange: default Provenance constructor params.
    /// // Act: construct via try_new, transition service_mode to DeadlineExceeded, and read identifier() and snapshot().
    /// // Assert: identifier is Provenance, snapshot service_mode is DeadlineExceeded, and total_invocations is 0.
    /// use publisher_proof_port::declaration::PublisherProofIdentifier;
    /// use publisher_proof_port::port_substitute::{
    ///     InMemoryPublisherProofPortSubstitute, PublisherProofSubstituteConstructorParamsOverrides,
    ///     PublisherProofSubstituteError, PublisherProofSubstituteServiceMode,
    ///     build_publisher_proof_substitute_constructor_params,
    /// };
    ///
    /// // Arrange
    /// let params = build_publisher_proof_substitute_constructor_params(
    ///     PublisherProofSubstituteConstructorParamsOverrides::default(),
    /// );
    ///
    /// // Act
    /// let substitute = InMemoryPublisherProofPortSubstitute::try_new(params)?;
    /// substitute.set_service_mode(PublisherProofSubstituteServiceMode::DeadlineExceeded)?;
    /// let identifier = substitute.identifier();
    /// let snapshot = substitute.snapshot()?;
    ///
    /// // Assert
    /// assert_eq!(identifier, PublisherProofIdentifier::Provenance);
    /// assert_eq!(snapshot.service_mode, PublisherProofSubstituteServiceMode::DeadlineExceeded);
    /// assert_eq!(snapshot.total_invocations, 0);
    /// # Ok::<(), PublisherProofSubstituteError>(())
    /// ```
    pub fn try_new(
        params: PublisherProofSubstituteConstructorParams,
    ) -> PublisherProofSubstituteTryNewReturn {
        let initial = params.initial_state;
        for uri in &initial.revoked_repository_uris {
            validate_repository_uri(uri)?;
        }
        for package in &initial.revoked_packages {
            validate_package_key(package)?;
        }
        for authority in &initial.revoked_principal_authorities {
            validate_package_key(&authority.package)?;
        }
        for package in &initial.provenance_available_packages {
            validate_package_key(package)?;
        }
        for (package, claim_override) in &initial.package_claim_set_overrides {
            validate_package_key(package)?;
            validate_covered_version_count(claim_override.escrow_covered_version_count)?;
        }
        validate_fixed_timestamp(initial.fixed_verified_at_unix_seconds)?;
        validate_validity_window(initial.verdict_validity_window_seconds)?;

        Ok(Self {
            declaration: params.declaration,
            state: Mutex::new(PublisherProofSubstituteState {
                service_mode: initial.service_mode,
                revoked_oauth_token_digests: initial.revoked_oauth_token_digests,
                revoked_repository_uris: initial.revoked_repository_uris,
                revoked_sigstore_bundle_digests: initial.revoked_sigstore_bundle_digests,
                revoked_packages: initial.revoked_packages,
                revoked_principal_authorities: initial.revoked_principal_authorities,
                revoked_principals: initial.revoked_principals,
                provenance_available_packages: initial.provenance_available_packages,
                package_claim_set_overrides: initial.package_claim_set_overrides,
                fixed_verified_at_unix_seconds: initial.fixed_verified_at_unix_seconds,
                verdict_validity_window_seconds: initial.verdict_validity_window_seconds,
                recorded_invocations: Vec::new(),
                total_invocations: 0,
            }),
        })
    }

    /// Borrows this substitute's validated [`PublisherProofMemberDeclaration`] without acquiring mutable state lock.
    #[must_use]
    pub const fn declaration(&self) -> &PublisherProofMemberDeclaration {
        &self.declaration
    }

    /// Projects this substitute's closed [`PublisherProofIdentifier`] without acquiring mutable state lock.
    #[must_use]
    pub const fn identifier(&self) -> PublisherProofIdentifier {
        self.declaration.identifier()
    }

    /// Computes a deterministic `64`-byte domain-separated `KMAC256` fingerprint of an ephemeral OAuth token without copying or retaining raw token bytes.
    pub fn oauth_token_digest(token: &SecretWrapper) -> PublisherProofSubstituteTokenDigestReturn {
        let actual_form = token.form_descriptor();
        let declared_byte_length = match actual_form {
            SecretFormDescriptor::VerificationSecret {
                declared_byte_length,
            } => declared_byte_length,
            SecretFormDescriptor::IdentitySigningKey { .. }
            | SecretFormDescriptor::PostQuantumAnchorKey { .. }
            | SecretFormDescriptor::RecipientEnvelopeSecret { .. }
            | SecretFormDescriptor::IssuanceSecret { .. }
            | SecretFormDescriptor::HolderSeed { .. }
            | SecretFormDescriptor::PublisherDerivationSeed { .. }
            | SecretFormDescriptor::WrappingKey { .. }
            | SecretFormDescriptor::DecryptedCredential { .. }
            | SecretFormDescriptor::PieceGroupKey { .. }
            | SecretFormDescriptor::CipherState { .. }
            | SecretFormDescriptor::EphemeralPairingSecret { .. }
            | SecretFormDescriptor::TrapdoorSetupIntermediate { .. }
            | SecretFormDescriptor::ProtocolWitness { .. }
            | SecretFormDescriptor::DerivedKeyMaterial { .. }
            | SecretFormDescriptor::EntropyDraw { .. } => {
                return Err(PublisherProofSubstituteError::InvalidOAuthTokenSecretForm {
                    actual_form,
                });
            }
        };
        if !(MIN_OAUTH_TOKEN_BYTES..=MAX_OAUTH_TOKEN_BYTES).contains(&declared_byte_length) {
            return Err(PublisherProofSubstituteError::OAuthTokenLengthOutOfBounds {
                actual_bytes: declared_byte_length,
                min_bytes: MIN_OAUTH_TOKEN_BYTES,
                max_bytes: MAX_OAUTH_TOKEN_BYTES,
            });
        }
        token
            .keyed_digest(KeyedDigestParams {
                digest_key: PUBLISHER_PROOF_SUBSTITUTE_DIGEST_KEY,
                customization: PUBLISHER_PROOF_SUBSTITUTE_OAUTH_TOKEN_CUSTOMIZATION,
                context: &[],
            })
            .map_err(PublisherProofSubstituteError::SecretWrapper)
    }

    /// Computes a deterministic `CT-MERKLE-512-4K-V1` digest of raw Sigstore bundle bytes bounded to `1..=MAX_SIGSTORE_BUNDLE_BYTES`.
    pub fn sigstore_bundle_digest(
        bundle_bytes: &[u8],
    ) -> PublisherProofSubstituteBundleDigestReturn {
        if bundle_bytes.is_empty() {
            return Err(PublisherProofSubstituteError::EmptySigstoreBundleBytes);
        }
        if bundle_bytes.len() > MAX_SIGSTORE_BUNDLE_BYTES {
            return Err(
                PublisherProofSubstituteError::SigstoreBundleLengthExceedsMaximum {
                    actual_bytes: bundle_bytes.len(),
                    max_bytes: MAX_SIGSTORE_BUNDLE_BYTES,
                },
            );
        }
        let domain_wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
            form_descriptor: SecretFormDescriptor::VerificationSecret {
                declared_byte_length: PUBLISHER_PROOF_SUBSTITUTE_BUNDLE_DIGEST_CUSTOMIZATION.len(),
            },
            secret_bytes: PUBLISHER_PROOF_SUBSTITUTE_BUNDLE_DIGEST_CUSTOMIZATION.to_vec(),
        })
        .map_err(PublisherProofSubstituteError::SecretWrapper)?;
        let digest = domain_wrapper
            .keyed_digest(KeyedDigestParams {
                digest_key: PUBLISHER_PROOF_SUBSTITUTE_DIGEST_KEY,
                customization: PUBLISHER_PROOF_SUBSTITUTE_BUNDLE_DIGEST_CUSTOMIZATION,
                context: bundle_bytes,
            })
            .map_err(PublisherProofSubstituteError::SecretWrapper)?;
        CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
            bytes: digest.bytes,
        })
        .map_err(PublisherProofSubstituteError::MerkleCommitment)
    }

    /// Captures a complete secret-free point-in-time snapshot of mutable substitute state and bounded invocation history.
    pub fn snapshot(&self) -> PublisherProofSubstituteSnapshotReturn {
        let state = self
            .state
            .lock()
            .map_err(|_| PublisherProofSubstituteError::StateLockPoisoned)?;
        Ok(PublisherProofSubstituteSnapshot {
            identifier: self.declaration.identifier(),
            service_mode: state.service_mode,
            revoked_oauth_token_digests: state.revoked_oauth_token_digests.clone(),
            revoked_repository_uris: state.revoked_repository_uris.clone(),
            revoked_sigstore_bundle_digests: state.revoked_sigstore_bundle_digests.clone(),
            revoked_packages: state.revoked_packages.clone(),
            revoked_principal_authorities: state.revoked_principal_authorities.clone(),
            revoked_principals: state.revoked_principals.clone(),
            provenance_available_packages: state.provenance_available_packages.clone(),
            package_claim_set_overrides: state.package_claim_set_overrides.clone(),
            fixed_verified_at_unix_seconds: state.fixed_verified_at_unix_seconds,
            verdict_validity_window_seconds: state.verdict_validity_window_seconds,
            recorded_invocations: state.recorded_invocations.clone(),
            total_invocations: state.total_invocations,
        })
    }

    /// Transitions the substitute's operational or outer-edge refusal mode.
    pub fn set_service_mode(
        &self,
        service_mode: PublisherProofSubstituteServiceMode,
    ) -> PublisherProofSubstituteControlReturn {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PublisherProofSubstituteError::StateLockPoisoned)?;
        state.service_mode = service_mode;
        Ok(())
    }

    /// Fingerprints `token` via [`Self::oauth_token_digest`] and records the digest as revoked without storing raw token bytes.
    pub fn revoke_oauth_token(
        &self,
        token: &SecretWrapper,
    ) -> PublisherProofSubstituteControlReturn {
        let digest = Self::oauth_token_digest(token)?;
        self.revoke_oauth_token_digest(digest)
    }

    /// Records a precomputed OAuth token `KMAC256` fingerprint as revoked.
    pub fn revoke_oauth_token_digest(
        &self,
        digest: KeyedDigest,
    ) -> PublisherProofSubstituteControlReturn {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PublisherProofSubstituteError::StateLockPoisoned)?;
        let _ = state.revoked_oauth_token_digests.insert(digest);
        Ok(())
    }

    /// Validates and records a canonical `https://` repository URI as revoked.
    pub fn revoke_repository_uri(
        &self,
        repository_uri: &str,
    ) -> PublisherProofSubstituteControlReturn {
        validate_repository_uri(repository_uri)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| PublisherProofSubstituteError::StateLockPoisoned)?;
        let _ = state
            .revoked_repository_uris
            .insert(repository_uri.to_owned());
        Ok(())
    }

    /// Records a precomputed Sigstore bundle digest as revoked or forged.
    pub fn revoke_sigstore_bundle_digest(
        &self,
        digest: CtMerkle512Root,
    ) -> PublisherProofSubstituteControlReturn {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PublisherProofSubstituteError::StateLockPoisoned)?;
        let _ = state.revoked_sigstore_bundle_digests.insert(digest);
        Ok(())
    }

    /// Computes [`Self::sigstore_bundle_digest`] over `bundle_bytes` and records the digest as revoked or forged.
    pub fn revoke_sigstore_bundle_bytes(
        &self,
        bundle_bytes: &[u8],
    ) -> PublisherProofSubstituteControlReturn {
        let digest = Self::sigstore_bundle_digest(bundle_bytes)?;
        self.revoke_sigstore_bundle_digest(digest)
    }

    /// Validates and records a package key as revoked.
    pub fn revoke_package(
        &self,
        package: PublisherProofPackageKey,
    ) -> PublisherProofSubstituteControlReturn {
        validate_package_key(&package)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| PublisherProofSubstituteError::StateLockPoisoned)?;
        let _ = state.revoked_packages.insert(package);
        Ok(())
    }

    /// Validates and records a `(package, claimant_principal)` authority binding as revoked.
    pub fn revoke_principal_authority(
        &self,
        authority: PublisherProofPrincipalAuthorityKey,
    ) -> PublisherProofSubstituteControlReturn {
        validate_package_key(&authority.package)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| PublisherProofSubstituteError::StateLockPoisoned)?;
        let _ = state.revoked_principal_authorities.insert(authority);
        Ok(())
    }

    /// Records a claimant [`PrincipalId`] as revoked.
    pub fn revoke_principal(
        &self,
        principal: PrincipalId,
    ) -> PublisherProofSubstituteControlReturn {
        let mut state = self
            .state
            .lock()
            .map_err(|_| PublisherProofSubstituteError::StateLockPoisoned)?;
        let _ = state.revoked_principals.insert(principal);
        Ok(())
    }

    /// Validates and marks a package as having upstream Sigstore provenance available (`PC-01`, `PC-03`).
    pub fn mark_package_provenance_available(
        &self,
        package: PublisherProofPackageKey,
    ) -> PublisherProofSubstituteControlReturn {
        validate_package_key(&package)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| PublisherProofSubstituteError::StateLockPoisoned)?;
        let _ = state.provenance_available_packages.insert(package);
        Ok(())
    }

    /// Validates and installs a per-package claim-set root and multi-version escrow override.
    pub fn set_package_claim_set_override(
        &self,
        params: PublisherProofClaimSetOverrideParams,
    ) -> PublisherProofSubstituteControlReturn {
        validate_package_key(&params.package)?;
        validate_covered_version_count(params.escrow_covered_version_count)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| PublisherProofSubstituteError::StateLockPoisoned)?;
        let _ = state.package_claim_set_overrides.insert(
            params.package,
            PublisherProofClaimSetOverride {
                claim_set_root: params.claim_set_root,
                escrow_covered_version_count: params.escrow_covered_version_count,
            },
        );
        Ok(())
    }

    /// Validates and updates the optional fixed verification Unix timestamp override.
    pub fn set_fixed_verified_at_unix_seconds(
        &self,
        timestamp_seconds: Option<u64>,
    ) -> PublisherProofSubstituteControlReturn {
        validate_fixed_timestamp(timestamp_seconds)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| PublisherProofSubstituteError::StateLockPoisoned)?;
        state.fixed_verified_at_unix_seconds = timestamp_seconds;
        Ok(())
    }

    /// Validates and updates the optional verdict validity window override.
    pub fn set_verdict_validity_window_seconds(
        &self,
        window_seconds: Option<u64>,
    ) -> PublisherProofSubstituteControlReturn {
        validate_validity_window(window_seconds)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| PublisherProofSubstituteError::StateLockPoisoned)?;
        state.verdict_validity_window_seconds = window_seconds;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn poison_state_lock_for_test(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if let Ok(_guard) = self.state.lock() {
                std::panic::resume_unwind(Box::new("intentional test mutex poison"));
            }
        }));
    }
}
