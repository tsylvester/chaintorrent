//! `CustodyBlobHeader` canonical `152`-byte wire codec and `UpgradeVerificationFormDescriptor` constructors, validators, and projections for [`super`].

use std::collections::BTreeSet;

use protocol_products::credential_forms::{CredentialForm, CredentialProductFormDescriptor};
use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, PrincipalIdFormDescriptor};
use protocol_products::envelope_and_pop_forms::EnvelopeProductFormDescriptor;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, PqKeyCommitmentFormDescriptor, SignatureSchemeId,
};

use super::interface::{
    CUSTODY_BLOB_HEADER_GENERATION_BYTES, CUSTODY_BLOB_HEADER_TAG_BYTES,
    CUSTODY_BLOB_HEADER_WIRE_BYTES, CustodyBlobHeader, CustodyBlobHeaderConstructorParams,
    CustodyBlobHeaderDecodeReturn, CustodyBlobHeaderInfallibleParams,
    CustodyBlobHeaderTryNewReturn, CustodyBlobVersion, CustodyDeclarationDomain,
    CustodyDeclarationError, CustodyDerivationBranch, CustodyIdentifier, CustodyKdfProfile,
    CustodyRecordKind, DeviceRole, FixedBytesSplit, FixedBytesSplitReturn, HeldEnvelopeSuiteForms,
    MAX_CUSTODY_BLOB_HEADER_INTAKE_BYTES, MIN_CUSTODY_KEY_GENERATION, RecipientEnvelopeAlgebra,
    RoleScopedRecordAndBranch, UpgradeVerificationFormConstructorParams,
    UpgradeVerificationFormDescriptor, UpgradeVerificationFormInfallibleParams,
    UpgradeVerificationFormTryNewReturn, VerifiedUpgradeRoleBindings, WrappingKeyProtectionKind,
};

const ZERO_BYTES64: [u8; BYTES64_IDENTIFIER_BYTES] = [0_u8; BYTES64_IDENTIFIER_BYTES];

fn take_fixed_bytes<const N: usize>(
    slice: &[u8],
    actual_bytes: usize,
) -> FixedBytesSplitReturn<'_, N> {
    let Some((head, tail)) = slice.split_at_checked(N) else {
        return Err(CustodyDeclarationError::InvalidBlobHeaderByteLength {
            expected_bytes: CUSTODY_BLOB_HEADER_WIRE_BYTES,
            actual_bytes,
        });
    };
    let Ok(array) = <[u8; N]>::try_from(head) else {
        return Err(CustodyDeclarationError::InvalidBlobHeaderByteLength {
            expected_bytes: CUSTODY_BLOB_HEADER_WIRE_BYTES,
            actual_bytes,
        });
    };
    Ok(FixedBytesSplit {
        fixed: array,
        remainder: tail,
    })
}

impl CustodyBlobHeader {
    /// Constructs a canonical [`CustodyBlobHeader`] infallibly from typed state without runtime re-checks.
    #[must_use]
    pub const fn new(params: CustodyBlobHeaderInfallibleParams) -> Self {
        let (device_role, record_kind, derivation_branch) = match params.role_scoped {
            RoleScopedRecordAndBranch::Root {
                record_kind,
                derivation_branch,
            } => (DeviceRole::Root, record_kind, derivation_branch),
            RoleScopedRecordAndBranch::Reader {
                record_kind,
                derivation_branch,
            } => (
                DeviceRole::Reader,
                record_kind.into_record_kind(),
                derivation_branch.into_derivation_branch(),
            ),
        };
        Self {
            blob_version: params.blob_version,
            adapter_identifier: params.adapter_identifier,
            device_role,
            record_kind,
            wrapping_key_protection: params.wrapping_key_protection,
            kdf_profile: params.kdf_profile,
            derivation_branch,
            principal_id_form: params.principal_id_form,
            wrapping_key_generation: params.wrapping_key_generation.get(),
            derivation_generation: params.derivation_generation.get(),
            wrapping_key_reference_digest: *params.wrapping_key_reference_digest.as_bytes(),
            derivation_salt_digest: *params.derivation_salt_digest.as_bytes(),
        }
    }

    /// Validates raw boundary fields and constructs [`CustodyBlobHeader`].
    pub fn try_new(params: CustodyBlobHeaderConstructorParams) -> CustodyBlobHeaderTryNewReturn {
        if !params.device_role.admits_record_kind(params.record_kind) {
            return Err(CustodyDeclarationError::RootOnlyRecordRefusedOnReader {
                record_kind: params.record_kind,
            });
        }
        if params.device_role == DeviceRole::Reader && params.derivation_branch.requires_root_role()
        {
            return Err(
                CustodyDeclarationError::RootOnlyDerivationBranchRefusedOnReader {
                    branch: params.derivation_branch,
                },
            );
        }
        if params.wrapping_key_generation < MIN_CUSTODY_KEY_GENERATION {
            return Err(CustodyDeclarationError::ZeroWrappingKeyGeneration);
        }
        if params.derivation_generation < MIN_CUSTODY_KEY_GENERATION {
            return Err(CustodyDeclarationError::ZeroDerivationGeneration);
        }
        if params.wrapping_key_reference_digest == ZERO_BYTES64 {
            return Err(CustodyDeclarationError::ZeroWrappingKeyReferenceDigest);
        }
        if params.derivation_salt_digest == ZERO_BYTES64 {
            return Err(CustodyDeclarationError::ZeroDerivationSaltDigest);
        }
        Ok(Self {
            blob_version: params.blob_version,
            adapter_identifier: params.adapter_identifier,
            device_role: params.device_role,
            record_kind: params.record_kind,
            wrapping_key_protection: params.wrapping_key_protection,
            kdf_profile: params.kdf_profile,
            derivation_branch: params.derivation_branch,
            principal_id_form: params.principal_id_form,
            wrapping_key_generation: params.wrapping_key_generation,
            derivation_generation: params.derivation_generation,
            wrapping_key_reference_digest: params.wrapping_key_reference_digest,
            derivation_salt_digest: params.derivation_salt_digest,
        })
    }

    /// Serializes `self` into the exact fixed `152`-byte canonical wire frame.
    #[must_use]
    pub fn encode_wire(&self) -> [u8; CUSTODY_BLOB_HEADER_WIRE_BYTES] {
        let mut out = [0_u8; CUSTODY_BLOB_HEADER_WIRE_BYTES];
        let tags: [u8; CUSTODY_BLOB_HEADER_TAG_BYTES] = [
            self.blob_version.wire_code(),
            self.adapter_identifier.wire_code(),
            self.device_role.wire_code(),
            self.record_kind.wire_code(),
            self.wrapping_key_protection.wire_code(),
            self.kdf_profile.wire_code(),
            self.derivation_branch.wire_code(),
            self.principal_id_form.wire_code(),
        ];
        let wrap_gen_bytes = self.wrapping_key_generation.to_be_bytes();
        let deriv_gen_bytes = self.derivation_generation.to_be_bytes();
        let (tag_slot, rest) = out.split_at_mut(CUSTODY_BLOB_HEADER_TAG_BYTES);
        tag_slot.copy_from_slice(&tags);
        let (wrap_slot, rest) = rest.split_at_mut(CUSTODY_BLOB_HEADER_GENERATION_BYTES);
        wrap_slot.copy_from_slice(&wrap_gen_bytes);
        let (deriv_slot, rest) = rest.split_at_mut(CUSTODY_BLOB_HEADER_GENERATION_BYTES);
        deriv_slot.copy_from_slice(&deriv_gen_bytes);
        let (ref_slot, salt_slot) = rest.split_at_mut(BYTES64_IDENTIFIER_BYTES);
        ref_slot.copy_from_slice(&self.wrapping_key_reference_digest);
        salt_slot.copy_from_slice(&self.derivation_salt_digest);
        out
    }

    /// Decodes an untrusted custody blob header byte slice fail-closed (`IW-02`, `IW-04`, `IW-05`).
    pub fn decode_wire(bytes: &[u8]) -> CustodyBlobHeaderDecodeReturn {
        let Some((&version_wire, _)) = bytes.split_first() else {
            return Err(CustodyDeclarationError::EmptyBlobHeaderBytes);
        };
        if bytes.len() > MAX_CUSTODY_BLOB_HEADER_INTAKE_BYTES {
            return Err(CustodyDeclarationError::BlobHeaderExceedsMaxBytes {
                actual_bytes: bytes.len(),
                max_bytes: MAX_CUSTODY_BLOB_HEADER_INTAKE_BYTES,
            });
        }
        let blob_version = CustodyBlobVersion::try_from_wire_code(version_wire).map_err(|_| {
            CustodyDeclarationError::UnsupportedBlobVersion {
                wire_code: version_wire,
            }
        })?;
        if bytes.len() != CUSTODY_BLOB_HEADER_WIRE_BYTES {
            return Err(CustodyDeclarationError::InvalidBlobHeaderByteLength {
                expected_bytes: CUSTODY_BLOB_HEADER_WIRE_BYTES,
                actual_bytes: bytes.len(),
            });
        }
        let actual_bytes = bytes.len();
        let FixedBytesSplit {
            fixed: tags,
            remainder: rest,
        } = take_fixed_bytes::<CUSTODY_BLOB_HEADER_TAG_BYTES>(bytes, actual_bytes)?;
        let FixedBytesSplit {
            fixed: wrap_gen_bytes,
            remainder: rest,
        } = take_fixed_bytes::<CUSTODY_BLOB_HEADER_GENERATION_BYTES>(rest, actual_bytes)?;
        let FixedBytesSplit {
            fixed: deriv_gen_bytes,
            remainder: rest,
        } = take_fixed_bytes::<CUSTODY_BLOB_HEADER_GENERATION_BYTES>(rest, actual_bytes)?;
        let FixedBytesSplit {
            fixed: wrapping_key_reference_digest,
            remainder: rest,
        } = take_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(rest, actual_bytes)?;
        let FixedBytesSplit {
            fixed: derivation_salt_digest,
            remainder: _,
        } = take_fixed_bytes::<BYTES64_IDENTIFIER_BYTES>(rest, actual_bytes)?;

        let adapter_identifier = CustodyIdentifier::try_from_wire_code(tags[1])?;
        let device_role = DeviceRole::try_from_wire_code(tags[2])?;
        let record_kind = CustodyRecordKind::try_from_wire_code(tags[3])?;
        let wrapping_key_protection = WrappingKeyProtectionKind::try_from_wire_code(tags[4])?;
        let kdf_profile = CustodyKdfProfile::try_from_wire_code(tags[5])?;
        let derivation_branch = CustodyDerivationBranch::try_from_wire_code(tags[6])?;
        let principal_id_form =
            PrincipalIdFormDescriptor::try_from_wire_code(tags[7]).map_err(|_| {
                CustodyDeclarationError::UnknownWireCode {
                    domain: CustodyDeclarationDomain::PrincipalIdForm,
                    wire_code: tags[7],
                }
            })?;

        Self::try_new(CustodyBlobHeaderConstructorParams {
            blob_version,
            adapter_identifier,
            device_role,
            record_kind,
            wrapping_key_protection,
            kdf_profile,
            derivation_branch,
            principal_id_form,
            wrapping_key_generation: u64::from_be_bytes(wrap_gen_bytes),
            derivation_generation: u64::from_be_bytes(deriv_gen_bytes),
            wrapping_key_reference_digest,
            derivation_salt_digest,
        })
    }

    /// Returns the additive [`CustodyBlobVersion`].
    #[must_use]
    pub const fn blob_version(&self) -> CustodyBlobVersion {
        self.blob_version
    }

    /// Returns the owning [`CustodyIdentifier`].
    #[must_use]
    pub const fn adapter_identifier(&self) -> CustodyIdentifier {
        self.adapter_identifier
    }

    /// Returns the owning [`DeviceRole`].
    #[must_use]
    pub const fn device_role(&self) -> DeviceRole {
        self.device_role
    }

    /// Returns the stored [`CustodyRecordKind`].
    #[must_use]
    pub const fn record_kind(&self) -> CustodyRecordKind {
        self.record_kind
    }

    /// Returns the backing [`WrappingKeyProtectionKind`].
    #[must_use]
    pub const fn wrapping_key_protection(&self) -> WrappingKeyProtectionKind {
        self.wrapping_key_protection
    }

    /// Returns the [`CustodyKdfProfile`].
    #[must_use]
    pub const fn kdf_profile(&self) -> CustodyKdfProfile {
        self.kdf_profile
    }

    /// Returns the [`CustodyDerivationBranch`].
    #[must_use]
    pub const fn derivation_branch(&self) -> CustodyDerivationBranch {
        self.derivation_branch
    }

    /// Returns the bound [`PrincipalIdFormDescriptor`].
    #[must_use]
    pub const fn principal_id_form(&self) -> PrincipalIdFormDescriptor {
        self.principal_id_form
    }

    /// Returns the nonzero wrapping-key generation counter.
    #[must_use]
    pub const fn wrapping_key_generation(&self) -> u64 {
        self.wrapping_key_generation
    }

    /// Returns the nonzero derivation generation counter.
    #[must_use]
    pub const fn derivation_generation(&self) -> u64 {
        self.derivation_generation
    }

    /// Returns the non-zero `64`-byte wrapping-key reference digest.
    #[must_use]
    pub const fn wrapping_key_reference_digest(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.wrapping_key_reference_digest
    }

    /// Returns the non-zero `64`-byte derivation salt digest.
    #[must_use]
    pub const fn derivation_salt_digest(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.derivation_salt_digest
    }
}

impl UpgradeVerificationFormDescriptor {
    /// Constructs [`UpgradeVerificationFormDescriptor`] infallibly from typed state, inserting the required [`RecipientEnvelopeAlgebra`] for every held suite.
    #[must_use]
    pub fn new(params: UpgradeVerificationFormInfallibleParams) -> Self {
        let (device_role, handshake_commitment_form, signing_scheme, pq_anchor_commitment_form) =
            match params.role_bindings {
                VerifiedUpgradeRoleBindings::Root {
                    handshake_scheme,
                    pq_anchor_commitment_form,
                } => (
                    DeviceRole::Root,
                    handshake_scheme.commitment_form(),
                    handshake_scheme.signing_scheme(),
                    Some(pq_anchor_commitment_form),
                ),
                VerifiedUpgradeRoleBindings::Reader {
                    handshake_commitment_form,
                } => (
                    DeviceRole::Reader,
                    handshake_commitment_form,
                    SignatureSchemeId::MlDsa87,
                    None,
                ),
            };
        let mut registered_or_synced_envelope_algebras = params.additional_envelope_algebras;
        registered_or_synced_envelope_algebras.insert(params.primary_envelope_algebra);
        for &suite in &params.held_envelope_suites {
            registered_or_synced_envelope_algebras
                .insert(RecipientEnvelopeAlgebra::for_credential_form(suite));
        }
        Self {
            source_blob_version: params.version_progression.source_blob_version(),
            target_blob_version: params.version_progression.target_blob_version(),
            device_role,
            wrapping_key_protection: params.wrapping_key_protection,
            kdf_profile: params.kdf_profile,
            principal_id_form: params.principal_id_form,
            handshake_commitment_form,
            signing_scheme,
            pq_anchor_commitment_form,
            registered_or_synced_envelope_algebras,
            held_envelope_suites: params.held_envelope_suites,
        }
    }

    /// Validates boundary inputs and constructs [`UpgradeVerificationFormDescriptor`] (`IW-02`, `IW-04`, `IW-05`).
    pub fn try_new(
        params: UpgradeVerificationFormConstructorParams,
    ) -> UpgradeVerificationFormTryNewReturn {
        if !params
            .handshake_commitment_form
            .admits_scheme(params.signing_scheme)
        {
            return Err(
                CustodyDeclarationError::SignatureSchemeDisallowedForHandshakeForm {
                    handshake_form: params.handshake_commitment_form,
                    scheme_id: params.signing_scheme,
                },
            );
        }
        if params.device_role == DeviceRole::Reader
            && params.signing_scheme != SignatureSchemeId::MlDsa87
        {
            return Err(CustodyDeclarationError::NonMlDsa87ReaderDeviceScheme {
                actual_scheme: params.signing_scheme,
            });
        }
        match (params.device_role, params.pq_anchor_commitment_form) {
            (DeviceRole::Root, None) => {
                return Err(CustodyDeclarationError::MissingRootPqAnchorCommitmentForm);
            }
            (DeviceRole::Reader, Some(_)) => {
                return Err(CustodyDeclarationError::UnexpectedReaderPqAnchorCommitmentForm);
            }
            (DeviceRole::Root, Some(_)) | (DeviceRole::Reader, None) => {}
        }
        if params.envelope_algebras.is_empty() {
            return Err(CustodyDeclarationError::EmptyEnvelopeAlgebraSet);
        }
        let mut registered_or_synced_envelope_algebras = BTreeSet::new();
        for algebra in params.envelope_algebras {
            let narrowed = RecipientEnvelopeAlgebra::try_from_envelope_algebra(algebra)?;
            registered_or_synced_envelope_algebras.insert(narrowed);
        }
        for &credential_form in &params.held_envelope_suites {
            let required_algebra = RecipientEnvelopeAlgebra::for_credential_form(credential_form);
            if !registered_or_synced_envelope_algebras.contains(&required_algebra) {
                return Err(
                    CustodyDeclarationError::HeldEnvelopeSuiteNotCoveredByEnvelopeAlgebras {
                        credential_form,
                        required_algebra,
                    },
                );
            }
        }
        Ok(Self {
            source_blob_version: params.source_blob_version,
            target_blob_version: params.target_blob_version,
            device_role: params.device_role,
            wrapping_key_protection: params.wrapping_key_protection,
            kdf_profile: params.kdf_profile,
            principal_id_form: params.principal_id_form,
            handshake_commitment_form: params.handshake_commitment_form,
            signing_scheme: params.signing_scheme,
            pq_anchor_commitment_form: params.pq_anchor_commitment_form,
            registered_or_synced_envelope_algebras,
            held_envelope_suites: params.held_envelope_suites,
        })
    }

    /// Projects every held entitlement suite onto its recipient key, envelope, and transient memory-only decrypted credential forms (`IW-04`, `CR-07`).
    #[must_use]
    pub fn held_suite_verification_forms(&self) -> BTreeSet<HeldEnvelopeSuiteForms> {
        self.held_envelope_suites
            .iter()
            .copied()
            .map(|credential_form| {
                let recipient_algebra =
                    RecipientEnvelopeAlgebra::for_credential_form(credential_form);
                HeldEnvelopeSuiteForms {
                    credential_form,
                    recipient_algebra,
                    public_key_form: recipient_algebra.public_key_form(),
                    secret_key_form: recipient_algebra.secret_key_form(),
                    envelope_form: EnvelopeProductFormDescriptor::from_credential_form(
                        credential_form,
                    ),
                    transient_memory_only_credential_form:
                        CredentialProductFormDescriptor::from_credential_form(credential_form),
                }
            })
            .collect()
    }

    /// Returns the source [`CustodyBlobVersion`].
    #[must_use]
    pub const fn source_blob_version(&self) -> CustodyBlobVersion {
        self.source_blob_version
    }

    /// Returns the target [`CustodyBlobVersion`].
    #[must_use]
    pub const fn target_blob_version(&self) -> CustodyBlobVersion {
        self.target_blob_version
    }

    /// Returns the [`DeviceRole`].
    #[must_use]
    pub const fn device_role(&self) -> DeviceRole {
        self.device_role
    }

    /// Returns the [`WrappingKeyProtectionKind`].
    #[must_use]
    pub const fn wrapping_key_protection(&self) -> WrappingKeyProtectionKind {
        self.wrapping_key_protection
    }

    /// Returns the [`CustodyKdfProfile`].
    #[must_use]
    pub const fn kdf_profile(&self) -> CustodyKdfProfile {
        self.kdf_profile
    }

    /// Returns the [`PrincipalIdFormDescriptor`].
    #[must_use]
    pub const fn principal_id_form(&self) -> PrincipalIdFormDescriptor {
        self.principal_id_form
    }

    /// Returns the [`HandshakeKeyCommitmentFormDescriptor`].
    #[must_use]
    pub const fn handshake_commitment_form(&self) -> HandshakeKeyCommitmentFormDescriptor {
        self.handshake_commitment_form
    }

    /// Returns the verified [`SignatureSchemeId`].
    #[must_use]
    pub const fn signing_scheme(&self) -> SignatureSchemeId {
        self.signing_scheme
    }

    /// Returns the optional [`PqKeyCommitmentFormDescriptor`] (`Some` on `Root`, `None` on `Reader`).
    #[must_use]
    pub const fn pq_anchor_commitment_form(&self) -> Option<PqKeyCommitmentFormDescriptor> {
        self.pq_anchor_commitment_form
    }

    /// Borrows the non-empty registered or synced [`RecipientEnvelopeAlgebra`] set.
    #[must_use]
    pub const fn registered_or_synced_envelope_algebras(
        &self,
    ) -> &BTreeSet<RecipientEnvelopeAlgebra> {
        &self.registered_or_synced_envelope_algebras
    }

    /// Borrows the held entitlement [`CredentialForm`] suite set.
    #[must_use]
    pub const fn held_envelope_suites(&self) -> &BTreeSet<CredentialForm> {
        &self.held_envelope_suites
    }
}
