//! Implementation of [`ReleaseAttestationProduct`] and [`AttestationVerificationQueryView::evaluate_attestation`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::MIN_ISSUED_AT_UNIX_MILLIS;
use package_host_port::declaration::{MAX_TRUSTED_SOURCE_KEYS, PackageNamespaceIdentifier};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentReceiptParams, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::codec::{FrameReader, FrameWriter};
use super::fingerprint::compute_product_fingerprint;
use super::interface::{
    AttestationStatementConstructorParams, AttestationStatementFromPartsParams,
    AttestationStatementPreimage, AttestationVerificationQueryView, CandidateUpstreamAttestation,
    DecodeReleaseAttestationParams, DecodeReleaseAttestationReturn, EvaluateAttestationParams,
    EvaluateAttestationReturn, IngestAttestationSchemePolicy, IngestDeclarationError,
    IngestIdentifier, IngestProductFingerprintParams, IngestProductFingerprintReturn,
    MAX_INGEST_ATTESTATION_SIGNATURE_BYTES, MAX_RELEASE_ATTESTATION_ENCODED_BYTES,
    MIN_ECDSA_SIGNATURE_BYTES, ReleaseAttestationFormDescriptor, ReleaseAttestationProduct,
    ReleaseAttestationProductConstructorParams, ReleaseAttestationTryNewReturn,
    ReleaseAttestationView, UpstreamReleaseAttestation, ValidatedReleaseAttestationView,
};

const ATTESTATION_PRODUCT_KIND_TAG: u8 = 2_u8;

fn validate_attestation_form(
    form_descriptor: ReleaseAttestationFormDescriptor,
) -> Result<IngestAttestationSchemePolicy, IngestDeclarationError> {
    let (source_id, namespace, scheme_policy, commitment_scheme) = match form_descriptor {
        ReleaseAttestationFormDescriptor::VerificationQuery {
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
        }
        | ReleaseAttestationFormDescriptor::ValidatedAttestation {
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
        } => (source_id, namespace, scheme_policy, commitment_scheme),
    };
    if source_id.namespace() != namespace {
        return Err(IngestDeclarationError::SourceNamespaceMismatch {
            source_id,
            namespace,
        });
    }
    match commitment_scheme {
        CommitmentSchemeId::CtMerkle512_4kV1 => Ok(scheme_policy),
        CommitmentSchemeId::Blake3Bao1k => {
            Err(IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                actual_scheme: commitment_scheme,
            })
        }
    }
}

fn validate_signature_length(actual_bytes: usize) -> Result<(), IngestDeclarationError> {
    if !(MIN_ECDSA_SIGNATURE_BYTES..=MAX_INGEST_ATTESTATION_SIGNATURE_BYTES).contains(&actual_bytes)
    {
        return Err(IngestDeclarationError::InvalidAttestationSignatureLength {
            actual_bytes,
            min_bytes: MIN_ECDSA_SIGNATURE_BYTES,
            max_bytes: MAX_INGEST_ATTESTATION_SIGNATURE_BYTES,
        });
    }
    Ok(())
}

fn validate_query_source_keys(
    query: &AttestationVerificationQueryView,
    source_id: IngestIdentifier,
    scheme_policy: IngestAttestationSchemePolicy,
) -> Result<(), IngestDeclarationError> {
    if query.observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
        return Err(IngestDeclarationError::ZeroObservationTimestamp);
    }
    if query.published_source_keys.len() > MAX_TRUSTED_SOURCE_KEYS {
        return Err(IngestDeclarationError::TooManyPublishedSourceKeys {
            actual_count: query.published_source_keys.len(),
            max_count: MAX_TRUSTED_SOURCE_KEYS,
        });
    }
    for (map_key_id, source_key) in &query.published_source_keys {
        if map_key_id != source_key.key_id() {
            return Err(IngestDeclarationError::SourceKeyMapIdMismatch);
        }
        if source_key.source_id() != source_id {
            return Err(IngestDeclarationError::SourceKeySourceMismatch {
                expected_source: source_id,
                actual_source: source_key.source_id(),
            });
        }
        if !scheme_policy.admits_signature_scheme(source_key.scheme_id()) {
            return Err(IngestDeclarationError::DisallowedAttestationScheme {
                policy: scheme_policy,
                scheme_id: source_key.scheme_id(),
            });
        }
    }
    Ok(())
}

fn validate_validated_attestation_view(
    view: &ValidatedReleaseAttestationView,
    namespace: PackageNamespaceIdentifier,
    scheme_policy: IngestAttestationSchemePolicy,
) -> Result<(), IngestDeclarationError> {
    if view.alias_key.namespace() != namespace {
        return Err(IngestDeclarationError::ViewDoesNotMatchForm);
    }
    let expected_preimage = AttestationStatementPreimage::from_alias_and_integrity(
        AttestationStatementFromPartsParams {
            alias_key: view.alias_key.clone(),
            covered_integrity: view.tarball_integrity,
        },
    );
    if view.statement_preimage != expected_preimage {
        return Err(
            IngestDeclarationError::InvalidAttestationStatementPreimage {
                byte_length: view.statement_preimage.as_bytes().len(),
            },
        );
    }
    match &view.attestation {
        UpstreamReleaseAttestation::RecordedAbsence => {
            if view.verifying_key_commitment.is_some() {
                return Err(IngestDeclarationError::RecordedAbsenceCarriesKeyCommitment);
            }
        }
        UpstreamReleaseAttestation::VerifiedSignature {
            scheme_id,
            signed_statement,
        } => {
            if !scheme_policy.admits_signature_scheme(*scheme_id) {
                return Err(IngestDeclarationError::DisallowedAttestationScheme {
                    policy: scheme_policy,
                    scheme_id: *scheme_id,
                });
            }
            validate_signature_length(signed_statement.signature_bytes().len())?;
            if signed_statement.covered_alias() != &view.alias_key {
                return Err(IngestDeclarationError::AttestationAliasMismatch {
                    expected_alias: view.alias_key.clone(),
                    covered_alias: signed_statement.covered_alias().clone(),
                });
            }
            if signed_statement.covered_integrity() != view.tarball_integrity {
                return Err(IngestDeclarationError::AttestationIntegrityMismatch);
            }
            let Some(commitment) = &view.verifying_key_commitment else {
                return Err(IngestDeclarationError::VerifiedSignatureMissingKeyCommitment);
            };
            let decoded = commitment
                .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                    accepted_form: HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                })
                .map_err(IngestDeclarationError::KeyCommitment)?;
            if decoded.scheme_id != *scheme_id
                || &decoded.commitment != signed_statement.source_key_id()
            {
                return Err(IngestDeclarationError::VerifyingKeyCommitmentMismatch);
            }
        }
    }
    Ok(())
}

fn encode_attestation_view(
    form_descriptor: ReleaseAttestationFormDescriptor,
    view: &ReleaseAttestationView,
) -> Result<Vec<u8>, IngestDeclarationError> {
    let scheme_policy = validate_attestation_form(form_descriptor)?;
    let source_id = form_descriptor.source_id();
    let namespace = form_descriptor.namespace();
    let mut writer = FrameWriter::new_v1(MAX_RELEASE_ATTESTATION_ENCODED_BYTES)?;
    match (form_descriptor, view) {
        (
            ReleaseAttestationFormDescriptor::VerificationQuery { .. },
            ReleaseAttestationView::VerificationQuery(query),
        ) => {
            if query.alias_key.namespace() != namespace {
                return Err(IngestDeclarationError::ViewDoesNotMatchForm);
            }
            validate_query_source_keys(query, source_id, scheme_policy)?;
            if let CandidateUpstreamAttestation::Signed {
                scheme_id,
                signed_statement,
                ..
            } = &query.candidate_attestation
            {
                if !scheme_policy.admits_signature_scheme(*scheme_id) {
                    return Err(IngestDeclarationError::DisallowedAttestationScheme {
                        policy: scheme_policy,
                        scheme_id: *scheme_id,
                    });
                }
                validate_signature_length(signed_statement.signature_bytes().len())?;
            }
            writer.push_u8(1_u8)?;
            writer.push_alias_key(&query.alias_key)?;
            writer.push_ct_root(query.asset_root)?;
            writer.push_integrity(query.tarball_integrity)?;
            writer.push_u64(query.observed_at_unix_millis)?;
            writer.push_count(query.published_source_keys.len())?;
            for (map_key_id, source_key) in &query.published_source_keys {
                writer.push_fixed(map_key_id)?;
                writer.push_published_source_key(source_key)?;
            }
            match &query.candidate_attestation {
                CandidateUpstreamAttestation::Absent => writer.push_u8(0_u8)?,
                CandidateUpstreamAttestation::Signed {
                    scheme_id,
                    signed_statement,
                    signature_verified_by_cryptography,
                } => {
                    writer.push_u8(1_u8)?;
                    writer.push_u16(scheme_id.wire_code())?;
                    writer.push_signed_statement(signed_statement)?;
                    writer.push_bool(*signature_verified_by_cryptography)?;
                }
            }
        }
        (
            ReleaseAttestationFormDescriptor::ValidatedAttestation { .. },
            ReleaseAttestationView::ValidatedAttestation(validated),
        ) => {
            validate_validated_attestation_view(validated, namespace, scheme_policy)?;
            writer.push_u8(2_u8)?;
            writer.push_alias_key(&validated.alias_key)?;
            writer.push_ct_root(validated.asset_root)?;
            writer.push_integrity(validated.tarball_integrity)?;
            writer.push_str(validated.statement_preimage.as_str())?;
            writer.push_upstream_attestation(&validated.attestation)?;
            match &validated.verifying_key_commitment {
                None => writer.push_u8(0_u8)?,
                Some(commitment) => {
                    writer.push_u8(1_u8)?;
                    writer.push_handshake_key_commitment(commitment)?;
                }
            }
        }
        (
            ReleaseAttestationFormDescriptor::VerificationQuery { .. },
            ReleaseAttestationView::ValidatedAttestation(_),
        )
        | (
            ReleaseAttestationFormDescriptor::ValidatedAttestation { .. },
            ReleaseAttestationView::VerificationQuery(_),
        ) => {
            return Err(IngestDeclarationError::ViewDoesNotMatchForm);
        }
    }
    Ok(writer.finish())
}

fn descriptor_fingerprint_params(form_descriptor: ReleaseAttestationFormDescriptor) -> [u8; 4] {
    let (source_id, namespace, scheme_policy, commitment_scheme) = match form_descriptor {
        ReleaseAttestationFormDescriptor::VerificationQuery {
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
        }
        | ReleaseAttestationFormDescriptor::ValidatedAttestation {
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
        } => (source_id, namespace, scheme_policy, commitment_scheme),
    };
    [
        source_id.wire_code(),
        namespace.wire_code(),
        scheme_policy.wire_code(),
        commitment_scheme.wire_code(),
    ]
}

impl ReleaseAttestationProduct {
    /// Validates and encodes a typed [`ReleaseAttestationView`] into an owned `V1`-versioned [`ReleaseAttestationProduct`].
    pub fn try_new(
        params: ReleaseAttestationProductConstructorParams,
    ) -> ReleaseAttestationTryNewReturn {
        let canonical_bytes = encode_attestation_view(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            canonical_bytes,
        })
    }

    /// Returns the closed bounded [`ReleaseAttestationFormDescriptor`] carried by this product.
    #[must_use]
    pub const fn form_descriptor(&self) -> ReleaseAttestationFormDescriptor {
        self.form_descriptor
    }

    /// Validates descriptor equality, `V1` framing, strictly ascending `SourceKey` map ordering, domain invariants, and canonical re-encoding.
    pub fn decode_receipt(
        &self,
        params: DecodeReleaseAttestationParams,
    ) -> DecodeReleaseAttestationReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(IngestDeclarationError::FormDescriptorMismatch);
        }
        let _ = validate_attestation_form(params.accepted_form)?;
        let mut reader =
            FrameReader::new_v1(&self.canonical_bytes, MAX_RELEASE_ATTESTATION_ENCODED_BYTES)?;
        let arm_tag = reader.read_u8()?;
        let view = match (params.accepted_form, arm_tag) {
            (ReleaseAttestationFormDescriptor::VerificationQuery { .. }, 1_u8) => {
                let alias_key = reader.read_alias_key()?;
                let asset_root = reader.read_ct_root()?;
                let tarball_integrity = reader.read_integrity()?;
                let observed_at_unix_millis = reader.read_u64()?;
                let key_count = reader.read_count()?;
                if key_count > MAX_TRUSTED_SOURCE_KEYS {
                    return Err(IngestDeclarationError::TooManyPublishedSourceKeys {
                        actual_count: key_count,
                        max_count: MAX_TRUSTED_SOURCE_KEYS,
                    });
                }
                let mut published_source_keys = BTreeMap::new();
                let mut prev_key: Option<[u8; BYTES64_IDENTIFIER_BYTES]> = None;
                for _ in 0..key_count {
                    let map_key_id = reader.read_fixed_64()?;
                    if let Some(prev) = prev_key
                        && map_key_id <= prev
                    {
                        return Err(IngestDeclarationError::MalformedCanonicalFrame);
                    }
                    prev_key = Some(map_key_id);
                    let source_key = reader.read_published_source_key()?;
                    published_source_keys.insert(map_key_id, source_key);
                }
                let candidate_attestation = match reader.read_u8()? {
                    0_u8 => CandidateUpstreamAttestation::Absent,
                    1_u8 => {
                        let scheme_id = SignatureSchemeId::try_from_wire_code(reader.read_u16()?)
                            .map_err(IngestDeclarationError::KeyCommitment)?;
                        let signed_statement = reader.read_signed_statement()?;
                        let signature_verified_by_cryptography = reader.read_bool()?;
                        CandidateUpstreamAttestation::Signed {
                            scheme_id,
                            signed_statement,
                            signature_verified_by_cryptography,
                        }
                    }
                    _ => return Err(IngestDeclarationError::MalformedCanonicalFrame),
                };
                reader.finish_exact()?;
                ReleaseAttestationView::VerificationQuery(AttestationVerificationQueryView {
                    alias_key,
                    asset_root,
                    tarball_integrity,
                    observed_at_unix_millis,
                    published_source_keys,
                    candidate_attestation,
                })
            }
            (ReleaseAttestationFormDescriptor::ValidatedAttestation { .. }, 2_u8) => {
                let alias_key = reader.read_alias_key()?;
                let asset_root = reader.read_ct_root()?;
                let tarball_integrity = reader.read_integrity()?;
                let statement = reader.read_string()?;
                let statement_preimage =
                    AttestationStatementPreimage::try_new(AttestationStatementConstructorParams {
                        statement,
                    })?;
                let attestation = reader.read_upstream_attestation()?;
                let verifying_key_commitment = match reader.read_u8()? {
                    0_u8 => None,
                    1_u8 => Some(reader.read_handshake_key_commitment()?),
                    _ => return Err(IngestDeclarationError::MalformedCanonicalFrame),
                };
                reader.finish_exact()?;
                ReleaseAttestationView::ValidatedAttestation(ValidatedReleaseAttestationView {
                    alias_key,
                    asset_root,
                    tarball_integrity,
                    statement_preimage,
                    attestation,
                    verifying_key_commitment,
                })
            }
            (
                ReleaseAttestationFormDescriptor::VerificationQuery { .. }
                | ReleaseAttestationFormDescriptor::ValidatedAttestation { .. },
                _,
            ) => return Err(IngestDeclarationError::MalformedCanonicalFrame),
        };
        let reencoded = encode_attestation_view(params.accepted_form, &view)?;
        if reencoded != self.canonical_bytes {
            return Err(IngestDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }

    /// Computes a deterministic secret-safe [`boundary_wrappers::idempotency_primitives::InputFingerprint`] over this product.
    pub fn fingerprint(
        &self,
        params: IngestProductFingerprintParams<'_>,
    ) -> IngestProductFingerprintReturn {
        let descriptor_params = descriptor_fingerprint_params(self.form_descriptor);
        compute_product_fingerprint(
            ATTESTATION_PRODUCT_KIND_TAG,
            self.form_descriptor.wire_code(),
            &descriptor_params,
            &self.canonical_bytes,
            params,
        )
    }
}

impl AttestationVerificationQueryView {
    /// Deterministically evaluates candidate upstream release attestation against `published_source_keys`, `scheme_policy`, `(alias_key, tarball_integrity)`, and cryptographic verification verdict (`FF-01`, `PC-02`, `LC08`, `S30`).
    pub fn evaluate_attestation(
        &self,
        params: EvaluateAttestationParams,
    ) -> EvaluateAttestationReturn {
        if params.source_id.namespace() != params.namespace {
            return Err(IngestDeclarationError::SourceNamespaceMismatch {
                source_id: params.source_id,
                namespace: params.namespace,
            });
        }
        if self.alias_key.namespace() != params.namespace {
            return Err(IngestDeclarationError::SourceNamespaceMismatch {
                source_id: params.source_id,
                namespace: self.alias_key.namespace(),
            });
        }
        validate_query_source_keys(self, params.source_id, params.scheme_policy)?;
        let statement_preimage = AttestationStatementPreimage::from_alias_and_integrity(
            AttestationStatementFromPartsParams {
                alias_key: self.alias_key.clone(),
                covered_integrity: self.tarball_integrity,
            },
        );
        let validated_form = ReleaseAttestationFormDescriptor::ValidatedAttestation {
            source_id: params.source_id,
            namespace: params.namespace,
            scheme_policy: params.scheme_policy,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        };
        match &self.candidate_attestation {
            CandidateUpstreamAttestation::Absent => {
                ReleaseAttestationProduct::try_new(ReleaseAttestationProductConstructorParams {
                    form_descriptor: validated_form,
                    view: ReleaseAttestationView::ValidatedAttestation(
                        ValidatedReleaseAttestationView {
                            alias_key: self.alias_key.clone(),
                            asset_root: self.asset_root,
                            tarball_integrity: self.tarball_integrity,
                            statement_preimage,
                            attestation: UpstreamReleaseAttestation::RecordedAbsence,
                            verifying_key_commitment: None,
                        },
                    ),
                })
            }
            CandidateUpstreamAttestation::Signed {
                scheme_id,
                signed_statement,
                signature_verified_by_cryptography,
            } => {
                if !params.scheme_policy.admits_signature_scheme(*scheme_id) {
                    return Err(IngestDeclarationError::DisallowedAttestationScheme {
                        policy: params.scheme_policy,
                        scheme_id: *scheme_id,
                    });
                }
                validate_signature_length(signed_statement.signature_bytes().len())?;
                if signed_statement.covered_alias() != &self.alias_key {
                    return Err(IngestDeclarationError::AttestationAliasMismatch {
                        expected_alias: self.alias_key.clone(),
                        covered_alias: signed_statement.covered_alias().clone(),
                    });
                }
                if signed_statement.covered_integrity() != self.tarball_integrity {
                    return Err(IngestDeclarationError::AttestationIntegrityMismatch);
                }
                let Some(source_key) = self
                    .published_source_keys
                    .get(signed_statement.source_key_id())
                else {
                    return Err(IngestDeclarationError::UnknownPublishedSourceKey {
                        source_key_id: *signed_statement.source_key_id(),
                    });
                };
                if source_key.scheme_id() != *scheme_id {
                    return Err(IngestDeclarationError::SourceKeySchemeMismatch {
                        expected_scheme: source_key.scheme_id(),
                        actual_scheme: *scheme_id,
                    });
                }
                if !source_key.is_active_at(self.observed_at_unix_millis) {
                    return Err(IngestDeclarationError::InactiveOrRevokedSourceKey {
                        observed_at_unix_millis: self.observed_at_unix_millis,
                        active_from_unix_millis: source_key.active_from_unix_millis(),
                        revoked_at_unix_millis: source_key.revoked_at_unix_millis(),
                    });
                }
                if !signature_verified_by_cryptography {
                    return Err(IngestDeclarationError::ForgedOrInvalidAttestationSignature);
                }
                let verifying_key_commitment = source_key
                    .to_handshake_key_commitment()
                    .map_err(IngestDeclarationError::KeyCommitment)?;
                ReleaseAttestationProduct::try_new(ReleaseAttestationProductConstructorParams {
                    form_descriptor: validated_form,
                    view: ReleaseAttestationView::ValidatedAttestation(
                        ValidatedReleaseAttestationView {
                            alias_key: self.alias_key.clone(),
                            asset_root: self.asset_root,
                            tarball_integrity: self.tarball_integrity,
                            statement_preimage,
                            attestation: UpstreamReleaseAttestation::VerifiedSignature {
                                scheme_id: *scheme_id,
                                signed_statement: signed_statement.clone(),
                            },
                            verifying_key_commitment: Some(verifying_key_commitment),
                        },
                    ),
                })
            }
        }
    }
}
