//! Implementation of [`EscrowProvenanceProduct`] and [`EscrowProvenanceInputView::bind_escrow_provenance`].

use std::collections::BTreeSet;

use package_host_port::declaration::{
    CanonicalTarballUrl, CanonicalTarballUrlFromAliasParams, MAX_ALIAS_CANDIDATE_ENTRIES,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams, ParameterSetDigestFormDescriptor,
    ParameterSetDigestReceiptParams,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, CtMerkle512Root};

use super::codec::{FrameReader, FrameWriter};
use super::fingerprint::compute_product_fingerprint;
use super::interface::{
    BindEscrowProvenanceParams, BindEscrowProvenanceReturn, DecodeEscrowProvenanceParams,
    DecodeEscrowProvenanceReturn, DecodeReleaseAttestationParams, EscrowAuthorityPosture,
    EscrowProvenanceFormDescriptor, EscrowProvenanceInputView, EscrowProvenanceProduct,
    EscrowProvenanceProductConstructorParams, EscrowProvenanceRecordView,
    EscrowProvenanceTryNewReturn, EscrowProvenanceView, IngestAttestationSchemePolicy,
    IngestDeclarationError, IngestProductFingerprintParams, IngestProductFingerprintReturn,
    MAX_ESCROW_PROVENANCE_ENCODED_BYTES, MAX_INGEST_ATTESTATION_SIGNATURE_BYTES,
    MIN_ECDSA_SIGNATURE_BYTES, ReleaseAttestationFormDescriptor, ReleaseAttestationProduct,
    ReleaseAttestationView, UpstreamReleaseAttestation,
};

const ESCROW_PRODUCT_KIND_TAG: u8 = 3_u8;

fn validate_escrow_form(
    form_descriptor: EscrowProvenanceFormDescriptor,
) -> Result<IngestAttestationSchemePolicy, IngestDeclarationError> {
    let (
        source_id,
        namespace,
        scheme_policy,
        commitment_scheme,
        deployment_id_form,
        parameter_set_form,
        authority_posture,
    ) = match form_descriptor {
        EscrowProvenanceFormDescriptor::BindingInput {
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
            deployment_id_form,
            parameter_set_form,
            authority_posture,
        }
        | EscrowProvenanceFormDescriptor::EscrowRecord {
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
            deployment_id_form,
            parameter_set_form,
            authority_posture,
        } => (
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
            deployment_id_form,
            parameter_set_form,
            authority_posture,
        ),
    };
    if source_id.namespace() != namespace {
        return Err(IngestDeclarationError::SourceNamespaceMismatch {
            source_id,
            namespace,
        });
    }
    match commitment_scheme {
        CommitmentSchemeId::CtMerkle512_4kV1 => {}
        CommitmentSchemeId::Blake3Bao1k => {
            return Err(IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                actual_scheme: commitment_scheme,
            });
        }
    }
    match deployment_id_form {
        DeploymentIdFormDescriptor::CanonicalBytes64 => {}
    }
    match parameter_set_form {
        ParameterSetDigestFormDescriptor::CanonicalBytes64 => {}
    }
    match authority_posture {
        EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant => {}
    }
    Ok(scheme_policy)
}

fn verify_dead_roots(
    superseded_dead_roots: &BTreeSet<CtMerkle512Root>,
    live_asset_root: CtMerkle512Root,
) -> Result<(), IngestDeclarationError> {
    if superseded_dead_roots.len() > MAX_ALIAS_CANDIDATE_ENTRIES {
        return Err(IngestDeclarationError::TooManySupersededDeadRoots {
            actual_count: superseded_dead_roots.len(),
            max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
        });
    }
    if superseded_dead_roots.contains(&live_asset_root) {
        return Err(IngestDeclarationError::LiveAssetRootListedAsDead {
            asset_root: live_asset_root,
        });
    }
    Ok(())
}

fn verify_url_matches_alias(
    url: &CanonicalTarballUrl,
    alias_key: &package_host_port::declaration::PackageAliasKey,
) -> Result<(), IngestDeclarationError> {
    let expected = CanonicalTarballUrl::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
        canonical_host: url.canonical_host(),
        alias_key,
    });
    if url != &expected {
        return Err(IngestDeclarationError::CanonicalTarballUrlDisagreesWithAlias);
    }
    Ok(())
}

fn encode_escrow_view(
    form_descriptor: EscrowProvenanceFormDescriptor,
    view: &EscrowProvenanceView,
) -> Result<Vec<u8>, IngestDeclarationError> {
    let scheme_policy = validate_escrow_form(form_descriptor)?;
    let source_id = form_descriptor.source_id();
    let namespace = form_descriptor.namespace();
    let mut writer = FrameWriter::new_v1(MAX_ESCROW_PROVENANCE_ENCODED_BYTES)?;
    match (form_descriptor, view) {
        (
            EscrowProvenanceFormDescriptor::BindingInput { .. },
            EscrowProvenanceView::BindingInput(input),
        ) => {
            let expected_attestation_form =
                ReleaseAttestationFormDescriptor::ValidatedAttestation {
                    source_id,
                    namespace,
                    scheme_policy,
                    commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                };
            let decoded_att =
                input
                    .validated_attestation
                    .decode_receipt(DecodeReleaseAttestationParams {
                        accepted_form: expected_attestation_form,
                    })?;
            let ReleaseAttestationView::ValidatedAttestation(validated) = decoded_att else {
                return Err(IngestDeclarationError::ViewDoesNotMatchForm);
            };
            verify_url_matches_alias(&input.canonical_tarball_url, &validated.alias_key)?;
            verify_dead_roots(&input.superseded_dead_roots, validated.asset_root)?;

            writer.push_u8(1_u8)?;
            writer.push_deployment_id(&input.deployment_id)?;
            writer.push_parameter_set_digest(&input.escrow_parameter_set)?;
            writer.push_str(input.canonical_tarball_url.as_str())?;
            writer.push_len_prefixed(&input.validated_attestation.canonical_bytes)?;
            writer.push_count(input.superseded_dead_roots.len())?;
            for dead_root in &input.superseded_dead_roots {
                writer.push_ct_root(*dead_root)?;
            }
        }
        (
            EscrowProvenanceFormDescriptor::EscrowRecord { .. },
            EscrowProvenanceView::EscrowRecord(record),
        ) => {
            if record.alias_key.namespace() != namespace {
                return Err(IngestDeclarationError::ViewDoesNotMatchForm);
            }
            verify_url_matches_alias(&record.canonical_tarball_url, &record.alias_key)?;
            match &record.attestation {
                UpstreamReleaseAttestation::RecordedAbsence => {}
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
                    let sig_len = signed_statement.signature_bytes().len();
                    if !(MIN_ECDSA_SIGNATURE_BYTES..=MAX_INGEST_ATTESTATION_SIGNATURE_BYTES)
                        .contains(&sig_len)
                    {
                        return Err(IngestDeclarationError::InvalidAttestationSignatureLength {
                            actual_bytes: sig_len,
                            min_bytes: MIN_ECDSA_SIGNATURE_BYTES,
                            max_bytes: MAX_INGEST_ATTESTATION_SIGNATURE_BYTES,
                        });
                    }
                    if signed_statement.covered_alias() != &record.alias_key {
                        return Err(IngestDeclarationError::AttestationAliasMismatch {
                            expected_alias: record.alias_key.clone(),
                            covered_alias: signed_statement.covered_alias().clone(),
                        });
                    }
                    if signed_statement.covered_integrity() != record.tarball_integrity {
                        return Err(IngestDeclarationError::AttestationIntegrityMismatch);
                    }
                }
            }
            verify_dead_roots(&record.superseded_dead_roots, record.asset_root)?;

            writer.push_u8(2_u8)?;
            writer.push_deployment_id(&record.deployment_id)?;
            writer.push_ct_root(record.asset_root)?;
            writer.push_alias_key(&record.alias_key)?;
            writer.push_str(record.canonical_tarball_url.as_str())?;
            writer.push_integrity(record.tarball_integrity)?;
            writer.push_upstream_attestation(&record.attestation)?;
            writer.push_parameter_set_digest(&record.escrow_parameter_set)?;
            writer.push_count(record.superseded_dead_roots.len())?;
            for dead_root in &record.superseded_dead_roots {
                writer.push_ct_root(*dead_root)?;
            }
        }
        (
            EscrowProvenanceFormDescriptor::BindingInput { .. },
            EscrowProvenanceView::EscrowRecord(_),
        )
        | (
            EscrowProvenanceFormDescriptor::EscrowRecord { .. },
            EscrowProvenanceView::BindingInput(_),
        ) => {
            return Err(IngestDeclarationError::ViewDoesNotMatchForm);
        }
    }
    Ok(writer.finish())
}

fn descriptor_fingerprint_params(form_descriptor: EscrowProvenanceFormDescriptor) -> [u8; 7] {
    let (
        source_id,
        namespace,
        scheme_policy,
        commitment_scheme,
        deployment_id_form,
        parameter_set_form,
        authority_posture,
    ) = match form_descriptor {
        EscrowProvenanceFormDescriptor::BindingInput {
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
            deployment_id_form,
            parameter_set_form,
            authority_posture,
        }
        | EscrowProvenanceFormDescriptor::EscrowRecord {
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
            deployment_id_form,
            parameter_set_form,
            authority_posture,
        } => (
            source_id,
            namespace,
            scheme_policy,
            commitment_scheme,
            deployment_id_form,
            parameter_set_form,
            authority_posture,
        ),
    };
    [
        source_id.wire_code(),
        namespace.wire_code(),
        scheme_policy.wire_code(),
        commitment_scheme.wire_code(),
        deployment_id_form.wire_code(),
        parameter_set_form.wire_code(),
        authority_posture.wire_code(),
    ]
}

fn read_dead_roots_ascending(
    reader: &mut FrameReader<'_>,
) -> Result<BTreeSet<CtMerkle512Root>, IngestDeclarationError> {
    let count = reader.read_count()?;
    if count > MAX_ALIAS_CANDIDATE_ENTRIES {
        return Err(IngestDeclarationError::TooManySupersededDeadRoots {
            actual_count: count,
            max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
        });
    }
    let mut roots = BTreeSet::new();
    let mut prev_root: Option<CtMerkle512Root> = None;
    for _ in 0..count {
        let root = reader.read_ct_root()?;
        if let Some(prev) = prev_root
            && root <= prev
        {
            return Err(IngestDeclarationError::MalformedCanonicalFrame);
        }
        prev_root = Some(root);
        roots.insert(root);
    }
    Ok(roots)
}

impl EscrowProvenanceProduct {
    /// Validates and encodes a typed [`EscrowProvenanceView`] into an owned `V1`-versioned [`EscrowProvenanceProduct`].
    pub fn try_new(
        params: EscrowProvenanceProductConstructorParams,
    ) -> EscrowProvenanceTryNewReturn {
        let canonical_bytes = encode_escrow_view(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            canonical_bytes,
        })
    }

    /// Returns the closed bounded [`EscrowProvenanceFormDescriptor`] carried by this product.
    #[must_use]
    pub const fn form_descriptor(&self) -> EscrowProvenanceFormDescriptor {
        self.form_descriptor
    }

    /// Validates descriptor equality, `V1` framing, strictly ascending dead-root order, `PC-02` invariants, and canonical re-encoding.
    pub fn decode_receipt(
        &self,
        params: DecodeEscrowProvenanceParams,
    ) -> DecodeEscrowProvenanceReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(IngestDeclarationError::FormDescriptorMismatch);
        }
        let scheme_policy = validate_escrow_form(params.accepted_form)?;
        let source_id = params.accepted_form.source_id();
        let namespace = params.accepted_form.namespace();
        let mut reader =
            FrameReader::new_v1(&self.canonical_bytes, MAX_ESCROW_PROVENANCE_ENCODED_BYTES)?;
        let arm_tag = reader.read_u8()?;
        let view = match (params.accepted_form, arm_tag) {
            (EscrowProvenanceFormDescriptor::BindingInput { .. }, 1_u8) => {
                let deployment_id = reader.read_deployment_id()?;
                let escrow_parameter_set = reader.read_parameter_set_digest()?;
                let canonical_tarball_url = reader.read_canonical_tarball_url()?;
                let nested_bytes = reader.read_len_prefixed()?.to_vec();
                let validated_attestation = ReleaseAttestationProduct {
                    form_descriptor: ReleaseAttestationFormDescriptor::ValidatedAttestation {
                        source_id,
                        namespace,
                        scheme_policy,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    },
                    canonical_bytes: nested_bytes,
                };
                let superseded_dead_roots = read_dead_roots_ascending(&mut reader)?;
                reader.finish_exact()?;
                EscrowProvenanceView::BindingInput(EscrowProvenanceInputView {
                    deployment_id,
                    escrow_parameter_set,
                    canonical_tarball_url,
                    validated_attestation,
                    superseded_dead_roots,
                })
            }
            (EscrowProvenanceFormDescriptor::EscrowRecord { .. }, 2_u8) => {
                let deployment_id = reader.read_deployment_id()?;
                let asset_root = reader.read_ct_root()?;
                let alias_key = reader.read_alias_key()?;
                let canonical_tarball_url = reader.read_canonical_tarball_url()?;
                let tarball_integrity = reader.read_integrity()?;
                let attestation = reader.read_upstream_attestation()?;
                let escrow_parameter_set = reader.read_parameter_set_digest()?;
                let superseded_dead_roots = read_dead_roots_ascending(&mut reader)?;
                reader.finish_exact()?;
                EscrowProvenanceView::EscrowRecord(EscrowProvenanceRecordView {
                    deployment_id,
                    asset_root,
                    alias_key,
                    canonical_tarball_url,
                    tarball_integrity,
                    attestation,
                    escrow_parameter_set,
                    superseded_dead_roots,
                })
            }
            (
                EscrowProvenanceFormDescriptor::BindingInput { .. }
                | EscrowProvenanceFormDescriptor::EscrowRecord { .. },
                _,
            ) => return Err(IngestDeclarationError::MalformedCanonicalFrame),
        };
        let reencoded = encode_escrow_view(params.accepted_form, &view)?;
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
            ESCROW_PRODUCT_KIND_TAG,
            self.form_descriptor.wire_code(),
            &descriptor_params,
            &self.canonical_bytes,
            params,
        )
    }
}

impl EscrowProvenanceInputView {
    /// Binds validated provenance, attestation or recorded absence, and escrow parameters into a zero-maintainer-commitment [`EscrowProvenanceProduct`] (`PC-02`).
    pub fn bind_escrow_provenance(
        &self,
        params: BindEscrowProvenanceParams,
    ) -> BindEscrowProvenanceReturn {
        if params.source_id.namespace() != params.namespace {
            return Err(IngestDeclarationError::SourceNamespaceMismatch {
                source_id: params.source_id,
                namespace: params.namespace,
            });
        }
        let _ = self
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(IngestDeclarationError::DeploymentIdentity)?;
        let _ = self
            .escrow_parameter_set
            .decode_receipt(ParameterSetDigestReceiptParams {
                accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
            })
            .map_err(IngestDeclarationError::DeploymentIdentity)?;
        let decoded_att =
            self.validated_attestation
                .decode_receipt(DecodeReleaseAttestationParams {
                    accepted_form: ReleaseAttestationFormDescriptor::ValidatedAttestation {
                        source_id: params.source_id,
                        namespace: params.namespace,
                        scheme_policy: params.scheme_policy,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    },
                })?;
        let ReleaseAttestationView::ValidatedAttestation(validated) = decoded_att else {
            return Err(IngestDeclarationError::ViewDoesNotMatchForm);
        };
        verify_url_matches_alias(&self.canonical_tarball_url, &validated.alias_key)?;
        verify_dead_roots(&self.superseded_dead_roots, validated.asset_root)?;

        EscrowProvenanceProduct::try_new(EscrowProvenanceProductConstructorParams {
            form_descriptor: EscrowProvenanceFormDescriptor::EscrowRecord {
                source_id: params.source_id,
                namespace: params.namespace,
                scheme_policy: params.scheme_policy,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                parameter_set_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
                authority_posture: EscrowAuthorityPosture::ZeroMaintainerCommitmentNoPublisherGrant,
            },
            view: EscrowProvenanceView::EscrowRecord(EscrowProvenanceRecordView {
                deployment_id: self.deployment_id.clone(),
                asset_root: validated.asset_root,
                alias_key: validated.alias_key,
                canonical_tarball_url: self.canonical_tarball_url.clone(),
                tarball_integrity: validated.tarball_integrity,
                attestation: validated.attestation,
                escrow_parameter_set: self.escrow_parameter_set.clone(),
                superseded_dead_roots: self.superseded_dead_roots.clone(),
            }),
        })
    }
}
