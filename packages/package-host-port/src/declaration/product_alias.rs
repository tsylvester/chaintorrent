//! Implementation of [`ClientEvidenceAliasProduct`] and [`AliasLookupQueryView::evaluate_candidates`].

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
};
use protocol_products::merkle_commitment::{CommitmentSchemeId, CtMerkle512Root};

use super::codec::{FrameReader, FrameWriter};
use super::fingerprint::compute_product_fingerprint;
use super::interface::{
    AliasCandidateEvaluationReturn, AliasEvidenceKind, AliasEvidencePolicy, AliasLookupQueryView,
    AliasResolutionRecordView, AliasStatementRecord, ClientEvidenceAliasFormDescriptor,
    ClientEvidenceAliasProduct, ClientEvidenceAliasProductConstructorParams,
    ClientEvidenceAliasTryNewReturn, ClientEvidenceAliasView, ClientHeldAliasEvidence,
    CompetingAssetRoots, CompetingAssetRootsConstructorParams, DecodeClientEvidenceAliasParams,
    DecodeClientEvidenceAliasReturn, EvaluateAliasCandidatesParams, LedgerAliasCandidate,
    MAX_ALIAS_CANDIDATE_ENTRIES, MAX_CLIENT_EVIDENCE_ALIAS_ENCODED_BYTES, MAX_TRUSTED_SOURCE_KEYS,
    PackageHostDeclarationError, PackageNamespaceIdentifier, ProductFingerprintParams,
    ProductFingerprintReturn,
};

const ALIAS_PRODUCT_KIND_TAG: u8 = 2_u8;

fn validate_alias_form(
    form_descriptor: ClientEvidenceAliasFormDescriptor,
) -> Result<AliasEvidencePolicy, PackageHostDeclarationError> {
    let (evidence_policy, commitment_scheme, deployment_id_form) = match form_descriptor {
        ClientEvidenceAliasFormDescriptor::LookupQuery {
            evidence_policy,
            commitment_scheme,
            deployment_id_form,
            ..
        }
        | ClientEvidenceAliasFormDescriptor::ResolutionRecord {
            evidence_policy,
            commitment_scheme,
            deployment_id_form,
            ..
        } => (evidence_policy, commitment_scheme, deployment_id_form),
    };
    match commitment_scheme {
        CommitmentSchemeId::CtMerkle512_4kV1 => {}
        CommitmentSchemeId::Blake3Bao1k => {
            return Err(
                PackageHostDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                    actual_scheme: commitment_scheme,
                },
            );
        }
    }
    match deployment_id_form {
        DeploymentIdFormDescriptor::CanonicalBytes64 => {}
    }
    Ok(evidence_policy)
}

fn validate_query_invariants(
    query: &AliasLookupQueryView,
    expected_namespace: PackageNamespaceIdentifier,
) -> Result<(), PackageHostDeclarationError> {
    if query.alias_key.namespace() != expected_namespace {
        return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
    }
    if query.ledger_candidates.len() > MAX_ALIAS_CANDIDATE_ENTRIES {
        return Err(PackageHostDeclarationError::TooManyAliasCandidates {
            actual_count: query.ledger_candidates.len(),
            max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
        });
    }
    if query.client_evidence.verified_source_key_ids.len() > MAX_TRUSTED_SOURCE_KEYS {
        return Err(PackageHostDeclarationError::TooManyTrustedSourceKeys {
            actual_count: query.client_evidence.verified_source_key_ids.len(),
            max_count: MAX_TRUSTED_SOURCE_KEYS,
        });
    }
    if query
        .client_evidence
        .verified_source_key_ids
        .contains(&[0_u8; BYTES64_IDENTIFIER_BYTES])
    {
        return Err(PackageHostDeclarationError::AllZeroSourceKeyId);
    }
    if query.client_evidence.decrypted_root_integrities.len() > MAX_ALIAS_CANDIDATE_ENTRIES {
        return Err(PackageHostDeclarationError::TooManyAliasCandidates {
            actual_count: query.client_evidence.decrypted_root_integrities.len(),
            max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
        });
    }
    for candidate in &query.ledger_candidates {
        candidate
            .deployment_id
            .decode_receipt(DeploymentIdReceiptParams {
                accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(PackageHostDeclarationError::DeploymentIdentity)?;
        match &candidate.statement {
            AliasStatementRecord::SignedStatement(signed) => {
                if signed.covered_alias() != &query.alias_key {
                    return Err(PackageHostDeclarationError::AliasStatementKeyMismatch {
                        expected_alias: query.alias_key.clone(),
                        covered_alias: signed.covered_alias().clone(),
                    });
                }
            }
            AliasStatementRecord::RecordedAbsence => {}
        }
    }
    Ok(())
}

fn encode_alias_view(
    form_descriptor: ClientEvidenceAliasFormDescriptor,
    view: &ClientEvidenceAliasView,
) -> Result<Vec<u8>, PackageHostDeclarationError> {
    let namespace = form_descriptor.namespace();
    let evidence_policy = validate_alias_form(form_descriptor)?;
    let mut writer = FrameWriter::new_v1(MAX_CLIENT_EVIDENCE_ALIAS_ENCODED_BYTES)?;
    match (form_descriptor, view) {
        (
            ClientEvidenceAliasFormDescriptor::LookupQuery { .. },
            ClientEvidenceAliasView::LookupQuery(query),
        ) => {
            validate_query_invariants(query, namespace)?;
            writer.push_u8(1_u8)?;
            writer.push_alias_key(&query.alias_key)?;
            writer.push_count(query.ledger_candidates.len())?;
            for candidate in &query.ledger_candidates {
                writer.push_ct_root(candidate.asset_root)?;
                writer.push_deployment_id(&candidate.deployment_id)?;
                writer.push_statement_record(&candidate.statement)?;
            }
            match query.client_evidence.lockfile_integrity {
                None => writer.push_u8(0_u8)?,
                Some(digest) => {
                    writer.push_u8(1_u8)?;
                    writer.push_integrity(digest)?;
                }
            }
            writer.push_count(query.client_evidence.verified_source_key_ids.len())?;
            for key_id in &query.client_evidence.verified_source_key_ids {
                writer.push_fixed(key_id)?;
            }
            writer.push_count(query.client_evidence.decrypted_root_integrities.len())?;
            for (root, digest) in &query.client_evidence.decrypted_root_integrities {
                writer.push_ct_root(*root)?;
                writer.push_integrity(*digest)?;
            }
        }
        (
            ClientEvidenceAliasFormDescriptor::ResolutionRecord { .. },
            ClientEvidenceAliasView::ResolutionRecord(record),
        ) => {
            writer.push_u8(2_u8)?;
            match record {
                AliasResolutionRecordView::AbsentFromLedger { alias_key } => {
                    if alias_key.namespace() != namespace {
                        return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                    }
                    writer.push_u8(1_u8)?;
                    writer.push_alias_key(alias_key)?;
                }
                AliasResolutionRecordView::SelectedByClientEvidence {
                    alias_key,
                    asset_root,
                    deployment_id,
                    evidence_kind,
                } => {
                    if alias_key.namespace() != namespace {
                        return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                    }
                    if !evidence_kind.satisfies_policy(evidence_policy) {
                        return Err(PackageHostDeclarationError::AliasEvidenceViolatesPolicy {
                            policy: evidence_policy,
                            evidence_kind: *evidence_kind,
                        });
                    }
                    writer.push_u8(2_u8)?;
                    writer.push_alias_key(alias_key)?;
                    writer.push_ct_root(*asset_root)?;
                    writer.push_deployment_id(deployment_id)?;
                    writer.push_u8(evidence_kind.wire_code())?;
                }
            }
        }
        (
            ClientEvidenceAliasFormDescriptor::LookupQuery { .. },
            ClientEvidenceAliasView::ResolutionRecord(_),
        )
        | (
            ClientEvidenceAliasFormDescriptor::ResolutionRecord { .. },
            ClientEvidenceAliasView::LookupQuery(_),
        ) => {
            return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
        }
    }
    Ok(writer.finish())
}

impl ClientEvidenceAliasProduct {
    /// Validates and encodes a [`ClientEvidenceAliasView`] into a `V1`-prefixed canonical [`ClientEvidenceAliasProduct`].
    pub fn try_new(
        params: ClientEvidenceAliasProductConstructorParams,
    ) -> ClientEvidenceAliasTryNewReturn {
        let canonical_bytes = encode_alias_view(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            canonical_bytes,
        })
    }

    /// Returns the carried closed [`ClientEvidenceAliasFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> ClientEvidenceAliasFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check enforcing Option C1, descriptor match, `V1` canonical ordering, policy invariants, and re-encoding equality.
    pub fn decode_receipt(
        &self,
        params: DecodeClientEvidenceAliasParams,
    ) -> DecodeClientEvidenceAliasReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(PackageHostDeclarationError::FormDescriptorMismatch);
        }
        let namespace = params.accepted_form.namespace();
        let evidence_policy = validate_alias_form(params.accepted_form)?;
        let mut reader = FrameReader::new_v1(
            &self.canonical_bytes,
            MAX_CLIENT_EVIDENCE_ALIAS_ENCODED_BYTES,
        )?;
        let arm_tag = reader.read_u8()?;
        let view = match params.accepted_form {
            ClientEvidenceAliasFormDescriptor::LookupQuery { .. } => {
                if arm_tag != 1_u8 {
                    return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
                }
                let alias_key = reader.read_alias_key()?;
                let cand_count = reader.read_count()?;
                if cand_count > MAX_ALIAS_CANDIDATE_ENTRIES {
                    return Err(PackageHostDeclarationError::TooManyAliasCandidates {
                        actual_count: cand_count,
                        max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
                    });
                }
                let mut ledger_candidates = Vec::with_capacity(cand_count);
                for _ in 0..cand_count {
                    let asset_root = reader.read_ct_root()?;
                    let deployment_id = reader.read_deployment_id()?;
                    let statement = reader.read_statement_record()?;
                    ledger_candidates.push(LedgerAliasCandidate {
                        asset_root,
                        deployment_id,
                        statement,
                    });
                }
                let lockfile_integrity = match reader.read_u8()? {
                    0_u8 => None,
                    1_u8 => Some(reader.read_integrity()?),
                    _ => return Err(PackageHostDeclarationError::MalformedCanonicalFrame),
                };
                let key_count = reader.read_count()?;
                if key_count > MAX_TRUSTED_SOURCE_KEYS {
                    return Err(PackageHostDeclarationError::TooManyTrustedSourceKeys {
                        actual_count: key_count,
                        max_count: MAX_TRUSTED_SOURCE_KEYS,
                    });
                }
                let mut verified_source_key_ids = BTreeSet::new();
                let mut prev_key: Option<[u8; BYTES64_IDENTIFIER_BYTES]> = None;
                for _ in 0..key_count {
                    let key_id = reader.read_fixed_64()?;
                    if let Some(prev) = prev_key
                        && key_id <= prev
                    {
                        return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
                    }
                    prev_key = Some(key_id);
                    verified_source_key_ids.insert(key_id);
                }
                let dec_count = reader.read_count()?;
                if dec_count > MAX_ALIAS_CANDIDATE_ENTRIES {
                    return Err(PackageHostDeclarationError::TooManyAliasCandidates {
                        actual_count: dec_count,
                        max_count: MAX_ALIAS_CANDIDATE_ENTRIES,
                    });
                }
                let mut decrypted_root_integrities = BTreeMap::new();
                let mut prev_root: Option<CtMerkle512Root> = None;
                for _ in 0..dec_count {
                    let root = reader.read_ct_root()?;
                    if let Some(prev) = prev_root
                        && root <= prev
                    {
                        return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
                    }
                    prev_root = Some(root);
                    let digest = reader.read_integrity()?;
                    decrypted_root_integrities.insert(root, digest);
                }
                let query = AliasLookupQueryView {
                    alias_key,
                    ledger_candidates,
                    client_evidence: ClientHeldAliasEvidence {
                        lockfile_integrity,
                        verified_source_key_ids,
                        decrypted_root_integrities,
                    },
                };
                validate_query_invariants(&query, namespace)?;
                ClientEvidenceAliasView::LookupQuery(query)
            }
            ClientEvidenceAliasFormDescriptor::ResolutionRecord { .. } => {
                if arm_tag != 2_u8 {
                    return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
                }
                let record = match reader.read_u8()? {
                    1_u8 => {
                        let alias_key = reader.read_alias_key()?;
                        if alias_key.namespace() != namespace {
                            return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                        }
                        AliasResolutionRecordView::AbsentFromLedger { alias_key }
                    }
                    2_u8 => {
                        let alias_key = reader.read_alias_key()?;
                        let asset_root = reader.read_ct_root()?;
                        let deployment_id = reader.read_deployment_id()?;
                        let evidence_kind =
                            AliasEvidenceKind::try_from_wire_code(reader.read_u8()?)?;
                        if alias_key.namespace() != namespace {
                            return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
                        }
                        if !evidence_kind.satisfies_policy(evidence_policy) {
                            return Err(PackageHostDeclarationError::AliasEvidenceViolatesPolicy {
                                policy: evidence_policy,
                                evidence_kind,
                            });
                        }
                        AliasResolutionRecordView::SelectedByClientEvidence {
                            alias_key,
                            asset_root,
                            deployment_id,
                            evidence_kind,
                        }
                    }
                    _ => return Err(PackageHostDeclarationError::MalformedCanonicalFrame),
                };
                ClientEvidenceAliasView::ResolutionRecord(record)
            }
        };
        reader.finish_exact()?;
        let reencoded = encode_alias_view(params.accepted_form, &view)?;
        if reencoded != self.canonical_bytes {
            return Err(PackageHostDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }

    /// Computes a secret-safe `InputFingerprint` binding product kind `2_u8`, form descriptor parameters, caller context, and canonical encoding.
    pub fn fingerprint(&self, params: ProductFingerprintParams<'_>) -> ProductFingerprintReturn {
        let (namespace, evidence_policy, commitment_scheme, deployment_id_form) =
            match self.form_descriptor {
                ClientEvidenceAliasFormDescriptor::LookupQuery {
                    namespace,
                    evidence_policy,
                    commitment_scheme,
                    deployment_id_form,
                }
                | ClientEvidenceAliasFormDescriptor::ResolutionRecord {
                    namespace,
                    evidence_policy,
                    commitment_scheme,
                    deployment_id_form,
                } => (
                    namespace,
                    evidence_policy,
                    commitment_scheme,
                    deployment_id_form,
                ),
            };
        let desc_params = [
            namespace.wire_code(),
            evidence_policy.wire_code(),
            commitment_scheme.wire_code(),
            deployment_id_form.wire_code(),
        ];
        compute_product_fingerprint(
            ALIAS_PRODUCT_KIND_TAG,
            self.form_descriptor.wire_code(),
            &desc_params,
            &self.canonical_bytes,
            params,
        )
    }
}

impl AliasLookupQueryView {
    /// Deterministically evaluates ledger candidates strictly on independent client-held evidence without trusting ledger registration order (`PR-02`).
    pub fn evaluate_candidates(
        &self,
        params: EvaluateAliasCandidatesParams,
    ) -> AliasCandidateEvaluationReturn {
        validate_query_invariants(self, params.namespace)?;
        if self.ledger_candidates.is_empty() {
            return Ok(AliasResolutionRecordView::AbsentFromLedger {
                alias_key: self.alias_key.clone(),
            });
        }

        let mut matched_roots = BTreeSet::new();
        let mut best_evidence: Option<AliasEvidenceKind> = None;
        let mut best_deployment_bytes: Option<[u8; BYTES64_IDENTIFIER_BYTES]> = None;
        let mut best_deployment_id: Option<DeploymentId> = None;

        for candidate in &self.ledger_candidates {
            let candidate_evidence = match &candidate.statement {
                AliasStatementRecord::SignedStatement(signed) => {
                    let key_trusted = self
                        .client_evidence
                        .verified_source_key_ids
                        .contains(signed.source_key_id());
                    let lockfile_agrees = match self.client_evidence.lockfile_integrity {
                        Some(expected) => expected == signed.covered_integrity(),
                        None => true,
                    };
                    if key_trusted
                        && lockfile_agrees
                        && AliasEvidenceKind::VerifiedSignedStatement
                            .satisfies_policy(params.evidence_policy)
                    {
                        Some(AliasEvidenceKind::VerifiedSignedStatement)
                    } else {
                        None
                    }
                }
                AliasStatementRecord::RecordedAbsence => {
                    if AliasEvidenceKind::VerifiedDecryptedIntegrity
                        .satisfies_policy(params.evidence_policy)
                        && let Some(expected) = self.client_evidence.lockfile_integrity
                        && let Some(actual) = self
                            .client_evidence
                            .decrypted_root_integrities
                            .get(&candidate.asset_root)
                        && *actual == expected
                    {
                        Some(AliasEvidenceKind::VerifiedDecryptedIntegrity)
                    } else {
                        None
                    }
                }
            };

            if let Some(evidence_kind) = candidate_evidence {
                matched_roots.insert(candidate.asset_root);
                best_evidence = Some(match best_evidence {
                    Some(prev) => prev.min(evidence_kind),
                    None => evidence_kind,
                });
                let dep_view = candidate
                    .deployment_id
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(PackageHostDeclarationError::DeploymentIdentity)?;
                let should_replace = match &best_deployment_bytes {
                    Some(best_bytes) => dep_view.bytes < *best_bytes,
                    None => true,
                };
                if should_replace {
                    best_deployment_bytes = Some(dep_view.bytes);
                    best_deployment_id = Some(candidate.deployment_id.clone());
                }
            }
        }

        if matched_roots.len() == 1
            && let (Some(&asset_root), Some(evidence_kind), Some(deployment_id)) = (
                matched_roots.iter().next(),
                best_evidence,
                best_deployment_id,
            )
        {
            return Ok(AliasResolutionRecordView::SelectedByClientEvidence {
                alias_key: self.alias_key.clone(),
                asset_root,
                deployment_id,
                evidence_kind,
            });
        }

        let refusal_roots = if matched_roots.is_empty() {
            self.ledger_candidates
                .iter()
                .map(|c| c.asset_root)
                .collect::<BTreeSet<_>>()
        } else {
            matched_roots
        };
        let competing_roots = CompetingAssetRoots::try_new(CompetingAssetRootsConstructorParams {
            roots: refusal_roots,
        })?;
        Err(
            PackageHostDeclarationError::CompetingOrUnverifiedAliasRoots {
                alias_key: self.alias_key.clone(),
                competing_roots,
            },
        )
    }
}
