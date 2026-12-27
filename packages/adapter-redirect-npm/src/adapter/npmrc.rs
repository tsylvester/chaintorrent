//! Strictly private `.npmrc` parser, passthrough-preserving rewriter, deterministic `MerkleRootProduct` commitment helper, and buffer zeroization for [`super`].

use boundary_wrappers::secret_wrapper::{KeyedDigestParams, SecretWrapper};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRoot, MerkleRootConstructorParams,
    MerkleRootProduct, MerkleRootProductConstructorParams, MerkleRootView,
};
use redirect_port::declaration::{
    RedirectDeclarationError, RedirectLoopbackPort, RedirectPassthroughCount,
    RedirectPassthroughCountConstructorParams, RedirectPresentRootForm,
};
use zeroize::Zeroize;

use crate::error::{NpmRedirectLocalDetail, NpmrcSyntaxIssueKind};
use crate::settings::NpmRedirectSettings;

use super::interface::{
    NPM_REDIRECT_CONFIG_ROOT_CUSTOMIZATION, NPMRC_MANAGED_BEGIN_MARKER, NPMRC_MANAGED_END_MARKER,
    ZeroizingBytes,
};

/// Zeroize-on-drop UTF-8 string buffer for `.npmrc` rewriting.
struct ZeroizingString {
    inner: String,
}

impl ZeroizingString {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            inner: String::with_capacity(capacity),
        }
    }

    fn push_str(&mut self, slice: &str) {
        self.inner.push_str(slice);
    }

    fn push(&mut self, ch: char) {
        self.inner.push(ch);
    }

    fn into_zeroizing_bytes(mut self) -> ZeroizingBytes {
        let bytes = std::mem::take(&mut self.inner).into_bytes();
        ZeroizingBytes::new(bytes)
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        self.inner.zeroize();
    }
}

/// Parsed `.npmrc` summary preserving zero raw secret values in error paths.
pub(super) struct ParsedNpmrcSummary {
    pub(super) preserved_passthrough_count: RedirectPassthroughCount,
}

/// Rewritten `.npmrc` output carrying zeroize-on-drop bytes and deterministic commitment root.
pub(super) struct RewrittenNpmrc {
    pub(super) bytes: ZeroizingBytes,
    pub(super) applied_root_product: MerkleRootProduct,
}

/// Validates `.npmrc` byte ceiling, strict UTF-8, directive syntax, conflicting top-level `registry=` keys, and passthrough count bounds without leaking raw `.npmrc` text or `_authToken` values.
pub(super) fn parse_npmrc(
    raw_bytes: &[u8],
    settings: &NpmRedirectSettings,
) -> Result<ParsedNpmrcSummary, NpmRedirectLocalDetail> {
    let byte_count = u64::try_from(raw_bytes.len()).unwrap_or(u64::MAX);
    if byte_count > settings.target_bounds().max_npmrc_file_bytes() {
        return Err(NpmRedirectLocalDetail::NpmrcParseFailed {
            issue: NpmrcSyntaxIssueKind::FileExceedsMaxBytes,
            line_number: None,
            byte_count: Some(byte_count),
        });
    }

    let text =
        std::str::from_utf8(raw_bytes).map_err(|_| NpmRedirectLocalDetail::NpmrcParseFailed {
            issue: NpmrcSyntaxIssueKind::InvalidUtf8,
            line_number: None,
            byte_count: Some(byte_count),
        })?;

    let mut in_managed_block = false;
    let mut seen_registry_value: Option<&str> = None;
    let mut passthrough_count: u16 = 0_u16;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_number = idx.saturating_add(1_usize);
        let trimmed = raw_line.trim();
        if trimmed == NPMRC_MANAGED_BEGIN_MARKER {
            in_managed_block = true;
            continue;
        }
        if trimmed == NPMRC_MANAGED_END_MARKER {
            in_managed_block = false;
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((raw_key, raw_value)) = trimmed.split_once('=') else {
            return Err(NpmRedirectLocalDetail::NpmrcParseFailed {
                issue: NpmrcSyntaxIssueKind::MalformedDirectiveLine,
                line_number: Some(line_number),
                byte_count: Some(byte_count),
            });
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        if key.is_empty() {
            return Err(NpmRedirectLocalDetail::NpmrcParseFailed {
                issue: NpmrcSyntaxIssueKind::MalformedDirectiveLine,
                line_number: Some(line_number),
                byte_count: Some(byte_count),
            });
        }
        if in_managed_block {
            continue;
        }
        if key == "registry" {
            if let Some(prev) = seen_registry_value {
                if prev != value {
                    return Err(NpmRedirectLocalDetail::NpmrcParseFailed {
                        issue: NpmrcSyntaxIssueKind::DuplicateConflictingRegistryKey,
                        line_number: Some(line_number),
                        byte_count: Some(byte_count),
                    });
                }
            } else {
                seen_registry_value = Some(value);
            }
        } else if key.ends_with(":registry") {
            let Some(next_count) = passthrough_count.checked_add(1_u16) else {
                return Err(NpmRedirectLocalDetail::NpmrcParseFailed {
                    issue: NpmrcSyntaxIssueKind::PassthroughScopeCountExceeded,
                    line_number: Some(line_number),
                    byte_count: Some(byte_count),
                });
            };
            passthrough_count = next_count;
            let validated_count =
                RedirectPassthroughCount::try_new(RedirectPassthroughCountConstructorParams {
                    count: passthrough_count,
                })
                .map_err(|_| NpmRedirectLocalDetail::NpmrcParseFailed {
                    issue: NpmrcSyntaxIssueKind::PassthroughScopeCountExceeded,
                    line_number: Some(line_number),
                    byte_count: Some(byte_count),
                })?;
            if !settings
                .backup_and_passthrough()
                .admits_passthrough_count(validated_count)
            {
                return Err(NpmRedirectLocalDetail::NpmrcParseFailed {
                    issue: NpmrcSyntaxIssueKind::PassthroughScopeCountExceeded,
                    line_number: Some(line_number),
                    byte_count: Some(byte_count),
                });
            }
        }
    }

    let preserved_passthrough_count =
        RedirectPassthroughCount::try_new(RedirectPassthroughCountConstructorParams {
            count: passthrough_count,
        })
        .map_err(|_| NpmRedirectLocalDetail::NpmrcParseFailed {
            issue: NpmrcSyntaxIssueKind::PassthroughScopeCountExceeded,
            line_number: None,
            byte_count: Some(byte_count),
        })?;
    if !settings
        .backup_and_passthrough()
        .admits_passthrough_count(preserved_passthrough_count)
    {
        return Err(NpmRedirectLocalDetail::NpmrcParseFailed {
            issue: NpmrcSyntaxIssueKind::PassthroughScopeCountExceeded,
            line_number: None,
            byte_count: Some(byte_count),
        });
    }

    Ok(ParsedNpmrcSummary {
        preserved_passthrough_count,
    })
}

/// Preserves every user comment, `@scope:registry=...`, custom registry, and `_authToken`/proxy line verbatim while replacing or appending the managed loopback registry block and computing its deterministic [`MerkleRootProduct`].
pub(super) fn rewrite_npmrc(
    raw_bytes: &[u8],
    loopback_port: RedirectLoopbackPort,
    settings: &NpmRedirectSettings,
    digest_key: &SecretWrapper,
    root_form: RedirectPresentRootForm,
) -> Result<RewrittenNpmrc, NpmRedirectLocalDetail> {
    let _parsed = parse_npmrc(raw_bytes, settings)?;
    let text =
        std::str::from_utf8(raw_bytes).map_err(|_| NpmRedirectLocalDetail::NpmrcParseFailed {
            issue: NpmrcSyntaxIssueKind::InvalidUtf8,
            line_number: None,
            byte_count: Some(u64::try_from(raw_bytes.len()).unwrap_or(u64::MAX)),
        })?;

    let managed_line = format!("registry=http://127.0.0.1:{}/", loopback_port.get());
    let mut output = ZeroizingString::with_capacity(raw_bytes.len().saturating_add(128_usize));
    let mut in_managed_block = false;
    let mut wrote_managed_block = false;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed == NPMRC_MANAGED_BEGIN_MARKER {
            in_managed_block = true;
            if !wrote_managed_block {
                push_managed_block(&mut output, &managed_line);
                wrote_managed_block = true;
            }
            continue;
        }
        if trimmed == NPMRC_MANAGED_END_MARKER {
            in_managed_block = false;
            continue;
        }
        if in_managed_block {
            continue;
        }
        output.push_str(raw_line);
        output.push('\n');
    }

    if !wrote_managed_block {
        push_managed_block(&mut output, &managed_line);
    }

    let rewritten_bytes = output.into_zeroizing_bytes();
    let rewritten_len = u64::try_from(rewritten_bytes.as_slice().len()).unwrap_or(u64::MAX);
    if rewritten_len > settings.target_bounds().max_npmrc_file_bytes() {
        return Err(NpmRedirectLocalDetail::NpmrcWriteFailed {
            issue: NpmrcSyntaxIssueKind::FileExceedsMaxBytes,
        });
    }

    let (_applied_root, applied_root_product) =
        compute_npmrc_config_root(rewritten_bytes.as_slice(), digest_key, root_form)
            .map_err(NpmRedirectLocalDetail::RedirectDeclaration)?;

    Ok(RewrittenNpmrc {
        bytes: rewritten_bytes,
        applied_root_product,
    })
}

fn push_managed_block(output: &mut ZeroizingString, managed_line: &str) {
    output.push_str(NPMRC_MANAGED_BEGIN_MARKER);
    output.push('\n');
    output.push_str(managed_line);
    output.push('\n');
    output.push_str(NPMRC_MANAGED_END_MARKER);
    output.push('\n');
}

/// Computes a deterministic non-zero [`MerkleRoot`] and [`MerkleRootProduct`] commitment over raw `.npmrc` bytes under [`NPM_REDIRECT_CONFIG_ROOT_CUSTOMIZATION`].
pub(super) fn compute_npmrc_config_root(
    raw_bytes: &[u8],
    digest_key: &SecretWrapper,
    root_form: RedirectPresentRootForm,
) -> Result<(MerkleRoot, MerkleRootProduct), RedirectDeclarationError> {
    let digest = digest_key
        .keyed_digest(KeyedDigestParams {
            digest_key: digest_key.expose_secret_bytes(),
            customization: NPM_REDIRECT_CONFIG_ROOT_CUSTOMIZATION,
            context: raw_bytes,
        })
        .map_err(RedirectDeclarationError::SecretWrapper)?;
    let scheme_id = root_form.scheme_id();
    let mut bytes: [u8; MERKLE_ROOT_BYTE_LENGTH] = digest.bytes;
    if scheme_id == CommitmentSchemeId::Blake3Bao1k {
        bytes[32..64].fill(0_u8);
    }
    let active_len = match scheme_id {
        CommitmentSchemeId::CtMerkle512_4kV1 => MERKLE_ROOT_BYTE_LENGTH,
        CommitmentSchemeId::Blake3Bao1k => 32_usize,
    };
    if bytes[..active_len].iter().all(|b| *b == 0_u8) {
        bytes[0] = 1_u8;
    }
    let root = MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
        .map_err(RedirectDeclarationError::MerkleCommitment)?;
    let product = encode_present_root_product(root_form, root)?;
    Ok((root, product))
}

/// Encodes a validated present [`MerkleRoot`] into a [`MerkleRootProduct`] matching `root_form`.
pub(super) fn encode_present_root_product(
    root_form: RedirectPresentRootForm,
    root: MerkleRoot,
) -> Result<MerkleRootProduct, RedirectDeclarationError> {
    let view = match root_form {
        RedirectPresentRootForm::PlaintextPublicCtMerkle512 { .. } => {
            MerkleRootView::PlaintextPublic { root }
        }
        RedirectPresentRootForm::PlaintextKeyed { scheme_id, .. } => {
            MerkleRootView::PlaintextKeyed { scheme_id, root }
        }
    };
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: root_form.into_merkle_root_form(),
        view,
    })
    .map_err(RedirectDeclarationError::MerkleCommitment)
}

/// Encodes an absent [`MerkleRootProduct`] matching `root_form`'s codec.
pub(super) fn encode_absent_root_product(
    root_form: RedirectPresentRootForm,
) -> Result<MerkleRootProduct, RedirectDeclarationError> {
    MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: root_form.absent_merkle_root_form(),
        view: MerkleRootView::PlaintextAbsent,
    })
    .map_err(RedirectDeclarationError::MerkleCommitment)
}
