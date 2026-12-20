//! Implementations for `Caip10AccountId`, `Eip155Caip10AccountId`, `ChainPqCaip10AccountId`, and `Caip10AccountIdNarrowing`.

use std::fmt;

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdNarrowing, Caip2ChainNamespace, ChainPqCaip2ChainId,
    Eip155Caip2ChainId,
};

use super::interface::{
    CAIP10_HEX_PREFIX, CHAIN_PQ_CAIP10_HEX_BODY_BYTES, EVM_CAIP10_HEX_BODY_BYTES,
    MAX_CAIP10_ACCOUNT_ID_BYTES, MIN_CAIP10_ACCOUNT_ID_BYTES, WalletSigningProtocol,
};
use super::interface_account_scope::{
    Caip10AccountId, Caip10AccountIdConstructorParams, Caip10AccountIdNarrowing,
    Caip10AccountIdReturn, Caip10NarrowedParts, ChainPqCaip10AccountId,
    ChainPqCaip10AccountIdConstructorParams, ChainPqCaip10AccountIdReturn, Eip155Caip10AccountId,
    Eip155Caip10AccountIdConstructorParams, Eip155Caip10AccountIdReturn,
};
use super::interface_error::{InternalBytesReturn, WalletDeclarationError};

const LOWER_HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

fn encode_lowercase_hex(bytes: &[u8]) -> String {
    let cap = bytes.len().saturating_mul(2);
    let mut out = String::with_capacity(cap);
    for &byte in bytes {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F);
        out.push(char::from(LOWER_HEX_DIGITS[hi]));
        out.push(char::from(LOWER_HEX_DIGITS[lo]));
    }
    out
}

fn decode_lowercase_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'a'..=b'f' => byte.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

fn decode_strict_lowercase_hex(hex_body: &str, total_byte_len: usize) -> InternalBytesReturn {
    let raw = hex_body.as_bytes();
    if raw.len().checked_rem(2) != Some(0) {
        return Err(WalletDeclarationError::InvalidCaip10AccountSyntax {
            byte_length: total_byte_len,
        });
    }
    let byte_count = raw.len().checked_div(2).unwrap_or(0);
    let mut out = Vec::with_capacity(byte_count);
    for pair in raw.as_chunks::<2>().0 {
        let Some(hi) = decode_lowercase_hex_nibble(pair[0]) else {
            return Err(WalletDeclarationError::InvalidCaip10AccountSyntax {
                byte_length: total_byte_len,
            });
        };
        let Some(lo) = decode_lowercase_hex_nibble(pair[1]) else {
            return Err(WalletDeclarationError::InvalidCaip10AccountSyntax {
                byte_length: total_byte_len,
            });
        };
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn format_caip10_text(chain_id: &Caip2ChainId, principal_bytes: &[u8]) -> String {
    let hex = encode_lowercase_hex(principal_bytes);
    format!("{}:{CAIP10_HEX_PREFIX}{hex}", chain_id.as_caip2_text())
}

impl Caip10AccountId {
    /// Constructs a validated `CAIP-10` account binding enforcing namespace-to-principal-width parity and receipt integrity (`BS32`).
    pub fn try_new(params: Caip10AccountIdConstructorParams) -> Caip10AccountIdReturn {
        let expected_form = WalletSigningProtocol::for_caip2_namespace(params.chain_id.namespace())
            .principal_form();
        let actual_form = params.principal.form_descriptor();
        if actual_form != expected_form {
            return Err(WalletDeclarationError::Caip10PrincipalNamespaceMismatch {
                namespace: params.chain_id.namespace(),
                actual_principal_form: actual_form,
            });
        }
        let decoded = params
            .principal
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: expected_form,
            })
            .map_err(WalletDeclarationError::DeploymentIdentity)?;
        let (caip10_text, narrowed) = match (params.chain_id.clone().into_narrowing(), decoded) {
            (Caip2ChainIdNarrowing::Eip155(narrow_chain), PrincipalIdView::EvmBytes20(view)) => (
                format_caip10_text(&params.chain_id, &view.bytes),
                Caip10NarrowedParts::Eip155 {
                    chain_id: narrow_chain,
                    address_bytes: view.bytes,
                },
            ),
            (
                Caip2ChainIdNarrowing::ChainPq(narrow_chain),
                PrincipalIdView::ProtocolBytes64(view),
            ) => (
                format_caip10_text(&params.chain_id, &view.bytes),
                Caip10NarrowedParts::ChainPq {
                    chain_id: narrow_chain,
                    address_bytes: view.bytes,
                },
            ),
            (Caip2ChainIdNarrowing::Eip155(_), PrincipalIdView::ProtocolBytes64(_)) => {
                return Err(WalletDeclarationError::Caip10PrincipalNamespaceMismatch {
                    namespace: Caip2ChainNamespace::Eip155,
                    actual_principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                });
            }
            (Caip2ChainIdNarrowing::ChainPq(_), PrincipalIdView::EvmBytes20(_)) => {
                return Err(WalletDeclarationError::Caip10PrincipalNamespaceMismatch {
                    namespace: Caip2ChainNamespace::ChainPq,
                    actual_principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                });
            }
        };
        Ok(Self {
            chain_id: params.chain_id,
            principal: params.principal,
            caip10_text,
            narrowed,
        })
    }

    /// Parses untrusted canonical lowercase `<namespace>:<reference>:0x<hex>` `CAIP-10` text (`BS32`).
    pub fn try_from_caip10_text(caip10_text: &str) -> Caip10AccountIdReturn {
        let byte_length = caip10_text.len();
        if !(MIN_CAIP10_ACCOUNT_ID_BYTES..=MAX_CAIP10_ACCOUNT_ID_BYTES).contains(&byte_length) {
            return Err(WalletDeclarationError::Caip10LengthOutOfBounds {
                min_bytes: MIN_CAIP10_ACCOUNT_ID_BYTES,
                max_bytes: MAX_CAIP10_ACCOUNT_ID_BYTES,
                actual_bytes: byte_length,
            });
        }
        let mut parts = caip10_text.split(':');
        let (Some(ns_part), Some(ref_part), Some(account_part), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(WalletDeclarationError::InvalidCaip10AccountSyntax { byte_length });
        };
        let caip2_text = format!("{ns_part}:{ref_part}");
        let chain_id = Caip2ChainId::try_from_caip2_text(&caip2_text)
            .map_err(WalletDeclarationError::IntentAndVoucherForms)?;
        let Some(hex_body) = account_part.strip_prefix(CAIP10_HEX_PREFIX) else {
            return Err(WalletDeclarationError::InvalidCaip10AccountSyntax { byte_length });
        };
        let expected_hex_len = match chain_id.namespace() {
            Caip2ChainNamespace::Eip155 => EVM_CAIP10_HEX_BODY_BYTES,
            Caip2ChainNamespace::ChainPq => CHAIN_PQ_CAIP10_HEX_BODY_BYTES,
        };
        if hex_body.len() != expected_hex_len {
            return Err(WalletDeclarationError::InvalidCaip10AccountSyntax { byte_length });
        }
        let raw_bytes = decode_strict_lowercase_hex(hex_body, byte_length)?;
        let (principal, narrowed) = match chain_id.clone().into_narrowing() {
            Caip2ChainIdNarrowing::Eip155(narrow_chain) => {
                let bytes: [u8; EVM_PRINCIPAL_ID_BYTES] = raw_bytes.try_into().map_err(|_| {
                    WalletDeclarationError::InvalidCaip10AccountSyntax { byte_length }
                })?;
                let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes }),
                })
                .map_err(WalletDeclarationError::DeploymentIdentity)?;
                (
                    principal,
                    Caip10NarrowedParts::Eip155 {
                        chain_id: narrow_chain,
                        address_bytes: bytes,
                    },
                )
            }
            Caip2ChainIdNarrowing::ChainPq(narrow_chain) => {
                let bytes: [u8; BYTES64_IDENTIFIER_BYTES] = raw_bytes.try_into().map_err(|_| {
                    WalletDeclarationError::InvalidCaip10AccountSyntax { byte_length }
                })?;
                let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                    view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes }),
                })
                .map_err(WalletDeclarationError::DeploymentIdentity)?;
                (
                    principal,
                    Caip10NarrowedParts::ChainPq {
                        chain_id: narrow_chain,
                        address_bytes: bytes,
                    },
                )
            }
        };
        Ok(Self {
            chain_id,
            principal,
            caip10_text: caip10_text.to_owned(),
            narrowed,
        })
    }

    /// Consumes `self` into namespace-narrowed [`Caip10AccountIdNarrowing`] via one exhaustive match checking nothing again.
    #[must_use]
    pub fn into_narrowing(self) -> Caip10AccountIdNarrowing {
        match self.narrowed.clone() {
            Caip10NarrowedParts::Eip155 {
                chain_id,
                address_bytes,
            } => Caip10AccountIdNarrowing::Eip155(Eip155Caip10AccountId {
                chain_id,
                address_bytes,
                inner: self,
            }),
            Caip10NarrowedParts::ChainPq {
                chain_id,
                address_bytes,
            } => Caip10AccountIdNarrowing::ChainPq(ChainPqCaip10AccountId {
                chain_id,
                address_bytes,
                inner: self,
            }),
        }
    }

    /// Widens a narrowed [`Caip10AccountIdNarrowing`] losslessly back to [`Caip10AccountId`].
    #[must_use]
    pub fn from_narrowed(narrowed: Caip10AccountIdNarrowing) -> Self {
        match narrowed {
            Caip10AccountIdNarrowing::Eip155(eip155) => eip155.into_caip10_account_id(),
            Caip10AccountIdNarrowing::ChainPq(pq) => pq.into_caip10_account_id(),
        }
    }

    /// Returns the validated `CAIP-2` chain identifier of `self`.
    #[must_use]
    pub const fn chain_id(&self) -> &Caip2ChainId {
        &self.chain_id
    }

    /// Returns the `CAIP-2` chain namespace of `self`.
    #[must_use]
    pub const fn caip2_namespace(&self) -> Caip2ChainNamespace {
        self.chain_id.namespace()
    }

    /// Returns the validated `PrincipalId` of `self`.
    #[must_use]
    pub const fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Returns the principal width form descriptor of `self`.
    #[must_use]
    pub const fn principal_form(&self) -> PrincipalIdFormDescriptor {
        self.principal.form_descriptor()
    }

    /// Returns the canonical lowercase `CAIP-10` account text.
    #[must_use]
    pub fn as_caip10_text(&self) -> &str {
        &self.caip10_text
    }
}

impl TryFrom<&str> for Caip10AccountId {
    type Error = WalletDeclarationError;

    fn try_from(value: &str) -> Caip10AccountIdReturn {
        Self::try_from_caip10_text(value)
    }
}

impl fmt::Display for Caip10AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_caip10_text())
    }
}

impl Eip155Caip10AccountId {
    /// Constructs a validated `Base` `eip155` `CAIP-10` account binding, refusing all-zero `20`-byte addresses.
    pub fn try_new(params: Eip155Caip10AccountIdConstructorParams) -> Eip155Caip10AccountIdReturn {
        let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                bytes: params.address_bytes,
            }),
        })
        .map_err(WalletDeclarationError::DeploymentIdentity)?;
        let widened_chain = params.chain_id.clone().into_caip2_chain_id();
        let caip10_text = format_caip10_text(&widened_chain, &params.address_bytes);
        let narrowed = Caip10NarrowedParts::Eip155 {
            chain_id: params.chain_id.clone(),
            address_bytes: params.address_bytes,
        };
        Ok(Self {
            chain_id: params.chain_id,
            address_bytes: params.address_bytes,
            inner: Caip10AccountId {
                chain_id: widened_chain,
                principal,
                caip10_text,
                narrowed,
            },
        })
    }

    /// Returns the narrowed `Base` `eip155:<chain_id>` chain identifier.
    #[must_use]
    pub const fn chain_id(&self) -> &Eip155Caip2ChainId {
        &self.chain_id
    }

    /// Returns the non-zero `20`-byte EVM account address.
    #[must_use]
    pub const fn address_bytes(&self) -> &[u8; EVM_PRINCIPAL_ID_BYTES] {
        &self.address_bytes
    }

    /// Borrows the widened [`Caip10AccountId`].
    #[must_use]
    pub const fn as_caip10_account_id(&self) -> &Caip10AccountId {
        &self.inner
    }

    /// Widens `self` losslessly into [`Caip10AccountId`].
    #[must_use]
    pub fn into_caip10_account_id(self) -> Caip10AccountId {
        self.inner
    }

    /// Returns the canonical lowercase `CAIP-10` text.
    #[must_use]
    pub fn as_caip10_text(&self) -> &str {
        self.inner.as_caip10_text()
    }
}

impl fmt::Display for Eip155Caip10AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_caip10_text())
    }
}

impl ChainPqCaip10AccountId {
    /// Constructs a validated `Chain_PQ` `chainpq` `CAIP-10` account binding, refusing all-zero `64`-byte principals.
    pub fn try_new(
        params: ChainPqCaip10AccountIdConstructorParams,
    ) -> ChainPqCaip10AccountIdReturn {
        let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
            view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: params.address_bytes,
            }),
        })
        .map_err(WalletDeclarationError::DeploymentIdentity)?;
        let widened_chain = params.chain_id.clone().into_caip2_chain_id();
        let caip10_text = format_caip10_text(&widened_chain, &params.address_bytes);
        let narrowed = Caip10NarrowedParts::ChainPq {
            chain_id: params.chain_id.clone(),
            address_bytes: params.address_bytes,
        };
        Ok(Self {
            chain_id: params.chain_id,
            address_bytes: params.address_bytes,
            inner: Caip10AccountId {
                chain_id: widened_chain,
                principal,
                caip10_text,
                narrowed,
            },
        })
    }

    /// Returns the narrowed `Chain_PQ` `chainpq:<chain_id>` chain identifier.
    #[must_use]
    pub const fn chain_id(&self) -> &ChainPqCaip2ChainId {
        &self.chain_id
    }

    /// Returns the non-zero `64`-byte `Chain_PQ` account principal.
    #[must_use]
    pub const fn address_bytes(&self) -> &[u8; BYTES64_IDENTIFIER_BYTES] {
        &self.address_bytes
    }

    /// Borrows the widened [`Caip10AccountId`].
    #[must_use]
    pub const fn as_caip10_account_id(&self) -> &Caip10AccountId {
        &self.inner
    }

    /// Widens `self` losslessly into [`Caip10AccountId`].
    #[must_use]
    pub fn into_caip10_account_id(self) -> Caip10AccountId {
        self.inner
    }

    /// Returns the canonical lowercase `CAIP-10` text.
    #[must_use]
    pub fn as_caip10_text(&self) -> &str {
        self.inner.as_caip10_text()
    }
}

impl fmt::Display for ChainPqCaip10AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_caip10_text())
    }
}
