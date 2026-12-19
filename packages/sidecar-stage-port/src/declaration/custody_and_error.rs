//! Move-only single-use and multi-use custody carriers (`custody_mode`, `into_unconsumed_single_use_items`, form-descriptor-only `Debug`/`Display`, and `#[cfg(any(test, feature = "test-support"))]` constant-time `PartialEq`/`Eq`) for [`super`].

use std::fmt::{self, Debug, Display, Formatter};

#[cfg(any(test, feature = "test-support"))]
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
};
#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};

use super::interface::{
    KeyCustodyLifecycleMode, SidecarCapsuleCoinInput, SidecarDeploymentIdentityInput,
    SidecarEncapsulatedKeyInput, SidecarPieceGroupKeyInput, SidecarPieceGroupKeyOutput,
    SidecarUnconsumedSingleUseItem,
};

impl SidecarEncapsulatedKeyInput {
    /// Returns the [`KeyCustodyLifecycleMode`] of this encapsulated-key carrier.
    #[must_use]
    pub const fn custody_mode(&self) -> KeyCustodyLifecycleMode {
        match self {
            Self::MultiUseInMemory(_) => KeyCustodyLifecycleMode::MultiUseInMemory,
            Self::SingleUseMoveOnly(_) => KeyCustodyLifecycleMode::SingleUseMoveOnly,
        }
    }

    /// Consumes this carrier on pre-effect refusal, moving any unconsumed single-use wrapper into a recovery vector.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        match self {
            Self::MultiUseInMemory(_) => Vec::new(),
            Self::SingleUseMoveOnly(single_use) => {
                vec![SidecarUnconsumedSingleUseItem::EncapsulatedKey(single_use)]
            }
        }
    }
}

impl Debug for SidecarEncapsulatedKeyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MultiUseInMemory(inner) => f
                .debug_struct("SidecarEncapsulatedKeyInput::MultiUseInMemory")
                .field("form_descriptor", &inner.form_descriptor())
                .finish(),
            Self::SingleUseMoveOnly(inner) => f
                .debug_struct("SidecarEncapsulatedKeyInput::SingleUseMoveOnly")
                .field("form_descriptor", &inner.form_descriptor())
                .finish(),
        }
    }
}

impl Display for SidecarEncapsulatedKeyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MultiUseInMemory(inner) => write!(
                f,
                "SidecarEncapsulatedKeyInput(multi_use_in_memory:{})",
                inner.form_descriptor().name()
            ),
            Self::SingleUseMoveOnly(inner) => write!(
                f,
                "SidecarEncapsulatedKeyInput(single_use_move_only:{})",
                inner.form_descriptor().name()
            ),
        }
    }
}

impl SidecarPieceGroupKeyInput {
    /// Returns the [`KeyCustodyLifecycleMode`] of this piece-group-key input carrier.
    #[must_use]
    pub const fn custody_mode(&self) -> KeyCustodyLifecycleMode {
        match self {
            Self::MultiUseInMemory(_) => KeyCustodyLifecycleMode::MultiUseInMemory,
            Self::SingleUseMoveOnly(_) => KeyCustodyLifecycleMode::SingleUseMoveOnly,
        }
    }

    /// Consumes this carrier on pre-effect refusal, moving any unconsumed single-use wrapper into a recovery vector.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        match self {
            Self::MultiUseInMemory(_) => Vec::new(),
            Self::SingleUseMoveOnly(single_use) => {
                vec![SidecarUnconsumedSingleUseItem::PieceGroupKey(single_use)]
            }
        }
    }
}

impl Debug for SidecarPieceGroupKeyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MultiUseInMemory(inner) => f
                .debug_struct("SidecarPieceGroupKeyInput::MultiUseInMemory")
                .field("form_descriptor", &inner.form_descriptor())
                .finish(),
            Self::SingleUseMoveOnly(inner) => f
                .debug_struct("SidecarPieceGroupKeyInput::SingleUseMoveOnly")
                .field("form_descriptor", &inner.form_descriptor())
                .finish(),
        }
    }
}

impl Display for SidecarPieceGroupKeyInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MultiUseInMemory(inner) => write!(
                f,
                "SidecarPieceGroupKeyInput(multi_use_in_memory:{})",
                inner.form_descriptor().name()
            ),
            Self::SingleUseMoveOnly(inner) => write!(
                f,
                "SidecarPieceGroupKeyInput(single_use_move_only:{})",
                inner.form_descriptor().name()
            ),
        }
    }
}

impl SidecarPieceGroupKeyOutput {
    /// Returns the [`KeyCustodyLifecycleMode`] of this piece-group-key output carrier.
    #[must_use]
    pub const fn custody_mode(&self) -> KeyCustodyLifecycleMode {
        match self {
            Self::MultiUseInMemory(_) => KeyCustodyLifecycleMode::MultiUseInMemory,
            Self::SingleUseMoveOnly(_) => KeyCustodyLifecycleMode::SingleUseMoveOnly,
        }
    }

    /// Consumes this carrier, moving any single-use piece-group key into a recovery vector.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        match self {
            Self::MultiUseInMemory(_) => Vec::new(),
            Self::SingleUseMoveOnly(single_use) => {
                vec![SidecarUnconsumedSingleUseItem::PieceGroupKey(single_use)]
            }
        }
    }
}

impl Debug for SidecarPieceGroupKeyOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MultiUseInMemory(inner) => f
                .debug_struct("SidecarPieceGroupKeyOutput::MultiUseInMemory")
                .field("form_descriptor", &inner.form_descriptor())
                .finish(),
            Self::SingleUseMoveOnly(inner) => f
                .debug_struct("SidecarPieceGroupKeyOutput::SingleUseMoveOnly")
                .field("form_descriptor", &inner.form_descriptor())
                .finish(),
        }
    }
}

impl Display for SidecarPieceGroupKeyOutput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MultiUseInMemory(inner) => write!(
                f,
                "SidecarPieceGroupKeyOutput(multi_use_in_memory:{})",
                inner.form_descriptor().name()
            ),
            Self::SingleUseMoveOnly(inner) => write!(
                f,
                "SidecarPieceGroupKeyOutput(single_use_move_only:{})",
                inner.form_descriptor().name()
            ),
        }
    }
}

impl SidecarDeploymentIdentityInput {
    /// Returns the [`KeyCustodyLifecycleMode`] of this deployment-identifier carrier.
    #[must_use]
    pub const fn custody_mode(&self) -> KeyCustodyLifecycleMode {
        match self {
            Self::MultiUseInMemory(_) => KeyCustodyLifecycleMode::MultiUseInMemory,
            Self::SingleUseMoveOnly(_) => KeyCustodyLifecycleMode::SingleUseMoveOnly,
        }
    }

    /// Consumes this carrier on pre-effect refusal, moving any unconsumed single-use deployment allocation into a recovery vector.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        match self {
            Self::MultiUseInMemory(_) => Vec::new(),
            Self::SingleUseMoveOnly(single_use) => {
                vec![SidecarUnconsumedSingleUseItem::DeploymentIdentity(
                    single_use,
                )]
            }
        }
    }
}

impl Debug for SidecarDeploymentIdentityInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MultiUseInMemory(inner) => f
                .debug_struct("SidecarDeploymentIdentityInput::MultiUseInMemory")
                .field("form_descriptor", &inner.form_descriptor())
                .finish(),
            Self::SingleUseMoveOnly(inner) => f
                .debug_struct("SidecarDeploymentIdentityInput::SingleUseMoveOnly")
                .field("form_descriptor", &inner.form_descriptor())
                .finish(),
        }
    }
}

impl Display for SidecarDeploymentIdentityInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::MultiUseInMemory(inner) => write!(
                f,
                "SidecarDeploymentIdentityInput(multi_use_in_memory:{})",
                inner.form_descriptor().name()
            ),
            Self::SingleUseMoveOnly(inner) => write!(
                f,
                "SidecarDeploymentIdentityInput(single_use_move_only:{})",
                inner.form_descriptor().name()
            ),
        }
    }
}

impl SidecarCapsuleCoinInput {
    /// Returns the [`KeyCustodyLifecycleMode`] of this capsule-coin carrier.
    #[must_use]
    pub const fn custody_mode(&self) -> KeyCustodyLifecycleMode {
        match self {
            Self::ConfidentialSeed(_) => KeyCustodyLifecycleMode::MultiUseInMemory,
            Self::SingleUseEntropy(_) => KeyCustodyLifecycleMode::SingleUseMoveOnly,
        }
    }

    /// Consumes this carrier on pre-effect refusal, moving any unconsumed single-use entropy wrapper into a recovery vector.
    #[must_use]
    pub fn into_unconsumed_single_use_items(self) -> Vec<SidecarUnconsumedSingleUseItem> {
        match self {
            Self::ConfidentialSeed(_) => Vec::new(),
            Self::SingleUseEntropy(single_use) => {
                vec![SidecarUnconsumedSingleUseItem::CapsuleCoins(single_use)]
            }
        }
    }
}

impl Debug for SidecarCapsuleCoinInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfidentialSeed(secret) => f
                .debug_struct("SidecarCapsuleCoinInput::ConfidentialSeed")
                .field("secret", secret)
                .finish(),
            Self::SingleUseEntropy(wrapper) => f
                .debug_struct("SidecarCapsuleCoinInput::SingleUseEntropy")
                .field("wrapper", wrapper)
                .finish(),
        }
    }
}

impl Display for SidecarCapsuleCoinInput {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfidentialSeed(secret) => {
                write!(f, "SidecarCapsuleCoinInput(confidential_seed:{secret})")
            }
            Self::SingleUseEntropy(wrapper) => {
                write!(f, "SidecarCapsuleCoinInput(single_use_entropy:{wrapper})")
            }
        }
    }
}

impl SidecarUnconsumedSingleUseItem {
    /// Returns [`KeyCustodyLifecycleMode::SingleUseMoveOnly`] for every unconsumed single-use recovery item.
    #[must_use]
    pub const fn custody_mode(&self) -> KeyCustodyLifecycleMode {
        KeyCustodyLifecycleMode::SingleUseMoveOnly
    }
}

impl Debug for SidecarUnconsumedSingleUseItem {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncapsulatedKey(item) => f
                .debug_struct("SidecarUnconsumedSingleUseItem::EncapsulatedKey")
                .field("form_descriptor", &item.form_descriptor())
                .finish(),
            Self::PieceGroupKey(item) => f
                .debug_struct("SidecarUnconsumedSingleUseItem::PieceGroupKey")
                .field("form_descriptor", &item.form_descriptor())
                .finish(),
            Self::DeploymentIdentity(item) => f
                .debug_struct("SidecarUnconsumedSingleUseItem::DeploymentIdentity")
                .field("form_descriptor", &item.form_descriptor())
                .finish(),
            Self::CapsuleCoins(item) => f
                .debug_struct("SidecarUnconsumedSingleUseItem::CapsuleCoins")
                .field("wrapper", item)
                .finish(),
        }
    }
}

impl Display for SidecarUnconsumedSingleUseItem {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncapsulatedKey(item) => write!(
                f,
                "SidecarUnconsumedSingleUseItem(encapsulated_key:{})",
                item.form_descriptor().name()
            ),
            Self::PieceGroupKey(item) => write!(
                f,
                "SidecarUnconsumedSingleUseItem(piece_group_key:{})",
                item.form_descriptor().name()
            ),
            Self::DeploymentIdentity(item) => write!(
                f,
                "SidecarUnconsumedSingleUseItem(deployment_identity:{})",
                item.form_descriptor().name()
            ),
            Self::CapsuleCoins(item) => {
                write!(f, "SidecarUnconsumedSingleUseItem(capsule_coins:{item})")
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for SidecarEncapsulatedKeyInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (Self::MultiUseInMemory(a), Self::MultiUseInMemory(b)) => a.ct_eq(b),
            (Self::SingleUseMoveOnly(a), Self::SingleUseMoveOnly(b)) => a.ct_eq(b),
            (Self::MultiUseInMemory(_), Self::SingleUseMoveOnly(_))
            | (Self::SingleUseMoveOnly(_), Self::MultiUseInMemory(_)) => Choice::from(0_u8),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SidecarEncapsulatedKeyInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SidecarEncapsulatedKeyInput {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for SidecarPieceGroupKeyInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (Self::MultiUseInMemory(a), Self::MultiUseInMemory(b)) => a.ct_eq(b),
            (Self::SingleUseMoveOnly(a), Self::SingleUseMoveOnly(b)) => a.ct_eq(b),
            (Self::MultiUseInMemory(_), Self::SingleUseMoveOnly(_))
            | (Self::SingleUseMoveOnly(_), Self::MultiUseInMemory(_)) => Choice::from(0_u8),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SidecarPieceGroupKeyInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SidecarPieceGroupKeyInput {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for SidecarPieceGroupKeyOutput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (Self::MultiUseInMemory(a), Self::MultiUseInMemory(b)) => a.ct_eq(b),
            (Self::SingleUseMoveOnly(a), Self::SingleUseMoveOnly(b)) => a.ct_eq(b),
            (Self::MultiUseInMemory(_), Self::SingleUseMoveOnly(_))
            | (Self::SingleUseMoveOnly(_), Self::MultiUseInMemory(_)) => Choice::from(0_u8),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SidecarPieceGroupKeyOutput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SidecarPieceGroupKeyOutput {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for SidecarDeploymentIdentityInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (Self::MultiUseInMemory(a), Self::MultiUseInMemory(b)) => {
                let da = a.decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                });
                let db = b.decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                });
                match (da, db) {
                    (Ok(va), Ok(vb)) => va.bytes.ct_eq(&vb.bytes),
                    (Ok(_), Err(_)) | (Err(_), Ok(_)) | (Err(_), Err(_)) => {
                        Choice::from(u8::from(a == b))
                    }
                }
            }
            (Self::SingleUseMoveOnly(a), Self::SingleUseMoveOnly(b)) => a.ct_eq(b),
            (Self::MultiUseInMemory(_), Self::SingleUseMoveOnly(_))
            | (Self::SingleUseMoveOnly(_), Self::MultiUseInMemory(_)) => Choice::from(0_u8),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SidecarDeploymentIdentityInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SidecarDeploymentIdentityInput {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for SidecarCapsuleCoinInput {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (Self::ConfidentialSeed(a), Self::ConfidentialSeed(b)) => a.ct_eq(b),
            (Self::SingleUseEntropy(a), Self::SingleUseEntropy(b)) => a.ct_eq(b),
            (Self::ConfidentialSeed(_), Self::SingleUseEntropy(_))
            | (Self::SingleUseEntropy(_), Self::ConfidentialSeed(_)) => Choice::from(0_u8),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SidecarCapsuleCoinInput {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SidecarCapsuleCoinInput {}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for SidecarUnconsumedSingleUseItem {
    fn ct_eq(&self, other: &Self) -> Choice {
        match (self, other) {
            (Self::EncapsulatedKey(a), Self::EncapsulatedKey(b)) => a.ct_eq(b),
            (Self::PieceGroupKey(a), Self::PieceGroupKey(b)) => a.ct_eq(b),
            (Self::DeploymentIdentity(a), Self::DeploymentIdentity(b)) => a.ct_eq(b),
            (Self::CapsuleCoins(a), Self::CapsuleCoins(b)) => a.ct_eq(b),
            (
                Self::EncapsulatedKey(_),
                Self::PieceGroupKey(_) | Self::DeploymentIdentity(_) | Self::CapsuleCoins(_),
            )
            | (
                Self::PieceGroupKey(_),
                Self::EncapsulatedKey(_) | Self::DeploymentIdentity(_) | Self::CapsuleCoins(_),
            )
            | (
                Self::DeploymentIdentity(_),
                Self::EncapsulatedKey(_) | Self::PieceGroupKey(_) | Self::CapsuleCoins(_),
            )
            | (
                Self::CapsuleCoins(_),
                Self::EncapsulatedKey(_) | Self::PieceGroupKey(_) | Self::DeploymentIdentity(_),
            ) => Choice::from(0_u8),
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for SidecarUnconsumedSingleUseItem {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for SidecarUnconsumedSingleUseItem {}
