use alloy::primitives::{Address, B256, Bytes, FixedBytes, Signature, U256};
use alloy::sol_types::SolCall;

use broadcaster_core::contracts::executor::{execute_signing_hash, is_executor_signature};
use broadcaster_core::contracts::railgun::{
    ActionData, Call, RelayAdapt7702, TokenTransfer, Transaction,
};
use broadcaster_core::crypto::poseidon::poseidon;
use broadcaster_core::crypto::railgun::{AddressData, ViewingKeyData};
use broadcaster_core::notes::Note;
use broadcaster_core::tree::TREE_DEPTH;
use broadcaster_core::utxo::Utxo;
use merkletree::tree::MerkleProof;

use crate::keys::RailgunSpendSigner;

use super::{BuildError, PreTransactionPoiError, compute_railgun_txid_from_public_inputs};

pub const UNRELAYED_ADAPT_PARAMS: FixedBytes<32> = FixedBytes::ZERO;

/// Maximum number of UTXOs that can be used as inputs in a single transaction.
pub const MAX_CIRCUIT_INPUTS: usize = 13;

/// Maximum total inputs to the signature hash (inputs + outputs + 2 for root and bound params).
pub const MAX_SIGNATURE_INPUTS: usize = 16;

/// Maximum number of inner Railgun transactions to include in one outer call.
pub const MAX_BATCH_TRANSACTIONS: usize = 8;

#[derive(Debug, Clone)]
pub struct TransactionCall {
    pub to: Address,
    pub data: Bytes,
}

/// The executor identity fixed before quoting and private proof generation.
///
/// `execution_nonce` is contract storage state, separate from the outer sender
/// and delegation authority's Ethereum account nonces. Wallet owners admit the
/// delegate profile and reconcile all nonce state before signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutorContext {
    pub chain_id: u64,
    pub executor: Address,
    pub delegate: Address,
    pub execution_nonce: U256,
}

impl ExecutorContext {
    fn decode_prepared_call(
        &self,
        call: &TransactionCall,
    ) -> Result<RelayAdapt7702::executeCall, BuildError> {
        let decoded = RelayAdapt7702::executeCall::abi_decode(&call.data)
            .map_err(|_| BuildError::InvalidExecutorCall)?;
        if call.to != self.executor
            || decoded._nonce != self.execution_nonce
            || !decoded._signature.is_empty()
            || !decoded._actionData.requireSuccess
            || decoded._transactions.is_empty()
            || decoded._transactions.iter().any(|transaction| {
                transaction.boundParams.chainID != self.chain_id
                    || transaction.boundParams.adaptContract != self.executor
                    || transaction.boundParams.adaptParams != UNRELAYED_ADAPT_PARAMS
            })
        {
            return Err(BuildError::InvalidExecutorCall);
        }
        Ok(decoded)
    }

    /// Hash a proved, unsigned call for signing under the wallet's spend grant.
    pub fn signing_hash(&self, call: &TransactionCall) -> Result<B256, BuildError> {
        let decoded = self.decode_prepared_call(call)?;
        Ok(execute_signing_hash(
            &decoded._transactions,
            &decoded._actionData,
            self.execution_nonce,
            self.chain_id,
            self.executor,
        ))
    }

    /// Attach the owner's signature after proofs, without changing the prepared payload.
    /// The wallet must persist the issued payload identity before handing off this call.
    pub fn authorize_call(
        &self,
        call: &TransactionCall,
        signature: Signature,
    ) -> Result<TransactionCall, BuildError> {
        let signing_hash = self.signing_hash(call)?;
        if !is_executor_signature(&signature, &signing_hash, self.executor) {
            return Err(BuildError::InvalidExecutorSignature);
        }
        let mut decoded = self.decode_prepared_call(call)?;
        decoded._signature = signature.as_bytes().into();
        Ok(TransactionCall {
            to: self.executor,
            data: decoded.abi_encode().into(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeExecution {
    Direct(Address),
    Executor(ExecutorContext),
}

impl CompositeExecution {
    #[must_use]
    pub const fn account(self) -> Address {
        match self {
            Self::Direct(account) => account,
            Self::Executor(context) => context.executor,
        }
    }
}

/// The adapter a composite request settles through when its plan needs one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeAdapter {
    Executor(ExecutorContext),
}

#[derive(Debug, Clone)]
pub struct InputWitness {
    pub utxo: Utxo,
    pub merkle_proof: MerkleProof,
}

#[derive(Debug, Clone)]
pub struct TransactionPlanChunk {
    pub tree_number: u32,
    pub merkle_root: U256,
    pub inputs: Vec<InputWitness>,
    pub outputs: Vec<Note>,
    pub has_unshield: bool,
    pub public_inputs: PublicInputs,
    pub private_inputs: PrivateInputs,
    pub signature: [U256; 3],
}

impl TransactionPlanChunk {
    #[must_use]
    pub fn railgun_txid(&self) -> U256 {
        compute_railgun_txid_from_public_inputs(&self.public_inputs)
    }

    #[must_use]
    pub const fn private_output_count(&self) -> Option<usize> {
        if self.has_unshield {
            self.outputs.len().checked_sub(1)
        } else {
            Some(self.outputs.len())
        }
    }

    pub(super) fn private_output_count_for_poi(&self) -> Result<usize, PreTransactionPoiError> {
        let private_output_count = if self.has_unshield {
            self.public_inputs
                .commitments_out
                .len()
                .checked_sub(1)
                .ok_or(PreTransactionPoiError::MissingPrivateOutputBeforeUnshield)?
        } else {
            self.public_inputs.commitments_out.len()
        };
        if self.private_inputs.npk_out.len() < private_output_count
            || self.private_inputs.value_out.len() < private_output_count
        {
            return Err(PreTransactionPoiError::OutputCountMismatch {
                expected: private_output_count,
                got: self
                    .private_inputs
                    .npk_out
                    .len()
                    .min(self.private_inputs.value_out.len()),
            });
        }
        Ok(private_output_count)
    }
}

#[derive(Debug, Clone)]
pub struct UnshieldPlan {
    pub call: TransactionCall,
    pub tree_number: u32,
    pub merkle_root: U256,
    pub inputs: Vec<InputWitness>,
    pub outputs: Vec<Note>,
    pub chunks: Vec<TransactionPlanChunk>,
    pub broadcaster_fee_note: Option<Note>,
    pub unshield_note: Note,
    pub unshield_notes: Vec<Note>,
    pub change_note: Option<Note>,
    pub public_inputs: PublicInputs,
    pub private_inputs: PrivateInputs,
    pub signature: [U256; 3],
}

#[derive(Debug, Clone)]
pub struct CompositeUnshieldPlan {
    /// Executor calls are unsigned until `ExecutorContext::authorize_call` succeeds.
    pub call: TransactionCall,
    pub inputs: Vec<InputWitness>,
    pub outputs: Vec<Note>,
    pub chunks: Vec<TransactionPlanChunk>,
    pub broadcaster_fee_note: Option<Note>,
    pub unshield_outputs: Vec<CompositeUnshieldPlannedOutput>,
    pub leg_metadata: Vec<CompositeUnshieldLegMetadata>,
    pub private_output_roles: Vec<CompositePrivateOutputRole>,
    pub action_data: Option<ActionData>,
    pub shape: CompositePlanShape,
}

#[derive(Debug, Clone)]
pub struct MixedPrivateActionPlan {
    /// Executor calls are unsigned until `ExecutorContext::authorize_call` succeeds.
    pub call: TransactionCall,
    pub inputs: Vec<InputWitness>,
    pub outputs: Vec<Note>,
    pub chunks: Vec<TransactionPlanChunk>,
    pub private_outputs: Vec<MixedPrivatePlannedOutput>,
    pub public_outputs: Vec<MixedPublicPlannedOutput>,
    pub action_data: Option<ActionData>,
    pub selected_inputs: Vec<SelectedInputIdentity>,
    pub shape: CompositePlanShape,
}

#[derive(Debug, Clone)]
pub struct SendPlan {
    pub call: TransactionCall,
    pub tree_number: u32,
    pub merkle_root: U256,
    pub inputs: Vec<InputWitness>,
    pub outputs: Vec<Note>,
    pub chunks: Vec<TransactionPlanChunk>,
    pub broadcaster_fee_note: Option<Note>,
    pub recipient_note: Note,
    pub recipient_notes: Vec<Note>,
    pub change_note: Option<Note>,
    pub public_inputs: PublicInputs,
    pub private_inputs: PrivateInputs,
    pub signature: [U256; 3],
}

#[derive(Debug, Clone)]
pub struct TransactPlan {
    pub call: TransactionCall,
    pub tree_number: u32,
    pub merkle_root: U256,
    pub inputs: Vec<InputWitness>,
    pub outputs: Vec<Note>,
    pub public_inputs: PublicInputs,
    pub private_inputs: PrivateInputs,
    pub signature: [U256; 3],
}

impl UnshieldPlan {
    #[must_use]
    pub const fn transaction_count(&self) -> usize {
        self.chunks.len()
    }

    #[must_use]
    pub const fn input_count(&self) -> usize {
        self.inputs.len()
    }

    #[must_use]
    pub const fn private_output_count(&self) -> usize {
        self.outputs.len()
    }

    #[must_use]
    pub const fn public_output_count(&self) -> usize {
        self.unshield_notes.len()
    }

    #[must_use]
    pub fn unshield_amount(&self) -> U256 {
        self.unshield_notes
            .iter()
            .fold(U256::ZERO, |sum, note| sum + note.value)
    }
}

impl SendPlan {
    #[must_use]
    pub const fn transaction_count(&self) -> usize {
        self.chunks.len()
    }

    #[must_use]
    pub const fn input_count(&self) -> usize {
        self.inputs.len()
    }

    #[must_use]
    pub const fn private_output_count(&self) -> usize {
        self.outputs.len()
    }

    #[must_use]
    pub const fn public_output_count(&self) -> usize {
        0
    }

    #[must_use]
    pub fn send_amount(&self) -> U256 {
        self.recipient_notes
            .iter()
            .fold(U256::ZERO, |sum, note| sum + note.value)
    }
}

#[derive(Debug, Clone)]
pub struct PublicInputs {
    pub merkle_root: U256,
    pub bound_params_hash: U256,
    pub nullifiers: Vec<U256>,
    pub commitments_out: Vec<U256>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct PrivateInputs {
    pub token_address: U256,
    pub random_in: Vec<U256>,
    pub value_in: Vec<U256>,
    pub path_elements: Vec<U256>,
    pub leaves_indices: Vec<U256>,
    pub value_out: Vec<U256>,
    pub public_key: [U256; 2],
    pub npk_out: Vec<U256>,
    pub nullifying_key: U256,
}

impl std::fmt::Debug for PrivateInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrivateInputs(<redacted>)")
    }
}

impl PublicInputs {
    #[must_use]
    pub fn from_parts(
        merkle_root: U256,
        bound_params_hash: U256,
        nullifiers: Vec<U256>,
        outputs: &[Note],
    ) -> Self {
        let commitments_out = outputs.iter().map(Note::commitment).collect();
        Self {
            merkle_root,
            bound_params_hash,
            nullifiers,
            commitments_out,
        }
    }

    #[must_use]
    pub fn from_transaction(
        merkle_root: U256,
        transaction: &Transaction,
        outputs: &[Note],
    ) -> Self {
        let bound_params_hash = transaction.boundParams.hash();
        let nullifiers = transaction
            .nullifiers
            .iter()
            .map(|value| U256::from_be_bytes(value.0))
            .collect();
        Self::from_parts(merkle_root, bound_params_hash, nullifiers, outputs)
    }

    #[must_use]
    pub fn signature_message(&self) -> Vec<U256> {
        let mut inputs = Vec::with_capacity(2 + self.nullifiers.len() + self.commitments_out.len());
        inputs.push(self.merkle_root);
        inputs.push(self.bound_params_hash);
        inputs.extend_from_slice(&self.nullifiers);
        inputs.extend_from_slice(&self.commitments_out);
        inputs
    }

    #[must_use]
    pub fn signature(&self, signer: &impl RailgunSpendSigner) -> [U256; 3] {
        let msg = poseidon(self.signature_message());
        signer.sign_spend_message(msg)
    }
}

impl PrivateInputs {
    #[must_use]
    pub fn from_inputs(
        token_address: Address,
        inputs: &[InputWitness],
        outputs: &[Note],
        viewing: &ViewingKeyData,
        signer: &impl RailgunSpendSigner,
    ) -> Self {
        let token_address = U256::from_be_slice(token_address.as_slice());
        let mut path_elements = Vec::with_capacity(inputs.len() * TREE_DEPTH);
        let mut random_in = Vec::with_capacity(inputs.len());
        let mut value_in = Vec::with_capacity(inputs.len());
        let mut leaves_indices = Vec::with_capacity(inputs.len());

        for input in inputs {
            random_in.push(U256::from_be_slice(&input.utxo.note.random));
            value_in.push(input.utxo.note.value);
            leaves_indices.push(U256::from(input.utxo.position));
            path_elements.extend_from_slice(&input.merkle_proof.path_elements);
        }

        let value_out = outputs.iter().map(|note| note.value).collect();
        let npk_out = outputs.iter().map(|note| note.npk).collect();

        Self {
            token_address,
            random_in,
            value_in,
            path_elements,
            leaves_indices,
            value_out,
            public_key: signer.spending_public_key(),
            npk_out,
            nullifying_key: viewing.nullifying_key,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeUnshieldRecipient {
    Public(Address),
    RelayAdapt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeUnshieldLegRole {
    Primary,
    NativeTopUp,
    WrappedNativeOutput,
    SponsoredWrappedNative,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositeUnshieldLeg {
    pub token_address: Address,
    pub amount: U256,
    pub recipient: CompositeUnshieldRecipient,
    pub role: CompositeUnshieldLegRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeRelayActionToken {
    Erc20(Address),
    BaseNative,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeRelayAction {
    UnwrapBase {
        amount: U256,
    },
    Transfer {
        token: CompositeRelayActionToken,
        recipient: Address,
        amount: U256,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositeRelayActions {
    pub min_gas_limit: U256,
    pub calls: Vec<CompositeRelayAction>,
}

#[derive(Debug, Clone)]
pub struct CompositeUnshieldRequest {
    pub adapter: Option<CompositeAdapter>,
    pub legs: Vec<CompositeUnshieldLeg>,
    pub relay_actions: Option<CompositeRelayActions>,
    pub broadcaster_fee: Option<BroadcasterFeeOutput>,
    pub min_gas_price: u128,
    pub verify_proof: bool,
    pub spend_up_to: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MixedPrivateSendRole {
    Primary,
    Other,
    /// A private send that pays a broadcaster fee; its note is annotated as a
    /// broadcaster fee.
    BroadcasterFee,
}

#[derive(Debug, Clone, Copy)]
pub struct MixedPrivateSend {
    pub token_address: Address,
    pub amount: U256,
    pub recipient: AddressData,
    pub role: MixedPrivateSendRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SelectedInputIdentity {
    pub tree: u32,
    pub position: u64,
}

impl SelectedInputIdentity {
    #[must_use]
    pub const fn from_utxo(utxo: &Utxo) -> Self {
        Self {
            tree: utxo.tree,
            position: utxo.position,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MixedPrivateActionRebuildConstraint {
    pub selected_inputs: Vec<SelectedInputIdentity>,
    pub expected_shape: CompositePlanShape,
}

#[derive(Debug, Clone)]
pub struct MixedPrivateActionRequest {
    pub adapter: Option<CompositeAdapter>,
    /// Reviewed calls for an executor operation, authenticated after proof generation.
    /// Requires executor context and cannot be combined with legacy helper actions.
    pub executor_calls: Vec<Call>,
    pub private_sends: Vec<MixedPrivateSend>,
    pub public_unshields: Vec<CompositeUnshieldLeg>,
    pub relay_actions: Option<CompositeRelayActions>,
    pub min_gas_price: u128,
    pub verify_proof: bool,
    pub spend_up_to: bool,
    pub rebuild: Option<MixedPrivateActionRebuildConstraint>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositePlanShape {
    pub execution: CompositeExecution,
    pub transaction_count: usize,
    pub input_count: usize,
    pub private_output_count: usize,
    pub public_output_count: usize,
    pub relay_call_count: usize,
    pub uses_relay_adapt: bool,
}

/// Counts that fix one Railgun transaction's ABI encoding length before proving.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransactionShape {
    /// Nullifier count.
    pub input_count: usize,
    /// Commitment count, including an unshield output.
    pub output_count: usize,
    /// Whether the last output is an unshield, which carries no commitment ciphertext.
    pub has_unshield: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MixedPrivateActionPreview {
    pub selected_inputs: Vec<SelectedInputIdentity>,
    pub shape: CompositePlanShape,
    /// Per-transaction shapes in build order.
    pub transactions: Vec<TransactionShape>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositeUnshieldLegMetadata {
    pub leg_index: usize,
    pub token_address: Address,
    pub requested_amount: U256,
    pub recipient: CompositeUnshieldRecipient,
    pub role: CompositeUnshieldLegRole,
    pub transaction_indices: Vec<usize>,
}

#[derive(Debug, Clone)]
pub struct CompositeUnshieldPlannedOutput {
    pub leg_index: usize,
    pub transaction_index: usize,
    pub output_index: usize,
    pub token_address: Address,
    pub amount: U256,
    pub recipient: CompositeUnshieldRecipient,
    pub role: CompositeUnshieldLegRole,
    pub note: Note,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MixedPrivateOutputRole {
    Recipient(MixedPrivateSendRole),
    Change,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MixedPrivateOutputSource {
    Send(usize),
    PublicUnshield(usize),
}

#[derive(Debug, Clone)]
pub struct MixedPrivatePlannedOutput {
    pub source: MixedPrivateOutputSource,
    pub transaction_index: usize,
    pub output_index: usize,
    pub token_address: Address,
    pub amount: U256,
    pub role: MixedPrivateOutputRole,
    pub note: Note,
}

#[derive(Debug, Clone)]
pub struct MixedPublicPlannedOutput {
    pub unshield_index: usize,
    pub transaction_index: usize,
    pub output_index: usize,
    pub token_address: Address,
    pub amount: U256,
    pub recipient: CompositeUnshieldRecipient,
    pub role: CompositeUnshieldLegRole,
    pub note: Note,
}

impl MixedPrivatePlannedOutput {
    #[must_use]
    pub const fn persist_for_pending_output_poi(&self) -> bool {
        true
    }
}

impl MixedPublicPlannedOutput {
    #[must_use]
    pub const fn persist_for_pending_output_poi(&self) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositePrivateOutputRoleKind {
    BroadcasterFee,
    Change,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompositePrivateOutputRole {
    pub chunk_index: usize,
    pub output_index: usize,
    pub role: CompositePrivateOutputRoleKind,
    pub token_address: Address,
}

#[derive(Debug, Clone, Copy)]
pub struct BroadcasterFeeOutput {
    pub recipient: AddressData,
    pub token_address: Address,
    pub amount: U256,
}

#[derive(Debug, Clone, Copy)]
pub struct UnshieldRequest {
    pub token_address: Address,
    pub amount: U256,
    pub recipient: Address,
    pub verify_proof: bool,
    pub spend_up_to: bool,
    pub broadcaster_fee: Option<BroadcasterFeeOutput>,
    pub min_gas_price: u128,
}

#[derive(Debug, Clone, Copy)]
pub struct SendRequest {
    pub token_address: Address,
    pub amount: U256,
    pub recipient: AddressData,
    pub verify_proof: bool,
    pub spend_up_to: bool,
    pub broadcaster_fee: Option<BroadcasterFeeOutput>,
    pub min_gas_price: u128,
}

impl UnshieldRequest {
    pub(super) fn same_token_broadcaster_fee(self) -> Option<BroadcasterFeeOutput> {
        self.broadcaster_fee
            .filter(|fee| fee.token_address == self.token_address)
    }

    pub(super) fn different_token_broadcaster_fee(self) -> Option<BroadcasterFeeOutput> {
        self.broadcaster_fee
            .filter(|fee| fee.token_address != self.token_address)
    }

    pub(super) fn fee_amount(self) -> U256 {
        self.same_token_broadcaster_fee()
            .map_or(U256::ZERO, |fee| fee.amount)
    }

    pub(super) fn target_amount(self) -> U256 {
        self.amount + self.fee_amount()
    }

    pub(super) fn base_output_count(self) -> usize {
        1 + usize::from(self.same_token_broadcaster_fee().is_some())
    }
}

impl CompositeUnshieldRecipient {
    pub(super) const fn unshield_to(self, relay_adapt_contract: Address) -> Address {
        match self {
            Self::Public(recipient) => recipient,
            Self::RelayAdapt => relay_adapt_contract,
        }
    }

    #[must_use]
    pub const fn uses_relay_adapt(self) -> bool {
        matches!(self, Self::RelayAdapt)
    }
}

impl CompositeRelayActionToken {
    #[must_use]
    pub const fn token_address(self) -> Address {
        match self {
            Self::Erc20(address) => address,
            Self::BaseNative => Address::ZERO,
        }
    }

    #[must_use]
    pub(super) const fn transfer(self, recipient: Address, amount: U256) -> TokenTransfer {
        match self {
            Self::Erc20(token_address) => TokenTransfer::erc20(token_address, recipient, amount),
            Self::BaseNative => TokenTransfer::base_native(recipient, amount),
        }
    }
}

impl CompositeRelayActions {
    /// Build canonical require-success action data for these `RelayAdapt` calls.
    pub fn action_data(
        &self,
        relay_adapt_contract: Address,
        random: FixedBytes<31>,
    ) -> Result<ActionData, BuildError> {
        let mut calls = Vec::with_capacity(self.calls.len());
        for action in &self.calls {
            match *action {
                CompositeRelayAction::UnwrapBase { amount } => {
                    if amount.is_zero() {
                        return Err(BuildError::InvalidRelayAdaptActionAmount);
                    }
                    calls.push(ActionData::unwrap_base_call(relay_adapt_contract, amount));
                }
                CompositeRelayAction::Transfer {
                    token,
                    recipient,
                    amount,
                } => {
                    if amount.is_zero() {
                        return Err(BuildError::InvalidRelayAdaptActionAmount);
                    }
                    calls.push(ActionData::transfer_call(
                        relay_adapt_contract,
                        vec![token.transfer(recipient, amount)],
                    ));
                }
            }
        }

        Ok(ActionData::require_success(
            random,
            self.min_gas_limit,
            calls,
        ))
    }
}

impl SendRequest {
    pub(super) fn same_token_broadcaster_fee(self) -> Option<BroadcasterFeeOutput> {
        self.broadcaster_fee
            .filter(|fee| fee.token_address == self.token_address)
    }

    pub(super) fn different_token_broadcaster_fee(self) -> Option<BroadcasterFeeOutput> {
        self.broadcaster_fee
            .filter(|fee| fee.token_address != self.token_address)
    }

    pub(super) fn fee_amount(self) -> U256 {
        self.same_token_broadcaster_fee()
            .map_or(U256::ZERO, |fee| fee.amount)
    }

    pub(super) fn target_amount(self) -> U256 {
        self.amount + self.fee_amount()
    }

    pub(super) fn base_output_count(self) -> usize {
        1 + usize::from(self.same_token_broadcaster_fee().is_some())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnshieldSelectionInfo {
    pub total: U256,
    pub input_count: usize,
    pub transaction_count: usize,
    pub private_output_count: usize,
    pub public_output_count: usize,
    pub max_spendable: U256,
    /// One entry per transaction that publishes an unshield, in batch order.
    /// Private sends and fee-only transactions have none.
    pub planned_unshields: Vec<PlannedUnshield>,
}

/// The unshield one payment transaction publishes: its value leaves the pool
/// and `change` returns to the wallet as a private note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedUnshield {
    pub tree: u32,
    pub inputs: Vec<SelectedInputIdentity>,
    pub value: U256,
    pub change: U256,
}

#[derive(Debug, Clone)]
pub struct TransactionBuilder {
    pub chain_type: u8,
    pub chain_id: u64,
    pub railgun_contract: Address,
}
