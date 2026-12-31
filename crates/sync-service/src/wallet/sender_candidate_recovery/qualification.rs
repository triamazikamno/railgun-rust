//! Qualifying a sender candidate against its public TXID rows and the wallet's UTXOs.

use std::collections::{BTreeSet, HashMap};

use crate::txid_cache::TxidPublicCacheTransaction;
use crate::types::PublicDataPlaneEpoch;
use crate::wallet::output_poi_recovery::{
    PublicCacheTxidRefreshRequest, refresh_public_txid_cache,
};
use crate::wallet::{
    FixedBytes, Note, OutputPoiRecoveryRequest, PublicTxidCacheKey, PublicTxidTransaction,
    SenderTransactionCandidate, SenderTransactionCandidateSpend, TREE_LEAF_COUNT,
    TxidPublicCacheError, U256, Utxo, UtxoCommitmentKind, WalletUtxo, debug, warn,
};

use super::{
    QualifiedSenderTransaction, SenderCandidatePublicDataFence, SenderCandidateRecoveryReport,
};

async fn refresh_sender_candidate_public_txid_cache(
    request: &OutputPoiRecoveryRequest<'_>,
    cache_key: &PublicTxidCacheKey,
    refreshed: &mut Option<bool>,
) -> bool {
    if let Some(refreshed) = *refreshed {
        refreshed
    } else {
        let result = refresh_public_txid_cache(PublicCacheTxidRefreshRequest {
            public_data_plane: request.public_data_plane,
            cfg: request.cfg,
            poi_client: request.poi_client,
            http_client: request.http_client,
            private_poi: request.private_poi,
            indexed_artifact_source: request.indexed_artifact_source,
            cache_key: cache_key.clone(),
        })
        .await
        .is_ok();
        *refreshed = Some(result);
        result
    }
}

pub(super) struct QualifiedSenderCandidate {
    pub(super) qualified: Vec<QualifiedSenderTransaction>,
    pub(super) public_data_fence: SenderCandidatePublicDataFence,
    pub(super) data_epoch: PublicDataPlaneEpoch,
}

/// Why public rows do not yet qualify a candidate; each maps to one report category.
#[derive(Debug, Clone, Copy)]
pub(super) enum SenderCandidateQualificationPending {
    AwaitingPublicTxidData,
    Retrying,
    NeedsAttention,
}

impl SenderCandidateQualificationPending {
    pub(super) const fn record(self, report: &mut SenderCandidateRecoveryReport, count: u64) {
        let counter = match self {
            Self::AwaitingPublicTxidData => &mut report.awaiting_public_txid_data,
            Self::Retrying => &mut report.retrying,
            Self::NeedsAttention => &mut report.needs_attention,
        };
        *counter = counter.saturating_add(count);
    }
}

pub(super) async fn qualify_sender_candidate_from_public_rows(
    request: &OutputPoiRecoveryRequest<'_>,
    candidate: &SenderTransactionCandidate,
    cache_key: &PublicTxidCacheKey,
    refreshed: &mut Option<bool>,
) -> Result<QualifiedSenderCandidate, SenderCandidateQualificationPending> {
    // A cached row can be wrong after a reorg, and a full unshield shows no mismatch to react to.
    if request.force_retry {
        refresh_sender_candidate_public_txid_cache(request, cache_key, refreshed).await;
    }
    let mut data_epoch = request.public_data_plane.current_epoch();
    let mut rows = request
        .public_data_plane
        .txid_transactions_for_outer_hash_with_authority(cache_key, candidate.source.tx_hash);
    if matches!(&rows, Ok((rows, _)) if rows.is_empty())
        || matches!(&rows, Err(TxidPublicCacheError::CacheNotReady { .. }))
    {
        if !refresh_sender_candidate_public_txid_cache(request, cache_key, refreshed).await {
            return Err(SenderCandidateQualificationPending::Retrying);
        }
        data_epoch = request.public_data_plane.current_epoch();
        rows = request
            .public_data_plane
            .txid_transactions_for_outer_hash_with_authority(cache_key, candidate.source.tx_hash);
    }
    let (mut rows, mut authority) = match rows {
        Ok((rows, _authority)) if rows.is_empty() => {
            return Err(SenderCandidateQualificationPending::AwaitingPublicTxidData);
        }
        Ok((rows, authority)) => (rows, authority),
        Err(TxidPublicCacheError::CacheNotReady { .. }) => {
            return Err(SenderCandidateQualificationPending::AwaitingPublicTxidData);
        }
        Err(_) => return Err(SenderCandidateQualificationPending::Retrying),
    };
    let mut qualification = qualify_sender_candidate(
        candidate,
        request.wallet_utxos,
        &request.cfg.scan_keys,
        rows.clone(),
    );
    if matches!(qualification, Ok(None)) && refreshed.is_none() {
        if !refresh_sender_candidate_public_txid_cache(request, cache_key, refreshed).await {
            return Err(SenderCandidateQualificationPending::Retrying);
        }
        data_epoch = request.public_data_plane.current_epoch();
        (rows, authority) = match request
            .public_data_plane
            .txid_transactions_for_outer_hash_with_authority(cache_key, candidate.source.tx_hash)
        {
            Ok((rows, authority)) if !rows.is_empty() => (rows, authority),
            Ok(_) | Err(TxidPublicCacheError::CacheNotReady { .. }) => {
                return Err(SenderCandidateQualificationPending::AwaitingPublicTxidData);
            }
            Err(_) => return Err(SenderCandidateQualificationPending::Retrying),
        };
        qualification = qualify_sender_candidate(
            candidate,
            request.wallet_utxos,
            &request.cfg.scan_keys,
            rows.clone(),
        );
    }
    let qualified = match qualification {
        Ok(Some(qualified)) => qualified,
        Ok(None) => {
            debug!(
                chain_id = request.cfg.chain.chain_id,
                category = "public_rows_do_not_cover_candidate",
                "sender candidate recovery qualification incomplete"
            );
            return Err(SenderCandidateQualificationPending::AwaitingPublicTxidData);
        }
        Err(()) => {
            warn!(
                chain_id = request.cfg.chain.chain_id,
                category = "candidate_shape_or_wallet_association_mismatch",
                "sender candidate recovery qualification failed"
            );
            return Err(SenderCandidateQualificationPending::NeedsAttention);
        }
    };
    Ok(QualifiedSenderCandidate {
        qualified,
        public_data_fence: SenderCandidatePublicDataFence::new(
            request.public_data_plane,
            cache_key.clone(),
            data_epoch,
            rows,
            authority,
        ),
        data_epoch,
    })
}

pub(super) fn qualify_sender_candidate(
    candidate: &SenderTransactionCandidate,
    wallet_utxos: &[WalletUtxo],
    scan_keys: &railgun_wallet::scan::WalletScanKeys,
    rows: Vec<PublicTxidTransaction>,
) -> Result<Option<Vec<QualifiedSenderTransaction>>, ()> {
    SenderInputs::new(wallet_utxos, scan_keys.nullifying_key).qualify(candidate, rows)
}

/// Snapshot-local lookup. Unlike recovery of spent outputs, qualification also
/// needs to reject unspent matches and ambiguous positions, even in foreign rows.
pub(super) struct SenderInputs<'a> {
    pub(super) snapshot: &'a [WalletUtxo],
    nullifying_key: U256,
    trees: HashMap<u32, HashMap<U256, Option<&'a WalletUtxo>>>,
}

impl<'a> SenderInputs<'a> {
    pub(super) fn new(snapshot: &'a [WalletUtxo], nullifying_key: U256) -> Self {
        Self {
            snapshot,
            nullifying_key,
            trees: HashMap::new(),
        }
    }

    fn tree(&mut self, tree: u32) -> &HashMap<U256, Option<&'a WalletUtxo>> {
        self.trees.entry(tree).or_insert_with(|| {
            let mut index = HashMap::new();
            for note in self.snapshot.iter().filter(|note| note.utxo.tree == tree) {
                index
                    .entry(note.utxo.nullifier(self.nullifying_key))
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some(note));
            }
            index
        })
    }

    pub(super) fn qualify(
        &mut self,
        candidate: &SenderTransactionCandidate,
        rows: Vec<PublicTxidTransaction>,
    ) -> Result<Option<Vec<QualifiedSenderTransaction>>, ()> {
        if candidate.validate().is_err() || rows.is_empty() {
            return Ok(None);
        }
        let mut qualifier = SenderCandidateQualifier {
            candidate,
            qualified: Vec::new(),
            consumed_outputs: BTreeSet::new(),
            consumed_spends: BTreeSet::new(),
            qualified_nullifiers: BTreeSet::new(),
        };
        for row in rows {
            qualifier.add_row(row, self)?;
        }
        Ok(qualifier.finish())
    }

    /// An empty result means the entire row is foreign. Partial matches fail closed.
    pub(super) fn resolve(
        &mut self,
        candidate: &SenderTransactionCandidate,
        row: &PublicTxidTransaction,
    ) -> Result<Vec<SenderTransactionCandidateSpend>, ()> {
        let tree = self.tree(u32::try_from(row.transaction.utxo_tree_in).map_err(|_| ())?);
        let mut nullifiers = BTreeSet::new();
        let mut spends = Vec::new();
        for nullifier in &row.transaction.nullifiers {
            if !nullifiers.insert(*nullifier) {
                return Err(());
            }
            let Some(entry) = tree.get(nullifier) else {
                continue;
            };
            let note = entry.ok_or(())?;
            let spend = SenderTransactionCandidateSpend {
                tree: note.utxo.tree,
                position: note.utxo.position,
                commitment: note.utxo.poi.commitment,
            };
            if note.spent.as_ref() != Some(&candidate.source)
                || !candidate.wallet_spends.contains(&spend)
            {
                return Err(());
            }
            spends.push(spend);
        }
        if !spends.is_empty() && spends.len() != row.transaction.nullifiers.len() {
            return Err(());
        }
        Ok(spends)
    }
}

/// The rows of one candidate qualified so far, and the wallet spends and candidate outputs they
/// consumed.
struct SenderCandidateQualifier<'q> {
    candidate: &'q SenderTransactionCandidate,
    qualified: Vec<QualifiedSenderTransaction>,
    consumed_outputs: BTreeSet<(u32, u64, FixedBytes<32>)>,
    consumed_spends: BTreeSet<SenderTransactionCandidateSpend>,
    qualified_nullifiers: BTreeSet<U256>,
}

impl SenderCandidateQualifier<'_> {
    /// Qualify one public row. A row without wallet inputs is skipped; a row that does not match
    /// the candidate is an error.
    fn add_row(
        &mut self,
        row: PublicTxidTransaction,
        inputs: &mut SenderInputs<'_>,
    ) -> Result<(), ()> {
        let spends = inputs.resolve(self.candidate, &row)?;
        if spends.is_empty() {
            return Ok(());
        }
        let transaction = &row.transaction;
        // No block number check: a cached row can keep the old one after a reorg re-mines it.
        if transaction.transaction_hash != self.candidate.source.tx_hash
            || transaction.utxo_tree_in > u64::from(u32::MAX)
        {
            return Err(());
        }
        for nullifier in &transaction.nullifiers {
            if !self.qualified_nullifiers.insert(*nullifier) {
                return Err(());
            }
        }
        self.consumed_spends.extend(spends);
        let private_output_count = transaction
            .commitments
            .len()
            .checked_sub(usize::from(transaction.has_unshield))
            .ok_or(())?;
        // A row with no private outputs qualifies only for its unshield.
        if private_output_count == 0 && !transaction.has_unshield {
            return Err(());
        }
        let output_start_global = transaction.output_start_global();
        let (outputs, output_notes) =
            self.consume_outputs(transaction, output_start_global, private_output_count)?;
        self.qualified.push(QualifiedSenderTransaction {
            txid_index: row.txid_index,
            public_row: row,
            output_start_global,
            outputs,
            output_notes,
        });
        Ok(())
    }

    /// The UTXOs and notes of the first `private_output_count` commitments of `transaction`. Each
    /// must be a candidate output with a note, consumed at most once per candidate.
    fn consume_outputs(
        &mut self,
        transaction: &TxidPublicCacheTransaction,
        output_start_global: u128,
        private_output_count: usize,
    ) -> Result<(Vec<Utxo>, Vec<Note>), ()> {
        let mut outputs = Vec::with_capacity(private_output_count);
        let mut output_notes = Vec::with_capacity(private_output_count);
        for (offset, commitment) in transaction
            .commitments
            .iter()
            .take(private_output_count)
            .enumerate()
        {
            let global = output_start_global
                .checked_add(u128::try_from(offset).map_err(|_| ())?)
                .ok_or(())?;
            let tree = u32::try_from(global / u128::from(TREE_LEAF_COUNT)).map_err(|_| ())?;
            let position = u64::try_from(global % u128::from(TREE_LEAF_COUNT)).map_err(|_| ())?;
            let commitment = FixedBytes::from(commitment.to_be_bytes::<32>());
            let output = self
                .candidate
                .outputs
                .iter()
                .find(|output| {
                    (output.tree, output.position, output.commitment)
                        == (tree, position, commitment)
                })
                .ok_or(())?;
            let note = output.note.clone().ok_or(())?;
            if !self.consumed_outputs.insert((tree, position, commitment)) {
                return Err(());
            }
            outputs.push(Utxo::new(
                note.clone(),
                tree,
                position,
                self.candidate.source.clone(),
                UtxoCommitmentKind::Transact,
            ));
            output_notes.push(note);
        }
        Ok((outputs, output_notes))
    }

    /// The qualified rows, or `None` when they do not cover every wallet spend and every output
    /// with a note.
    fn finish(self) -> Option<Vec<QualifiedSenderTransaction>> {
        let Self {
            candidate,
            qualified,
            consumed_outputs,
            consumed_spends,
            ..
        } = self;
        if qualified.is_empty() || consumed_spends.len() != candidate.wallet_spends.len() {
            return None;
        }
        if candidate
            .wallet_spends
            .iter()
            .any(|spend| !consumed_spends.contains(spend))
        {
            return None;
        }
        let uncovered_output = candidate.outputs.iter().any(|output| {
            output.note.is_some()
                && !consumed_outputs.contains(&(output.tree, output.position, output.commitment))
        });
        (!uncovered_output).then_some(qualified)
    }
}
