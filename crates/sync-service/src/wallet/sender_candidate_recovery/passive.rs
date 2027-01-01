//! Retire redundant scan evidence without invoking proof recovery or refreshing public rows.

use std::collections::BTreeSet;

use crate::chain::ChainPublicDataPlaneCommitGuard;
use crate::types::PublicDataPlaneEpoch;
use crate::wallet::{
    BlindedCommitmentData, ExpectedPoiCorpusRevision, FixedBytes, OutputPoiRecoveryRun,
    OwnedPoiPrivateDelta, PoiMaintenanceError, PublicPoiCorpusKey, SenderTransactionCandidate,
    WalletConfig, WalletUtxo, apply_poi_private_delta,
};

use super::{
    SenderCandidatePublicDataFence, classify_qualified_sender_outputs,
    local_retirement::all_valid_locally, qualification::SenderInputs,
    sender_candidate_txid_cache_key, sender_candidate_unshield_txids,
    unshield::sender_unshield_railgun_txid,
};

/// All entries come from one public plane, cache key, epoch and corpus snapshot.
#[derive(Debug, Clone)]
pub(crate) struct PassiveSenderRetirements {
    pub(in crate::wallet) expected_corpus: ExpectedPoiCorpusRevision,
    pub(in crate::wallet) active_list_keys: Vec<FixedBytes<32>>,
    entries: Vec<PassiveSenderRetirement>,
}

#[derive(Debug, Clone)]
struct PassiveSenderRetirement {
    candidate: SenderTransactionCandidate,
    fence: SenderCandidatePublicDataFence,
    no_private_outputs: bool,
    unshields: BTreeSet<FixedBytes<32>>,
}

impl PassiveSenderRetirements {
    /// Re-read all proposed deletions together. Even with an unchanged epoch a
    /// cached row can disappear, change, or move to a different authority.
    pub(in crate::wallet) async fn recheck_public_rows(
        &mut self,
    ) -> Option<ChainPublicDataPlaneCommitGuard> {
        let first = &self.entries.first()?.fence;
        let guard = first.acquire_commit_guard().await;
        let plane = &first.public_data_plane;
        if plane.current_epoch() != first.epoch {
            return None;
        }
        let hashes = self
            .entries
            .iter()
            .map(|entry| entry.candidate.source.tx_hash)
            .collect();
        let mut current = plane
            .txid_transactions_for_outer_hashes(&first.cache_key, hashes)
            .await;
        if plane.current_epoch() != first.epoch {
            return None;
        }
        self.entries.retain(|entry| {
            current
                .remove(&entry.candidate.source.tx_hash)
                .is_some_and(|(rows, authority)| {
                    rows == entry.fence.rows && authority == entry.fence.authority
                })
        });
        (!self.entries.is_empty()).then_some(guard)
    }

    pub(in crate::wallet) fn current_requirements<'a>(
        &'a self,
        snapshot: &'a [WalletUtxo],
        cfg: &'a WalletConfig,
    ) -> impl Iterator<Item = PassiveRetirement<'a>> {
        self.entries
            .iter()
            .filter_map(move |entry| entry.requirements(snapshot, cfg))
    }
}

pub(in crate::wallet) struct PassiveRetirement<'a> {
    pub candidate: &'a SenderTransactionCandidate,
    pub required: Vec<BlindedCommitmentData>,
    pub required_for_deletion: Vec<BlindedCommitmentData>,
}

impl OutputPoiRecoveryRun<'_> {
    /// Only the configured local corpus and already validated TXID rows can settle history.
    /// Completing unshield work can leave sender notes needed for change recovery.
    pub(in crate::wallet) async fn retire_locally_valid_senders(
        &self,
    ) -> Result<(), PoiMaintenanceError> {
        let Some(expected) = self.ready_sender_corpus().await else {
            return Ok(());
        };
        let candidates = self
            .cache_store
            .list_sender_transaction_candidates(self.cfg.chain.chain_id, &self.cfg.cache_key)
            .map_err(PoiMaintenanceError::SenderCandidateList)?;

        let key = sender_candidate_txid_cache_key(self.cfg);
        let epoch = self.public_data_plane.current_epoch();
        let hashes = candidates
            .iter()
            .map(|candidate| candidate.source.tx_hash)
            .collect();
        let mut matches = self
            .public_data_plane
            .txid_transactions_for_outer_hashes(&key, hashes)
            .await;
        if matches.is_empty() {
            return Ok(());
        }
        let snapshot = self.utxos.read().await.clone();
        let mut inputs = SenderInputs::new(&snapshot, self.cfg.scan_keys.nullifying_key);
        let mut entries = Vec::new();
        for candidate in candidates {
            tokio::task::yield_now().await;
            if !self.passive_snapshot_is_current(epoch, &expected) {
                return Ok(());
            }
            let Some((rows, authority)) = matches.remove(&candidate.source.tx_hash) else {
                continue;
            };
            let fence = SenderCandidatePublicDataFence::new(
                self.public_data_plane,
                key.clone(),
                epoch,
                rows,
                authority,
            );
            if let Some(entry) = self
                .local_retirement(candidate, &expected, &mut inputs, fence)
                .await
            {
                entries.push(entry);
            }
        }
        if !entries.is_empty() {
            let delta = OwnedPoiPrivateDelta::PassiveSenderRetirements(PassiveSenderRetirements {
                expected_corpus: expected,
                active_list_keys: self.active_list_keys.to_vec(),
                entries,
            });
            apply_poi_private_delta(self.authority, self.db, self.cache_store, self.cfg, delta)
                .await
                .map_err(PoiMaintenanceError::PassiveRetirement)?;
        }
        Ok(())
    }

    fn passive_snapshot_is_current(
        &self,
        epoch: PublicDataPlaneEpoch,
        expected: &ExpectedPoiCorpusRevision,
    ) -> bool {
        self.authority.revalidate().is_ok()
            && self.public_data_plane.current_epoch() == epoch
            && *expected.corpus.committed_revision_rx().borrow() == expected.revision
    }

    async fn ready_sender_corpus(&self) -> Option<ExpectedPoiCorpusRevision> {
        if !self.poi_runtime.is_indexed_artifacts() || self.active_list_keys.is_empty() {
            return None;
        }
        let key = PublicPoiCorpusKey::wallet_default(self.cfg.chain.chain_id);
        let corpus = self
            .public_data_plane
            .ensure_poi_corpus(key.clone())
            .await
            .ok()?;
        // The entire check, including list readiness and unshield validity, uses one revision.
        let revision = *corpus.committed_revision_rx().borrow();
        self.public_data_plane
            .poi_corpus_ready_for_lists(key, self.active_list_keys)
            .await
            .then_some(ExpectedPoiCorpusRevision { corpus, revision })
    }

    async fn local_retirement(
        &self,
        candidate: SenderTransactionCandidate,
        expected: &ExpectedPoiCorpusRevision,
        inputs: &mut SenderInputs<'_>,
        fence: SenderCandidatePublicDataFence,
    ) -> Option<PassiveSenderRetirement> {
        let qualified = inputs.qualify(&candidate, fence.rows.clone()).ok()??;
        let no_private_outputs = qualified
            .iter()
            .all(|transaction| transaction.outputs.is_empty());
        // A Shield block prevents proving, but can be lifted. Passive deletion
        // requires validity for the observed spend and any recorded attempts.
        let mut unshields = sender_candidate_unshield_txids(&candidate);
        unshields.extend(
            qualified
                .iter()
                .filter(|tx| tx.public_row.transaction.has_unshield)
                .map(sender_unshield_railgun_txid),
        );
        let entry = PassiveSenderRetirement {
            candidate,
            fence,
            no_private_outputs,
            unshields,
        };
        let retirement = entry.requirements(inputs.snapshot, self.cfg)?;
        all_valid_locally(
            &expected.corpus,
            self.cfg.chain.chain_id,
            self.active_list_keys,
            &retirement.required,
        )
        .await
        .then_some(entry)
    }
}

impl PassiveSenderRetirement {
    /// The actor rechecks the exact qualified rows and spends. Only output
    /// ownership and spent status need a fresh classification from its snapshot.
    fn requirements(
        &self,
        snapshot: &[WalletUtxo],
        cfg: &WalletConfig,
    ) -> Option<PassiveRetirement<'_>> {
        let mut required = self
            .unshields
            .iter()
            .copied()
            .map(BlindedCommitmentData::unshield)
            .collect::<Vec<_>>();
        let mut required_for_deletion = Vec::new();
        if !self.no_private_outputs {
            let outputs =
                classify_qualified_sender_outputs(&self.candidate, snapshot, &cfg.scan_keys)?;
            if self.candidate.change_evidence_only {
                required.extend(outputs.required_for_retirement(&self.fence));
            } else if self
                .candidate
                .unshield
                .as_ref()
                .is_some_and(|work| work.outputs_handed_off)
            {
                // Settle the unshield independently. A pending proof can become
                // obsolete, so keep its notes until the output itself is Valid.
                required_for_deletion = outputs.required_for_retirement(&self.fence);
            } else {
                required_for_deletion = outputs.required_change(&self.fence);
                required.extend(outputs.external_outputs);
            }
        }
        Some(PassiveRetirement {
            candidate: &self.candidate,
            required,
            required_for_deletion,
        })
    }
}
