//! Applying sender candidate deltas: reconstruction, local retirement, materialization and
//! unshield work.

use std::collections::BTreeSet;

use crate::wallet::pending_output_poi::{
    BTreeMap, BlindedCommitmentData, ExpectedWalletOutput, FixedBytes, OutputPoiRecoveryRecord,
    PendingOutputPoiContextRecord, PendingOutputPoiObservation, PendingOutputPoiRole,
    PoiPrivateApplyOutcome, PoiPrivateRows, PublicPoiCorpusHandle,
    SenderCandidateLocallyValidDelta, SenderCandidateMaterializationDelta,
    SenderCandidateReconstructionDelta, SenderCandidateUnshieldUpdateDelta,
    SenderCandidateUnshieldValidatedDelta, Utxo, UtxoCommitmentKind, WalletCacheError,
    WalletCacheStore, WalletConfig, WalletPrivateMutationPermit, WalletUtxo,
    expected_pending_context_state, expected_recovery_state, hold_expected_poi_corpus_revision,
    pending_output_poi_submit_identity, saved_pending_context_is_compatible,
    saved_poi_compatibility, sender_candidate_recovery, sender_materialization_pending_matches,
    sender_materialization_recovery_matches, wallet_ppoi_workflow_status_after_mutations,
};
use crate::{SenderTransactionCandidate, SenderTransactionCandidateUnshield};

use super::{PoiApplyTurn, commit_durable_apply};

/// Whether the stored sender candidate still equals `expected`; a missing record does not.
fn stored_sender_candidate_matches(
    cache_store: &dyn WalletCacheStore,
    cfg: &WalletConfig,
    expected: &SenderTransactionCandidate,
) -> Result<bool, WalletCacheError> {
    Ok(cache_store
        .get_sender_transaction_candidate(
            cfg.chain.chain_id,
            &cfg.cache_key,
            &expected.semantic_id(),
        )?
        .is_some_and(|current| sender_candidate_recovery::candidates_match(expected, &current)))
}

/// The candidate kept for handed-off unshield work, or `None` without unshield work. Work whose
/// outputs are not handed off, or that the candidate rejects, is an error.
fn handed_off_sender_candidate(
    expected_candidate: &SenderTransactionCandidate,
    unshield: Option<SenderTransactionCandidateUnshield>,
) -> Result<Option<SenderTransactionCandidate>, ()> {
    match unshield {
        Some(unshield) if unshield.outputs_handed_off => expected_candidate
            .clone()
            .with_unshield(Some(unshield))
            .map(Some)
            .map_err(|_| ()),
        Some(_) => Err(()),
        None => Ok(None),
    }
}

/// What a candidate-only commit writes to, and the validation revision its workflow status
/// counts from.
struct SenderCandidateCommit<'a> {
    cache_store: &'a dyn WalletCacheStore,
    cfg: &'a WalletConfig,
    active_list_keys: &'a [FixedBytes<32>],
    validation_revision: u64,
}

impl SenderCandidateCommit<'_> {
    /// Candidate-only commit that writes `replacement`, or deletes the expected candidate without
    /// one. The caller holds every fence the commit needs; the permit drops after it.
    fn commit(
        self,
        permit: WalletPrivateMutationPermit<'_>,
        expected_candidate_id: FixedBytes<32>,
        replacement: Option<SenderTransactionCandidate>,
    ) -> Result<PoiPrivateApplyOutcome, WalletCacheError> {
        let (candidate_updates, candidate_deletes) =
            sender_candidate_rows(expected_candidate_id, replacement);
        let rows = PoiPrivateRows {
            candidate_updates: &candidate_updates,
            candidate_deletes: &candidate_deletes,
            ..PoiPrivateRows::default()
        };
        self.commit_rows(permit, rows)
    }

    fn commit_rows(
        self,
        permit: WalletPrivateMutationPermit<'_>,
        rows: PoiPrivateRows<'_>,
    ) -> Result<PoiPrivateApplyOutcome, WalletCacheError> {
        let workflow_status = wallet_ppoi_workflow_status_after_mutations(
            self.cache_store,
            self.cfg,
            self.active_list_keys,
            self.validation_revision,
            rows,
        )?;
        commit_durable_apply(permit, self.cache_store, rows, workflow_status)
    }
}

/// The candidate rows that write `replacement`, or delete the expected candidate without one.
fn sender_candidate_rows(
    expected_candidate_id: FixedBytes<32>,
    replacement: Option<SenderTransactionCandidate>,
) -> (Vec<SenderTransactionCandidate>, Vec<FixedBytes<32>>) {
    match replacement {
        Some(replacement) => (vec![replacement], Vec::new()),
        None => (Vec::new(), vec![expected_candidate_id]),
    }
}

/// Whether the candidate belongs to this wallet's chain and cache.
fn sender_candidate_is_for_wallet(
    candidate: &SenderTransactionCandidate,
    cfg: &WalletConfig,
) -> bool {
    candidate.chain_id == cfg.chain.chain_id && candidate.wallet_id == cfg.cache_key
}

/// Whether every one of `datas` is Valid on every active list in the local corpus.
async fn corpus_holds_all_valid(
    corpus: &PublicPoiCorpusHandle,
    chain_id: u64,
    active_list_keys: &[FixedBytes<32>],
    datas: &[BlindedCommitmentData],
) -> Result<bool, WalletCacheError> {
    let valid = saved_poi_compatibility::corpus_valid_blinded_commitments(
        corpus,
        chain_id,
        active_list_keys,
        datas,
    )
    .await
    .map_err(|_| WalletCacheError::Crypto)?;
    Ok(datas
        .iter()
        .all(|data| valid.contains(&data.blinded_commitment)))
}

pub(super) async fn apply_sender_candidate_reconstruction(
    turn: PoiApplyTurn<'_>,
    delta: SenderCandidateReconstructionDelta,
) -> Result<PoiPrivateApplyOutcome, WalletCacheError> {
    let PoiApplyTurn {
        permit,
        snapshot,
        cache_store,
        cfg,
        active_list_keys,
    } = turn;
    let _public_commit_guard = delta
        .replay_fence
        .public_data_plane
        .acquire_commit_guard()
        .await;
    if !reconstruction_is_current(cache_store, cfg, &snapshot, &delta)? {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    }
    let candidate = delta.candidate;
    if let Some(current) = cache_store.get_sender_transaction_candidate(
        cfg.chain.chain_id,
        &cfg.cache_key,
        &candidate.semantic_id(),
    )? {
        return Ok(
            if sender_candidate_recovery::candidates_match(&candidate, &current) {
                PoiPrivateApplyOutcome::Applied {
                    utxo_changed: false,
                }
            } else {
                PoiPrivateApplyOutcome::Skipped
            },
        );
    }
    SenderCandidateCommit {
        cache_store,
        cfg,
        active_list_keys,
        validation_revision: permit.ppoi_workflow_status().validation_revision,
    }
    .commit(permit, candidate.semantic_id(), Some(candidate))
}

/// Whether a reconstructed candidate is valid for this wallet under a current replay fence, and
/// its expected group is still stored and observes the candidate's outputs.
fn reconstruction_is_current(
    cache_store: &dyn WalletCacheStore,
    cfg: &WalletConfig,
    snapshot: &[WalletUtxo],
    delta: &SenderCandidateReconstructionDelta,
) -> Result<bool, WalletCacheError> {
    let SenderCandidateReconstructionDelta {
        candidate,
        replay_fence,
        expected_group,
    } = delta;
    if candidate.validate().is_err() || !sender_candidate_is_for_wallet(candidate, cfg) {
        return Ok(false);
    }
    if replay_fence.public_data_plane.current_epoch() != replay_fence.epoch
        || expected_group.is_empty()
    {
        return Ok(false);
    }
    Ok(
        sender_candidate_recovery::sender_candidate_matches_wallet_snapshot(candidate, snapshot)
            && saved_poi_compatibility::saved_sender_group_is_current(
                cache_store,
                cfg,
                &candidate.source,
                expected_group,
            )?
            && expected_group_observes_candidate(candidate, expected_group),
    )
}

/// Whether every expected record is observed at one of the candidate's outputs, with its
/// commitment and note NPK.
fn expected_group_observes_candidate(
    candidate: &SenderTransactionCandidate,
    expected_group: &[(
        PendingOutputPoiContextRecord,
        Option<OutputPoiRecoveryRecord>,
    )],
) -> bool {
    expected_group.iter().all(|(record, _)| {
        record.observation.as_ref().is_some_and(|observation| {
            candidate.outputs.iter().any(|output| {
                (u64::from(output.tree), output.position, output.commitment)
                    == (
                        observation.output_tree,
                        observation.output_position,
                        record.output_commitment,
                    )
                    && output.note.as_ref().is_some_and(|note| {
                        FixedBytes::from(note.npk.to_be_bytes::<32>()) == record.output_npk
                    })
            })
        })
    })
}

pub(super) async fn apply_passive_sender_retirements(
    turn: PoiApplyTurn<'_>,
    mut batch: sender_candidate_recovery::PassiveSenderRetirements,
) -> Result<PoiPrivateApplyOutcome, WalletCacheError> {
    let Some(_public_commit_guard) = batch.recheck_public_rows().await else {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    };
    let _revision_fence =
        match hold_expected_poi_corpus_revision(Some(&batch.expected_corpus)).await {
            Ok(fence) => fence,
            Err(stale) => return Ok(stale),
        };
    let mut deletes = Vec::new();
    let mut updates = Vec::new();
    collect_passive_retirements(&turn, &batch, &mut deletes, &mut updates).await?;
    if deletes.is_empty() && updates.is_empty() {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    }
    SenderCandidateCommit {
        cache_store: turn.cache_store,
        cfg: turn.cfg,
        active_list_keys: turn.active_list_keys,
        validation_revision: turn.permit.ppoi_workflow_status().validation_revision,
    }
    .commit_rows(
        turn.permit,
        PoiPrivateRows {
            candidate_deletes: &deletes,
            candidate_updates: &updates,
            ..PoiPrivateRows::default()
        },
    )
}

async fn collect_passive_retirements(
    turn: &PoiApplyTurn<'_>,
    batch: &sender_candidate_recovery::PassiveSenderRetirements,
    deletes: &mut Vec<FixedBytes<32>>,
    updates: &mut Vec<SenderTransactionCandidate>,
) -> Result<(), WalletCacheError> {
    let valid = async |data: &[BlindedCommitmentData]| {
        corpus_holds_all_valid(
            &batch.expected_corpus.corpus,
            turn.cfg.chain.chain_id,
            turn.active_list_keys,
            data,
        )
        .await
    };
    for entry in batch.current_requirements(&turn.snapshot, turn.cfg) {
        if !retirement_is_current(turn, &batch.active_list_keys, entry.candidate)?
            || !valid(&entry.required).await?
        {
            continue;
        }
        if entry.required_for_deletion.is_empty() || valid(&entry.required_for_deletion).await? {
            deletes.push(entry.candidate.semantic_id());
        } else {
            updates.push(entry.candidate.change_evidence());
        }
    }
    Ok(())
}

pub(super) async fn apply_sender_candidate_locally_valid(
    turn: PoiApplyTurn<'_>,
    delta: SenderCandidateLocallyValidDelta,
) -> Result<PoiPrivateApplyOutcome, WalletCacheError> {
    let SenderCandidateLocallyValidDelta {
        retain_change,
        expected_candidate,
        expected_corpus,
        active_list_keys: expected_lists,
        public_data_fence,
        unshield,
    } = delta;
    if !retirement_is_current(&turn, &expected_lists, &expected_candidate)? {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    }
    let Ok(replacement) = handed_off_sender_candidate(&expected_candidate, unshield) else {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    };

    // Lock order: wallet permit, public commit guard, then the corpus revision fence,
    // held through the final local read and candidate-only commit.
    let _public_commit_guard = public_data_fence.acquire_commit_guard().await;
    if !public_data_fence.is_current(expected_candidate.source.tx_hash) {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    }
    let _revision_fence = match hold_expected_poi_corpus_revision(Some(&expected_corpus)).await {
        Ok(fence) => fence,
        Err(stale) => return Ok(stale),
    };
    let classification = sender_candidate_recovery::classify_qualified_sender_outputs(
        &expected_candidate,
        &turn.snapshot,
        &turn.cfg.scan_keys,
    );
    let Some(classification) = classification else {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    };
    let required = if retain_change {
        classification.external_outputs
    } else {
        classification.required_for_retirement(&public_data_fence)
    };
    if !corpus_holds_all_valid(
        &expected_corpus.corpus,
        turn.cfg.chain.chain_id,
        turn.active_list_keys,
        &required,
    )
    .await?
    {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    }
    SenderCandidateCommit {
        cache_store: turn.cache_store,
        cfg: turn.cfg,
        active_list_keys: turn.active_list_keys,
        validation_revision: turn.permit.ppoi_workflow_status().validation_revision,
    }
    .commit(
        turn.permit,
        expected_candidate.semantic_id(),
        replacement.or_else(|| retain_change.then(|| expected_candidate.change_evidence())),
    )
}

/// Check the wallet, lists and durable candidate again under the actor's mutation permit.
fn retirement_is_current(
    turn: &PoiApplyTurn<'_>,
    expected_lists: &[FixedBytes<32>],
    candidate: &SenderTransactionCandidate,
) -> Result<bool, WalletCacheError> {
    if expected_lists.is_empty() || turn.active_list_keys != expected_lists {
        return Ok(false);
    }
    Ok(sender_candidate_is_for_wallet(candidate, turn.cfg)
        && sender_candidate_recovery::sender_candidate_matches_wallet_snapshot(
            candidate,
            &turn.snapshot,
        )
        && stored_sender_candidate_matches(turn.cache_store, turn.cfg, candidate)?)
}

fn candidate_blinded_commitments(candidate: &SenderTransactionCandidate) -> Vec<FixedBytes<32>> {
    candidate
        .outputs
        .iter()
        .filter_map(|output| {
            output.note.as_ref().map(|note| {
                Utxo::new(
                    note.clone(),
                    output.tree,
                    output.position,
                    candidate.source.clone(),
                    UtxoCommitmentKind::Transact,
                )
                .poi
                .blinded_commitment
            })
        })
        .collect::<Vec<_>>()
}

/// Rows and output identities a sender materialization covers so far.
#[derive(Default)]
struct SenderMaterializationRows {
    output_commitments: BTreeSet<(u32, u64, FixedBytes<32>)>,
    blinded_commitments: BTreeSet<FixedBytes<32>>,
    absent_pending_updates: Vec<PendingOutputPoiContextRecord>,
    absent_recovery_updates: Vec<OutputPoiRecoveryRecord>,
}

impl SenderMaterializationRows {
    /// Records an output's identity, then its blinded commitment; `false` when either is already
    /// recorded.
    fn insert_output(
        &mut self,
        output_commitment: (u32, u64, FixedBytes<32>),
        blinded_commitment: FixedBytes<32>,
    ) -> bool {
        self.output_commitments.insert(output_commitment)
            && self.blinded_commitments.insert(blinded_commitment)
    }
}

/// Wallet state and corpus results a sender materialization's rows are checked against.
struct SenderMaterializationCheck<'a> {
    cache_store: &'a dyn WalletCacheStore,
    cfg: &'a WalletConfig,
    snapshot: &'a [WalletUtxo],
    candidate: &'a SenderTransactionCandidate,
    active_list_keys: &'a [FixedBytes<32>],
    valid_by_list: &'a BTreeMap<FixedBytes<32>, BTreeSet<FixedBytes<32>>>,
    qualified_outputs: &'a BTreeSet<(u32, u64, FixedBytes<32>)>,
    replacement_group: &'a [(
        PendingOutputPoiContextRecord,
        Option<OutputPoiRecoveryRecord>,
    )],
    external_valid: &'a BTreeSet<FixedBytes<32>>,
}

/// Each `record_*` method checks rows and records them; `false` means skip the materialization.
impl SenderMaterializationCheck<'_> {
    /// Records the pending rows, then the owned substitutes.
    fn record_candidate_rows(
        &self,
        rows: &mut SenderMaterializationRows,
        delta: &SenderCandidateMaterializationDelta,
    ) -> Result<bool, WalletCacheError> {
        for (pending, recovery) in delta.pending_updates.iter().zip(&delta.recovery_updates) {
            if !self.record_pending_row(rows, pending, recovery)? {
                return Ok(false);
            }
        }
        Ok(delta
            .owned_substitutes
            .iter()
            .all(|expected| self.record_owned_substitute(rows, expected)))
    }

    /// Records the external substitutes, then checks that every pending row's saved context fits
    /// its lists and that rows sharing a proof group carry the same proof inputs.
    fn record_external_rows_and_check_pending_proofs(
        &self,
        rows: &mut SenderMaterializationRows,
        delta: &SenderCandidateMaterializationDelta,
    ) -> Result<bool, WalletCacheError> {
        for output in &delta.external_valid_substitutes {
            if !self.record_external_substitute(rows, output)? {
                return Ok(false);
            }
        }
        Ok(delta.pending_updates.iter().all(|pending| {
            saved_pending_context_is_compatible(pending, &pending.required_poi_list_keys)
        }) && proof_groups_are_consistent(&delta.pending_updates)?)
    }

    fn record_pending_row(
        &self,
        rows: &mut SenderMaterializationRows,
        pending: &PendingOutputPoiContextRecord,
        recovery: &OutputPoiRecoveryRecord,
    ) -> Result<bool, WalletCacheError> {
        let Some(observation) = pending.observation.as_ref() else {
            return Ok(false);
        };
        let Ok(output_tree) = u32::try_from(observation.output_tree) else {
            return Ok(false);
        };
        let output_key = (
            output_tree,
            observation.output_position,
            pending.output_commitment,
        );
        if !self.pending_row_matches_candidate(pending, recovery, observation)
            || !self.qualified_outputs.contains(&output_key)
        {
            return Ok(false);
        }
        if !rows.output_commitments.insert(output_key)
            || !self.record_pending_identity(rows, pending, observation)
        {
            return Ok(false);
        }
        if self.snapshot_holds_output(output_key) {
            return Ok(false);
        }
        self.record_stored_pending_row(rows, pending, recovery)
    }

    /// Records the blinded commitment of `pending`'s submit identity, whose required lists must be
    /// the active lists it is not yet Valid on.
    fn record_pending_identity(
        &self,
        rows: &mut SenderMaterializationRows,
        pending: &PendingOutputPoiContextRecord,
        observation: &PendingOutputPoiObservation,
    ) -> bool {
        let Some(identity) = pending_output_poi_submit_identity(pending, observation) else {
            return false;
        };
        pending.required_poi_list_keys
            == saved_poi_compatibility::unresolved_output_lists(
                self.active_list_keys,
                identity.derived_blinded_commitment,
                self.valid_by_list,
            )
            && rows
                .blinded_commitments
                .insert(identity.derived_blinded_commitment)
    }

    /// Whether the snapshot already holds an unspent copy of the output at `output_key`.
    fn snapshot_holds_output(&self, output_key: (u32, u64, FixedBytes<32>)) -> bool {
        let (output_tree, output_position, output_commitment) = output_key;
        self.snapshot.iter().any(|output| {
            !output.is_spent()
                && (
                    output.utxo.tree,
                    output.utxo.position,
                    &output.utxo.source,
                    output.utxo.poi.commitment,
                ) == (
                    output_tree,
                    output_position,
                    &self.candidate.source,
                    output_commitment,
                )
        })
    }

    fn pending_row_matches_candidate(
        &self,
        pending: &PendingOutputPoiContextRecord,
        recovery: &OutputPoiRecoveryRecord,
        observation: &PendingOutputPoiObservation,
    ) -> bool {
        let source = &self.candidate.source;
        (pending.chain_id, pending.wallet_id.as_str())
            == (self.cfg.chain.chain_id, self.cfg.cache_key.as_str())
            && pending.output_role == PendingOutputPoiRole::RecoveredOutgoing
            && pending.source_operation_id.is_some()
            && pending.txid_merkleroot_index.is_some()
            && !pending.required_poi_list_keys.is_empty()
            && (
                observation.tx_hash,
                observation.block_number,
                observation.block_timestamp,
            ) == (source.tx_hash, source.block_number, source.block_timestamp)
            && (
                recovery.chain_id,
                recovery.wallet_id.as_str(),
                recovery.output_commitment,
                recovery.source_tx_hash,
            ) == (
                self.cfg.chain.chain_id,
                self.cfg.cache_key.as_str(),
                pending.output_commitment,
                source.tx_hash,
            )
    }

    fn record_stored_pending_row(
        &self,
        rows: &mut SenderMaterializationRows,
        pending: &PendingOutputPoiContextRecord,
        recovery: &OutputPoiRecoveryRecord,
    ) -> Result<bool, WalletCacheError> {
        let current_pending = self.cache_store.get_pending_output_poi_context(
            self.cfg.chain.chain_id,
            &self.cfg.cache_key,
            &pending.output_commitment,
        )?;
        let current_recovery = self.cache_store.get_output_poi_recovery(
            self.cfg.chain.chain_id,
            &self.cfg.cache_key,
            &pending.output_commitment,
        )?;
        match (current_pending, current_recovery) {
            (None, None) => {
                rows.absent_pending_updates.push(pending.clone());
                rows.absent_recovery_updates.push(recovery.clone());
            }
            (Some(current_pending), current_recovery)
                if self
                    .replacement_group
                    .iter()
                    .any(|(expected, expected_recovery)| {
                        expected.output_commitment == pending.output_commitment
                            && expected_pending_context_state(Some(expected))
                                == expected_pending_context_state(Some(&current_pending))
                            && expected_recovery_state(expected_recovery.as_ref())
                                == expected_recovery_state(current_recovery.as_ref())
                    }) =>
            {
                rows.absent_pending_updates.push(pending.clone());
                rows.absent_recovery_updates.push(recovery.clone());
            }
            (Some(current_pending), Some(current_recovery))
                if sender_materialization_pending_matches(&current_pending, pending)
                    && sender_materialization_recovery_matches(&current_recovery, recovery) => {}
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn record_owned_substitute(
        &self,
        rows: &mut SenderMaterializationRows,
        expected: &ExpectedWalletOutput,
    ) -> bool {
        let mut matches = self
            .snapshot
            .iter()
            .filter(|output| expected.matches(output));
        let Some(current) = matches.next() else {
            return false;
        };
        if matches.next().is_some() || current.utxo.source != self.candidate.source {
            return false;
        }
        rows.insert_output(
            expected.candidate_identity(),
            current.utxo.poi.blinded_commitment,
        )
    }

    fn record_external_substitute(
        &self,
        rows: &mut SenderMaterializationRows,
        output: &Utxo,
    ) -> Result<bool, WalletCacheError> {
        let exact = self
            .candidate
            .outputs
            .iter()
            .filter(|candidate_output| {
                (
                    candidate_output.tree,
                    candidate_output.position,
                    candidate_output.commitment,
                ) == (output.tree, output.position, output.poi.commitment)
                    && candidate_output
                        .note
                        .as_ref()
                        .is_some_and(|note| note.commitment() == output.note.commitment())
            })
            .count();
        if exact != 1 || output.source != self.candidate.source {
            return Ok(false);
        }
        if !self.external_valid.contains(&output.poi.blinded_commitment)
            || !rows.insert_output(
                (output.tree, output.position, output.poi.commitment),
                output.poi.blinded_commitment,
            )
        {
            return Ok(false);
        }
        Ok(self
            .cache_store
            .get_pending_output_poi_context(
                self.cfg.chain.chain_id,
                &self.cfg.cache_key,
                &output.poi.commitment,
            )?
            .is_none())
    }
}

/// Whether rows sharing a railgun txid and input tree carry the same proof inputs.
fn proof_groups_are_consistent(
    pending_updates: &[PendingOutputPoiContextRecord],
) -> Result<bool, WalletCacheError> {
    let mut proof_groups = BTreeMap::new();
    for pending in pending_updates {
        let key = (pending.railgun_txid, pending.utxo_tree_in);
        let material =
            rmp_serde::to_vec(&(pending.txid_merkleroot_index, &pending.source_operation_id))?;
        if proof_groups
            .insert((key, None), material.clone())
            .is_some_and(|old| old != material)
        {
            return Ok(false);
        }
        for (list_key, per_leaf) in &pending.pre_transaction_pois_per_txid_leaf_per_list {
            let encoded = rmp_serde::to_vec(per_leaf)?;
            if proof_groups
                .insert((key, Some(*list_key)), encoded.clone())
                .is_some_and(|old| old != encoded)
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

pub(super) async fn apply_sender_candidate_materialization(
    turn: PoiApplyTurn<'_>,
    mut delta: SenderCandidateMaterializationDelta,
) -> Result<PoiPrivateApplyOutcome, WalletCacheError> {
    let PoiApplyTurn {
        permit,
        snapshot,
        cache_store,
        cfg,
        ..
    } = turn;
    // A pending unshield already keeps the sibling notes on disk.
    let Ok(replacement) =
        handed_off_sender_candidate(&delta.expected_candidate, delta.unshield.take())
    else {
        drop(permit);
        return Ok(PoiPrivateApplyOutcome::Skipped);
    };
    let materialization = SenderMaterialization {
        cache_store,
        cfg,
        snapshot,
        delta,
    };
    let Some(external_valid) = materialization.valid_external_substitutes().await else {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    };
    materialization
        .validate_and_commit(permit, replacement, &external_valid)
        .await
}

/// A sender materialization delta and the wallet state it is checked against.
struct SenderMaterialization<'a> {
    cache_store: &'a dyn WalletCacheStore,
    cfg: &'a WalletConfig,
    snapshot: Vec<WalletUtxo>,
    delta: SenderCandidateMaterializationDelta,
}

impl SenderMaterialization<'_> {
    /// Blinded commitments of the external substitutes, which must all be Valid on every active
    /// list; `None` when the corpus read fails or one is not Valid.
    async fn valid_external_substitutes(&self) -> Option<BTreeSet<FixedBytes<32>>> {
        let external_blinded = self
            .delta
            .external_valid_substitutes
            .iter()
            .map(|output| output.poi.blinded_commitment)
            .collect::<Vec<_>>();
        let external_valid = if external_blinded.is_empty() {
            BTreeSet::new()
        } else {
            saved_poi_compatibility::corpus_valid_outputs(
                &self.delta.expected_corpus.corpus,
                self.cfg.chain.chain_id,
                &self.delta.active_list_keys,
                &external_blinded,
            )
            .await?
        };
        (external_valid.len() == external_blinded.len()).then_some(external_valid)
    }

    /// Validates the delta under the public commit guard and the corpus revision fence, then
    /// commits it. Each skip keeps its permit release order relative to the guards.
    async fn validate_and_commit(
        &self,
        permit: WalletPrivateMutationPermit<'_>,
        replacement: Option<SenderTransactionCandidate>,
        external_valid: &BTreeSet<FixedBytes<32>>,
    ) -> Result<PoiPrivateApplyOutcome, WalletCacheError> {
        let delta = &self.delta;
        // This is the final public authority acquisition. Private actor and network work
        // completed before it; reset cannot cross the local validation/commit below.
        let _public_commit_guard = delta.public_data_fence.acquire_commit_guard().await;
        // The corpus fence comes last and is held through the commit, so the proofs were
        // built from the corpus revision that is current when the candidate is consumed.
        let _revision_fence =
            match hold_expected_poi_corpus_revision(Some(&delta.expected_corpus)).await {
                Ok(revision_fence) => revision_fence,
                Err(stale) => {
                    drop(permit);
                    return Ok(stale);
                }
            };
        let Some(valid_by_list) = self.valid_by_list().await else {
            return Ok(PoiPrivateApplyOutcome::Skipped);
        };
        if !self.is_current()? {
            drop(permit);
            return Ok(PoiPrivateApplyOutcome::Skipped);
        }
        if !self.replacement_group_is_current()? {
            return Ok(PoiPrivateApplyOutcome::Skipped);
        }
        let qualified_outputs = self.qualified_outputs();
        let check = self.check(&valid_by_list, &qualified_outputs, external_valid);
        let mut rows = SenderMaterializationRows::default();
        if !check.record_candidate_rows(&mut rows, delta)? {
            drop(permit);
            return Ok(PoiPrivateApplyOutcome::Skipped);
        }
        if !check.record_external_rows_and_check_pending_proofs(&mut rows, delta)? {
            return Ok(PoiPrivateApplyOutcome::Skipped);
        }
        if !self.rows_are_complete(&rows, &qualified_outputs) {
            drop(permit);
            return Ok(PoiPrivateApplyOutcome::Skipped);
        }
        let replacement = replacement.or_else(|| {
            sender_candidate_recovery::change_evidence_after_materialization(
                &delta.expected_candidate,
                &self.snapshot,
                self.cfg,
                &delta.public_data_fence,
                &delta.active_list_keys,
                &valid_by_list,
                &delta.owned_substitutes,
            )
        });
        let (candidate_updates, candidate_deletes) =
            sender_candidate_rows(delta.expected_candidate.semantic_id(), replacement);
        let private_rows = PoiPrivateRows {
            pending_updates: &rows.absent_pending_updates,
            recovery_updates: &rows.absent_recovery_updates,
            candidate_updates: &candidate_updates,
            candidate_deletes: &candidate_deletes,
            ..PoiPrivateRows::default()
        };
        let workflow_status = wallet_ppoi_workflow_status_after_mutations(
            self.cache_store,
            self.cfg,
            &delta.active_list_keys,
            permit.ppoi_workflow_status().validation_revision,
            private_rows,
        )?;
        commit_durable_apply(permit, self.cache_store, private_rows, workflow_status)
    }

    /// The candidate's outputs by active list on which they are Valid; `None` when the corpus
    /// read fails.
    async fn valid_by_list(&self) -> Option<BTreeMap<FixedBytes<32>, BTreeSet<FixedBytes<32>>>> {
        let candidate_blinded = candidate_blinded_commitments(&self.delta.expected_candidate);
        saved_poi_compatibility::corpus_valid_outputs_by_list(
            &self.delta.expected_corpus.corpus,
            self.cfg.chain.chain_id,
            &self.delta.active_list_keys,
            &candidate_blinded,
        )
        .await
    }

    /// Whether the delta carries rows to materialize and its candidate is still the stored one,
    /// matching the snapshot under a current public data fence.
    fn is_current(&self) -> Result<bool, WalletCacheError> {
        let delta = &self.delta;
        if delta.active_list_keys.is_empty()
            || delta.pending_updates.len() != delta.recovery_updates.len()
        {
            return Ok(false);
        }
        let nothing_to_materialize = delta.pending_updates.is_empty()
            && delta.owned_substitutes.is_empty()
            && delta.external_valid_substitutes.is_empty();
        Ok(!nothing_to_materialize
            && sender_candidate_recovery::sender_candidate_matches_wallet_snapshot(
                &delta.expected_candidate,
                &self.snapshot,
            )
            && delta
                .public_data_fence
                .is_current(delta.expected_candidate.source.tx_hash)
            && stored_sender_candidate_matches(
                self.cache_store,
                self.cfg,
                &delta.expected_candidate,
            )?)
    }

    /// Whether the pending contexts the materialization replaces are still the stored ones.
    fn replacement_group_is_current(&self) -> Result<bool, WalletCacheError> {
        Ok(self.delta.replacement_group.is_empty()
            || saved_poi_compatibility::saved_sender_group_is_current(
                self.cache_store,
                self.cfg,
                &self.delta.expected_candidate.source,
                &self.delta.replacement_group,
            )?)
    }

    /// Identities of the candidate outputs that carry a note; the rows must cover exactly these.
    fn qualified_outputs(&self) -> BTreeSet<(u32, u64, FixedBytes<32>)> {
        self.delta
            .expected_candidate
            .outputs
            .iter()
            .filter(|output| output.note.is_some())
            .map(|output| (output.tree, output.position, output.commitment))
            .collect()
    }

    fn check<'c>(
        &'c self,
        valid_by_list: &'c BTreeMap<FixedBytes<32>, BTreeSet<FixedBytes<32>>>,
        qualified_outputs: &'c BTreeSet<(u32, u64, FixedBytes<32>)>,
        external_valid: &'c BTreeSet<FixedBytes<32>>,
    ) -> SenderMaterializationCheck<'c> {
        SenderMaterializationCheck {
            cache_store: self.cache_store,
            cfg: self.cfg,
            snapshot: &self.snapshot,
            candidate: &self.delta.expected_candidate,
            active_list_keys: &self.delta.active_list_keys,
            valid_by_list,
            qualified_outputs,
            replacement_group: &self.delta.replacement_group,
            external_valid,
        }
    }

    /// Whether the rows cover every qualified output and exactly the proved outputs, under a
    /// still current public data fence.
    fn rows_are_complete(
        &self,
        rows: &SenderMaterializationRows,
        qualified_outputs: &BTreeSet<(u32, u64, FixedBytes<32>)>,
    ) -> bool {
        if rows.output_commitments != *qualified_outputs {
            return false;
        }
        let proof_outputs = self
            .delta
            .proof_outputs
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        proof_outputs.len() == rows.blinded_commitments.len()
            && proof_outputs == rows.blinded_commitments
            && self
                .delta
                .public_data_fence
                .is_current(self.delta.expected_candidate.source.tx_hash)
    }
}

pub(super) async fn apply_sender_candidate_unshield_update(
    turn: PoiApplyTurn<'_>,
    delta: SenderCandidateUnshieldUpdateDelta,
) -> Result<PoiPrivateApplyOutcome, WalletCacheError> {
    let expected_candidate = &delta.expected_candidate;
    // Only remaining work may change. The original notes must match exactly.
    if delta.replacement.as_ref().is_some_and(|replacement| {
        if replacement.change_evidence_only {
            return !sender_candidate_recovery::candidates_match(
                &expected_candidate.change_evidence(),
                replacement,
            );
        }
        !expected_candidate
            .clone()
            .with_unshield(replacement.unshield.clone())
            .is_ok_and(|expected| {
                sender_candidate_recovery::candidates_match(&expected, replacement)
            })
    }) {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    }
    commit_unshield_update(turn, delta, &[]).await
}

pub(super) async fn apply_sender_candidate_unshield_validated(
    turn: PoiApplyTurn<'_>,
    delta: SenderCandidateUnshieldValidatedDelta,
) -> Result<PoiPrivateApplyOutcome, WalletCacheError> {
    let SenderCandidateUnshieldValidatedDelta {
        retain_change,
        expected_candidate,
        validated_txids,
        expected_corpus,
        active_list_keys,
        public_data_fence,
    } = delta;
    let validated = validated_txids.iter().copied().collect::<BTreeSet<_>>();
    let Some(unshield) = expected_candidate.unshield.as_ref() else {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    };
    if !validated_txids_are_pending(&validated, &validated_txids, unshield) {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    }
    let Ok(replacement) = sender_candidate_recovery::sender_candidate_after_unshield_validation(
        &expected_candidate,
        unshield,
        &validated,
        retain_change,
    ) else {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    };
    commit_unshield_update(
        turn,
        SenderCandidateUnshieldUpdateDelta {
            expected_corpus,
            active_list_keys,
            expected_candidate,
            public_data_fence,
            replacement,
        },
        &validated_txids,
    )
    .await
}

/// Both eligibility changes and validation can remove the last unshield.
/// Recheck any dependent change under the same guards before deleting its notes.
async fn commit_unshield_update(
    turn: PoiApplyTurn<'_>,
    delta: SenderCandidateUnshieldUpdateDelta,
    validated: &[FixedBytes<32>],
) -> Result<PoiPrivateApplyOutcome, WalletCacheError> {
    let candidate = &delta.expected_candidate;
    if !retirement_is_current(&turn, &delta.active_list_keys, candidate)? {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    }
    let Some(required) = unshield_update_requirements(&turn, &delta, validated) else {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    };
    let _public_commit_guard = delta.public_data_fence.acquire_commit_guard().await;
    if !unshield_rows_current(&delta, validated).await {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    }
    let _revision_fence =
        match hold_expected_poi_corpus_revision(Some(&delta.expected_corpus)).await {
            Ok(fence) => fence,
            Err(stale) => return Ok(stale),
        };
    if !corpus_holds_all_valid(
        &delta.expected_corpus.corpus,
        turn.cfg.chain.chain_id,
        turn.active_list_keys,
        &required,
    )
    .await?
    {
        return Ok(PoiPrivateApplyOutcome::Skipped);
    }
    SenderCandidateCommit {
        cache_store: turn.cache_store,
        cfg: turn.cfg,
        active_list_keys: turn.active_list_keys,
        validation_revision: turn
            .permit
            .ppoi_workflow_status()
            .validation_revision
            .saturating_add(u64::try_from(validated.len()).unwrap_or(u64::MAX)),
    }
    .commit(turn.permit, candidate.semantic_id(), delta.replacement)
}

/// Validation alone uses the stored TXIDs. Recheck public rows for eligibility
/// changes and when deleting private output evidence, off the actor thread.
async fn unshield_rows_current(
    delta: &SenderCandidateUnshieldUpdateDelta,
    validated: &[FixedBytes<32>],
) -> bool {
    let candidate = &delta.expected_candidate;
    let deleting_outputs = delta.replacement.is_none() && !candidate.outputs.is_empty();
    if !validated.is_empty() && !deleting_outputs {
        return true;
    }
    let fence = delta.public_data_fence.clone();
    let hash = candidate.source.tx_hash;
    tokio::task::spawn_blocking(move || fence.is_current(hash))
        .await
        .unwrap_or(false)
}

fn unshield_update_requirements(
    turn: &PoiApplyTurn<'_>,
    delta: &SenderCandidateUnshieldUpdateDelta,
    validated: &[FixedBytes<32>],
) -> Option<Vec<BlindedCommitmentData>> {
    let candidate = &delta.expected_candidate;
    let mut required = validated
        .iter()
        .copied()
        .map(BlindedCommitmentData::unshield)
        .collect::<Vec<_>>();
    if delta.replacement.is_none() && candidate.outputs.iter().any(|output| output.note.is_some()) {
        let outputs = sender_candidate_recovery::classify_qualified_sender_outputs(
            candidate,
            &turn.snapshot,
            &turn.cfg.scan_keys,
        )?;
        required.extend(outputs.required_change(&delta.public_data_fence));
    }
    Some(required)
}

/// Whether the validated TXIDs are distinct, non-empty and all still part of the candidate's
/// unshield work.
fn validated_txids_are_pending(
    validated: &BTreeSet<FixedBytes<32>>,
    validated_txids: &[FixedBytes<32>],
    unshield: &SenderTransactionCandidateUnshield,
) -> bool {
    !validated.is_empty()
        && validated.len() == validated_txids.len()
        && validated
            .iter()
            .all(|txid| unshield.railgun_txids.contains(txid))
}
