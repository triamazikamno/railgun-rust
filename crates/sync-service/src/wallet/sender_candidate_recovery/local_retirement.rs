//! Whether a sender candidate's outputs are already Valid or covered by pending contexts.

use std::collections::{BTreeMap, BTreeSet};

use alloy::primitives::U256;

use crate::wallet::saved_poi_compatibility::{
    corpus_valid_blinded_commitments, saved_pending_context_is_compatible, unresolved_output_lists,
};
use crate::wallet::{
    BlindedCommitmentData, FixedBytes, Note, OutputPoiRecoveryRequest,
    PendingOutputPoiContextRecord, PublicPoiCorpusHandle, PublicPoiCorpusKey,
    SenderTransactionCandidate, SenderTransactionCandidateSpend, Utxo, UtxoCommitmentKind,
    UtxoPoiMetadata, WalletUtxo,
};

use super::{
    SenderCandidateCurrency, SenderCandidatePublicDataFence, sender_candidate_still_current,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SenderCandidateLocalClassification {
    pub(crate) external_outputs: Vec<BlindedCommitmentData>,
    external_commitments: BTreeSet<U256>,
    unspent_owned: BTreeMap<U256, BlindedCommitmentData>,
}

impl SenderCandidateLocalClassification {
    pub(in crate::wallet) fn required_for_retirement(
        &self,
        fence: &SenderCandidatePublicDataFence,
    ) -> Vec<BlindedCommitmentData> {
        let mut required = self.external_outputs.clone();
        required.extend(self.required_change(fence));
        required
    }

    /// Recovering change needs every sibling note in the same inner transaction.
    /// An all-owned row can be reconstructed from wallet notes alone.
    pub(in crate::wallet) fn required_change(
        &self,
        fence: &SenderCandidatePublicDataFence,
    ) -> Vec<BlindedCommitmentData> {
        let mut required = Vec::new();
        for row in &fence.rows {
            let outputs = &row.transaction.commitments;
            if outputs
                .iter()
                .any(|id| self.external_commitments.contains(id))
            {
                required.extend(
                    outputs
                        .iter()
                        .filter_map(|id| self.unspent_owned.get(id).copied()),
                );
            }
        }
        required
    }
}

/// Qualification consumes every wallet-authored private output and requires a sender note for
/// each. Other inner transactions in the same outer batch can leave outputs without a note.
/// Classify only the wallet's outputs, keeping the original candidate for the actor identity check.
pub(in crate::wallet) fn classify_qualified_sender_outputs(
    candidate: &SenderTransactionCandidate,
    wallet_utxos: &[WalletUtxo],
    scan_keys: &railgun_wallet::scan::WalletScanKeys,
) -> Option<SenderCandidateLocalClassification> {
    if candidate.outputs.iter().all(|output| output.note.is_some()) {
        return classify_sender_candidate_for_local_retirement(candidate, wallet_utxos, scan_keys);
    }
    let mut wallet_outputs = candidate.clone();
    wallet_outputs
        .outputs
        .retain(|output| output.note.is_some());
    classify_sender_candidate_for_local_retirement(&wallet_outputs, wallet_utxos, scan_keys)
}

/// Classify a candidate without consulting public or remote state.
///
/// This is deliberately shared by the preflight and actor paths.  The actor repeats it from
/// its fresh wallet snapshot before allowing the candidate-only durable deletion.
///
/// Every output must be either exactly one wallet UTXO owned by the scan key or an external
/// output. An all-owned candidate classifies with no external outputs, which settles only its
/// private outputs, not its unshields. A candidate without outputs is `None`: it takes the
/// no-private-output unshield route instead.
pub(super) fn classify_sender_candidate_for_local_retirement(
    candidate: &SenderTransactionCandidate,
    wallet_utxos: &[WalletUtxo],
    scan_keys: &railgun_wallet::scan::WalletScanKeys,
) -> Option<SenderCandidateLocalClassification> {
    candidate.validate().ok()?;
    if candidate.outputs.is_empty() {
        return None;
    }
    if !sender_candidate_wallet_spends_match(candidate, wallet_utxos) {
        return None;
    }

    let mut external_outputs = Vec::new();
    let mut external_commitments = BTreeSet::new();
    let mut unspent_owned = BTreeMap::new();
    let mut external_blinded_commitments = BTreeSet::new();
    for output in &candidate.outputs {
        let owned_by_scan_key = output.note.as_ref().is_some_and(|note| {
            note.npk == Note::npk_for(scan_keys.master_public_key, note.random)
        });
        let mut matches = wallet_utxos.iter().filter(|wallet_utxo| {
            wallet_utxo_matches_sender_output(candidate, scan_keys, output, wallet_utxo)
        });
        let owned = matches.next();
        if matches.next().is_some() {
            return None;
        }
        if owned_by_scan_key {
            let owned = owned?;
            if !owned.is_spent() {
                unspent_owned.insert(
                    U256::from_be_bytes(output.commitment.0),
                    BlindedCommitmentData::transact(owned.utxo.poi.blinded_commitment),
                );
            }
            continue;
        }
        let note = output.note.as_ref()?;
        let recomputed = Utxo::new(
            note.clone(),
            output.tree,
            output.position,
            candidate.source.clone(),
            UtxoCommitmentKind::Transact,
        );
        if !external_blinded_commitments.insert(recomputed.poi.blinded_commitment) {
            return None;
        }
        external_commitments.insert(U256::from_be_bytes(output.commitment.0));
        external_outputs.push(BlindedCommitmentData::transact(
            recomputed.poi.blinded_commitment,
        ));
    }
    Some(SenderCandidateLocalClassification {
        external_outputs,
        external_commitments,
        unspent_owned,
    })
}

/// Whether the wallet UTXOs spent by the candidate's source are exactly its wallet spends, with
/// no duplicate on either side.
fn sender_candidate_wallet_spends_match(
    candidate: &SenderTransactionCandidate,
    wallet_utxos: &[WalletUtxo],
) -> bool {
    let expected_spends = candidate
        .wallet_spends
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    if expected_spends.len() != candidate.wallet_spends.len() {
        return false;
    }
    let actual_spend_entries = wallet_utxos
        .iter()
        .filter(|wallet_utxo| wallet_utxo.spent.as_ref() == Some(&candidate.source))
        .map(|wallet_utxo| SenderTransactionCandidateSpend {
            tree: wallet_utxo.utxo.tree,
            position: wallet_utxo.utxo.position,
            commitment: wallet_utxo.utxo.poi.commitment,
        })
        .collect::<Vec<_>>();
    let actual_spends = actual_spend_entries
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    actual_spends.len() == actual_spend_entries.len() && actual_spends == expected_spends
}

/// Whether `wallet_utxo` is the wallet's copy of `output`: the same source, location and POI
/// identity, with an NPK of the scan key. Without a candidate note, the wallet note's commitment
/// must also match.
fn wallet_utxo_matches_sender_output(
    candidate: &SenderTransactionCandidate,
    scan_keys: &railgun_wallet::scan::WalletScanKeys,
    output: &crate::SenderTransactionCandidateOutput,
    wallet_utxo: &WalletUtxo,
) -> bool {
    if (
        &wallet_utxo.utxo.source,
        wallet_utxo.utxo.tree,
        wallet_utxo.utxo.position,
    ) != (&candidate.source, output.tree, output.position)
    {
        return false;
    }
    let Some(note) = output.note.as_ref() else {
        return wallet_utxo.utxo.poi.commitment == output.commitment
            && wallet_utxo.utxo.poi.commitment_kind == UtxoCommitmentKind::Transact
            && wallet_utxo.utxo.poi.npk
                == FixedBytes::from(
                    Note::npk_for(scan_keys.master_public_key, wallet_utxo.utxo.note.random)
                        .to_be_bytes::<32>(),
                )
            && sender_candidate_poi_identity_matches(
                &wallet_utxo.utxo.poi,
                &Utxo::new(
                    wallet_utxo.utxo.note.clone(),
                    output.tree,
                    output.position,
                    candidate.source.clone(),
                    UtxoCommitmentKind::Transact,
                )
                .poi,
            );
    };
    let recomputed = Utxo::new(
        note.clone(),
        output.tree,
        output.position,
        candidate.source.clone(),
        UtxoCommitmentKind::Transact,
    );
    sender_candidate_poi_identity_matches(&wallet_utxo.utxo.poi, &recomputed.poi)
        && wallet_utxo.utxo.note.npk == Note::npk_for(scan_keys.master_public_key, note.random)
}

fn sender_candidate_poi_identity_matches(
    actual: &UtxoPoiMetadata,
    expected: &UtxoPoiMetadata,
) -> bool {
    actual.commitment_kind == expected.commitment_kind
        && actual.commitment == expected.commitment
        && actual.npk == expected.npk
        && actual.blinded_commitment == expected.blinded_commitment
}

/// With no remaining unshield, materialization can still leave an owned
/// output without a proof. Keep its siblings until change can be recovered.
/// The actor repeats this decision against its current wallet and corpus.
pub(in crate::wallet) fn change_evidence_after_materialization(
    candidate: &SenderTransactionCandidate,
    wallet: &[WalletUtxo],
    cfg: &crate::wallet::WalletConfig,
    fence: &SenderCandidatePublicDataFence,
    lists: &[FixedBytes<32>],
    valid: &BTreeMap<FixedBytes<32>, BTreeSet<FixedBytes<32>>>,
    owned: &[crate::wallet::ExpectedWalletOutput],
) -> Option<SenderTransactionCandidate> {
    if owned.is_empty() {
        return None;
    }
    let outputs = classify_qualified_sender_outputs(candidate, wallet, &cfg.scan_keys);
    if outputs.is_some_and(|outputs| {
        outputs.required_change(fence).iter().all(|change| {
            unresolved_output_lists(lists, change.blinded_commitment, valid).is_empty()
        })
    }) {
        return None;
    }
    Some(candidate.change_evidence())
}

pub(super) enum SenderOutputStatus {
    NeedsRecovery,
    RetainCandidate,
    Valid { retain_change: bool },
}

impl SenderOutputStatus {
    /// Pending contexts prevent reproving. When only change is pending, still
    /// record that the Valid recipient no longer represents outgoing work.
    pub(super) const fn for_recovery(
        self,
        candidate: &SenderTransactionCandidate,
        coverage: Option<SenderCandidateCoverage>,
    ) -> Self {
        match self {
            Self::Valid {
                retain_change: true,
            } if !candidate.change_evidence_only => self,
            Self::Valid {
                retain_change: true,
            } => Self::RetainCandidate,
            _ if coverage.is_some() => Self::RetainCandidate,
            _ => self,
        }
    }
}

pub(super) async fn sender_output_status(
    request: &OutputPoiRecoveryRequest<'_>,
    candidate: &SenderTransactionCandidate,
    proof_source: &super::OutputPoiProofSourceResolution,
    fence: &SenderCandidatePublicDataFence,
) -> SenderOutputStatus {
    let super::OutputPoiProofSourceResolution::Local { corpus, .. } = proof_source else {
        return SenderOutputStatus::NeedsRecovery;
    };
    let Some(classification) =
        classify_qualified_sender_outputs(candidate, request.wallet_utxos, &request.cfg.scan_keys)
    else {
        return SenderOutputStatus::NeedsRecovery;
    };
    let change = classification.required_change(fence);
    let mut required = classification.external_outputs.clone();
    required.extend_from_slice(&change);
    let _revision_fence = corpus.revision_read_fence().await;
    let Ok(valid) = corpus_valid_blinded_commitments(
        corpus,
        request.cfg.chain.chain_id,
        request.active_list_keys,
        &required,
    )
    .await
    else {
        return SenderOutputStatus::RetainCandidate;
    };
    let is_valid = |data: &BlindedCommitmentData| valid.contains(&data.blinded_commitment);
    // Missing change prevents deletion, but independent inner payments
    // can still be proved and handed to pending-output maintenance.
    let handed_off = candidate
        .unshield
        .as_ref()
        .is_some_and(|work| work.outputs_handed_off);
    if !handed_off && !classification.external_outputs.iter().all(is_valid) {
        SenderOutputStatus::NeedsRecovery
    } else {
        SenderOutputStatus::Valid {
            retain_change: !change.iter().all(is_valid),
        }
    }
}

pub(super) async fn all_valid_locally(
    corpus: &PublicPoiCorpusHandle,
    chain_id: u64,
    active_list_keys: &[FixedBytes<32>],
    data: &[BlindedCommitmentData],
) -> bool {
    let _revision_fence = corpus.revision_read_fence().await;
    corpus_valid_blinded_commitments(corpus, chain_id, active_list_keys, data)
        .await
        .is_ok_and(|valid| {
            data.iter()
                .all(|entry| valid.contains(&entry.blinded_commitment))
        })
}

async fn locally_valid_sender_candidate_outputs(
    request: &OutputPoiRecoveryRequest<'_>,
    candidate: &SenderTransactionCandidate,
) -> BTreeSet<FixedBytes<32>> {
    if !request.poi_runtime.is_indexed_artifacts() || request.active_list_keys.is_empty() {
        return BTreeSet::new();
    }
    if !request
        .public_data_plane
        .poi_corpus_ready_for_lists(
            PublicPoiCorpusKey::wallet_default(request.cfg.chain.chain_id),
            request.active_list_keys,
        )
        .await
    {
        return BTreeSet::new();
    }
    // A foreign inner row may contribute commitments without sender notes.
    // Qualification still requires a note for every wallet-authored output.
    let Some(output_data) = candidate
        .outputs
        .iter()
        .filter(|output| output.note.is_some())
        .map(|output| {
            let note = output.note.as_ref()?;
            let utxo = Utxo::new(
                note.clone(),
                output.tree,
                output.position,
                candidate.source.clone(),
                UtxoCommitmentKind::Transact,
            );
            (utxo.poi.commitment == output.commitment)
                .then_some(BlindedCommitmentData::transact(utxo.poi.blinded_commitment))
        })
        .collect::<Option<Vec<_>>>()
    else {
        return BTreeSet::new();
    };
    let Ok(corpus) = request
        .public_data_plane
        .ensure_poi_corpus(PublicPoiCorpusKey::wallet_default(
            request.cfg.chain.chain_id,
        ))
        .await
    else {
        return BTreeSet::new();
    };
    let _revision_fence = corpus.revision_read_fence().await;
    corpus_valid_blinded_commitments(
        &corpus,
        request.cfg.chain.chain_id,
        request.active_list_keys,
        &output_data,
    )
    .await
    .unwrap_or_default()
}

/// Whether `context` covers the candidate's `output`: compatible with the active lists, not
/// terminal, for the candidate's chain and wallet, observed at the output in the candidate's
/// source transaction, and holding a proof on every active list.
pub(super) fn pending_context_covers_sender_output(
    candidate: &SenderTransactionCandidate,
    output: &crate::SenderTransactionCandidateOutput,
    active_list_keys: &[FixedBytes<32>],
    context: &PendingOutputPoiContextRecord,
) -> bool {
    if !saved_pending_context_is_compatible(context, active_list_keys)
        || context.terminal_error.is_some()
    {
        return false;
    }
    if (
        context.chain_id,
        context.wallet_id.as_str(),
        context.output_commitment,
    ) != (
        candidate.chain_id,
        candidate.wallet_id.as_str(),
        output.commitment,
    ) {
        return false;
    }
    let Some(note) = output.note.as_ref() else {
        return false;
    };
    if context.output_npk != FixedBytes::from(note.npk.to_be_bytes::<32>()) {
        return false;
    }
    let Some(observation) = context.observation.as_ref() else {
        return false;
    };
    (
        observation.output_tree,
        observation.output_position,
        observation.tx_hash,
        observation.block_number,
        observation.block_timestamp,
    ) == (
        u64::from(output.tree),
        output.position,
        candidate.source.tx_hash,
        candidate.source.block_number,
        candidate.source.block_timestamp,
    ) && pending_context_has_list_proofs(context, active_list_keys)
}

/// Whether `context` names every active list and holds a proof for each.
fn pending_context_has_list_proofs(
    context: &PendingOutputPoiContextRecord,
    active_list_keys: &[FixedBytes<32>],
) -> bool {
    active_list_keys.iter().all(|list_key| {
        context.list_keys().contains(list_key)
            && context
                .pre_transaction_pois_per_txid_leaf_per_list
                .get(list_key)
                .is_some_and(|pois| !pois.is_empty())
    })
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct SenderCandidateCoverage {
    pub(super) local_valid: u64,
    pub(super) pending_contexts: u64,
}

pub(super) fn sender_candidate_coverage_from_routes<'a>(
    outputs: impl IntoIterator<Item = &'a crate::SenderTransactionCandidateOutput>,
    local_valid_commitments: &BTreeSet<FixedBytes<32>>,
    pending_context_commitments: &BTreeSet<FixedBytes<32>>,
) -> Option<SenderCandidateCoverage> {
    let mut coverage = SenderCandidateCoverage::default();
    for output in outputs {
        if local_valid_commitments.contains(&output.commitment) {
            coverage.local_valid = coverage.local_valid.saturating_add(1);
        } else if pending_context_commitments.contains(&output.commitment) {
            coverage.pending_contexts = coverage.pending_contexts.saturating_add(1);
        } else {
            return None;
        }
    }
    (coverage.pending_contexts > 0).then_some(coverage)
}

pub(super) async fn sender_candidate_coverage(
    request: &OutputPoiRecoveryRequest<'_>,
    candidate: &SenderTransactionCandidate,
) -> Option<SenderCandidateCoverage> {
    let classification =
        classify_qualified_sender_outputs(candidate, request.wallet_utxos, &request.cfg.scan_keys)?;
    if !sender_candidate_still_current(
        request.authority,
        request.cache_store,
        request.cfg,
        candidate,
        SenderCandidateCurrency::Stored,
    )
    .await
    {
        return None;
    }
    let local_valid = locally_valid_sender_candidate_outputs(request, candidate).await;
    let mut local_valid_commitments = BTreeSet::new();
    let mut pending_context_commitments = BTreeSet::new();
    for output in &candidate.outputs {
        let blinded_commitment = output.note.as_ref().and_then(|note| {
            let utxo = Utxo::new(
                note.clone(),
                output.tree,
                output.position,
                candidate.source.clone(),
                UtxoCommitmentKind::Transact,
            );
            (utxo.poi.commitment == output.commitment).then_some(utxo.poi.blinded_commitment)
        });
        if blinded_commitment.is_some_and(|blinded| local_valid.contains(&blinded)) {
            local_valid_commitments.insert(output.commitment);
            continue;
        }
        let pending = request
            .cache_store
            .get_pending_output_poi_context(
                request.cfg.chain.chain_id,
                &request.cfg.cache_key,
                &output.commitment,
            )
            .ok()
            .flatten()
            .is_some_and(|context| {
                pending_context_covers_sender_output(
                    candidate,
                    output,
                    request.active_list_keys,
                    &context,
                )
            });
        if pending {
            pending_context_commitments.insert(output.commitment);
        }
    }
    // Owned substitutes are recovered separately. Do not repeatedly
    // prove the fee while its saved context waits for change.
    let outputs = candidate.outputs.iter().filter(|output| {
        classification
            .external_commitments
            .contains(&U256::from_be_bytes(output.commitment.0))
            || local_valid_commitments.contains(&output.commitment)
            || pending_context_commitments.contains(&output.commitment)
    });
    sender_candidate_coverage_from_routes(
        outputs,
        &local_valid_commitments,
        &pending_context_commitments,
    )
}
