#[cfg(test)]
use super::handle::test_support::{
    WALLET_METADATA_LIVE_FLUSH_BLOCKS, WALLET_METADATA_LIVE_FLUSH_INTERVAL,
};
use super::{
    Arc, BackfillEvent, BlindedCommitmentType, ChainPublicDataPlane, DbStore, FixedBytes,
    GlobalPoiPolicy, IndexedArtifactSourceConfig, Instant, MerkleForest, OutputPoiRecoveryRecord,
    OutputPoiRecoveryRequest, PendingOutputPoiContextRecord, PoiProxyFallback, PoiRpcClient,
    PublicPoiCorpusKey, RwLock, SenderCandidateRecoveryReport, SenderCandidateRecoveryRequest,
    SenderTransactionCandidate, SenderUnshieldAttempts, SystemTime, UNIX_EPOCH, UtxoCommitmentKind,
    WalletActorCommitToken, WalletCacheError, WalletCacheStore, WalletCheckpointMutation,
    WalletConfig, WalletHandle, WalletObservation, WalletPoiRefreshSelection, WalletPrivateCommit,
    WalletPrivateMutationAuthority, WalletPrivateMutationPermit, WalletPrivatePoiClients,
    WalletReadiness, WalletReadinessWaitError, WalletUtxo, WalletUtxoMutation, debug,
    log_local_poi_cache_unavailable, mark_valid_output_poi_recoveries,
    materialize_sender_transaction_candidates, output_poi_recovery_candidates,
    recover_missing_output_pois,
};
use crate::chain::ChainPoiSubmitterHandle;
use poi::SensitiveUrl;
use tokio::sync::{mpsc, watch};

pub(crate) fn wallet_poi_status_refresh_needed(
    wallet_utxos: &[WalletUtxo],
    active_list_keys: &[FixedBytes<32>],
) -> bool {
    wallet_poi_status_refresh_needed_for_selection(
        wallet_utxos,
        active_list_keys,
        WalletPoiRefreshSelection::Required,
    )
}

pub(super) fn wallet_poi_status_refresh_needed_for_selection(
    wallet_utxos: &[WalletUtxo],
    active_list_keys: &[FixedBytes<32>],
    selection: WalletPoiRefreshSelection,
) -> bool {
    !active_list_keys.is_empty()
        && wallet_utxos.iter().any(|wallet_utxo| {
            !wallet_utxo.is_spent() && selection.matches_wallet_utxo(wallet_utxo, active_list_keys)
        })
}

pub(super) const fn blinded_commitment_type(kind: UtxoCommitmentKind) -> BlindedCommitmentType {
    match kind {
        UtxoCommitmentKind::Shield => BlindedCommitmentType::Shield,
        UtxoCommitmentKind::Transact => BlindedCommitmentType::Transact,
    }
}

pub(crate) fn wallet_poi_status_client(
    poi_rpc_url: &SensitiveUrl,
    http_client: Option<&reqwest::Client>,
) -> PoiRpcClient {
    match http_client {
        Some(http_client) => {
            PoiRpcClient::with_http_client(poi_rpc_url.clone(), http_client.clone())
        }
        None => PoiRpcClient::new(poi_rpc_url.clone()),
    }
}

#[derive(Clone)]
pub(crate) enum WalletPoiRuntime {
    IndexedArtifacts {
        client: PoiRpcClient,
        wallet_read_fallback: PoiProxyFallback,
    },
    PoiProxy {
        client: PoiRpcClient,
    },
}

impl WalletPoiRuntime {
    pub(crate) fn from_policy(
        policy: &GlobalPoiPolicy,
        http_client: Option<&reqwest::Client>,
    ) -> Self {
        let client = wallet_poi_status_client(policy.rpc_url(), http_client);
        match policy {
            GlobalPoiPolicy::IndexedArtifacts {
                wallet_read_fallback,
                ..
            } => Self::IndexedArtifacts {
                client,
                wallet_read_fallback: *wallet_read_fallback,
            },
            GlobalPoiPolicy::PoiProxy { .. } => Self::PoiProxy { client },
        }
    }

    /// Raw client for public POI operations and for constructing the private gateway.
    /// Wallet-private effects must not call this client directly. The one sanctioned
    /// direct user for wallet-originated single-commitment sends is the chain PPOI
    /// submitter (`chain::poi_submitter`), which sends the contexts wallets hand off.
    pub(crate) const fn public_client(&self) -> &PoiRpcClient {
        match self {
            Self::IndexedArtifacts { client, .. } | Self::PoiProxy { client } => client,
        }
    }

    pub(crate) const fn is_indexed_artifacts(&self) -> bool {
        matches!(self, Self::IndexedArtifacts { .. })
    }

    pub(crate) const fn wallet_read_fallback_enabled(&self) -> bool {
        matches!(
            self,
            Self::IndexedArtifacts {
                wallet_read_fallback: PoiProxyFallback::OnCorpusUnavailable,
                ..
            }
        )
    }
}

pub(crate) struct WalletWorkerServices {
    pub db: Arc<DbStore>,
    pub http_client: Option<reqwest::Client>,
    pub indexed_artifact_source: Option<IndexedArtifactSourceConfig>,
    pub poi_runtime: WalletPoiRuntime,
    pub forest: Arc<RwLock<MerkleForest>>,
    pub backfill_tx: mpsc::Sender<crate::types::BackfillRequest>,
    pub backfill_sender: mpsc::Sender<BackfillEvent>,
    pub public_data_plane: ChainPublicDataPlane,
    /// The chain's PPOI submitter, which sends the wallet's single-commitment proofs.
    pub poi_submitter: ChainPoiSubmitterHandle,
}

pub(super) fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

impl WalletHandle {
    pub async fn wait_until_ready(&mut self) -> Result<(), WalletReadinessWaitError> {
        wait_until_ready(self.subscribe_observation()).await
    }

    pub async fn wait_until_ready_or_shutdown(&self) -> Result<(), WalletReadinessWaitError> {
        wait_until_ready_or_shutdown(self.subscribe_observation()).await
    }
}

async fn wait_until_ready(
    observation_rx: watch::Receiver<WalletObservation>,
) -> Result<(), WalletReadinessWaitError> {
    wait_until_ready_with_observer(observation_rx, |_| {}).await
}

async fn wait_until_ready_or_shutdown(
    mut observation_rx: watch::Receiver<WalletObservation>,
) -> Result<(), WalletReadinessWaitError> {
    loop {
        let readiness = observation_rx.borrow_and_update().readiness().clone();
        match readiness {
            WalletReadiness::Ready => match observation_rx.has_changed() {
                Ok(false) => return Ok(()),
                Ok(true) => continue,
                Err(_) => return Err(WalletReadinessWaitError::ChannelClosed),
            },
            WalletReadiness::Shutdown => return Err(WalletReadinessWaitError::Shutdown),
            WalletReadiness::Syncing | WalletReadiness::Failed(_) => {}
        }
        observation_rx
            .changed()
            .await
            .map_err(|_| WalletReadinessWaitError::ChannelClosed)?;
    }
}

async fn wait_until_ready_with_observer(
    mut observation_rx: watch::Receiver<WalletObservation>,
    mut observe: impl FnMut(&WalletReadiness),
) -> Result<(), WalletReadinessWaitError> {
    loop {
        let readiness = observation_rx.borrow_and_update().readiness().clone();
        observe(&readiness);
        match readiness {
            WalletReadiness::Ready => match observation_rx.has_changed() {
                Ok(false) => return Ok(()),
                Ok(true) => continue,
                Err(_) => {
                    let latest = observation_rx.borrow_and_update().readiness().clone();
                    if latest == WalletReadiness::Ready {
                        return Err(WalletReadinessWaitError::ChannelClosed);
                    }
                    continue;
                }
            },
            WalletReadiness::Failed(reason) => {
                return Err(WalletReadinessWaitError::Failed(reason));
            }
            WalletReadiness::Shutdown => return Err(WalletReadinessWaitError::Shutdown),
            WalletReadiness::Syncing => {}
        }
        observation_rx
            .changed()
            .await
            .map_err(|_| WalletReadinessWaitError::ChannelClosed)?;
    }
}

#[derive(Default)]
pub(super) struct WalletPersistState {
    pub(super) needs_full_persist: bool,
    pub(super) pending_cache_reset: Option<u64>,
}

impl WalletPersistState {
    pub(super) fn persist_progress(
        &mut self,
        cache_store: &dyn WalletCacheStore,
        permit: &WalletPrivateMutationPermit<'_>,
        request: WalletProgressPersist<'_>,
    ) -> Result<bool, WalletCacheError> {
        self.persist_progress_with_private_effects(
            cache_store,
            permit,
            request,
            WalletProgressPrivateEffects::default(),
        )
    }

    pub(super) fn persist_progress_with_private_effects(
        &mut self,
        cache_store: &dyn WalletCacheStore,
        permit: &WalletPrivateMutationPermit<'_>,
        request: WalletProgressPersist<'_>,
        effects: WalletProgressPrivateEffects<'_>,
    ) -> Result<bool, WalletCacheError> {
        permit
            .with_durable_apply(|token| {
                self.commit_progress_with_token(cache_store, permit, &token, request, effects)
            })
            .map_err(|_| WalletCacheError::Crypto)?
    }

    /// Durable progress commit under an existing active-apply token (no re-fence).
    pub(super) fn commit_progress_with_token(
        &mut self,
        cache_store: &dyn WalletCacheStore,
        permit: &WalletPrivateMutationPermit<'_>,
        token: &WalletActorCommitToken<'_>,
        request: WalletProgressPersist<'_>,
        effects: WalletProgressPrivateEffects<'_>,
    ) -> Result<bool, WalletCacheError> {
        let full_persist = request.changed
            || self.needs_full_persist
            || self.pending_cache_reset.is_some()
            || !effects.sender_transaction_candidate_updates.is_empty()
            || !effects.sender_transaction_candidate_deletes.is_empty();
        if full_persist {
            let persist_started = Instant::now();
            return match cache_store.commit_wallet_private_state(
                WalletPrivateCommit::new(
                    token,
                    permit,
                    WalletUtxoMutation::Replace(request.snapshot),
                    request.checkpoint,
                )
                .with_pending_output_context_updates(effects.pending_output_context_updates)
                .with_pending_output_context_deletes(effects.pending_output_context_deletes)
                .with_output_poi_recovery_updates(effects.output_poi_recovery_updates)
                .with_output_poi_recovery_deletes(effects.output_poi_recovery_deletes)
                .with_sender_transaction_candidate_updates(
                    effects.sender_transaction_candidate_updates,
                )
                .with_sender_transaction_candidate_deletes(
                    effects.sender_transaction_candidate_deletes,
                ),
            ) {
                Ok(()) => {
                    self.needs_full_persist = false;
                    self.pending_cache_reset = None;
                    debug!(
                        cache_key = %request.cache_key,
                        rows = request.snapshot.len(),
                        last_scanned = request.last_scanned,
                        changed = request.changed,
                        elapsed_ms = persist_started.elapsed().as_millis(),
                        "persisted wallet full snapshot"
                    );
                    Ok(true)
                }
                Err(err) => {
                    self.needs_full_persist = true;
                    debug!(
                        ?err,
                        cache_key = %request.cache_key,
                        rows = request.snapshot.len(),
                        last_scanned = request.last_scanned,
                        changed = request.changed,
                        elapsed_ms = persist_started.elapsed().as_millis(),
                        "failed to persist wallet full snapshot"
                    );
                    Err(err)
                }
            };
        }

        let meta_started = Instant::now();
        cache_store.commit_wallet_private_state(
            WalletPrivateCommit::new(
                token,
                permit,
                WalletUtxoMutation::Preserve,
                request.checkpoint,
            )
            .with_pending_output_context_updates(effects.pending_output_context_updates)
            .with_pending_output_context_deletes(effects.pending_output_context_deletes)
            .with_output_poi_recovery_updates(effects.output_poi_recovery_updates)
            .with_output_poi_recovery_deletes(effects.output_poi_recovery_deletes)
            .with_sender_transaction_candidate_updates(effects.sender_transaction_candidate_updates)
            .with_sender_transaction_candidate_deletes(
                effects.sender_transaction_candidate_deletes,
            ),
        )?;
        debug!(
            cache_key = %request.cache_key,
            last_scanned = request.last_scanned,
            elapsed_ms = meta_started.elapsed().as_millis(),
            "persisted wallet metadata progress"
        );
        Ok(false)
    }
}

pub(super) struct WalletLiveMetadataFlush {
    pub(super) last_persisted_block: u64,
    pub(super) last_persisted_at: Instant,
}

impl WalletLiveMetadataFlush {
    pub(super) const fn new(last_persisted_block: u64, now: Instant) -> Self {
        Self {
            last_persisted_block,
            last_persisted_at: now,
        }
    }

    pub(super) const fn mark_persisted(&mut self, last_persisted_block: u64, now: Instant) {
        self.last_persisted_block = last_persisted_block;
        self.last_persisted_at = now;
    }
}

#[derive(Clone, Copy)]
pub(super) struct WalletProgressPersist<'a> {
    pub(super) cache_key: &'a str,
    pub(super) snapshot: &'a [WalletUtxo],
    pub(super) last_scanned: u64,
    pub(super) checkpoint: WalletCheckpointMutation,
    pub(super) changed: bool,
}

#[derive(Clone, Copy, Default)]
pub(super) struct WalletProgressPrivateEffects<'a> {
    pub(super) pending_output_context_updates: &'a [PendingOutputPoiContextRecord],
    pub(super) pending_output_context_deletes: &'a [FixedBytes<32>],
    pub(super) output_poi_recovery_updates: &'a [OutputPoiRecoveryRecord],
    pub(super) output_poi_recovery_deletes: &'a [FixedBytes<32>],
    pub(super) sender_transaction_candidate_updates: &'a [SenderTransactionCandidate],
    pub(super) sender_transaction_candidate_deletes: &'a [FixedBytes<32>],
}

pub(super) struct OutputPoiRecoveryRun<'a> {
    pub(super) authority: &'a WalletPrivateMutationAuthority<'a>,
    pub(super) db: &'a DbStore,
    pub(super) cache_store: &'a dyn WalletCacheStore,
    pub(super) cfg: &'a WalletConfig,
    pub(super) public_data_plane: &'a ChainPublicDataPlane,
    pub(super) http_client: Option<&'a reqwest::Client>,
    pub(super) indexed_artifact_source: Option<&'a IndexedArtifactSourceConfig>,
    pub(super) poi_runtime: &'a WalletPoiRuntime,
    pub(super) forest: &'a Arc<RwLock<MerkleForest>>,
    pub(super) utxos: &'a Arc<RwLock<Vec<WalletUtxo>>>,
    pub(super) client: &'a PoiRpcClient,
    pub(super) private_poi: &'a WalletPrivatePoiClients,
    pub(super) active_list_keys: &'a [FixedBytes<32>],
    pub(super) force_retry: bool,
    pub(super) unshield_attempts: &'a SenderUnshieldAttempts,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum PoiMaintenanceError {
    #[error("failed to reconstruct incompatible sender proof evidence")]
    SenderCandidateReplay(#[source] WalletCacheError),
    #[error("failed to list sender transaction candidates")]
    SenderCandidateList(#[source] WalletCacheError),
    #[error("failed to retire a locally valid sender transaction candidate")]
    PassiveRetirement(#[source] WalletCacheError),
}

#[derive(Debug)]
pub(super) struct PoiMaintenanceRecoveryOutcome {
    pub(super) recovered: usize,
    pub(super) candidate_report: SenderCandidateRecoveryReport,
    pub(super) error: Option<PoiMaintenanceError>,
}

impl OutputPoiRecoveryRun<'_> {
    pub(super) async fn recover_missing(self) -> PoiMaintenanceRecoveryOutcome {
        if self.authority.revalidate().is_err() {
            debug!(
                chain_id = self.cfg.chain.chain_id,
                "output POI recovery skipped"
            );
            return PoiMaintenanceRecoveryOutcome {
                recovered: 0,
                candidate_report: SenderCandidateRecoveryReport::default(),
                error: None,
            };
        }
        let snapshot = self.utxos.read().await.clone();
        mark_valid_output_poi_recoveries(
            self.authority,
            self.db,
            self.cache_store,
            self.cfg,
            &snapshot,
            self.active_list_keys,
        )
        .await;
        let forest = Arc::new(self.forest.read().await.clone());
        let mut replay_report =
            match super::saved_poi_compatibility::reconstruct_incompatible_sender_candidates(
                &OutputPoiRecoveryRequest {
                    authority: self.authority,
                    db: self.db,
                    cache_store: self.cache_store,
                    cfg: self.cfg,
                    public_data_plane: self.public_data_plane,
                    http_client: self.http_client,
                    indexed_artifact_source: self.indexed_artifact_source,
                    forest: Arc::clone(&forest),
                    poi_client: self.client,
                    private_poi: self.private_poi,
                    poi_runtime: self.poi_runtime,
                    active_list_keys: self.active_list_keys,
                    wallet_utxos: &snapshot,
                    force_retry: self.force_retry,
                },
            )
            .await
            {
                Ok(report) => report,
                Err(error) => {
                    return PoiMaintenanceRecoveryOutcome {
                        recovered: 0,
                        candidate_report: SenderCandidateRecoveryReport::default(),
                        error: Some(PoiMaintenanceError::SenderCandidateReplay(error)),
                    };
                }
            };
        let owned_recovery_candidates =
            !output_poi_recovery_candidates(&snapshot, self.active_list_keys).is_empty();
        let (sender_candidates, candidate_error) = match self
            .cache_store
            .list_sender_transaction_candidates(self.cfg.chain.chain_id, &self.cfg.cache_key)
        {
            Ok(candidates) => (candidates, None),
            Err(error) => (
                Vec::new(),
                Some(PoiMaintenanceError::SenderCandidateList(error)),
            ),
        };
        if !owned_recovery_candidates && sender_candidates.is_empty() {
            return PoiMaintenanceRecoveryOutcome {
                recovered: 0,
                candidate_report: replay_report,
                error: candidate_error,
            };
        }
        let mut candidate_report =
            materialize_sender_transaction_candidates(SenderCandidateRecoveryRequest {
                replacement_outputs: std::mem::take(&mut replay_report.replacement_outputs),
                output_recovery: OutputPoiRecoveryRequest {
                    authority: self.authority,
                    db: self.db,
                    cache_store: self.cache_store,
                    cfg: self.cfg,
                    public_data_plane: self.public_data_plane,
                    http_client: self.http_client,
                    indexed_artifact_source: self.indexed_artifact_source,
                    forest: Arc::clone(&forest),
                    poi_client: self.client,
                    private_poi: self.private_poi,
                    poi_runtime: self.poi_runtime,
                    active_list_keys: self.active_list_keys,
                    wallet_utxos: &snapshot,
                    force_retry: self.force_retry,
                },
                candidates: sender_candidates,
                unshield_attempts: self.unshield_attempts,
            })
            .await;
        candidate_report.merge_replay_report(replay_report);
        if !owned_recovery_candidates {
            return PoiMaintenanceRecoveryOutcome {
                recovered: candidate_report.completed(),
                candidate_report,
                error: candidate_error,
            };
        }
        if self.cfg.spending_public_key.is_none() || self.cfg.poi_recovery_prover.is_none() {
            return PoiMaintenanceRecoveryOutcome {
                recovered: candidate_report.completed(),
                candidate_report,
                error: candidate_error,
            };
        }
        if matches!(self.poi_runtime, WalletPoiRuntime::IndexedArtifacts { .. })
            && !self.poi_runtime.wallet_read_fallback_enabled()
            && !self
                .public_data_plane
                .poi_corpus_ready_for_lists(
                    PublicPoiCorpusKey::wallet_default(self.cfg.chain.chain_id),
                    self.active_list_keys,
                )
                .await
        {
            log_local_poi_cache_unavailable(self.cfg, "output_poi_recovery");
            return PoiMaintenanceRecoveryOutcome {
                recovered: candidate_report.completed(),
                candidate_report,
                error: candidate_error,
            };
        }
        let recovered = recover_missing_output_pois(OutputPoiRecoveryRequest {
            authority: self.authority,
            db: self.db,
            cache_store: self.cache_store,
            cfg: self.cfg,
            public_data_plane: self.public_data_plane,
            http_client: self.http_client,
            indexed_artifact_source: self.indexed_artifact_source,
            forest: Arc::clone(&forest),
            poi_client: self.client,
            private_poi: self.private_poi,
            poi_runtime: self.poi_runtime,
            active_list_keys: self.active_list_keys,
            wallet_utxos: &snapshot,
            force_retry: self.force_retry,
        })
        .await;
        PoiMaintenanceRecoveryOutcome {
            recovered: candidate_report.completed() + recovered,
            candidate_report,
            error: candidate_error,
        }
    }
}

#[cfg(test)]
impl WalletLiveMetadataFlush {
    pub(super) fn should_flush(&self, last_scanned: u64, now: Instant) -> bool {
        last_scanned.saturating_sub(self.last_persisted_block) >= WALLET_METADATA_LIVE_FLUSH_BLOCKS
            || now.duration_since(self.last_persisted_at) >= WALLET_METADATA_LIVE_FLUSH_INTERVAL
    }
}

#[cfg(test)]
mod readiness_wait_tests {
    use super::*;
    use crate::types::{
        WalletCurrentSnapshot, WalletInactiveReason, WalletPendingOverlay, WalletReadinessError,
        WalletViewState,
    };

    fn observation(readiness: WalletReadiness) -> WalletObservation {
        let view = if readiness == WalletReadiness::Shutdown {
            WalletViewState::Inactive {
                reason: WalletInactiveReason::Shutdown,
                reset_generation: 0,
            }
        } else {
            WalletViewState::Current(WalletCurrentSnapshot::new(
                0,
                0,
                0,
                Arc::<[WalletUtxo]>::from(Vec::new()),
                Arc::new(WalletPendingOverlay::default()),
            ))
        };
        WalletObservation::new(view, readiness)
    }

    #[tokio::test]
    async fn ready_is_the_only_successful_readiness_terminal() {
        let (_tx, rx) = watch::channel(observation(WalletReadiness::Ready));
        assert_eq!(wait_until_ready(rx).await, Ok(()));
    }

    #[tokio::test]
    async fn failed_shutdown_and_channel_closure_are_distinct() {
        let reason = WalletReadinessError::ApplyFailed;
        let (_failed_tx, failed_rx) =
            watch::channel(observation(WalletReadiness::Failed(reason.clone())));
        assert_eq!(
            wait_until_ready(failed_rx).await,
            Err(WalletReadinessWaitError::Failed(reason))
        );

        let (_shutdown_tx, shutdown_rx) = watch::channel(observation(WalletReadiness::Shutdown));
        assert_eq!(
            wait_until_ready(shutdown_rx).await,
            Err(WalletReadinessWaitError::Shutdown)
        );

        let (closed_tx, closed_rx) = watch::channel(observation(WalletReadiness::Syncing));
        drop(closed_tx);
        assert_eq!(
            wait_until_ready(closed_rx).await,
            Err(WalletReadinessWaitError::ChannelClosed)
        );

        let (closed_ready_tx, closed_ready_rx) =
            watch::channel(observation(WalletReadiness::Ready));
        drop(closed_ready_tx);
        assert_eq!(
            wait_until_ready(closed_ready_rx).await,
            Err(WalletReadinessWaitError::ChannelClosed)
        );
    }

    #[tokio::test]
    async fn recovery_wait_continues_from_failed_to_ready() {
        let reason = WalletReadinessError::ApplyFailed;
        let (tx, rx) = watch::channel(observation(WalletReadiness::Failed(reason)));
        let waiter = tokio::spawn(wait_until_ready_or_shutdown(rx));
        tx.send(observation(WalletReadiness::Ready))
            .expect("readiness receiver remains active");
        assert_eq!(waiter.await.expect("readiness waiter"), Ok(()));
    }

    #[tokio::test]
    async fn ready_superseded_before_success_is_rechecked() {
        async fn supersede_ready_with(
            terminal: WalletReadiness,
        ) -> Result<(), WalletReadinessWaitError> {
            let (readiness_tx, readiness_rx) = watch::channel(observation(WalletReadiness::Ready));
            let mut readiness_tx = Some(readiness_tx);
            wait_until_ready_with_observer(readiness_rx, move |observed| {
                if *observed == WalletReadiness::Ready {
                    readiness_tx
                        .take()
                        .expect("Ready is observed once before supersession")
                        .send(observation(terminal.clone()))
                        .expect("readiness receiver remains active");
                }
            })
            .await
        }

        let reason = WalletReadinessError::ApplyFailed;
        assert_eq!(
            supersede_ready_with(WalletReadiness::Failed(reason.clone())).await,
            Err(WalletReadinessWaitError::Failed(reason)),
        );
        assert_eq!(
            supersede_ready_with(WalletReadiness::Shutdown).await,
            Err(WalletReadinessWaitError::Shutdown),
        );
    }
}
