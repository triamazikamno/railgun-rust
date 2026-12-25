//! Submits unshield proofs for wallet spends that are not final yet.

use super::poi_maintenance::{POI_MAINTENANCE_WATCHDOG, run_poi_maintenance_with_watchdog};
#[allow(clippy::wildcard_imports)]
use super::*;
use crate::SenderTransactionCandidate;
use crate::wallet::OutputPoiRecoveryRequest;
use crate::wallet::delta::sender_scan_candidate_inputs;
use crate::wallet::sender_candidate_recovery::submit_early_sender_unshields;
use railgun_wallet::UtxoSource;
use railgun_wallet::scan::SenderScanOutput;
use std::collections::HashMap;

/// Shortest wait between two jobs, since each may refresh the public TXID cache.
const EARLY_UNSHIELD_JOB_INTERVAL: Duration = Duration::from_secs(30);

/// Early unshield work, kept for the actor lifetime. Maintenance never sees it.
pub(super) struct EarlyUnshieldState {
    running: bool,
    next_start: Option<Instant>,
    attempts: SenderUnshieldAttempts,
}

impl EarlyUnshieldState {
    pub(super) fn new() -> Self {
        Self {
            running: false,
            next_start: None,
            attempts: SenderUnshieldAttempts::early(),
        }
    }

    /// Whether a job may start now. Marks it running if so.
    pub(super) fn try_start(&mut self, now: Instant) -> bool {
        if self.running || self.next_start.is_some_and(|next_start| now < next_start) {
            return false;
        }
        self.running = true;
        true
    }

    pub(super) fn finished(&mut self, now: Instant) {
        self.running = false;
        self.next_start = Some(now + EARLY_UNSHIELD_JOB_INTERVAL);
    }

    /// Forgets the attempts. A job that is still running keeps writing to the old ones.
    pub(super) fn clear(&mut self) {
        self.attempts = SenderUnshieldAttempts::early();
    }
}

/// The transactions to submit early, and copies of the wallet notes they spend.
#[derive(Default)]
pub(super) struct EarlyUnshieldInput {
    pub(super) wallet_utxos: Vec<WalletUtxo>,
    pub(super) candidates: Vec<SenderTransactionCandidate>,
}

/// Collects the wallet's transactions above the safe head in `early_unshields_above`. Empty when
/// that is `None` or the local PPOI corpus is not in use.
pub(super) fn early_unshield_input(
    cfg: &WalletConfig,
    poi_runtime: &WalletPoiRuntime,
    early_unshields_above: Option<u64>,
    snapshot: &WalletCurrentSnapshot,
    sender_outputs: Vec<SenderScanOutput>,
) -> EarlyUnshieldInput {
    let Some(safe_head) = early_unshields_above.filter(|_| poi_runtime.is_indexed_artifacts())
    else {
        return EarlyUnshieldInput::default();
    };
    let spends = snapshot
        .pending_overlay
        .pending_spent
        .iter()
        .filter_map(|spent| {
            let source = UtxoSource {
                tx_hash: spent.tx_hash?,
                block_number: spent.block_number?,
                block_timestamp: spent.block_timestamp?,
            };
            (source.block_number > safe_head).then(|| (spent.key(), source))
        })
        .collect::<HashMap<_, _>>();
    let wallet_utxos = snapshot
        .utxos
        .iter()
        .filter_map(|wallet_utxo| {
            let utxo = &wallet_utxo.utxo;
            let source = spends.get(&(utxo.tree, utxo.position))?;
            Some(WalletUtxo {
                utxo: utxo.clone(),
                spent: Some(source.clone()),
            })
        })
        .collect::<Vec<_>>();

    let nullifying_key = cfg.scan_keys.nullifying_key;
    let nullifier_sources = wallet_utxos
        .iter()
        .filter_map(|wallet_utxo| {
            let utxo = &wallet_utxo.utxo;
            let source = wallet_utxo.spent.clone()?;
            Some(((utxo.tree, utxo.nullifier(nullifying_key)), source))
        })
        .collect::<HashMap<_, _>>();
    let candidates = sender_scan_candidate_inputs(
        &wallet_utxos,
        nullifying_key,
        &nullifier_sources,
        sender_outputs,
        &cfg.scan_keys,
    )
    .into_iter()
    .filter_map(|input| {
        input
            .into_record(cfg.chain.chain_id, cfg.cache_key.clone())
            .ok()
    })
    .collect();
    EarlyUnshieldInput {
        wallet_utxos,
        candidates,
    }
}

impl WalletActorLoop<'_> {
    /// Starts a job for the published overlay's candidates, or forgets earlier attempts when it
    /// has none.
    pub(super) fn schedule_early_unshields(
        &mut self,
        early_unshields_above: Option<u64>,
        sender_outputs: Vec<SenderScanOutput>,
    ) {
        let input = self
            .worker_handle
            .current_snapshot()
            .map(|snapshot| {
                early_unshield_input(
                    &self.cfg,
                    self.poi_runtime,
                    early_unshields_above,
                    &snapshot,
                    sender_outputs,
                )
            })
            .unwrap_or_default();
        if input.candidates.is_empty() {
            self.early_unshields.clear();
            return;
        }
        let WalletPoiRuntime::IndexedArtifacts {
            client,
            wallet_read_fallback,
        } = self.poi_runtime
        else {
            return;
        };
        if !self.early_unshields.try_start(Instant::now()) {
            return;
        }
        EarlyUnshieldJob {
            credential: WalletActorCredential::current_for(&self.worker_handle),
            handle: self.worker_handle.clone(),
            cancel: self.cancel.clone(),
            done_tx: self.remote_done_tx.clone(),
            db: Arc::clone(&self.db),
            cache_store: Arc::clone(&self.cache_store),
            cfg: self.cfg.clone(),
            public_data_plane: self.public_data_plane.clone(),
            http_client: self.http_client.clone(),
            indexed_artifact_source: self.indexed_artifact_source.clone(),
            poi_runtime: WalletPoiRuntime::IndexedArtifacts {
                client: client.clone(),
                wallet_read_fallback: *wallet_read_fallback,
            },
            poi_submitter: self.poi_submitter.clone(),
            forest: Arc::clone(&self.forest),
            active_poi_list_keys: self.active_poi_list_keys.clone(),
            attempts: self.early_unshields.attempts.clone(),
            worker_started_at: self.worker_started_at,
            input,
        }
        .spawn(&self.poi_jobs);
    }
}

/// Inputs for a background early unshield job. It commits no wallet-private data.
struct EarlyUnshieldJob {
    credential: WalletActorCredential,
    handle: WalletHandle,
    cancel: CancellationToken,
    done_tx: mpsc::Sender<WalletRemoteDone>,
    db: Arc<DbStore>,
    cache_store: Arc<dyn WalletCacheStore>,
    cfg: WalletConfig,
    public_data_plane: ChainPublicDataPlane,
    http_client: Option<reqwest::Client>,
    indexed_artifact_source: Option<IndexedArtifactSourceConfig>,
    poi_runtime: WalletPoiRuntime,
    poi_submitter: ChainPoiSubmitterHandle,
    forest: Arc<RwLock<MerkleForest>>,
    active_poi_list_keys: Vec<FixedBytes<32>>,
    attempts: SenderUnshieldAttempts,
    worker_started_at: u64,
    input: EarlyUnshieldInput,
}

impl EarlyUnshieldJob {
    fn spawn(self, poi_jobs: &WalletPoiJobTracker) {
        poi_jobs.spawn(async move {
            let done_tx = self.done_tx.clone();
            let submission = Box::pin(self.run());
            if let Err(reason) =
                run_poi_maintenance_with_watchdog(submission, POI_MAINTENANCE_WATCHDOG).await
            {
                warn!(
                    category = reason.category(),
                    "early sender unshield watchdog aborted job"
                );
            }
            if done_tx
                .send(WalletRemoteDone::EarlyUnshields)
                .await
                .is_err()
            {
                debug!("early sender unshield completion delivery skipped; actor stopped");
            }
        });
    }

    async fn run(self) {
        let authority = WalletPrivateMutationAuthority::new(
            &self.handle,
            self.credential.reset_generation,
            &self.cancel,
        );
        let poi_client = self.poi_runtime.public_client();
        // Without the routing, proofs would leave over the shared client with no spacing.
        let private_poi = WalletPrivatePoiClients::new(
            authority.remote_authority(),
            poi_client.clone(),
            Arc::new(self.poi_submitter.clone()),
        )
        .with_submission_routing(
            self.poi_submitter.submission_routing().cloned(),
            DeferredForcedSubmissions::default(),
        );
        let forest = Arc::new(self.forest.read().await.clone());
        let request = OutputPoiRecoveryRequest {
            authority: &authority,
            db: self.db.as_ref(),
            cache_store: self.cache_store.as_ref(),
            cfg: &self.cfg,
            public_data_plane: &self.public_data_plane,
            http_client: self.http_client.as_ref(),
            indexed_artifact_source: self.indexed_artifact_source.as_ref(),
            forest,
            poi_client,
            private_poi: &private_poi,
            poi_runtime: &self.poi_runtime,
            active_list_keys: &self.active_poi_list_keys,
            wallet_utxos: &self.input.wallet_utxos,
            force_retry: false,
        };
        submit_early_sender_unshields(
            &request,
            self.input.candidates,
            &self.attempts,
            self.worker_started_at,
            &BTreeMap::new(),
        )
        .await;
    }
}
