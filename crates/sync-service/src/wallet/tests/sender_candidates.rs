use super::*;

/// Seeds a verified TXID artifact bound containing only `txid_transactions`.
async fn seed_txid_artifact(
    db: &DbStore,
    cfg: &WalletConfig,
    txid_transactions: Vec<IndexedRailgunTransaction>,
) {
    let artifact_leaves = txid_transactions
        .iter()
        .map(IndexedRailgunTransaction::txid_leaf_hash)
        .collect::<Vec<_>>();
    let artifact_root = FixedBytes::from(
        DenseMerkleTree::from_ordered_leaves(artifact_leaves, txid_transactions.len() as u64)
            .root()
            .to_be_bytes::<32>(),
    );
    seed_verified_artifact_bound_for_test(
        db,
        TxidPublicCacheKey {
            chain_type: 0,
            chain_id: cfg.chain.chain_id,
            railgun_contract: cfg.chain.contract,
            txid_version: DEFAULT_TXID_VERSION,
        },
        txid_transactions,
        artifact_root,
    )
    .await
    .expect("persist verified sender artifact bound");
}

mod candidate_retirement;
mod public_cache_txid;
mod reorged_rows;
mod unshield_submission;
