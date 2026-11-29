pub mod types;

use alloy::sol_types::{Error as SolError, SolEvent};
use alloy_rpc_types_eth::Log;
use thiserror::Error;

use crate::errors::SyncError;
use crate::tree::MerkleForest;
use types::{
    CommitmentBatch, GeneratedCommitmentBatch, IntoCommitmentUpdates, RailgunLegacyShieldEvents,
    Shield, Transact,
};

#[derive(Debug, Error)]
pub enum CommitmentUpdateError {
    #[error("decode log: {0}")]
    Decode(#[from] SolError),
    #[error("apply commitment updates: {0}")]
    Update(#[from] SyncError),
}

impl MerkleForest {
    pub fn apply_commitment_updates_from_logs(
        &mut self,
        logs: &[Log],
    ) -> Result<(), CommitmentUpdateError> {
        for raw_log in logs {
            let topic0 = raw_log.inner.topics().first().copied().unwrap_or_default();
            if topic0 == Transact::SIGNATURE_HASH {
                let event = Transact::decode_log(&raw_log.inner)?.data;
                self.insert_updates(event.commitment_updates()?)?;
            } else if topic0 == Shield::SIGNATURE_HASH {
                let event = Shield::decode_log(&raw_log.inner)?.data;
                self.insert_updates(event.commitment_updates()?)?;
            } else if topic0 == RailgunLegacyShieldEvents::Shield::SIGNATURE_HASH {
                let event = RailgunLegacyShieldEvents::Shield::decode_log(&raw_log.inner)?.data;
                self.insert_updates(event.commitment_updates()?)?;
            } else if topic0 == CommitmentBatch::SIGNATURE_HASH {
                let event = CommitmentBatch::decode_log(&raw_log.inner)?.data;
                self.insert_updates(event.commitment_updates()?)?;
            } else if topic0 == GeneratedCommitmentBatch::SIGNATURE_HASH {
                let event = GeneratedCommitmentBatch::decode_log(&raw_log.inner)?.data;
                self.insert_updates(event.commitment_updates()?)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use alloy::primitives::U256;

    use super::*;

    #[test]
    fn rpc_log_rejects_out_of_range_start_position() {
        let event = CommitmentBatch {
            treeNumber: U256::ZERO,
            startPosition: U256::from(u64::MAX) + U256::from(1),
            hash: vec![U256::from(1)],
            ciphertext: Vec::new(),
        };
        let log = Log {
            inner: alloy::primitives::Log {
                data: event.encode_log_data(),
                ..Default::default()
            },
            ..Default::default()
        };

        let result = MerkleForest::new().apply_commitment_updates_from_logs(&[log]);

        assert!(matches!(
            result,
            Err(CommitmentUpdateError::Update(SyncError::UnexpectedFormat(
                _
            )))
        ));
    }
}
