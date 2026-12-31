use std::sync::Mutex;

use tokio::runtime::Runtime;
use tracing::debug;

use super::{
    ArtifactSource, PoiJob, PoiProofResult, ProverBlockingContext, ProverError, poi_circuit_size,
    prove_poi_blocking, with_cache_lock,
};

impl PoiJob {
    pub(super) fn prove_if_requested(
        &mut self,
        runtime: &Runtime,
        source: &ArtifactSource,
        context: &ProverBlockingContext<'_>,
        downloads: &Mutex<()>,
        worker_index: usize,
    ) -> Result<Option<PoiProofResult>, ProverError> {
        if self.response.is_closed() {
            return Ok(None);
        }
        let claimed = with_cache_lock(downloads, || {
            // Only claim the inputs and wallet scope once unrelated downloads are out of the way.
            let Some(request) = self.request.upgrade() else {
                return Ok(None);
            };
            let (max_inputs, max_outputs) = poi_circuit_size(&request.inputs);
            debug!(
                worker_index,
                queue_wait_elapsed_ms = context.queue_wait_elapsed_ms,
                max_inputs,
                max_outputs,
                nullifiers = request.inputs.nullifiers.len(),
                commitments_out = request.inputs.commitments_out.len(),
                "started POI prover job"
            );
            let paths = runtime.block_on(source.ensure_requested_poi_artifacts(
                max_inputs,
                max_outputs,
                self.response.closed(),
            ))?;
            Ok(paths.map(|paths| (request, paths)))
        })?;
        let Some((request, paths)) = claimed.filter(|_| !self.response.is_closed()) else {
            return Ok(None);
        };
        prove_poi_blocking(
            source,
            &paths,
            &request.inputs,
            request.verify_proof,
            context,
        )
        .map(Some)
    }
}
