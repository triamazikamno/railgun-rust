//! Public phishing host lists: the indexer's signed site-lists manifest resolved through the
//! indexed artifact source's gateways, one verified snapshot per provider kept in the public
//! cache, and an hourly refresh owned by the sync manager. Nothing here reads wallet state, and a
//! failure only waits for the next refresh.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use local_db::{DbError, DbStore};
use railgun_indexed_artifacts::{
    PhishingHostsMatcher, PhishingHostsSnapshot, SiteListEntry, SiteListSnapshotDescriptor,
    SiteListsError,
};
use thiserror::Error;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::indexed_artifacts::IndexedArtifactManifestError;
use crate::runtime_admission::DbRuntimeLease;
use crate::trustless_artifacts::TrustlessArtifactError;
use crate::types::IndexedArtifactSourceConfig;

mod client;
mod store;

pub(crate) use client::SiteListsClient;
use client::{EntryUse, decode_matcher, entry_use};
#[cfg(test)]
pub(crate) use store::SITE_LISTS_TABLE;
pub(crate) use store::clear_site_lists;
use store::{
    SiteListSourceIdentity, StoredSiteList, StoredSiteListsState, load_site_lists,
    update_site_lists,
};

/// How often the sync manager fetches site lists after the fetch at the start of its refresh.
pub const SITE_LISTS_REFRESH_INTERVAL: Duration = Duration::from_hours(1);

/// Where site lists come from: their own IPNS name, signed by the indexed artifact source's
/// publisher key and fetched through its gateways, gateway pool and manifest age limit.
#[derive(Debug, Clone)]
pub struct SiteListSource {
    pub ipns_name: String,
    pub artifacts: IndexedArtifactSourceConfig,
}

impl SiteListSource {
    fn identity(&self) -> SiteListSourceIdentity {
        SiteListSourceIdentity {
            ipns_name: self.ipns_name.clone(),
            publisher_key: self.artifacts.trusted_publisher_pubkey,
        }
    }
}

/// A provider of a site list. `name` is the manifest's display name as published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteListProvider {
    pub id: String,
    pub name: String,
}

/// The accepted phishing-hosts lists, ordered by provider id.
#[derive(Debug, Default)]
pub struct HeldSiteLists {
    lists: Vec<HeldSiteList>,
}

#[derive(Debug)]
struct HeldSiteList {
    provider: SiteListProvider,
    matcher: Arc<PhishingHostsMatcher>,
}

impl HeldSiteLists {
    /// Lists held without a refresh, for fixtures and tests outside this crate.
    #[must_use]
    pub fn new(lists: impl IntoIterator<Item = (SiteListProvider, PhishingHostsSnapshot)>) -> Self {
        let mut lists: Vec<_> = lists
            .into_iter()
            .map(|(provider, snapshot)| HeldSiteList {
                provider,
                matcher: Arc::new(PhishingHostsMatcher::new(&snapshot)),
            })
            .collect();
        lists.sort_by(|left, right| left.provider.id.cmp(&right.provider.id));
        Self { lists }
    }

    /// The providers whose list names `host`. Makes no request.
    #[must_use]
    pub fn providers_listing(&self, host: &str) -> Vec<SiteListProvider> {
        self.lists
            .iter()
            .filter(|list| list.matcher.lists(host))
            .map(|list| list.provider.clone())
            .collect()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.lists.is_empty()
    }
}

#[derive(Debug, Error)]
pub(crate) enum SiteListsRefreshError {
    #[error("site lists trustless retrieval failed: {message}")]
    Trustless { message: String },
    #[error(transparent)]
    SiteLists(#[from] SiteListsError),
    #[error(transparent)]
    Manifest(#[from] IndexedArtifactManifestError),
    #[error("site list snapshot byte size mismatch: expected {expected}, got {actual}")]
    SnapshotByteSizeMismatch { expected: u64, actual: u64 },
    #[error("site list snapshot sha256 mismatch: expected {expected}, got {actual}")]
    SnapshotHashMismatch { expected: String, actual: String },
    #[error("site lists manifest has no valid candidate")]
    NoValidManifest,
    #[error("newer site lists are already stored")]
    StoredSequenceIsNewer,
    #[error("site lists cache access failed")]
    Store(#[from] DbError),
    #[error("site lists cache record could not be encoded")]
    Encode(#[from] rmp_serde::encode::Error),
}

impl From<TrustlessArtifactError> for SiteListsRefreshError {
    fn from(source: TrustlessArtifactError) -> Self {
        Self::Trustless {
            message: source.to_string(),
        }
    }
}

/// An accepted list and the stored row behind it.
#[derive(Clone)]
struct AcceptedSiteList {
    record: StoredSiteList,
    matcher: Arc<PhishingHostsMatcher>,
}

impl AcceptedSiteList {
    fn has_snapshot(&self, descriptor: &SiteListSnapshotDescriptor) -> bool {
        self.record.cid == descriptor.cid && self.record.sha256 == descriptor.sha256
    }

    fn renamed(&self, name: &str) -> Self {
        Self {
            record: StoredSiteList {
                name: name.to_owned(),
                ..self.record.clone()
            },
            matcher: Arc::clone(&self.matcher),
        }
    }
}

/// The lists a manifest leaves accepted, and the rows that must be written for them.
#[derive(Default)]
struct JudgedSiteLists {
    accepted: BTreeMap<String, AcceptedSiteList>,
    replaced: Vec<StoredSiteList>,
}

impl JudgedSiteLists {
    fn keep(&mut self, held: Option<&AcceptedSiteList>) {
        if let Some(held) = held {
            self.accepted.insert(held.record.id.clone(), held.clone());
        }
    }

    fn replace(&mut self, list: AcceptedSiteList) {
        self.replaced.push(list.record.clone());
        self.accepted.insert(list.record.id.clone(), list);
    }
}

pub(crate) struct SiteListsRefresh {
    client: SiteListsClient,
    db: Arc<DbStore>,
    published: watch::Sender<Arc<HeldSiteLists>>,
    /// The last accepted manifest sequence, below which no manifest is used.
    sequence: Option<u64>,
    /// The accepted lists by provider id, with the stored rows behind the published lists.
    accepted: BTreeMap<String, AcceptedSiteList>,
    /// Keeps runtime admission held while the loop can still write; dropped when `run` returns.
    _runtime_lease: Option<DbRuntimeLease>,
}

impl SiteListsRefresh {
    pub(crate) const fn new(
        client: SiteListsClient,
        db: Arc<DbStore>,
        published: watch::Sender<Arc<HeldSiteLists>>,
        runtime_lease: Option<DbRuntimeLease>,
    ) -> Self {
        Self {
            client,
            db,
            published,
            sequence: None,
            accepted: BTreeMap::new(),
            _runtime_lease: runtime_lease,
        }
    }

    /// Publishes the stored lists, then fetches at once and every
    /// [`SITE_LISTS_REFRESH_INTERVAL`] until `cancel`.
    pub(crate) async fn run(mut self, cancel: CancellationToken) {
        self.load_stored();
        let mut interval = tokio::time::interval(SITE_LISTS_REFRESH_INTERVAL);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                _ = interval.tick() => {}
            }
            let result = tokio::select! {
                () = cancel.cancelled() => return,
                result = self.refresh() => result,
            };
            if let Err(error) = result {
                warn!(
                    ?error,
                    "site lists refresh failed; retrying at the next interval"
                );
            }
        }
    }

    /// Publishes the lists stored by an earlier session, so they are in use before the first
    /// fetch completes.
    fn load_stored(&mut self) {
        let stored = match load_site_lists(&self.db, &self.client.source().identity()) {
            Ok(Some(stored)) => stored,
            Ok(None) => return,
            Err(error) => {
                warn!(?error, "stored site lists could not be read");
                return;
            }
        };
        self.sequence = Some(stored.sequence);
        for record in stored.lists {
            match decode_matcher(&record.snapshot) {
                Ok(matcher) => {
                    let list = AcceptedSiteList {
                        record,
                        matcher: Arc::new(matcher),
                    };
                    self.accepted.insert(list.record.id.clone(), list);
                }
                Err(error) => warn!(?error, provider = %record.id, "stored site list is unusable"),
            }
        }
        if !self.accepted.is_empty() {
            self.publish();
        }
    }

    async fn refresh(&mut self) -> Result<(), SiteListsRefreshError> {
        let manifest = self
            .client
            .fetch_manifest(self.sequence, SystemTime::now())
            .await?;
        let judged = self.judge_entries(&manifest.lists).await;
        let lists_changed =
            !judged.replaced.is_empty() || !judged.accepted.keys().eq(self.accepted.keys());
        // A rising sequence alone is stored too, so the rollback floor survives a restart.
        if lists_changed || self.sequence != Some(manifest.sequence) {
            self.persist(manifest.sequence, &judged)?;
        }
        self.sequence = Some(manifest.sequence);
        if lists_changed {
            self.accepted = judged.accepted;
            self.publish();
        }
        Ok(())
    }

    fn persist(
        &self,
        sequence: u64,
        judged: &JudgedSiteLists,
    ) -> Result<(), SiteListsRefreshError> {
        let state = StoredSiteListsState {
            source: self.client.source().identity(),
            sequence,
        };
        let listed: Vec<&str> = judged.accepted.keys().map(String::as_str).collect();
        if update_site_lists(&self.db, &state, &listed, &judged.replaced)? {
            Ok(())
        } else {
            Err(SiteListsRefreshError::StoredSequenceIsNewer)
        }
    }

    /// Judges each entry on its own. An entry that cannot be used keeps its provider's held
    /// list, and a provider the manifest no longer lists as phishing hosts is dropped.
    async fn judge_entries(&self, entries: &[SiteListEntry]) -> JudgedSiteLists {
        let mut judged = JudgedSiteLists::default();
        for entry in entries {
            let held = self.accepted.get(&entry.id);
            match entry_use(entry) {
                EntryUse::OtherKind => {
                    debug!(
                        provider = %entry.id,
                        kind = %entry.kind,
                        "skipping site list of another kind"
                    );
                }
                EntryUse::Unsupported => {
                    warn!(
                        provider = %entry.id,
                        "site list snapshot format is not supported; any held list stays in use"
                    );
                    judged.keep(held);
                }
                EntryUse::PhishingHosts => {
                    self.judge_phishing_hosts(entry, held, &mut judged).await;
                }
            }
        }
        judged
    }

    /// Keeps the held list when the entry names its snapshot, without downloading it again;
    /// otherwise downloads and verifies the named snapshot.
    async fn judge_phishing_hosts(
        &self,
        entry: &SiteListEntry,
        held: Option<&AcceptedSiteList>,
        judged: &mut JudgedSiteLists,
    ) {
        if let Some(held) = held.filter(|held| held.has_snapshot(&entry.snapshot)) {
            if held.record.name == entry.name {
                judged.keep(Some(held));
            } else {
                judged.replace(held.renamed(&entry.name));
            }
            return;
        }
        match self.client.fetch_snapshot(&entry.snapshot).await {
            Ok((snapshot, matcher)) => judged.replace(AcceptedSiteList {
                record: self.record_for(entry, snapshot),
                matcher: Arc::new(matcher),
            }),
            Err(error) => {
                warn!(
                    ?error,
                    provider = %entry.id,
                    "site list snapshot was not accepted; any held list stays in use"
                );
                judged.keep(held);
            }
        }
    }

    fn record_for(&self, entry: &SiteListEntry, snapshot: Vec<u8>) -> StoredSiteList {
        StoredSiteList {
            source: self.client.source().identity(),
            id: entry.id.clone(),
            name: entry.name.clone(),
            encoding_version: entry.snapshot.encoding_version,
            cid: entry.snapshot.cid.clone(),
            sha256: entry.snapshot.sha256,
            snapshot: snapshot.into(),
        }
    }

    fn publish(&self) {
        let lists = self
            .accepted
            .values()
            .map(|list| HeldSiteList {
                provider: SiteListProvider {
                    id: list.record.id.clone(),
                    name: list.record.name.clone(),
                },
                matcher: Arc::clone(&list.matcher),
            })
            .collect();
        self.published
            .send_replace(Arc::new(HeldSiteLists { lists }));
    }
}

#[cfg(test)]
mod tests;
