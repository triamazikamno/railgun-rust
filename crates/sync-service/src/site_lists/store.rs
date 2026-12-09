//! The public cache rows of the last accepted site lists: one state row and one row per
//! provider.

use alloy::primitives::{Bytes, FixedBytes};
use local_db::{AppTable, AppTableWriter, DbError, DbStore};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::SiteListsRefreshError;

/// Outside the wallet vault. Each update runs in one transaction, so a reader sees the old lists
/// or the new ones.
pub(crate) const SITE_LISTS_TABLE: AppTable = AppTable::new("sync_site_lists_v1");
const STATE_KEY: &str = "state";
const LIST_KEY_PREFIX: &str = "list/";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SiteListSourceIdentity {
    pub(crate) ipns_name: String,
    pub(crate) publisher_key: FixedBytes<32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredSiteListsState {
    pub(crate) source: SiteListSourceIdentity,
    /// The last accepted manifest sequence, below which no manifest from this source is used.
    pub(crate) sequence: u64,
}

/// Public data only: where the list came from, its provider and descriptor, and its bytes.
/// Nothing in it identifies a wallet, account or site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoredSiteList {
    pub(crate) source: SiteListSourceIdentity,
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) encoding_version: u16,
    pub(crate) cid: String,
    pub(crate) sha256: FixedBytes<32>,
    /// The compressed snapshot exactly as fetched.
    pub(crate) snapshot: Bytes,
}

#[derive(Debug)]
pub(crate) struct StoredSiteLists {
    pub(crate) sequence: u64,
    pub(crate) lists: Vec<StoredSiteList>,
}

/// The stored lists from `source`. When the state row is missing, undecodable or from another
/// source, every row is deleted. Otherwise only list rows from another source, or that no longer
/// decode, are deleted.
pub(crate) fn load_site_lists(
    db: &DbStore,
    source: &SiteListSourceIdentity,
) -> Result<Option<StoredSiteLists>, DbError> {
    db.write_app_tables(|tables| {
        let state = tables
            .get(SITE_LISTS_TABLE, STATE_KEY)?
            .and_then(|bytes| decode::<StoredSiteListsState>(&bytes))
            .filter(|state| state.source == *source);
        let Some(state) = state else {
            remove_all_rows(tables)?;
            return Ok(None);
        };
        Ok(Some(StoredSiteLists {
            sequence: state.sequence,
            lists: lists_from(tables, source)?,
        }))
    })
}

/// Stores `state`, deletes the list rows whose provider is not in `listed` and writes
/// `replaced`, unless the stored state is from the same source with a higher sequence. Returns
/// whether anything was stored.
pub(crate) fn update_site_lists(
    db: &DbStore,
    state: &StoredSiteListsState,
    listed: &[&str],
    replaced: &[StoredSiteList],
) -> Result<bool, SiteListsRefreshError> {
    let encoded_state = rmp_serde::to_vec_named(state)?;
    let mut encoded_lists = Vec::with_capacity(replaced.len());
    for list in replaced {
        encoded_lists.push((list_key(&list.id), rmp_serde::to_vec_named(list)?));
    }
    db.write_app_tables(|tables| {
        let newer_stored = tables
            .get(SITE_LISTS_TABLE, STATE_KEY)?
            .and_then(|bytes| decode::<StoredSiteListsState>(&bytes))
            .is_some_and(|stored| {
                stored.source == state.source && stored.sequence > state.sequence
            });
        if newer_stored {
            return Ok(false);
        }
        tables.insert(SITE_LISTS_TABLE, STATE_KEY, &encoded_state)?;
        remove_unlisted(tables, listed)?;
        for (key, bytes) in &encoded_lists {
            tables.insert(SITE_LISTS_TABLE, key, bytes)?;
        }
        Ok(true)
    })
}

/// Deletes every stored row and returns how many there were.
pub(crate) fn clear_site_lists(db: &DbStore) -> Result<u64, DbError> {
    db.write_app_tables(remove_all_rows)
}

fn lists_from(
    tables: &mut AppTableWriter<'_>,
    source: &SiteListSourceIdentity,
) -> Result<Vec<StoredSiteList>, DbError> {
    let mut lists = Vec::new();
    for (key, bytes) in tables.list_prefix(SITE_LISTS_TABLE, LIST_KEY_PREFIX)? {
        match decode::<StoredSiteList>(&bytes) {
            Some(list) if list.source == *source => lists.push(list),
            _ => {
                tables.remove(SITE_LISTS_TABLE, &key)?;
            }
        }
    }
    Ok(lists)
}

fn remove_unlisted(tables: &mut AppTableWriter<'_>, listed: &[&str]) -> Result<(), DbError> {
    for (key, _) in tables.list_prefix(SITE_LISTS_TABLE, LIST_KEY_PREFIX)? {
        let id = key.strip_prefix(LIST_KEY_PREFIX).unwrap_or_default();
        if !listed.contains(&id) {
            tables.remove(SITE_LISTS_TABLE, &key)?;
        }
    }
    Ok(())
}

fn remove_all_rows(tables: &mut AppTableWriter<'_>) -> Result<u64, DbError> {
    let rows = tables.list_prefix(SITE_LISTS_TABLE, "")?;
    for (key, _) in &rows {
        tables.remove(SITE_LISTS_TABLE, key)?;
    }
    Ok(rows.len() as u64)
}

fn list_key(id: &str) -> String {
    format!("{LIST_KEY_PREFIX}{id}")
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    rmp_serde::from_slice(bytes).ok()
}
