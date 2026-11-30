//! The POI cache maintenance schedule.

use std::collections::BTreeMap;
use std::time::Duration;

use alloy::primitives::FixedBytes;
use poi::cache::PoiCache;
use tokio::time::Instant as TokioInstant;

pub(super) const POI_CACHE_EVENT_INTERVAL: Duration = Duration::from_mins(1);

pub(super) const POI_CACHE_BLOCKED_INTERVAL: Duration = Duration::from_mins(5);

pub(super) const POI_CACHE_FAILURE_RETRY_INTERVAL: Duration = Duration::from_mins(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PoiCacheSyncScope {
    pub(super) events: bool,
    pub(super) blocked_shields: bool,
}

impl PoiCacheSyncScope {
    pub(super) const FULL: Self = Self {
        events: true,
        blocked_shields: true,
    };

    pub(super) const EVENTS: Self = Self {
        events: true,
        blocked_shields: false,
    };

    pub(super) const BLOCKED_SHIELDS: Self = Self {
        events: false,
        blocked_shields: true,
    };

    pub(super) const fn union(self, other: Self) -> Self {
        Self {
            events: self.events || other.events,
            blocked_shields: self.blocked_shields || other.blocked_shields,
        }
    }
}

/// Per-scope maintenance deadlines. Intervals never depend on wallet state,
/// so the POI node cannot read wallet activity from the poll timing.
#[derive(Clone, Copy)]
pub(super) struct PoiCacheMaintenanceSchedule {
    pub(super) event_deadline: TokioInstant,
    pub(super) blocked_shields_deadline: TokioInstant,
}

impl PoiCacheMaintenanceSchedule {
    pub(super) const fn new(now: TokioInstant) -> Self {
        Self {
            event_deadline: now,
            blocked_shields_deadline: now,
        }
    }

    pub(super) fn due_scope(&self, now: TokioInstant) -> Option<PoiCacheSyncScope> {
        let events = now >= self.event_deadline;
        let blocked_shields = now >= self.blocked_shields_deadline;
        let scope = match (events, blocked_shields) {
            (true, true) => PoiCacheSyncScope::FULL,
            (true, false) => PoiCacheSyncScope::EVENTS,
            (false, true) => PoiCacheSyncScope::BLOCKED_SHIELDS,
            (false, false) => return None,
        };
        Some(scope)
    }

    pub(super) fn next_deadline(&self) -> TokioInstant {
        self.event_deadline.min(self.blocked_shields_deadline)
    }

    pub(super) fn record_success(&mut self, scope: PoiCacheSyncScope, completed_at: TokioInstant) {
        if scope.events {
            self.event_deadline = completed_at + POI_CACHE_EVENT_INTERVAL;
        }
        if scope.blocked_shields {
            self.blocked_shields_deadline = completed_at + POI_CACHE_BLOCKED_INTERVAL;
        }
    }

    pub(super) fn record_failure(&mut self, scope: PoiCacheSyncScope, now: TokioInstant) {
        if scope.events {
            self.event_deadline = now + POI_CACHE_FAILURE_RETRY_INTERVAL;
        }
        if scope.blocked_shields {
            self.blocked_shields_deadline = now + POI_CACHE_FAILURE_RETRY_INTERVAL;
        }
    }

    /// Makes both scopes due at `now`.
    pub(super) const fn make_due(&mut self, now: TokioInstant) {
        self.event_deadline = now;
        self.blocked_shields_deadline = now;
    }
}

pub(super) fn effective_poi_cache_scope(
    scope: PoiCacheSyncScope,
    baseline: &BTreeMap<FixedBytes<32>, PoiCache>,
    active_list_keys: &[FixedBytes<32>],
) -> PoiCacheSyncScope {
    if scope.events
        && active_list_keys.iter().any(|list_key| {
            baseline
                .get(list_key)
                .is_none_or(|cache| !cache.progress().blocked_shields_synced)
        })
    {
        PoiCacheSyncScope::FULL
    } else {
        scope
    }
}
