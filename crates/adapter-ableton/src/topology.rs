//! Internal XML graph topology auditor (`PointeeId`, `AutomationTarget`, `ModulationTarget`).

use forensic_types::{TopologyAnomaly, TopologyAnomalyKind, TopologyIntegrityReport};
use std::collections::{BTreeSet, HashSet};

const DISCONTINUITY_GAP_THRESHOLD: u64 = 100_000;
const MAX_OBSERVED_POINTEE_IDS: usize = 100_000;

/// Streaming accumulator verifying ID uniqueness, bounds, and continuity inside `<LiveSet>`.
#[derive(Debug, Default)]
pub struct TopologyTracker {
    next_pointee_id: Option<u64>,
    seen_pointee_ids: HashSet<u64>,
    total_pointee_ids: u64,
    max_observed_pointee_id: u64,
    duplicate_pointee_ids_count: u64,
    out_of_bounds_pointee_ids_count: u64,
    automation_target_ids: Vec<u64>,
    modulation_target_ids: Vec<u64>,
    anomalies: Vec<TopologyAnomaly>,
}

impl TopologyTracker {
    /// Creates an empty topology tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the global `<NextPointeeId Value="..."/>` counter from `<LiveSet>`.
    pub fn record_next_pointee_id(&mut self, value: u64) {
        self.next_pointee_id = Some(value);
    }

    /// Records a `<Pointee Id="..."/>` occurrence.
    pub fn record_pointee_id(&mut self, id: u64) {
        self.total_pointee_ids = self.total_pointee_ids.saturating_add(1);
        if id > self.max_observed_pointee_id {
            self.max_observed_pointee_id = id;
        }
        if !self.seen_pointee_ids.insert(id) {
            self.duplicate_pointee_ids_count = self.duplicate_pointee_ids_count.saturating_add(1);
            self.anomalies.push(TopologyAnomaly {
                kind: TopologyAnomalyKind::DuplicatePointeeId,
                observed_id: id,
                next_pointee_id: self.next_pointee_id.unwrap_or(0),
            });
        }
    }

    /// Records an `<AutomationTarget Id="..."/>` occurrence.
    pub fn record_automation_target_id(&mut self, id: u64) {
        self.automation_target_ids.push(id);
    }

    /// Records a `<ModulationTarget Id="..."/>` occurrence.
    pub fn record_modulation_target_id(&mut self, id: u64) {
        self.modulation_target_ids.push(id);
    }

    /// Exports bounded observed `Pointee` identifiers for backup phylogeny checks.
    #[must_use]
    pub fn observed_pointee_ids(&self) -> BTreeSet<u64> {
        self.seen_pointee_ids
            .iter()
            .copied()
            .take(MAX_OBSERVED_POINTEE_IDS)
            .collect()
    }

    /// Finalizes all topological checks (bounds vs `NextPointeeId` and continuity gaps).
    #[must_use]
    pub fn finalize(mut self) -> TopologyIntegrityReport {
        let next_id = if let Some(v) = self.next_pointee_id {
            v
        } else {
            self.anomalies.push(TopologyAnomaly {
                kind: TopologyAnomalyKind::MissingNextPointeeId,
                observed_id: self.max_observed_pointee_id,
                next_pointee_id: 0,
            });
            0
        };

        if let Some(bound) = self.next_pointee_id {
            let mut sorted_pointees: Vec<u64> = self.seen_pointee_ids.iter().copied().collect();
            sorted_pointees.sort_unstable();

            for &id in &sorted_pointees {
                if id >= bound {
                    self.out_of_bounds_pointee_ids_count =
                        self.out_of_bounds_pointee_ids_count.saturating_add(1);
                    self.anomalies.push(TopologyAnomaly {
                        kind: TopologyAnomalyKind::PointeeIdExceedsNextPointeeId,
                        observed_id: id,
                        next_pointee_id: bound,
                    });
                }
            }

            if sorted_pointees.len() >= 4 {
                for pair in sorted_pointees.windows(2) {
                    if pair[1].saturating_sub(pair[0]) > DISCONTINUITY_GAP_THRESHOLD {
                        self.anomalies.push(TopologyAnomaly {
                            kind: TopologyAnomalyKind::AbnormalIdDiscontinuity,
                            observed_id: pair[1],
                            next_pointee_id: bound,
                        });
                    }
                }
            }

            for &id in &self.automation_target_ids {
                if id >= bound {
                    self.out_of_bounds_pointee_ids_count =
                        self.out_of_bounds_pointee_ids_count.saturating_add(1);
                    self.anomalies.push(TopologyAnomaly {
                        kind: TopologyAnomalyKind::AutomationTargetOutOfBounds,
                        observed_id: id,
                        next_pointee_id: bound,
                    });
                }
            }

            for &id in &self.modulation_target_ids {
                if id >= bound {
                    self.out_of_bounds_pointee_ids_count =
                        self.out_of_bounds_pointee_ids_count.saturating_add(1);
                    self.anomalies.push(TopologyAnomaly {
                        kind: TopologyAnomalyKind::ModulationTargetOutOfBounds,
                        observed_id: id,
                        next_pointee_id: bound,
                    });
                }
            }
        }

        TopologyIntegrityReport {
            is_valid: self.anomalies.is_empty(),
            next_pointee_id: next_id,
            max_observed_pointee_id: self.max_observed_pointee_id,
            total_pointee_ids: self.total_pointee_ids,
            duplicate_pointee_ids_count: self.duplicate_pointee_ids_count,
            out_of_bounds_pointee_ids_count: self.out_of_bounds_pointee_ids_count,
            automation_target_count: self.automation_target_ids.len() as u64,
            modulation_target_count: self.modulation_target_ids.len() as u64,
            anomalies: self.anomalies,
        }
    }
}
