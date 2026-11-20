//! Histórico em memória: referência para os testes de paridade com os adaptadores duráveis.

use std::collections::BTreeMap;

use crate::domain::history::{HistoryStore, ScanFacts, ScanRecord, Sighting, StoreError};

#[derive(Default)]
pub struct MemoryHistory {
    records: BTreeMap<String, ScanRecord>,
}

impl MemoryHistory {
    fn ordered(&self) -> Vec<&ScanRecord> {
        let mut all: Vec<&ScanRecord> = self.records.values().collect();
        // BTreeMap já dá scan_id crescente; sort estável aplica o horário decrescente por cima.
        all.sort_by_key(|r| std::cmp::Reverse(r.report.started_unix_ms));
        all
    }
}

impl HistoryStore for MemoryHistory {
    fn clear(&mut self) -> Result<usize, StoreError> {
        let n = self.records.len();
        self.records.clear();
        Ok(n)
    }

    fn get(&self, scan_id: &str) -> Result<Option<ScanRecord>, StoreError> {
        Ok(self.records.get(scan_id).cloned())
    }

    fn insert(&mut self, record: &ScanRecord) -> Result<(), StoreError> {
        let id = &record.report.scan_id;
        if self.records.contains_key(id) {
            return Err(StoreError::Duplicate(id.clone()));
        }
        self.records.insert(id.clone(), record.clone());
        Ok(())
    }

    fn sightings(&self, sha256: &str) -> Result<Vec<Sighting>, StoreError> {
        let mut out = Vec::new();
        for record in self.ordered() {
            let r = &record.report;
            let mut subjects: Vec<_> = r
                .subjects
                .iter()
                .filter(|s| s.sha256.as_deref() == Some(sha256))
                .collect();
            subjects.sort_by(|a, b| a.subject_id.cmp(&b.subject_id));
            for s in subjects {
                let finding = r.findings.iter().find(|f| f.subject_id == s.subject_id);
                out.push(Sighting {
                    scan_id: r.scan_id.clone(),
                    started_unix_ms: r.started_unix_ms,
                    subject_id: s.subject_id.clone(),
                    locator: s.locator.clone(),
                    assessment: finding.map(|f| f.assessment),
                    policy_version: finding.map(|f| f.policy_version.clone()),
                });
            }
        }
        Ok(out)
    }

    fn page(&self, offset: usize, limit: usize) -> Result<Vec<ScanRecord>, StoreError> {
        Ok(self
            .ordered()
            .into_iter()
            .skip(offset)
            .take(limit)
            .cloned()
            .collect())
    }

    fn page_facts(&self, offset: usize, limit: usize) -> Result<Vec<ScanFacts>, StoreError> {
        Ok(self
            .ordered()
            .into_iter()
            .skip(offset)
            .take(limit)
            .map(|record| {
                let r = &record.report;
                ScanFacts {
                    scan_id: r.scan_id.clone(),
                    started_unix_ms: r.started_unix_ms,
                    duration_ms: r.duration_ms,
                    top_locators: r
                        .subjects
                        .iter()
                        .filter(|s| s.parent_id.is_none())
                        .map(|s| s.locator.clone())
                        .collect(),
                    read_statuses: r.subjects.iter().map(|s| s.read_status).collect(),
                    assessments: r.findings.iter().map(|f| f.assessment).collect(),
                }
            })
            .collect())
    }
}
