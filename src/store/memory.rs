//! Histórico em memória: referência para os testes de paridade com os adaptadores duráveis.

use std::collections::BTreeMap;

use crate::domain::history::{HistoryStore, ScanRecord, StoreError};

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

    fn with_sha256(&self, sha256: &str) -> Result<Vec<ScanRecord>, StoreError> {
        Ok(self
            .ordered()
            .into_iter()
            .filter(|r| {
                r.report
                    .subjects
                    .iter()
                    .any(|s| s.sha256.as_deref() == Some(sha256))
            })
            .cloned()
            .collect())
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
}
