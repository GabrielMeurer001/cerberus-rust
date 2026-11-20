//! Adaptadores da porta `domain::history::HistoryStore` (F3). Sem regra de negócio (ADR-001).

pub mod backup;
pub mod knowledge;
pub mod ledger;
pub mod memory;
pub mod sentinel;
pub mod sqlite;
