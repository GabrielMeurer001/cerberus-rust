//! Motores de detecção: comparam objetos já lidos com fontes versionadas e produzem evidências.
//! Puros (sem I/O); quem lê as fontes do disco é a orquestração em `scan.rs`.

pub mod hash;
pub mod ml;
pub mod yara;
