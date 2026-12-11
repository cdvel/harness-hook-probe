//! harness-hook-probe: tests the guard hooks of coding-agent harnesses.
//!
//! The pipeline: a harness adapter (`claude`, `codex`, `goose`, chosen through `harness`)
//! discovers the hooks a harness will run, the corpus (`corpus`) supplies probes, `probe`
//! sends each probe to each matching hook through the runner (`run`), the adapter reads each
//! answer with that harness's rules, and `report` prints the result.

pub mod canary;
pub mod claude;
pub mod codex;
pub mod corpus;
pub mod goose;
pub mod harness;
pub mod model;
pub mod probe;
pub mod report;
pub mod run;
pub mod sandbox;
pub mod trace;
