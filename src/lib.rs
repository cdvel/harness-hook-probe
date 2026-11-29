//! harness-hook-probe: tests the guard hooks of coding-agent harnesses.
//!
//! The pipeline: an adapter (`claude`) discovers the hooks a harness will run, the corpus
//! (`corpus`) supplies probes, `probe` sends each probe to each matching hook through the
//! runner (`run`), the adapter reads each answer with that harness's rules, and `report`
//! prints the result.

pub mod claude;
pub mod corpus;
pub mod model;
pub mod probe;
pub mod report;
pub mod run;
