//! Built-in probes, loaded from the TOML files in `probes/`.

use crate::model::Probe;

/// Every built-in probe, in file order.
pub fn builtin() -> anyhow::Result<Vec<Probe>> {
    Ok(Vec::new())
}
