//! Prints the built-in probes as JSON, one object per line (JSON Lines).
//!
//! `scripts/validate-probes.sh` reads this to drive each shell probe through a disposable
//! container. Running the probes themselves is never done here or anywhere on the host.
//!
//!     cargo run --example dump_probes

fn main() -> anyhow::Result<()> {
    for probe in harness_hook_probe::corpus::builtin()? {
        println!("{}", serde_json::to_string(&probe)?);
    }
    Ok(())
}
