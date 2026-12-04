//! Key setup of the circuit. Writes the proving key and the Rust verifying key
//! the program embeds.

use std::process::ExitCode;

fn main() -> ExitCode {
    proven_key_storage_prover::setup()
}
