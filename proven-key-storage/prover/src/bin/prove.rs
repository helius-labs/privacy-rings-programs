//! Command line prover the TypeScript tests call. Reads hex lines on stdin,
//! in order record, viewing, ephemeral, nullifier and previous secret. Prints
//! the proof as hex.

use std::io::{self, BufRead};

use proven_key_storage_prover::{prove, Secrets};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut lines = io::stdin().lock().lines();
    let mut next = || -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        Ok(hex::decode(
            lines.next().ok_or("missing input line")??.trim(),
        )?)
    };
    let record = next()?;
    let secrets = Secrets {
        viewing: next()?.as_slice().try_into()?,
        ephemeral: next()?.as_slice().try_into()?,
        nullifier: next()?.as_slice().try_into()?,
        previous: next()?.as_slice().try_into()?,
    };
    println!("{}", hex::encode(prove(&record, &secrets)?));
    Ok(())
}
