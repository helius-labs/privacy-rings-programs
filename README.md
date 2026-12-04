# Solana Privacy Rings Programs

This repository is a collection of programs that can be used with Solana Privacy Rings.

1. **[Shared Key Storage](shared-key-storage/)**

   Stores encrypted shared viewing key records for multisig or smart accounts.

   - **Audited** — No
   - **Released** - No
   - **Status** — SDK only; no custom program
   - **Program** — the SPL Record program, `recr1L3PCGKLbckBqMNcJhuuyU1zgo8nBhfLVsJNwr5` on Devnet and Mainnet

2. **[Proven Key Storage](proven-key-storage/)**

   Stores encrypted shared viewing key records in a program that accepts a record only with a Groth16 proof that each listed holder can open it.

   - **Audited** — No
   - **Released** - No
   - **Status** — SDK and custom program, with a test verifying key
   - **Program** — the storage program in `proven-key-storage/program/`
