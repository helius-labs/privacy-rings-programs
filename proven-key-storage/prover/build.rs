//! Builds the gnark circuit into a C archive and links it. The host prover
//! calls it over FFI.

fn main() -> Result<(), spr_gnark_ffi_prover_build::BuildError> {
    spr_gnark_ffi_prover_build::build_prover_archive()
}
