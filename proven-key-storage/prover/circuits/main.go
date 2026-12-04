// Command circuits registers the key record circuit. The host build
// compiles it to a C archive, and the host prover calls it over FFI.
package main

import "C"

import (
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/logger"

	"circuits/keyrecord"
	"zolana/gnarkffiprover"
)

func init() {
	// A solver error line carries witness values.
	logger.Disable()
	// The Rust prover finds the circuit by name. The setup keys pin the
	// compress threshold and the one BSB22 commitment.
	gnarkffiprover.Register("key_record", gnarkffiprover.Circuit{
		New:            func() frontend.Circuit { return &keyrecord.Circuit{} },
		CompileOptions: []frontend.CompileOption{frontend.WithCompressThreshold(300)},
		Commitments:    1,
	})
}

func main() {}
