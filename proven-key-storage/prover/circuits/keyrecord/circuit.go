// Package keyrecord is the Groth16 circuit of the storage program. It proves
// each ciphertext of a key record encrypts the secret behind a record public
// key. The statement layout stays apart from the key and cipher gadgets.
package keyrecord

import (
	"github.com/consensys/gnark/frontend"

	"github.com/helius-labs/zolana/prover/server/circuits/encryption"
	"github.com/helius-labs/zolana/prover/server/circuits/gadget"
)

// Entry slots of the circuit, the holder limit of the record format.
const MaxHolders = 17

// Circuit takes the secrets and the holder keys as private inputs. The one
// public input is the hash chain of the statement the program rebuilds.
type Circuit struct {
	// Not constrained, passed through to the statement. Vault is lo then hi.
	Vault [2]frontend.Variable
	Epoch frontend.Variable

	// At create the caller passes the viewing secret as PreviousSecret.
	// OldKeyFlag 0 zeroes the old key elements. A slot key is 33 bytes.
	ViewingSecret   secretKey
	EphemeralSecret secretKey
	NullifierSecret frontend.Variable
	PreviousSecret  secretKey
	OldKeyFlag      frontend.Variable
	ViewingPubkeys  [MaxHolders * 33]frontend.Variable

	PublicInputHash frontend.Variable `gnark:",public"`
}

// Define rebuilds the statement from the secrets and binds it to the
// public input.
func (c *Circuit) Define(api frontend.API) error {
	// 1. Both secrets are canonical, the previous one with no switch on the
	// flag. Both record keys derive from their secrets.
	assertCanonicalSecret(api, c.ViewingSecret)
	assertCanonicalSecret(api, c.PreviousSecret)
	sharedKey := derivePublicKey(api, c.ViewingSecret)
	ephemeralKey := derivePublicKey(api, c.EphemeralSecret)

	// 2. Open the statement. push packs bytes into big-endian elements of
	// 31 bytes and bounds each byte.
	statement := []frontend.Variable{c.Vault[0], c.Vault[1], c.Epoch}
	push := func(bytes []frontend.Variable) {
		statement = append(statement, gadget.PackBytesBE(api, bytes)...)
	}
	push(sharedKey[:])
	push(ephemeralKey[:])

	// 3. Each slot encrypts the viewing secret to its holder key. The key has
	// one encoding, and agree refuses a zero X25519 result.
	for slot := 0; slot < MaxHolders; slot++ {
		var holderKey publicKey
		copy(holderKey[:], c.ViewingPubkeys[slot*33:])
		assertEncoding(api, holderKey)
		agreement := agree(api, c.EphemeralSecret, ephemeralKey, holderKey)
		push(holderKey[:])
		push(encrypt(api, agreement, entryLabel, c.ViewingSecret[:]))
	}

	// 4. The nullifier public key is the Poseidon hash of the secret. The
	// secret is encrypted to the shared key as 31 bytes.
	toShared := agree(api, c.EphemeralSecret, ephemeralKey, sharedKey)
	statement = append(statement, gadget.PoseidonHash(api, []frontend.Variable{c.NullifierSecret}))
	push(encrypt(api, toShared, nullifierLabel, encryption.FieldToBytesBE(api, c.NullifierSecret, 31)))

	// 5. The previous secret is encrypted to the shared key. A clear flag
	// zeroes the four old key elements, as the program does at create.
	previousKey := derivePublicKey(api, c.PreviousSecret)
	oldKey := append(
		gadget.PackBytesBE(api, previousKey[:]),
		gadget.PackBytesBE(api, encrypt(api, toShared, oldKeyLabel, c.PreviousSecret[:]))...,
	)
	api.AssertIsBoolean(c.OldKeyFlag)
	for _, element := range oldKey {
		statement = append(statement, api.Mul(c.OldKeyFlag, element))
	}

	// 6. The hash chain binds each element to its position.
	api.AssertIsEqual(c.PublicInputHash, gadget.HashChain(api, statement))
	return nil
}
