// Key and cipher gadgets of the key record circuit. Every encryptor outside
// the circuit must match them byte for byte.

package keyrecord

import (
	"math/big"

	"github.com/consensys/gnark/frontend"

	"github.com/helius-labs/zolana/prover/server/circuits/crypto/aes"
	"github.com/helius-labs/zolana/prover/server/circuits/crypto/x25519"
	"github.com/helius-labs/zolana/prover/server/circuits/encryption"
	"github.com/helius-labs/zolana/prover/server/circuits/gadget"
)

// Domain tag of the agreement hash.
const agreementTag uint32 = 0x43545f53 // "CT_S"

// SIGN_BOUND less 2^254, the low 16 bytes of four times the subgroup order.
var signBoundLowHalf, _ = new(big.Int).SetString("537be77a8bde735960498c6973d74fb4", 16)

// Key schedule labels. They keep the key streams of one agreement apart.
var (
	entryLabel     = []byte("TSPP/sk/vk")
	nullifierLabel = []byte("TSPP/sk/nk")
	oldKeyLabel    = []byte("TSPP/sk/ok")
)

type (
	secretKey = [32]frontend.Variable
	publicKey = [33]frontend.Variable
)

// Clamps the secret, bounds its bytes, and returns 0x04 then canonical u.
func derivePublicKey(api frontend.API, secret secretKey) publicKey {
	u := x25519.ScalarMulGenerator(api, secret)
	var key publicKey
	key[0] = 4
	copy(key[1:], u[:])
	return key
}

func coordinate(key publicKey) [32]frontend.Variable {
	var u [32]frontend.Variable
	copy(u[:], key[1:])
	return u
}

// Tag 0x04 and u below the field prime. A key has one byte encoding.
func assertEncoding(api frontend.API, key publicKey) {
	api.AssertIsEqual(key[0], 4)
	x25519.AssertCanonical(api, coordinate(key))
}

// Requires the RFC 7748 clamped form and secret > SIGN_BOUND. A public key
// then has one accepted secret, and zolana view tags depend on its bytes.
func assertCanonicalSecret(api frontend.API, secret secretKey) {
	// 1. Clamped form. Bits 0 to 2 and bit 255 are clear, bit 254 is set.
	low := api.ToBinary(secret[0], 8)
	high := api.ToBinary(secret[31], 8)
	api.AssertIsEqual(api.Add(low[0], low[1], low[2]), 0)
	api.AssertIsEqual(high[6], 1)
	api.AssertIsEqual(high[7], 0)

	// 2. Split the secret less 2^254 at byte 16. The low half is an integer,
	// the high half is a byte sum.
	var lowHalf frontend.Variable = 0
	for i := 15; i >= 0; i-- {
		lowHalf = api.Add(api.Mul(lowHalf, 256), secret[i])
	}
	highHalf := api.Sub(secret[31], 64)
	// derivePublicKey bounds each byte, the sum is zero only for zero bytes.
	for _, secretByte := range secret[16:31] {
		highHalf = api.Add(highHalf, secretByte)
	}
	// 3. A zero high half requires a low half above the bound.
	aboveBound := api.IsZero(api.Sub(api.Cmp(lowHalf, signBoundLowHalf), 1))
	api.AssertIsEqual(api.Mul(api.IsZero(highHalf), api.Sub(1, aboveBound)), 0)
}

// Agreement hash of an encryption. It binds the X25519 result to both public
// keys. ECDH refuses the all-zero result of a key of low order.
func agree(api frontend.API, ephemeral secretKey, ephemeralKey, recipient publicKey) frontend.Variable {
	dh := x25519.ECDH(api, ephemeral, coordinate(recipient))
	inputs := []frontend.Variable{agreementTag}
	inputs = append(inputs, gadget.PackBytesBE(api, dh[:])...)
	inputs = append(inputs, gadget.PackBytesBE(api, ephemeralKey[:])...)
	inputs = append(inputs, gadget.PackBytesBE(api, recipient[:])...)
	return gadget.PoseidonHash(api, inputs)
}

// Zolana Poseidon key schedule under the label, then AES-256-CTR.
func encrypt(api frontend.API, agreement frontend.Variable, label []byte, plaintext []frontend.Variable) []frontend.Variable {
	info := make([]frontend.Variable, len(label))
	for i, labelByte := range label {
		info[i] = labelByte
	}
	key, nonce := encryption.KeySchedule(api, agreement, info, len(info))
	return aes.NewCipher(api, key).CTREncrypt(nonce, plaintext)
}
