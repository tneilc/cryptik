// Package primitive implements the cryptographic building blocks Cryptomator
// needs that the Go standard library lacks: AES-CMAC (RFC 4493), AES-SIV
// (RFC 5297) and AES key wrap (RFC 3394).
package primitive

import (
	"crypto/cipher"
	"crypto/subtle"
)

const blockSize = 16

// dbl is the doubling operation in GF(2^128) used by CMAC and S2V.
func dbl(b [blockSize]byte) [blockSize]byte {
	var out [blockSize]byte
	carry := b[0] >> 7
	for i := 0; i < blockSize-1; i++ {
		out[i] = b[i]<<1 | b[i+1]>>7
	}
	out[blockSize-1] = b[blockSize-1] << 1
	// Constant-time conditional XOR with Rb = 0x87.
	out[blockSize-1] ^= byte(subtle.ConstantTimeByteEq(carry, 1)) * 0x87
	return out
}

// cmac computes AES-CMAC of msg with the given block cipher.
func cmac(c cipher.Block, msg []byte) [blockSize]byte {
	var zero, l [blockSize]byte
	c.Encrypt(l[:], zero[:])
	k1 := dbl(l)
	k2 := dbl(k1)

	n := (len(msg) + blockSize - 1) / blockSize
	complete := n > 0 && len(msg)%blockSize == 0
	if n == 0 {
		n = 1
	}

	var last [blockSize]byte
	lastStart := (n - 1) * blockSize
	if complete {
		copy(last[:], msg[lastStart:])
		subtle.XORBytes(last[:], last[:], k1[:])
	} else {
		rem := copy(last[:], msg[lastStart:])
		last[rem] = 0x80
		subtle.XORBytes(last[:], last[:], k2[:])
	}

	var x [blockSize]byte
	for i := 0; i < n-1; i++ {
		subtle.XORBytes(x[:], x[:], msg[i*blockSize:(i+1)*blockSize])
		c.Encrypt(x[:], x[:])
	}
	subtle.XORBytes(x[:], x[:], last[:])
	c.Encrypt(x[:], x[:])
	return x
}
