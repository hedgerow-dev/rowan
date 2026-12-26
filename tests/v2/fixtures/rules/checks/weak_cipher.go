package checks

import (
	"crypto/des"
	"crypto/rc4"
)

func weakCiphers(key []byte) {
	_, _ = des.NewCipher(key)           // expect: check
	_, _ = des.NewTripleDESCipher(key)  // expect: check
	_, _ = rc4.NewCipher(key)           // expect: check
}
