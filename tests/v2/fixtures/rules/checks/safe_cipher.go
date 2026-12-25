package checks

import "crypto/aes"

func strongCipher(key []byte) {
	_, _ = aes.NewCipher(key)
}
