package checks

import "crypto/tls"

func ssl3Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionSSL30} // expect: check
}

func tls10Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS10} // expect: check
}

func tls11Mutate(cfg *tls.Config) {
	cfg.MinVersion = tls.VersionTLS11 // expect: check
}
