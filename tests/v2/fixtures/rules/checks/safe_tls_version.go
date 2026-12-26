package checks

import "crypto/tls"

func tls12Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

func tls13Config() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS13}
}
