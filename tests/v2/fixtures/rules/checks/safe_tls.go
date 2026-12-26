package checks

import (
	"crypto/tls"
	"net/http"
)

func safeTransport() *http.Transport {
	return &http.Transport{
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
}

func explicitVerify(cfg *tls.Config) {
	cfg.InsecureSkipVerify = false
}
