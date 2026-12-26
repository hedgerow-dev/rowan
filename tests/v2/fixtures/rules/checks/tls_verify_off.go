package checks

import (
	"crypto/tls"
	"net/http"
)

func insecureTransport() *http.Transport {
	return &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // expect: check
	}
}

func mutateConfig(cfg *tls.Config) {
	cfg.InsecureSkipVerify = true // expect: check
}
