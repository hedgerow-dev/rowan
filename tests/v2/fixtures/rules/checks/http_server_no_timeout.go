package checks

import "net/http"

func startDefault(h http.Handler) error {
	return http.ListenAndServe(":8080", h) // expect: check
}

func startTLSDefault(h http.Handler) error {
	return http.ListenAndServeTLS(":8443", "cert.pem", "key.pem", h) // expect: check
}

func serverNoTimeout(h http.Handler) *http.Server {
	return &http.Server{ // expect: check
		Addr:    ":8080",
		Handler: h,
	}
}
