package checks

import (
	"net/http"
	"time"
)

func serverWithHeaderTimeout(h http.Handler) *http.Server {
	return &http.Server{
		Addr:              ":8080",
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
	}
}

func serverWithReadTimeout(h http.Handler) *http.Server {
	return &http.Server{
		Addr:        ":8080",
		Handler:     h,
		ReadTimeout: 10 * time.Second,
	}
}
