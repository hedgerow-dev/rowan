package jwtcheck

import (
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

func parseUnverifiedPkg(w http.ResponseWriter, r *http.Request) {
	tok := r.Header.Get("Authorization")
	claims := jwt.MapClaims{}
	jwt.ParseUnverified(tok, claims) // expect: http_input
}

func parseUnverifiedNewParser(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("token")
	claims := jwt.MapClaims{}
	jwt.NewParser().ParseUnverified(tok, claims) // expect: http_input
}

func parseAllowNone(w http.ResponseWriter, r *http.Request) {
	tok := r.URL.Query().Get("token")
	jwt.Parse(tok, func(t *jwt.Token) (any, error) { // expect: http_input
		return jwt.UnsafeAllowNoneSignatureType, nil
	})
}
