package jwtcheck

import (
	"errors"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

var hmacSecret = []byte("secret-key")

func parseVerifiedHMAC(w http.ResponseWriter, r *http.Request) {
	tok := r.Header.Get("Authorization")
	jwt.Parse(tok, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return hmacSecret, nil
	})
}

func parseVerifiedRSA(w http.ResponseWriter, r *http.Request, pubKey any) {
	tok := r.URL.Query().Get("token")
	claims := jwt.MapClaims{}
	jwt.ParseWithClaims(tok, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return pubKey, nil
	})
}
