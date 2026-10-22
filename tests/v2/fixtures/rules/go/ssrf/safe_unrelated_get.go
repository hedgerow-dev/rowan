package ssrf

import (
	"net/http"
)

type kv interface {
	Get(key string) (string, error)
}

// Get on a cache or a map is not an outgoing request.
func cached(store kv, w http.ResponseWriter, r *http.Request) {
	store.Get(r.URL.Query().Get("key"))
	params := r.URL.Query()
	_ = params.Get("q")
	r.Header.Get("X-Forwarded-For")
}
