package ssrf

import (
	"net/http"
	"net/url"
	"os"
)

var mirror, _ = url.Parse(os.Getenv("MIRROR_URL"))

// The input chooses the base, the host, or the whole reference.
func fromBase(w http.ResponseWriter, r *http.Request) {
	http.Get(r.FormValue("base") + "/v2/" + r.FormValue("name")) // expect: http_input
}

func fromScheme(w http.ResponseWriter, r *http.Request) {
	scheme := "https"
	http.Get(scheme + "://" + r.FormValue("host") + "/status") // expect: http_input
}

func withHost(w http.ResponseWriter, r *http.Request) {
	u := mirror.ResolveReference(&url.URL{Host: r.FormValue("host"), Path: "/x"})
	http.Get(u.String()) // expect: http_input
}

func parsedReference(w http.ResponseWriter, r *http.Request) {
	ref, _ := url.Parse(r.FormValue("next"))
	http.Get(mirror.ResolveReference(ref).String()) // expect: http_input
}

func splitSlashes(w http.ResponseWriter, r *http.Request) {
	http.Get("https:" + "/" + "/" + r.FormValue("host")) // expect: http_input
}
