package ssrf

import (
	"net/http"
	"net/url"
	"os"
)

// A base URL the operator configures, with the input after a "/" in the path or
// query: the host stays the base's.
var registry = os.Getenv("REGISTRY_URL")

func manifest(w http.ResponseWriter, r *http.Request) {
	http.Get(registry + "/v2/" + r.PathValue("name") + "/manifests/" + r.PathValue("tag"))
}

var upstream, _ = url.Parse(os.Getenv("UPSTREAM_URL"))

func forward(w http.ResponseWriter, r *http.Request) {
	target := upstream.ResolveReference(&url.URL{Path: r.URL.Path, RawQuery: r.URL.RawQuery})
	http.NewRequest(r.Method, target.String(), r.Body)
}
