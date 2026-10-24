package ssrf

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
)

// An operator-configured base URL with the input after it and a "/", "?" or "#",
// raw or escaped: the base's host stands, whatever the input is.
var apiBase = os.Getenv("API_BASE")

func taskStatus(w http.ResponseWriter, r *http.Request) {
	http.Get(fmt.Sprintf("%s/tasks/%s/status", apiBase, r.PathValue("id")))
	http.Get(fmt.Sprintf("%s/%s/%s", apiBase, "speech", url.PathEscape(r.FormValue("voice"))))
	http.Get(fmt.Sprintf("%s?q=%s", apiBase, r.FormValue("q")))
}
