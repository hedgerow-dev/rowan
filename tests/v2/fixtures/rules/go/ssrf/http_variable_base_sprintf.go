package ssrf

import (
	"fmt"
	"net/http"
	"os"
)

var target = os.Getenv("TARGET_BASE")

// Input that is the base, or that comes before the base's "/" ends its host.
func sprintfBase(w http.ResponseWriter, r *http.Request) {
	http.Get(fmt.Sprintf("%s/v1/items", r.FormValue("base"))) // expect: http_input
	http.Get(fmt.Sprintf("%s%s", target, r.FormValue("x"))) // expect: http_input
	http.Get(fmt.Sprintf("%s//%s", target, r.FormValue("x"))) // expect: http_input
	http.Get(fmt.Sprintf("%[2]s/%[1]s", r.FormValue("x"), target)) // expect: http_input
}
