package redirect

import "net/http"

func redirectQuery(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	http.Redirect(w, r, next, http.StatusFound) // expect: http_input
}

func redirectForm(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.FormValue("return_to"), http.StatusSeeOther) // expect: http_input
}
