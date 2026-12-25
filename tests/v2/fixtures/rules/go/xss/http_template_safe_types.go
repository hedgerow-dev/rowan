package xss

import (
	"html/template"
	"net/http"
)

func templateSafeTypes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	page := struct {
		Body   template.HTML
		Script template.JS
		Link   template.URL
		Attr   template.HTMLAttr
	}{
		Body:   template.HTML(q),     // expect: http_input
		Script: template.JS(q),       // expect: http_input
		Link:   template.URL(q),      // expect: http_input
		Attr:   template.HTMLAttr(q), // expect: http_input
	}
	t := template.Must(template.New("p").Parse("<div>{{.Body}}</div>"))
	t.Execute(w, page)
}
