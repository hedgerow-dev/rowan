package sql

import (
	"net/http"
	"text/template"

	"github.com/gin-gonic/gin"
)

type cache interface {
	Get(dest *string, key string) error
}

// Query, Exec and Get on things that are not database handles.
func lookups(c *gin.Context, store cache, tmpl *template.Template) {
	var v string
	store.Get(&v, c.Query("key"))
	values := c.Request.URL.Query()
	_ = values.Get(c.Query("name"))
	tmpl.Execute(c.Writer, c.Query("x"))
}

func echoBack(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	w.Write([]byte(q.Get("q")))
}
