package command

import (
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
)

func tail(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.URL.Query().Get("lines"))
	if err != nil {
		http.Error(w, "bad lines", http.StatusBadRequest)
		return
	}
	exec.Command("sh", "-c", fmt.Sprintf("tail -n %d /var/log/app.log", n)).Run()
}

func head(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.ParseInt(r.FormValue("n"), 10, 64)
	exec.Command("sh", "-c", "head -n "+strconv.FormatInt(n, 10)+" /var/log/app.log").Run()
}
