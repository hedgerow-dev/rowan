package path

import (
	"net/http"
	"os"

	"github.com/spf13/cobra"
)

// Input selects between fixed files, or is written as content, never as a path.
func report(w http.ResponseWriter, r *http.Request) {
	path := "/srv/reports/daily.csv"
	if r.URL.Query().Get("period") == "weekly" {
		path = "/srv/reports/weekly.csv"
	}
	data, _ := os.ReadFile(path)
	w.Write(data)
}

func note(w http.ResponseWriter, r *http.Request) {
	os.WriteFile("/srv/notes/latest.txt", []byte(r.FormValue("text")), 0o600)
}

// An operator's command-line flag, not request input.
func exportCmd(cmd *cobra.Command, args []string) error {
	out, _ := cmd.Flags().GetString("out")
	_, err := os.Create(out)
	return err
}
