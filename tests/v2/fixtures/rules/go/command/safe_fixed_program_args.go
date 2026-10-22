package command

import (
	"context"
	"net/http"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
)

// Input as an argument of a fixed program, with no shell: argv, not script text.
func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	out, _ := exec.Command("ping", "-c", "1", host).Output()
	w.Write(out)
}

func gitLog(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	ref := request.GetString("ref", "HEAD")
	out, _ := exec.CommandContext(ctx, "git", "log", "--oneline", "--", ref).Output()
	return mcp.NewToolResultText(string(out)), nil
}

// A shell script that is a constant, with input passed as $1, not spliced in.
func countLines(w http.ResponseWriter, r *http.Request) {
	exec.Command("sh", "-c", `wc -l "$1"`, "sh", r.FormValue("file")).Run()
}
