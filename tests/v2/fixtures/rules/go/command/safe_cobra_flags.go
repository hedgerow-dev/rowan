package command

import (
	"os/exec"

	"github.com/spf13/cobra"
)

// Cobra flags have the same GetString accessor as an mcp-go request, but they
// come from the operator's command line, not from a tool call.
var runCmd = &cobra.Command{
	Use: "run",
	RunE: func(cmd *cobra.Command, args []string) error {
		script, _ := cmd.Flags().GetString("script")
		return exec.Command("sh", "-c", script).Run()
	},
}

type fakeRequest struct{}

func (fakeRequest) GetString(key, def string) string { return def }

func notAToolHandler(request fakeRequest) error {
	return exec.Command("sh", "-c", request.GetString("cmd", "")).Run()
}
