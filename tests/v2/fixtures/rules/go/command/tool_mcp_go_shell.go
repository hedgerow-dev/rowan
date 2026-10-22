package command

import (
	"context"
	"os/exec"

	"github.com/mark3labs/mcp-go/mcp"
)

func runCommand(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	command, err := request.RequireString("command")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	out, err := exec.CommandContext(ctx, "bash", "-c", command).CombinedOutput() // expect: tool_param
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	return mcp.NewToolResultText(string(out)), nil
}

func grepLogs(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	pattern := mcp.ParseString(request, "pattern", "")
	exec.Command("sh", "-c", "grep "+pattern+" /var/log/app.log").Run() // expect: tool_param
	return mcp.NewToolResultText("ok"), nil
}

type buildArgs struct {
	Target string `json:"target"`
}

func build(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	var args buildArgs
	if err := request.BindArguments(&args); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	exec.CommandContext(ctx, "sh", "-c", "make "+args.Target).Run() // expect: tool_param
	return mcp.NewToolResultText("built"), nil
}

func runRaw(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := request.GetArguments()
	cmd, _ := args["cmd"].(string)
	exec.Command("sh", "-c", cmd).Run() // expect: tool_param
	return mcp.NewToolResultText("ok"), nil
}
