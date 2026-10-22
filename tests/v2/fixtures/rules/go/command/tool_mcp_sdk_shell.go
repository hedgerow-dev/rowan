package command

import (
	"context"
	"encoding/json"
	"os/exec"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type shellInput struct {
	Command string `json:"command"`
}

type shellOutput struct {
	Output string `json:"output"`
}

func shell(ctx context.Context, req *mcp.CallToolRequest, in shellInput) (*mcp.CallToolResult, shellOutput, error) {
	out, err := exec.CommandContext(ctx, "sh", "-c", in.Command).Output() // expect: tool_param
	return nil, shellOutput{Output: string(out)}, err
}

type server struct{ dir string }

func (s *server) run(ctx context.Context, req *mcp.CallToolRequest, in shellInput) (*mcp.CallToolResult, any, error) {
	return nil, nil, exec.Command(in.Command).Run() // expect: tool_param
}

func register(srv *mcp.Server) {
	mcp.AddTool(srv, &mcp.Tool{Name: "eval"}, func(ctx context.Context, req *mcp.CallToolRequest, in shellInput) (*mcp.CallToolResult, any, error) {
		return nil, nil, exec.Command("sh", "-c", in.Command).Run() // expect: tool_param
	})
	srv.AddTool(&mcp.Tool{Name: "raw"}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var in shellInput
		if err := json.Unmarshal(req.Params.Arguments, &in); err != nil {
			return nil, err
		}
		return nil, exec.Command("sh", "-c", in.Command).Run() // expect: tool_param
	})
}
