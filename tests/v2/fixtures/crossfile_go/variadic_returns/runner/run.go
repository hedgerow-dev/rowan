package runner

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

func Shell(ctx context.Context, parts ...string) error {
	script := strings.Join(parts, " ")
	return exec.CommandContext(ctx, "sh", "-c", script).Run() // expect: http_input
}

func Build(cmd string) (string, error) {
	if cmd == "" {
		return "", fmt.Errorf("empty command")
	}
	return "echo " + cmd, nil
}

func Lookup(name string) (string, error) {
	if name != "date" {
		return "", fmt.Errorf("unknown tool %q", name)
	}
	return "/bin/date", nil
}

func Echo(s string) string {
	return "echo " + s
}
