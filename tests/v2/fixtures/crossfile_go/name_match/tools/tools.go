package tools

import "os/exec"

type Tool struct{}

func All() []*Tool {
	return nil
}

func (t *Tool) RunScript(s string) error {
	return exec.Command("bash", "-c", s).Run() // expect: http_input
}
