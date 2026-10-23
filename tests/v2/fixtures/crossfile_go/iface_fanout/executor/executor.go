package executor

import (
	"log"
	"os/exec"
)

type Executor interface {
	Execute(cmd string) error
}

type Shell struct{}

func (Shell) Execute(cmd string) error {
	return exec.Command("sh", "-c", cmd).Run() // expect: http_input
}

type DryRun struct{}

func (DryRun) Execute(cmd string) error {
	log.Printf("would run %s", cmd)
	return nil
}

func Pick(dry bool) Executor {
	if dry {
		return DryRun{}
	}
	return Shell{}
}
