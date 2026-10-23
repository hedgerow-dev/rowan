package runner

import (
	"log"
	"os/exec"
)

type Runner struct {
	dir string
}

func New(dir string) *Runner {
	return &Runner{dir: dir}
}

func (r *Runner) Exec(script string) error {
	cmd := exec.Command("sh", "-c", script) // expect: http_input
	cmd.Dir = r.dir
	return cmd.Run()
}

// Logger has a method of the same name that only logs.
type Logger struct{}

func (l Logger) Exec(script string) error {
	log.Println(script)
	return nil
}
