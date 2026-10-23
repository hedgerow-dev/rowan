package runner

import "os/exec"

// The host is one argument of a fixed program, never shell text.
func Ping(host string) ([]byte, error) {
	return exec.Command("ping", "-c", "1", "--", host).Output()
}
