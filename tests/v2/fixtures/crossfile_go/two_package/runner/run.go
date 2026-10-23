package runner

import "os/exec"

func Ping(host string) ([]byte, error) {
	return exec.Command("sh", "-c", "ping -c 1 "+host).Output() // expect: http_input
}

func Trace(host string) {
	exec.Command("sh", "-c", "traceroute "+host).Run() // expect: http_input
}
