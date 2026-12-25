// Guard cases for validation done in a small repo helper, the counterpart of
// helper_cases.py. Each guarded_* function must be suppressed and each kept_*
// must be kept. The helper is found through the resolver's call edges. Never
// compiled; the names it calls do not need to exist.
package cases

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var helperHosts = map[string]bool{"a.example": true, "b.example": true}
var helperBlocked = map[string]bool{"evil.example": true}
var errLoose = errors.New("loose")
var helperNameRE = regexp.MustCompile(`^[a-z]{1,20}$`)

const helperBase = "/srv/data"

func validName(name string) bool {
	if !helperNameRE.MatchString(name) {
		return false
	}
	return true
}

func checkName(name string) error {
	if !helperNameRE.MatchString(name) {
		return fmt.Errorf("bad name %q", name)
	}
	return nil
}

func hostAllowed(host string) bool {
	return helperHosts[host]
}

func insideBase(p string) bool {
	clean := filepath.Clean(p)
	return strings.HasPrefix(clean, helperBase+"/")
}

func joinedInsideBase(p string) bool {
	full := filepath.Join(helperBase, p)
	return strings.HasPrefix(full, helperBase+"/")
}

func trueOnUncheckedPath(name string) bool {
	if !helperNameRE.MatchString(name) {
		return true
	}
	return true
}

func checkSoft(name string) error {
	if name == "" {
		return nil
	}
	if !helperNameRE.MatchString(name) {
		return errors.New("bad name")
	}
	return nil
}

func checkSentinel(name string) error {
	if !helperNameRE.MatchString(name) {
		return errLoose
	}
	return nil
}

func checksSecond(first, second string) bool {
	return helperNameRE.MatchString(second)
}

func suffixOnly(p string) bool {
	return strings.HasSuffix(p, ".txt")
}

func notBlocked(host string) bool {
	if helperBlocked[host] {
		return false
	}
	return true
}

func checkNamed(name string) (ok bool) {
	defer func() { ok = true }()
	if !helperNameRE.MatchString(name) {
		return false
	}
	return true
}

func checkRecovered(name string) error {
	defer func() { recover() }()
	if !helperNameRE.MatchString(name) {
		panic("bad name")
	}
	return nil
}

func rebound(name string) bool {
	name = "fixed"
	return helperNameRE.MatchString(name)
}

func guarded_cmd_helper_exit(name string) {
	if !validName(name) {
		return
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
}

func guarded_cmd_helper_error_if_init(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
	return nil
}

func guarded_cmd_helper_error_assign(name string) {
	err := checkName(name)
	if err != nil {
		os.Exit(1)
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
}

func guarded_helper_map(host string) {
	if !hostAllowed(host) {
		return
	}
	http.Get(host) // sink: host
}

func guarded_path_helper_clean(p string) {
	if !insideBase(p) {
		return
	}
	os.ReadFile(p) // sink: p
}

func guarded_cmd_helper_other_file(name string) {
	if !libValidName(name) {
		return
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
}

func kept_cmd_helper_true_on_unchecked_path(name string) {
	if !trueOnUncheckedPath(name) {
		return
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
}

func kept_cmd_helper_nil_on_unchecked_path(name string) error {
	if err := checkSoft(name); err != nil {
		return err
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
	return nil
}

func kept_cmd_helper_error_not_known_non_nil(name string) error {
	if err := checkSentinel(name); err != nil {
		return err
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
	return nil
}

func kept_cmd_helper_other_parameter(name string) {
	if !checksSecond(name, "fixed") {
		return
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
}

func kept_path_helper_suffix(p string) {
	if !suffixOnly(p) {
		return
	}
	os.ReadFile(p) // sink: p
}

func kept_helper_blocklist(host string) {
	if !notBlocked(host) {
		return
	}
	http.Get(host) // sink: host
}

func kept_cmd_helper_rebinds_parameter(name string) {
	if !rebound(name) {
		return
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
}

func kept_cmd_helper_unresolved(name string) {
	if !unknownValidator(name) {
		return
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
}

func kept_cmd_helper_imported_unchecked(name string) {
	if !libUnchecked(name) {
		return
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
}

func kept_cmd_helper_named_result(name string) {
	if !checkNamed(name) {
		return
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
}

func kept_path_helper_checks_a_join(p string) {
	// filepath.Join(helperBase, "/etc/passwd") is under helperBase; p is not.
	if !joinedInsideBase(p) {
		return
	}
	os.ReadFile(p) // sink: p
}

func kept_cmd_helper_recovered_panic(name string) error {
	// The recovered panic returns a nil error.
	if err := checkRecovered(name); err != nil {
		return err
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
	return nil
}

func assertURLSafe(rawURL string) (*url.URL, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", err
	}
	if !helperHosts[u.Hostname()] {
		return nil, "", errors.New("blocked host")
	}
	return u, "1.2.3.4", nil
}

func assertURLSafeTwo(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	if !helperHosts[u.Hostname()] {
		return "", errors.New("blocked host")
	}
	return "1.2.3.4", nil
}

func assertURLSoft(rawURL string) (*url.URL, string, error) {
	if rawURL == "" {
		return nil, "", nil
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", err
	}
	if !helperHosts[u.Hostname()] {
		return nil, "", errors.New("blocked host")
	}
	return u, "1.2.3.4", nil
}

func assertURLSentinel(rawURL string) (*url.URL, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", errLoose
	}
	if !helperHosts[u.Hostname()] {
		return nil, "", errLoose
	}
	return u, "1.2.3.4", nil
}

func assertURLReassignedErr(rawURL string) (*url.URL, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		err = nil
		return nil, "", err
	}
	if !helperHosts[u.Hostname()] {
		return nil, "", errors.New("blocked host")
	}
	return u, "1.2.3.4", nil
}

func checkBoolErr(name string) (bool, error) {
	if !helperNameRE.MatchString(name) {
		return false, errors.New("bad name")
	}
	return true, nil
}

func guarded_ssrf_helper_three_return_assign(rawURL string) {
	_, _, err := assertURLSafe(rawURL)
	if err != nil {
		return
	}
	http.Get(rawURL) // sink: rawURL
}

func guarded_ssrf_helper_three_return_if_init(rawURL string) error {
	if _, _, err := assertURLSafe(rawURL); err != nil {
		return err
	}
	http.Get(rawURL) // sink: rawURL
	return nil
}

func guarded_ssrf_helper_two_return(rawURL string) {
	_, err := assertURLSafeTwo(rawURL)
	if err != nil {
		return
	}
	http.Get(rawURL) // sink: rawURL
}

func kept_ssrf_helper_three_return_soft(rawURL string) {
	if _, _, err := assertURLSoft(rawURL); err != nil {
		return
	}
	http.Get(rawURL) // sink: rawURL
}

func kept_ssrf_helper_three_return_sentinel(rawURL string) {
	if _, _, err := assertURLSentinel(rawURL); err != nil {
		return
	}
	http.Get(rawURL) // sink: rawURL
}

func kept_ssrf_helper_three_return_reassigned_err(rawURL string) {
	if _, _, err := assertURLReassignedErr(rawURL); err != nil {
		return
	}
	http.Get(rawURL) // sink: rawURL
}

func kept_ssrf_helper_three_return_wrong_slot(rawURL string) {
	parsed, _, _ := assertURLSafe(rawURL)
	if parsed == nil {
		return
	}
	http.Get(rawURL) // sink: rawURL
}

func kept_cmd_helper_two_return_bool_slot(name string) {
	ok, _ := checkBoolErr(name)
	if !ok {
		return
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
}

func assertURLSameLineReset(rawURL string) (*url.URL, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil { err = nil
		return nil, "", err
	}
	if !helperHosts[u.Hostname()] {
		return nil, "", errors.New("blocked host")
	}
	return u, "1.2.3.4", nil
}

func checkSingleErrWrap(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if !helperHosts[u.Hostname()] {
		return errors.New("blocked host")
	}
	return nil
}

func checkSingleErrSameLineReset(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil { err = nil
		return err
	}
	if !helperHosts[u.Hostname()] {
		return errors.New("blocked host")
	}
	return nil
}

func guarded_ssrf_helper_single_err_wrap(rawURL string) {
	if err := checkSingleErrWrap(rawURL); err != nil {
		return
	}
	http.Get(rawURL) // sink: rawURL
}

func kept_ssrf_helper_three_return_same_line_reset(rawURL string) {
	if _, _, err := assertURLSameLineReset(rawURL); err != nil {
		return
	}
	http.Get(rawURL) // sink: rawURL
}

func kept_ssrf_helper_single_err_same_line_reset(rawURL string) {
	if err := checkSingleErrSameLineReset(rawURL); err != nil {
		return
	}
	http.Get(rawURL) // sink: rawURL
}
