// Guard check cases for Go, the counterpart of cases.py. Each function named
// guarded_* must be suppressed and each kept_* must be kept. The line marked
// `// sink: <expr>` is the sink, and <expr> is the expression Opengrep reports
// there. The first parameter is the source. Never compiled; the names it calls
// do not need to exist.
package cases

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const baseDir = "/srv/data"
const apiBase = "https://api.example.com/v1/"

var allowedHosts = map[string]bool{"a.example": true, "b.example": true}
var allowedList = []string{"a.example", "b.example"}
var mutableHosts = map[string]bool{"a.example": true}
var blockedHosts = map[string]bool{"evil.example": true}
var shadowedHosts = map[string]bool{"a.example": true}
var ExportedHosts = map[string]bool{"a.example": true}
var nameRE = regexp.MustCompile(`^[a-z]{1,20}$`)
var looseRE = regexp.MustCompile(`[a-z]+`)
var idRE = regexp.MustCompile(`^[0-9a-f]{8}$`)

type createReq struct {
	ID   string
	Name string
}
var rootDir = "/srv/data"

func init() {
	mutableHosts[os.Getenv("EXTRA_HOST")] = true
}

// Closed shapes with an exiting branch: suppressed.

func guarded_map_bool(host string) {
	if !allowedHosts[host] {
		return
	}
	http.Get(host) // sink: host
}

func guarded_map_comma_ok(host string) error {
	_, ok := allowedHosts[host]
	if !ok {
		return nil
	}
	http.Get(host) // sink: host
	return nil
}

func guarded_map_comma_ok_if_init(host string) {
	if _, ok := allowedHosts[host]; !ok {
		return
	}
	http.Get(host) // sink: host
}

func guarded_slices_contains(host string) {
	if !slices.Contains(allowedList, host) {
		return
	}
	http.Get(host) // sink: host
}

func guarded_slices_contains_literal(host string) {
	if !slices.Contains([]string{"a.example", "b.example"}, host) {
		return
	}
	http.Get(host) // sink: host
}

func guarded_path_clean_prefix_sep(p string) {
	if !strings.HasPrefix(filepath.Clean(p), baseDir+string(os.PathSeparator)) {
		return
	}
	os.ReadFile(p) // sink: p
}

func guarded_path_join_then_prefix(name string, w http.ResponseWriter) {
	full := filepath.Join(baseDir, name)
	if !strings.HasPrefix(full, baseDir+"/") {
		http.Error(w, "bad path", http.StatusBadRequest)
		return
	}
	os.ReadFile(full) // sink: full
}

func guarded_path_abs_then_prefix(name string) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return
	}
	if !strings.HasPrefix(abs, baseDir+string(filepath.Separator)) {
		return
	}
	os.ReadFile(abs) // sink: abs
}

func guarded_cmd_regex_inline(name string) {
	if !regexp.MustCompile(`^[a-z]+$`).MatchString(name) {
		return
	}
	exec.Command("sh", "-c", "ls "+name) // sink: "ls "+name
}

func guarded_cmd_regex_var(name string) {
	if !nameRE.MatchString(name) {
		panic("bad name")
	}
	exec.Command(name) // sink: name
}

func guarded_cmd_regex_os_exit(name string) {
	if !nameRE.MatchString(name) {
		os.Exit(1)
	}
	exec.Command(name) // sink: name
}

func guarded_cmd_atoi_err(lines string) {
	_, err := strconv.Atoi(lines)
	if err != nil {
		return
	}
	exec.Command("sh", "-c", "tail -n "+lines) // sink: "tail -n "+lines
}

func guarded_sql_atoi_err_if_init(id string) {
	if _, err := strconv.Atoi(id); err != nil {
		return
	}
	db.Query("SELECT * FROM t WHERE id = " + id) // sink: "SELECT * FROM t WHERE id = " + id
}

func guarded_url_host(raw string) {
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	if !allowedHosts[u.Host] {
		return
	}
	http.Get(raw) // sink: raw
}

func guarded_url_hostname(raw string) {
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	if !slices.Contains(allowedList, u.Hostname()) {
		return
	}
	http.Get(raw) // sink: raw
}

func guarded_url_prefix(raw string) {
	if !strings.HasPrefix(raw, "https://api.example.com/") {
		return
	}
	http.Get(raw) // sink: raw
}

func guarded_url_prefix_const(raw string) {
	if !strings.HasPrefix(raw, apiBase) {
		return
	}
	http.Get(raw) // sink: raw
}

func guarded_cmd_continue_same_loop(names []string) {
	for _, name := range names {
		if !nameRE.MatchString(name) {
			continue
		}
		exec.Command(name) // sink: name
	}
}

func guarded_branch_allowlist(host string) {
	if allowedHosts[host] {
		http.Get(host) // sink: host
	}
}

func guarded_sink_nested_after(host string, flag bool) {
	if !allowedHosts[host] {
		return
	}
	if flag {
		http.Get(host) // sink: host
	}
}

func (s *Server) guarded_method(host string) {
	if !allowedHosts[host] {
		return
	}
	http.Get(host) // sink: host
}

// Not guards: kept.

// A check on one field of a request struct guards a sink that reads only that
// field, also after the body was decoded into the struct.

func guarded_path_regex_on_field(req createReq) {
	if !idRE.MatchString(req.ID) {
		return
	}
	os.Remove(filepath.Join(baseDir, req.ID+".yaml")) // sink: filepath.Join(baseDir, req.ID+".yaml")
}

func guarded_path_field_after_decode(req createReq, r *http.Request) {
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return
	}
	if !idRE.MatchString(req.ID) {
		return
	}
	os.Remove(filepath.Join(baseDir, req.ID)) // sink: filepath.Join(baseDir, req.ID)
}

func guarded_cmd_field_after_unmarshal(req createReq, data []byte) {
	_ = json.Unmarshal(data, &req)
	if !nameRE.MatchString(req.Name) {
		return
	}
	exec.Command("ls", req.Name) // sink: req.Name
}

func kept_path_prefix_without_separator(name string) {
	// filepath.Join(baseDir, "../data-evil/x") is "/srv/data-evil/x", which passes.
	abs, err := filepath.Abs(filepath.Join(baseDir, name))
	if err != nil {
		return
	}
	if !strings.HasPrefix(abs, baseDir) {
		return
	}
	os.ReadFile(abs) // sink: abs
}

func kept_path_prefix_unclean(p string) {
	// "/srv/data/../../etc/passwd" passes.
	if !strings.HasPrefix(p, baseDir+"/") {
		return
	}
	os.ReadFile(p) // sink: p
}

func kept_path_prefix_on_parameter(p string, base string) {
	if !strings.HasPrefix(filepath.Clean(p), base+"/") {
		return
	}
	os.ReadFile(p) // sink: p
}

func kept_path_prefix_package_var(p string) {
	if !strings.HasPrefix(filepath.Clean(p), rootDir+"/") {
		return
	}
	os.ReadFile(p) // sink: p
}

func kept_path_join_checked_raw_sink(p string) {
	// filepath.Join(baseDir, "/etc/passwd") is under baseDir; the sink reads p.
	if !strings.HasPrefix(filepath.Join(baseDir, p), baseDir+"/") {
		return
	}
	os.ReadFile(p) // sink: p
}

func kept_path_has_suffix(name string) {
	if !strings.HasSuffix(name, ".txt") {
		return
	}
	os.ReadFile(name) // sink: name
}

func kept_cmd_regex_unanchored(name string) {
	if !looseRE.MatchString(name) {
		return
	}
	exec.Command(name) // sink: name
}

func kept_cmd_regex_end_only(name string) {
	if !regexp.MustCompile(`[a-z]+$`).MatchString(name) {
		return
	}
	exec.Command(name) // sink: name
}

func kept_cmd_regex_alternation(name string) {
	if !regexp.MustCompile(`^b|[a-z]+$`).MatchString(name) {
		return
	}
	exec.Command(name) // sink: name
}

func kept_cmd_regex_multiline(name string) {
	if !regexp.MustCompile(`(?m)^[a-z]+$`).MatchString(name) {
		return
	}
	exec.Command(name) // sink: name
}

func kept_mutable_map(host string) {
	if !mutableHosts[host] {
		return
	}
	http.Get(host) // sink: host
}

func kept_map_hit_returns(host string) {
	if _, ok := allowedHosts[host]; ok {
		return
	}
	http.Get(host) // sink: host
}

func kept_err_from_other_value(name string, count string) {
	_, err := strconv.Atoi(count)
	if err != nil {
		return
	}
	exec.Command(name) // sink: name
}

func kept_err_reassigned(lines string) {
	_, err := strconv.Atoi(lines)
	_, err = os.Stat("/tmp")
	if err != nil {
		return
	}
	exec.Command("sh", "-c", "tail -n "+lines) // sink: "tail -n "+lines
}

func kept_atoi_value_reassigned(lines string) {
	_, err := strconv.Atoi(lines)
	lines = os.Getenv("LINES")
	if err != nil {
		return
	}
	exec.Command("sh", "-c", "tail -n "+lines) // sink: "tail -n "+lines
}

func kept_url_atoi(port string) {
	// http://2130706433 is 127.0.0.1: a number is no SSRF guard.
	if _, err := strconv.Atoi(port); err != nil {
		return
	}
	http.Get("http://" + port) // sink: "http://" + port
}

func kept_url_host_not_parsed(raw string, cfg *Config) {
	if !allowedHosts[cfg.Host] {
		return
	}
	http.Get(raw) // sink: raw
}

func kept_url_prefix_without_slash(raw string) {
	if !strings.HasPrefix(raw, "https://api.example.com") {
		return
	}
	http.Get(raw) // sink: raw
}

func kept_branch_picker(raw string) {
	if isInternal(raw) {
		callInternal(raw)
	} else {
		http.Get(raw) // sink: raw
	}
}

func kept_guard_in_sibling_branch(host string, mode string) {
	if mode == "strict" {
		if !allowedHosts[host] {
			return
		}
	} else {
		http.Get(host) // sink: host
	}
}

func kept_guard_after_sink(host string) {
	http.Get(host) // sink: host
	if !allowedHosts[host] {
		return
	}
}

func kept_branch_only_logs(host string) {
	if !allowedHosts[host] {
		log.Printf("unknown host %s", host)
	}
	http.Get(host) // sink: host
}

func kept_http_error_without_return(host string, w http.ResponseWriter) {
	if !allowedHosts[host] {
		http.Error(w, "unknown host", http.StatusBadRequest)
	}
	http.Get(host) // sink: host
}

func kept_reassigned_in_closure(host string) {
	change := func() { host = nextHost() }
	if !allowedHosts[host] {
		return
	}
	change()
	http.Get(host) // sink: host
}

func kept_address_taken(host string) {
	p := &host
	if !allowedHosts[host] {
		return
	}
	*p = nextHost()
	http.Get(host) // sink: host
}

func kept_and_is_not_a_guard(name string, strict bool) {
	if strict && !nameRE.MatchString(name) {
		return
	}
	exec.Command(name) // sink: name
}

func kept_switch_fallthrough(host string, kind int) {
	switch kind {
	case 1:
		if !allowedHosts[host] {
			return
		}
		fallthrough
	case 2:
		http.Get(host) // sink: host
	}
}

func kept_second_local_unguarded(host string, p string) {
	if !allowedHosts[host] {
		return
	}
	http.Get(host + p) // sink: host + p
}

func kept_local_shadows_allowlist(host string, extra string) {
	// Declared again, so no use of shadowedHosts in the file is trusted.
	shadowedHosts := map[string]bool{extra: true}
	if !shadowedHosts[host] {
		return
	}
	http.Get(host) // sink: host
}

func kept_goto_past_guard(host string) {
	goto send
	if !allowedHosts[host] {
		return
	}
send:
	http.Get(host) // sink: host
}

func kept_exported_allowlist(host string) {
	// Any importing package may add to an exported map.
	if !ExportedHosts[host] {
		return
	}
	http.Get(host) // sink: host
}

func kept_path_prefix_bare_separator(p string) {
	// Every absolute path starts with a separator.
	if !strings.HasPrefix(filepath.Clean(p), string(os.PathSeparator)) {
		return
	}
	os.ReadFile(p) // sink: p
}

func kept_if_init_shadows(host string, other string) {
	if host := other; !allowedHosts[host] {
		return
	}
	http.Get(host) // sink: host
}

func kept_else_reassigns(host string, other string) {
	if !allowedHosts[host] {
		return
	} else {
		host = other
	}
	http.Get(host) // sink: host
}

func kept_in_blocklist(host string) {
	// A blocklist cannot name every bad host.
	if blockedHosts[host] {
		return
	}
	http.Get(host) // sink: host
}

// A check on filepath.Join(baseDir, p), cleaned, says nothing about p itself or about
// a join with another base.
const otherDir = "/srv/private"

func kept_path_join_derived_raw_sink(p string) {
	full := filepath.Clean(filepath.Join(baseDir, p))
	if !strings.HasPrefix(full, baseDir+"/") {
		return
	}
	os.ReadFile(p) // sink: p
}

func kept_path_join_derived_other_base(p string) {
	full := filepath.Clean(filepath.Join(baseDir, p))
	if !strings.HasPrefix(full, baseDir+"/") {
		return
	}
	os.ReadFile(filepath.Join(otherDir, p)) // sink: filepath.Join(otherDir, p)
}

// The reverse: a containment check on p itself says nothing about Join(baseDir, p).
func kept_path_clean_checked_join_sink(p string) {
	if !strings.HasPrefix(filepath.Clean(p), baseDir+"/") {
		return
	}
	os.ReadFile(filepath.Join(baseDir, p)) // sink: filepath.Join(baseDir, p)
}

func guarded_path_regex_join_sink(p string) {
	if !nameRE.MatchString(p) {
		return
	}
	os.ReadFile(filepath.Join(baseDir, p)) // sink: filepath.Join(baseDir, p)
}

// Near misses with no kept_* case above (test_foreign_near_miss): kept.

func kept_url_scheme_only(raw string) {
	// "https://169.254.169.254/" passes.
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" {
		return
	}
	http.Get(raw) // sink: raw
}


func kept_path_regex_on_other_field(req createReq) {
	if !idRE.MatchString(req.Name) {
		return
	}
	os.Remove(filepath.Join(baseDir, req.ID)) // sink: filepath.Join(baseDir, req.ID)
}

func kept_path_field_sink_reads_two_fields(req createReq) {
	if !idRE.MatchString(req.ID) {
		return
	}
	os.Remove(filepath.Join(baseDir, req.ID, req.Name)) // sink: filepath.Join(baseDir, req.ID, req.Name)
}

func kept_path_field_reassigned(req createReq, other string) {
	if !idRE.MatchString(req.ID) {
		return
	}
	req.ID = other
	os.Remove(filepath.Join(baseDir, req.ID)) // sink: filepath.Join(baseDir, req.ID)
}

func kept_path_field_pointer_escapes(req createReq) {
	// fill may keep the pointer and write the field later.
	fill(&req)
	if !idRE.MatchString(req.ID) {
		return
	}
	os.Remove(filepath.Join(baseDir, req.ID)) // sink: filepath.Join(baseDir, req.ID)
}

func kept_path_field_decoded_after_check(req createReq, r *http.Request) {
	if !idRE.MatchString(req.ID) {
		return
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	os.Remove(filepath.Join(baseDir, req.ID)) // sink: filepath.Join(baseDir, req.ID)
}

func kept_path_field_decoded_in_closure(req createReq, r *http.Request) {
	// The closure may run, and decode again, after the check.
	refill := func() { _ = json.NewDecoder(r.Body).Decode(&req) }
	if !idRE.MatchString(req.ID) {
		return
	}
	refill()
	os.Remove(filepath.Join(baseDir, req.ID)) // sink: filepath.Join(baseDir, req.ID)
}

func kept_path_field_and_method_call(req createReq) {
	if !idRE.MatchString(req.ID) {
		return
	}
	os.Remove(filepath.Join(baseDir, req.ID, req.Path())) // sink: filepath.Join(baseDir, req.ID, req.Path())
}
