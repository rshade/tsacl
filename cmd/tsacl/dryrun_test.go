package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/rshade/tsacl/internal/observedstate"
)

func hashFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return "absent"
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(sha256.New().Sum(data))
}

func TestDryRunLeavesPolicyAndStateUntouched(t *testing.T) {
	t.Parallel()
	const seed = `{"groups": {"group:eng": ["a@example.com"]}, "grants": []}`
	testCases := []struct {
		name string
		args []string
		diff bool
		// rejected names a rehearsal that must fail exactly as a real run would.
		rejected bool
	}{
		{
			"grant add",
			[]string{"grant", "add", "--src", "group:eng", "--dst", "tag:web", "--ip", "tcp:443"},
			true,
			false,
		},
		{"group add", []string{"group", "add", "--name", "group:ops", "--member", "b@example.com"}, true, false},
		{"host set", []string{"host", "set", "web", "100.64.0.10"}, true, false},
		{"ipset add", []string{"ipset", "add", "--name", "ipset:lan", "--cidr", "10.0.0.0/8"}, true, false},
		{"grant remove out of range", []string{"grant", "remove", "--index", "5"}, false, true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "acl.hujson")
			writeTestPolicy(t, path, seed)
			if err := observedstate.Record(path, "example.com", `"etag-1"`); err != nil {
				t.Fatal(err)
			}
			policyBefore, stateBefore := hashFile(t, path), hashFile(t, observedstate.Path(path))

			var stdout, stderr strings.Builder
			args := append([]string{"--format", "json", "--dry-run", "--file", path}, testCase.args...)
			err := run(context.Background(), args, func(string) string { return "" }, nil, "", &stdout, &stderr)
			if testCase.rejected != (err != nil) {
				t.Fatalf("run = %v (stderr %q), want rejection = %v", err, stderr.String(), testCase.rejected)
			}
			if hashFile(t, path) != policyBefore || hashFile(t, observedstate.Path(path)) != stateBefore {
				t.Error("dry-run changed the policy or state file")
			}
			if err != nil {
				return
			}
			assertDryRunEnvelope(t, stdout.String(), path, testCase.diff)
		})
	}
}

func assertDryRunEnvelope(t *testing.T, stdout, path string, wantDiff bool) {
	t.Helper()
	var res result
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
	}
	if !res.DryRun || res.File != path || strings.Contains(res.Message, "tsacl-dry-run") {
		t.Errorf("envelope = %+v, want dry_run with the real path", res)
	}
	if wantDiff && !strings.Contains(res.Diff, "+") {
		t.Errorf("diff = %q, want the would-be change", res.Diff)
	}
}

func TestDryRunInitCreatesNothing(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "acl.hujson")
	var stdout strings.Builder
	err := run(context.Background(), []string{"--format", "json", "--dry-run", "--file", path, "init"},
		func(string) string { return "" }, nil, "", &stdout, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Errorf("init --dry-run created %s (%v)", path, statErr)
	}
}

func TestDryRunMergeWritesNothing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	base, add, out := filepath.Join(
		dir,
		"base.hujson",
	), filepath.Join(
		dir,
		"add.hujson",
	), filepath.Join(
		dir,
		"out.hujson",
	)
	writeTestPolicy(t, base, `{"grants": []}`)
	writeTestPolicy(t, add, `{"groups": {"group:x": ["a@example.com"]}}`)
	var stdout strings.Builder
	err := run(context.Background(),
		[]string{"--format", "json", "--dry-run", "merge", "--base", base, "--add", add, "--out", out},
		func(string) string { return "" }, nil, "", &stdout, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Errorf("merge --dry-run wrote %s (%v)", out, statErr)
	}
	var res result
	if jsonErr := json.Unmarshal([]byte(stdout.String()), &res); jsonErr != nil || !res.DryRun || res.Diff == "" {
		t.Errorf("envelope = %+v (%v), want dry_run with a diff", res, jsonErr)
	}
}

type uploadServer struct {
	mu       sync.Mutex
	requests []string
}

func (s *uploadServer) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests = append(s.requests, r.Method+" "+r.URL.Path)
	s.mu.Unlock()
	_, _ = io.Copy(io.Discard, r.Body)
	if r.Method == http.MethodGet {
		w.Header().Set("ETag", `"etag-1"`)
		_, _ = io.WriteString(w, `{"grants": []}`)
		return
	}
	w.Header().Set("ETag", `"etag-2"`)
}

func (s *uploadServer) applied() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, request := range s.requests {
		if strings.HasSuffix(request, "/acl") && strings.HasPrefix(request, "POST") {
			return true
		}
	}
	return false
}

func runUploadAgainst(t *testing.T, server *httptest.Server, path string, args ...string) (string, string, error) {
	t.Helper()
	var stdout, stderr strings.Builder
	err := run(context.Background(), append([]string{"--file", path}, args...),
		func(key string) string {
			return map[string]string{"TAILSCALE_API_KEY": "token", "TAILSCALE_TAILNET": "example.com"}[key]
		},
		server.Client(), server.URL, &stdout, &stderr)
	return stdout.String(), stderr.String(), err
}

func TestJSONUploadRequiresApprovalAndSendsNothing(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "acl.hujson")
	writeTestPolicy(t, path, `{"grants": []}`)
	api := &uploadServer{}
	server := httptest.NewServer(http.HandlerFunc(api.handler))
	defer server.Close()

	_, stderr, err := runUploadAgainst(t, server, path, "--format", "json", "upload", "--accept-remote-changes")
	if exitCode(err) != exitUsage {
		t.Fatalf("exit = %d (%v), want %d", exitCode(err), err, exitUsage)
	}
	if line := decodeAxError(t, stderr); line.ErrorCode != "confirmation_required" {
		t.Errorf("error_code = %q, want confirmation_required", line.ErrorCode)
	}
	if len(api.requests) != 0 {
		t.Errorf("requests = %v, want none before approval", api.requests)
	}
}

func TestUploadDryRunValidatesWithoutApplying(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "acl.hujson")
	writeTestPolicy(t, path, `{"grants": []}`)
	api := &uploadServer{}
	server := httptest.NewServer(http.HandlerFunc(api.handler))
	defer server.Close()

	stdout, _, err := runUploadAgainst(
		t,
		server,
		path,
		"--format",
		"json",
		"--dry-run",
		"--if-match",
		`"etag-1"`,
		"upload",
	)
	if err != nil {
		t.Fatalf("dry-run upload = %v", err)
	}
	var res result
	if jsonErr := json.Unmarshal([]byte(stdout), &res); jsonErr != nil || !res.DryRun {
		t.Errorf("envelope = %+v (%v), want dry_run", res, jsonErr)
	}
	if api.applied() {
		t.Errorf("requests = %v, want no apply", api.requests)
	}
	if _, statErr := os.Stat(observedstate.Path(path)); !os.IsNotExist(statErr) {
		t.Errorf("dry-run upload wrote state (%v)", statErr)
	}

	_, _, err = runUploadAgainst(t, server, path, "--dry-run", "--if-match", `"stale"`, "upload")
	if err == nil || !strings.Contains(err.Error(), "upload refused") {
		t.Errorf("stale dry-run upload = %v, want the stale-ETag refusal", err)
	}
}

func TestDryRunPullAndPlanWriteNothing(t *testing.T) {
	t.Parallel()
	api := &uploadServer{}
	server := httptest.NewServer(http.HandlerFunc(api.handler))
	defer server.Close()

	pulled := filepath.Join(t.TempDir(), "acl.hujson")
	stdout, _, err := runUploadAgainst(t, server, pulled, "--format", "json", "--dry-run", "pull")
	if err != nil {
		t.Fatalf("pull --dry-run = %v", err)
	}
	assertDryRunEnvelope(t, stdout, pulled, true)
	for _, path := range []string{pulled, observedstate.Path(pulled)} {
		if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
			t.Errorf("pull --dry-run wrote %s (%v)", path, statErr)
		}
	}

	planned := filepath.Join(t.TempDir(), "acl.hujson")
	writeTestPolicy(t, planned, `{"grants": []}`)
	if _, _, err = runUploadAgainst(t, server, planned, "--format", "json", "--dry-run", "plan"); err != nil {
		t.Fatalf("plan --dry-run = %v", err)
	}
	if _, statErr := os.Stat(observedstate.Path(planned)); !os.IsNotExist(statErr) {
		t.Errorf("plan --dry-run recorded state (%v)", statErr)
	}
}

// oversizeLimit is the --max-policy-bytes the bounded dry-run tests use, and
// oversizeFileBytes the size of their sparse inputs: large enough that a read
// of the whole file dwarfs the allocation budget, cheap on disk because it is
// sparse.
const (
	oversizeLimit     = 1024
	oversizeFileBytes = 128 << 20
	dryRunAllocBudget = 32 << 20
)

func writeSparsePolicy(t *testing.T, path string) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = file.WriteString(`{"grants": []}`); err != nil {
		t.Fatal(err)
	}
	if err = file.Truncate(oversizeFileBytes); err != nil {
		t.Fatal(err)
	}
	if err = file.Close(); err != nil {
		t.Fatal(err)
	}
}

func fileStamp(t *testing.T, path string) string {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.ModTime().String() + "/" + strconv.FormatInt(info.Size(), 10)
}

// allocProbeEnv carries the arguments of a dry run that a child test process
// measures. TotalAlloc is process-wide, and other tests in this package parse
// policies of 16 MiB and more in parallel, so a budget measured in-process
// fails at random; the child runs nothing but the probe.
const allocProbeEnv = "TSACL_TEST_DRY_RUN_ALLOC_PROBE"

// TestDryRunAllocationProbe runs only in the child process allocatedByDryRun
// starts. It runs the dry run it is given and prints the bytes that run
// allocated.
func TestDryRunAllocationProbe(t *testing.T) {
	t.Parallel()
	encoded := os.Getenv(allocProbeEnv)
	if encoded == "" {
		t.Skip("runs only as the child of allocatedByDryRun")
	}
	var args []string
	if err := json.Unmarshal([]byte(encoded), &args); err != nil {
		t.Fatal(err)
	}
	api := &uploadServer{}
	server := httptest.NewServer(http.HandlerFunc(api.handler))
	defer server.Close()

	var start, end runtime.MemStats
	runtime.ReadMemStats(&start)
	runAgainstServer(server, args...)
	runtime.ReadMemStats(&end)
	fmt.Printf("allocated=%d\n", end.TotalAlloc-start.TotalAlloc)
}

// allocatedByDryRun reports the bytes the dry run args allocated, measured in
// a fresh test process so no parallel test adds to the count.
func allocatedByDryRun(t *testing.T, args ...string) uint64 {
	t.Helper()
	encoded, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	child := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDryRunAllocationProbe$", "-test.count=1")
	child.Env = append(os.Environ(), allocProbeEnv+"="+string(encoded))
	out, err := child.Output()
	if err != nil {
		t.Fatalf("allocation probe: %v\n%s", err, out)
	}
	for line := range strings.Lines(string(out)) {
		if value, found := strings.CutPrefix(strings.TrimSpace(line), "allocated="); found {
			allocated, parseErr := strconv.ParseUint(value, 10, 64)
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			return allocated
		}
	}
	t.Fatalf("allocation probe printed no measurement:\n%s", out)
	return 0
}

// assertDryRunBounded fails when the dry run args allocates more than the
// budget, far below the size of the oversize input it is given.
func assertDryRunBounded(t *testing.T, args ...string) {
	t.Helper()
	if allocated := allocatedByDryRun(t, args...); allocated > dryRunAllocBudget {
		t.Errorf("dry run allocated %d bytes, want at most %d for a %d-byte limit",
			allocated, dryRunAllocBudget, oversizeLimit)
	}
}

type runOutcome struct {
	exit   int
	stdout string
	stderr string
}

func runAgainstServer(server *httptest.Server, args ...string) runOutcome {
	var stdout, stderr strings.Builder
	err := run(context.Background(), args,
		func(key string) string {
			return map[string]string{"TAILSCALE_API_KEY": "token", "TAILSCALE_TAILNET": "example.com"}[key]
		},
		server.Client(), server.URL, &stdout, &stderr)
	return runOutcome{exit: exitCode(err), stdout: stdout.String(), stderr: stderr.String()}
}

func TestDryRunOversizeFileMatchesRealRunWithoutReadingIt(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name string
		args []string
		// omitted names the side a command that succeeds over an oversize
		// file reports as over the limit, in place of the diff.
		omitted string
	}{
		{name: "host set", args: []string{"host", "set", "web", "100.64.0.10"}},
		{name: "init", args: []string{"init"}},
		{name: "pull", args: []string{"pull"}},
		{name: "pull force", args: []string{"pull", "--force"}, omitted: "current"},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			api := &uploadServer{}
			server := httptest.NewServer(http.HandlerFunc(api.handler))
			defer server.Close()

			realDir, dryDir := t.TempDir(), t.TempDir()
			realPath, dryPath := filepath.Join(realDir, "acl.hujson"), filepath.Join(dryDir, "acl.hujson")
			writeSparsePolicy(t, realPath)
			writeSparsePolicy(t, dryPath)
			stamp := fileStamp(t, dryPath)
			flags := []string{"--format", "json", "--max-policy-bytes", strconv.Itoa(oversizeLimit)}
			realArgs := append(append(slices.Clone(flags), "--file", realPath), testCase.args...)
			dryArgs := append(append(slices.Clone(flags), "--dry-run", "--file", dryPath), testCase.args...)

			realRun := runAgainstServer(server, realArgs...)
			dryRun := runAgainstServer(server, dryArgs...)
			assertDryRunBounded(t, dryArgs...)

			if fileStamp(t, dryPath) != stamp {
				t.Error("dry run changed the policy file")
			}
			if dryRun.exit != realRun.exit {
				t.Fatalf("dry-run exit = %d (%s), real exit = %d (%s)",
					dryRun.exit, dryRun.stderr, realRun.exit, realRun.stderr)
			}
			if dryRun.exit == exitOK {
				assertDiffOmitted(t, dryRun.stdout, testCase.omitted)
				return
			}
			assertSameFailure(t, dryRun.stderr, dryDir, realRun.stderr, realDir)
		})
	}
}

// assertSameFailure compares the error line of a dry run with a real run's,
// each with its own directory masked, and checks that the private copy's
// path never leaks.
func assertSameFailure(t *testing.T, dryStderr, dryDir, realStderr, realDir string) {
	t.Helper()
	if strings.Contains(dryStderr, "tsacl-dry-run") {
		t.Errorf("dry-run stderr names the private copy: %s", dryStderr)
	}
	got, want := lastErrorLine(t, dryStderr), lastErrorLine(t, realStderr)
	got.Message = strings.ReplaceAll(got.Message, dryDir, "DIR")
	want.Message = strings.ReplaceAll(want.Message, realDir, "DIR")
	if got.ErrorCode != want.ErrorCode || got.Message != want.Message {
		t.Errorf("dry-run error = %s %q, real error = %s %q", got.ErrorCode, got.Message, want.ErrorCode, want.Message)
	}
}

func TestDryRunMergeDoesNotReadOversizeOut(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	base := filepath.Join(dir, "base.hujson")
	add := filepath.Join(dir, "add.hujson")
	out := filepath.Join(dir, "out.hujson")
	writeTestPolicy(t, base, `{"grants": []}`)
	writeTestPolicy(t, add, `{"groups": {"group:x": ["a@example.com"]}}`)
	writeSparsePolicy(t, out)
	stamp := fileStamp(t, out)

	args := []string{
		"--format", "json", "--dry-run", "--max-policy-bytes", strconv.Itoa(oversizeLimit),
		"merge", "--base", base, "--add", add, "--out", out,
	}
	var stdout strings.Builder
	err := run(context.Background(), args, func(string) string { return "" }, nil, "", &stdout, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	assertDryRunBounded(t, args...)
	if fileStamp(t, out) != stamp {
		t.Error("merge --dry-run changed --out")
	}
	assertDiffOmitted(t, stdout.String(), "current")
}

// lastErrorLine decodes the ax.Error line that ends stderr, skipping the
// audit log lines only a real run writes before it.
func lastErrorLine(t *testing.T, stderr string) axErrorLine {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(stderr, "\n"), "\n")
	return decodeAxError(t, lines[len(lines)-1]+"\n")
}

// assertDiffOmitted checks a successful dry run over an oversize file. It
// reports field summaries, never the envelope, which can carry a huge diff.
func assertDiffOmitted(t *testing.T, stdout, side string) {
	t.Helper()
	var res result
	if err := json.Unmarshal([]byte(stdout), &res); err != nil {
		t.Fatalf("stdout is not JSON (%d bytes): %v", len(stdout), err)
	}
	if side == "" || !res.DryRun || res.Diff != "" || !strings.Contains(res.Message, "diff omitted: the "+side+" ") {
		t.Errorf("dry_run = %v, diff = %d bytes, message = %.200q; want dry_run, no diff, and an omission note",
			res.DryRun, len(res.Diff), res.Message)
	}
}

func TestDryRunRaisedLimitReachesRehearsal(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "acl.hujson")
	writeTestPolicy(t, path, `{"grants": []}`+strings.Repeat(" ", 2048))

	var stdout strings.Builder
	err := run(context.Background(),
		[]string{"--format", "json", "--dry-run", "--max-policy-bytes", "4096", "--file", path,
			"host", "set", "web", "100.64.0.10"},
		func(string) string { return "" }, nil, "", &stdout, io.Discard)
	if err != nil {
		t.Fatalf("raised limit = %v", err)
	}
	assertDryRunEnvelope(t, stdout.String(), path, true)

	var stderr strings.Builder
	err = run(context.Background(),
		[]string{"--format", "json", "--dry-run", "--max-policy-bytes", "1024", "--file", path,
			"host", "set", "web", "100.64.0.10"},
		func(string) string { return "" }, nil, "", io.Discard, &stderr)
	if exitCode(err) != exitUsage {
		t.Fatalf("exit = %d (%v), want %d", exitCode(err), err, exitUsage)
	}
	if line := decodeAxError(t, stderr.String()); line.ErrorCode != "config_too_large" ||
		!strings.Contains(line.Message, path) {
		t.Errorf("error = %+v, want config_too_large naming %s", line, path)
	}
}

// pull --force can write a policy of any size, so the rehearsed copy is read
// back under the limit too, and a result over it omits the diff.
func TestDryRunPullOmitsDiffForOversizeResult(t *testing.T) {
	t.Parallel()
	api := &uploadServer{}
	server := httptest.NewServer(http.HandlerFunc(api.handler))
	defer server.Close()

	path := filepath.Join(t.TempDir(), "acl.hujson")
	writeTestPolicy(t, path, `{}`)
	stamp := fileStamp(t, path)

	outcome := runAgainstServer(server,
		"--format", "json", "--dry-run", "--max-policy-bytes", "8", "--file", path, "pull", "--force")
	if outcome.exit != exitOK {
		t.Fatalf("pull --force --dry-run exit = %d: %s", outcome.exit, outcome.stderr)
	}
	if fileStamp(t, path) != stamp {
		t.Error("dry run changed the policy file")
	}
	assertDiffOmitted(t, outcome.stdout, "rehearsed")
}

// Each merge input can fit the limit while the merged document does not; the
// rehearsed side of the diff is then over the limit, so the diff is omitted.
func TestDryRunMergeOmitsDiffForOversizeResult(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	base := filepath.Join(dir, "base.hujson")
	add := filepath.Join(dir, "add.hujson")
	out := filepath.Join(dir, "out.hujson")
	writeTestPolicy(t, base, `{"groups": {"group:a": ["a@example.com"]}}`)
	writeTestPolicy(t, add, `{"groups": {"group:b": ["b@example.com"]}}`)

	var stdout strings.Builder
	err := run(context.Background(),
		[]string{"--format", "json", "--dry-run", "--max-policy-bytes", "48",
			"merge", "--base", base, "--add", add, "--out", out},
		func(string) string { return "" }, nil, "", &stdout, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	assertDiffOmitted(t, stdout.String(), "rehearsed")
}

// A read failure on --out is the dry run's verdict even when the merged
// document is over the limit: a real merge could not write there either.
func TestDryRunMergeKeepsOutReadErrorForOversizeResult(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	base := filepath.Join(dir, "base.hujson")
	add := filepath.Join(dir, "add.hujson")
	writeTestPolicy(t, base, `{"groups": {"group:a": ["a@example.com"]}}`)
	writeTestPolicy(t, add, `{"groups": {"group:b": ["b@example.com"]}}`)

	err := run(context.Background(),
		[]string{"--format", "json", "--dry-run", "--max-policy-bytes", "48",
			"merge", "--base", base, "--add", add, "--out", t.TempDir()},
		func(string) string { return "" }, nil, "", io.Discard, io.Discard)
	if err == nil {
		t.Fatal("merge --dry-run into a directory succeeded, want the read error a real run would hit")
	}
}
