package main

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rshade/tsacl/internal/aclpolicy"
)

func TestPostureDefaultUsage(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "acl.hujson")
	writeTestPolicy(t, path, "{}")
	for _, usage := range []string{"set NAME [NAME ...]", "remove [NAME]"} {
		out, err := runTSACL(t, path, "posture", "default", strings.Fields(usage)[0], "--help")
		if err != nil || !strings.Contains(out, "posture default "+usage) {
			t.Errorf("help for %s: %v, %s", usage, err, out)
		}
	}
	for _, args := range [][]string{{"set"}, {"set", "linux", "tag:x"}, {"set", ""}, {"remove", "a", "b"}, {"remove", "posture:"}} {
		_, err := runTSACL(t, path, append([]string{"posture", "default"}, args...)...)
		var usage usageError
		if !errors.As(err, &usage) || readPolicy(t, path) != "{}" {
			t.Errorf("%q: expected usage error and unchanged file, got %v", args, err)
		}
	}
}

func TestPostureDefaultEdits(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "acl.hujson")
	writeTestPolicy(t, path, `{"grants":[{"srcPosture":["posture:explicit"]}]}`)
	edit := func(status string, want []string, args ...string) {
		t.Helper()
		before := readPolicy(t, path)
		out, err := runTSACL(t, path, append([]string{"posture", "default"}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		var got struct {
			Command string `json:"command"`
			Status  string `json:"status"`
		}
		if err = json.Unmarshal(
			[]byte(out),
			&got,
		); err != nil || got.Command != "posture default "+args[0] ||
			got.Status != status {
			t.Fatalf("%q: %v %s", args, err, out)
		}
		policy, err := aclpolicy.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(policy.DefaultSourcePosture, want) ||
			!strings.Contains(readPolicy(t, path), "posture:explicit") {
			t.Fatalf("%q: %s", args, readPolicy(t, path))
		}
		if status == statusNoChanges && before != readPolicy(t, path) {
			t.Fatalf("%q rewrote file", args)
		}
	}
	edit(statusOK, []string{"posture:old"}, "set", "old")
	names := []string{"posture:a", "posture:b", "posture:a", "posture:c"}
	edit(statusOK, names, "set", "a", "posture:b", "a", "c")
	edit(statusNoChanges, names, "set", "posture:a", "b", "a", "c")
	edit(statusOK, []string{"posture:b", "posture:c"}, "remove", "a")
	edit(statusNoChanges, []string{"posture:b", "posture:c"}, "remove", "posture:a")
	edit(statusOK, nil, "remove")
	edit(statusNoChanges, nil, "remove")
	if strings.Contains(readPolicy(t, path), "defaultSrcPosture") {
		t.Fatal("empty field retained")
	}
}

func TestPostureDefaultComments(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "acl.hujson")
	writeTestPolicy(t, path, `{
 // defaults
 "defaultSrcPosture":[
 // first
 "posture:a", /* second */ "posture:b"
 ]}`)
	for _, args := range [][]string{{"set", "linux"}, {"remove", "posture:linux"}} {
		if _, err := runTSACL(t, path, append([]string{"posture", "default"}, args...)...); err != nil {
			t.Fatal(err)
		}
		raw := readPolicy(t, path)
		for _, part := range []string{"// defaults", "// first", "/* second */", "defaultSrcPosture"} {
			if !strings.Contains(raw, part) {
				t.Fatalf("missing %q in %s", part, raw)
			}
		}
	}
	if strings.Contains(readPolicy(t, path), "posture:") {
		t.Fatal("last reference retained")
	}
}
