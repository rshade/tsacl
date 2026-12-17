package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rshade/ax-go"
	"github.com/rshade/ax-go/contract"
	"github.com/spf13/cobra"

	"github.com/rshade/tsacl/internal/aclpolicy"
	"github.com/rshade/tsacl/internal/observedstate"
	"github.com/rshade/tsacl/internal/policydiff"
	"github.com/rshade/tsacl/internal/tailapi"
	"github.com/rshade/tsacl/pkg/policycore/errcode"
	"github.com/rshade/tsacl/pkg/policycore/hujsonedit"
)

// mutationNouns are the parents whose add, remove, and set leaves edit the
// policy file.
func mutationNouns() []string {
	return []string{
		cmdGrant, cmdGroup, cmdIPSet, cmdSSH, cmdNodeAttr, cmdTagOwner, cmdHost,
		cmdPosture, cmdAutoApprover, cmdExternalTailnet, cmdTest,
	}
}

func isMutation(root, cmd *cobra.Command) bool {
	parent := cmd.Parent()
	switch {
	case parent == nil || !cmd.Runnable():
		return false
	case parent == root:
		return cmd.Name() == cmdInit || cmd.Name() == cmdPull || cmd.Name() == cmdPlan
	case parent.Parent() == root:
		return cmd.Name() != subList && slices.Contains(mutationNouns(), parent.Name())
	}
	return false
}

// wrapMutations routes every command that writes the policy or state file
// through ax.PerformWithAudit: a real run commits, a --dry-run rehearses.
func wrapMutations(root *cobra.Command, deps *commandDeps) {
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		if isMutation(root, cmd) {
			wrapMutation(cmd, deps)
		}
		for _, child := range cmd.Commands() {
			walk(child)
		}
	}
	walk(root)
}

func wrapMutation(cmd *cobra.Command, deps *commandDeps) {
	inner := cmd.RunE
	audit := cmd.Name() != cmdPlan
	cmd.RunE = func(c *cobra.Command, args []string) error {
		ctx := c.Context()
		if !audit {
			ctx = ax.WithAudit(ctx, false)
		}
		return ax.PerformWithAudit(ctx, c.CommandPath(),
			func(context.Context) error { return rehearseOnPrivateCopy(c, args, deps, inner) },
			func(context.Context) error { return inner(c, args) },
		)
	}
}

func rehearseOnPrivateCopy(
	cmd *cobra.Command,
	args []string,
	deps *commandDeps,
	inner func(*cobra.Command, []string) error,
) error {
	realPath := deps.opts.file
	limits := deps.opts.policyFiles().Limits
	dir, err := os.MkdirTemp("", "tsacl-dry-run-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	tempPath := filepath.Join(dir, filepath.Base(realPath))
	before, err := snapshotPolicy(limits, realPath, tempPath)
	if err != nil {
		return err
	}
	if _, err = copyIfPresent(
		filepath.Join(filepath.Dir(realPath), observedstate.FileName),
		filepath.Join(dir, observedstate.FileName),
	); err != nil {
		return err
	}

	deps.opts.file = tempPath
	runErr := inner(cmd, args)
	deps.opts.file = realPath

	if res := *deps.result; res != nil {
		res.DryRun = true
		res.Message = strings.ReplaceAll(res.Message, tempPath, realPath)
		res.File = strings.ReplaceAll(res.File, tempPath, realPath)
		if res.Diff == "" {
			if diffErr := diffPrivateCopy(res, before, limits, tempPath, realPath); diffErr != nil {
				return diffErr
			}
		}
	}
	return rewritePath(runErr, tempPath, realPath)
}

// diffPrivateCopy fills res.Diff from the rehearsed copy, reading it under
// the read limit. When either side is over the limit the diff is omitted and
// the message says so.
func diffPrivateCopy(res *result, before policySnapshot, limits hujsonedit.Options, tempPath, realPath string) error {
	if before.oversize {
		omitDiff(res, "current", realPath, limits)
		return nil
	}
	after, err := readBounded(limits, tempPath)
	switch {
	case isTooLarge(err):
		omitDiff(res, "rehearsed", realPath, limits)
	case err != nil:
		return err
	case !bytes.Equal(before.data, after):
		res.Diff = policydiff.Unified("current", before.data, realPath, after)
	}
	return nil
}

// policySnapshot is what a rehearsal knows of --file before the command ran:
// its bytes, or only that it was over the read limit.
type policySnapshot struct {
	data     []byte
	oversize bool
}

// snapshotPolicy copies from to the private path under the read limit. A file
// over the limit is not copied: a sparse stand-in one byte over the limit
// takes its place, so a command that reads it fails with config_too_large as
// a real run would, and one that only checks the file exists still finds it.
func snapshotPolicy(limits hujsonedit.Options, from, to string) (policySnapshot, error) {
	data, err := readBounded(limits, from)
	switch {
	case isTooLarge(err):
		return policySnapshot{oversize: true}, writeStandIn(to, limitOf(limits)+1)
	case err != nil || data == nil:
		return policySnapshot{}, err
	}
	return policySnapshot{data: data}, os.WriteFile(to, data, 0o600)
}

func writeStandIn(path string, size int64) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err = file.Truncate(size); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// readBounded is readIfPresent under the read limit.
func readBounded(limits hujsonedit.Options, path string) ([]byte, error) {
	data, err := limits.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

func isTooLarge(err error) bool {
	var coded *contract.Error
	return errors.As(err, &coded) && coded.ErrorCode == errcode.ConfigTooLarge
}

func limitOf(limits hujsonedit.Options) int64 {
	if limits.MaxBytes == 0 {
		return hujsonedit.DefaultMaxBytes
	}
	return limits.MaxBytes
}

// omitDiff records why a successful dry run reports no diff: one side of it,
// the current file or the rehearsed result, is over the read limit, and
// reading it in full would defeat the limit.
func omitDiff(res *result, side, path string, limits hujsonedit.Options) {
	res.Diff = ""
	res.Message += fmt.Sprintf(" (diff omitted: the %s %s is larger than --max-policy-bytes %d)",
		side, path, limitOf(limits))
}

func copyIfPresent(from, to string) ([]byte, error) {
	data, err := readIfPresent(from)
	if err != nil || data == nil {
		return nil, err
	}
	return data, os.WriteFile(to, data, 0o600)
}

func readIfPresent(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// rewritePath restores the real path in an error raised against the private
// copy while keeping the original error in the chain for classification.
func rewritePath(err error, tempPath, realPath string) error {
	if err == nil || !strings.Contains(err.Error(), tempPath) {
		return err
	}
	return &sanitizedError{message: strings.ReplaceAll(err.Error(), tempPath, realPath), err: err}
}

// rehearseMerge runs a merge with a capturing writer and reports the diff
// between the current output file and the merged document.
func rehearseMerge(files aclpolicy.Files, request mergeRequest) (*result, error) {
	var target string
	var merged []byte
	request.write = func(path string, data []byte) error {
		target, merged = path, data
		return nil
	}
	res, err := runMerge(files, request)
	if res == nil {
		return res, err
	}
	res.DryRun = true
	before, readErr := readBounded(files.Limits, target)
	switch {
	case isTooLarge(readErr):
		omitDiff(res, "current", target, files.Limits)
	case readErr != nil:
		return res, readErr
	case int64(len(merged)) > limitOf(files.Limits):
		omitDiff(res, "rehearsed", target, files.Limits)
	case !bytes.Equal(before, merged):
		res.Diff = policydiff.Unified("current", before, target, merged)
	}
	return res, err
}

// rehearseUpload checks everything an upload would, without sending it: the
// flag rules, the recorded or explicit ETag against the deployed policy, and
// the control plane's own validation of the candidate. It needs only the
// read-only scope.
func rehearseUpload(
	ctx context.Context,
	opts options,
	ifMatchExplicit, acceptRemoteChanges bool,
	httpClient *http.Client,
	apiURL string,
) (*result, error) {
	if err := checkUploadFlags(opts, ifMatchExplicit, acceptRemoteChanges); err != nil {
		return nil, err
	}
	client, err := apiClient(opts, httpClient, apiURL, tailapi.ScopePolicyFileRead)
	if err != nil {
		return nil, err
	}
	ifMatch, err := resolveUploadETag(opts, ifMatchExplicit, acceptRemoteChanges)
	if err != nil {
		return nil, err
	}
	plan, err := tailapi.PlanFile(ctx, client, opts.policyFiles(), opts.file)
	err = tailapi.WrapOAuthError(err, tailapi.ScopePolicyFileRead, opts.oauthClientID, opts.oauthClientSecret)
	if err != nil {
		return nil, err
	}
	if ifMatch != "" && strings.Trim(ifMatch, `"`) != strings.Trim(plan.ETag, `"`) {
		return nil, errors.New(staleUploadRemediation)
	}
	res := newResult(cmdUpload, statusOK,
		fmt.Sprintf("dry run: would upload %s to tailnet %s", opts.file, opts.tailnet))
	res.File = opts.file
	res.Tailnet = opts.tailnet
	res.Authentication = authenticationName(opts)
	res.ETag = plan.ETag
	res.DryRun = true
	changed := plan.Changed
	res.Changed = &changed
	if plan.Changed {
		res.Diff = plan.Diff
	}
	return res, nil
}
