package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/rshade/tsacl/internal/aclpolicy"
)

const (
	defaultSetHelp    = "Replace default source postures"
	defaultRemoveHelp = "Remove a default source posture or clear all defaults if NAME is omitted"
)

func newPostureDefaultCommand(deps *commandDeps) *cobra.Command {
	parent := &cobra.Command{Use: "default", Short: "Manage default source postures", RunE: runParentCommand}
	for _, leaf := range []struct{ use, short, command string }{
		{subSet + " NAME [NAME ...]", defaultSetHelp, commandPostureDefaultSet},
		{subRemove + " [NAME]", defaultRemoveHelp, commandPostureDefaultRemove},
	} {
		parent.AddCommand(
			&cobra.Command{Use: leaf.use, Short: leaf.short, RunE: func(_ *cobra.Command, args []string) error {
				out, err := runPostureDefault(deps.opts.policyFiles(), deps.opts.file, leaf.command, args)
				*deps.result = out
				return err
			}},
		)
	}
	return parent
}

func runPostureDefault(files aclpolicy.Files, path, command string, args []string) (*result, error) {
	remove := command == commandPostureDefaultRemove
	if remove && len(args) > 1 {
		return nil, usagef("usage: tsacl posture default remove [NAME]")
	}
	if !remove && len(args) == 0 {
		return nil, usagef("usage: tsacl posture default set NAME [NAME ...]")
	}
	names := make([]string, len(args))
	for i, arg := range args {
		name, err := aclpolicy.NormalizePostureName(arg)
		if err != nil {
			return nil, usageError{err}
		}
		names[i] = name
	}
	changed, err := files.EditDefaultPostures(path, names, remove)
	if err != nil {
		return nil, err
	}
	res := newResult(command, statusNoChanges, fmt.Sprintf("default source postures unchanged in %s", path))
	if changed {
		res = newResult(command, statusOK, fmt.Sprintf("updated default source postures in %s", path))
	}
	res.File = path
	for _, name := range names {
		res.Edited = append(res.Edited, editedSelector(name))
	}
	return res, nil
}
