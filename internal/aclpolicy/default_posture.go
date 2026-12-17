package aclpolicy

import (
	"bytes"
	"slices"

	"github.com/tailscale/hujson"

	"github.com/rshade/tsacl/pkg/policycore/hujsonedit"
)

// EditDefaultPostures sets the default list or removes the named reference
// (all references if none is supplied). It reports whether the file changed.
func (f Files) EditDefaultPostures(path string, names []string, remove bool) (bool, error) {
	raw, err := f.Limits.ReadFile(path)
	if err != nil {
		return false, err
	}
	// Decoding standardizes HuJSON in place. Keep the original comments for the edit.
	policy, err := LoadBytes(path, bytes.Clone(raw))
	if err != nil {
		return false, err
	}
	current := policy.DefaultSourcePosture
	next := names
	if remove {
		next = slices.DeleteFunc(
			slices.Clone(current),
			func(name string) bool { return len(names) == 0 || name == names[0] },
		)
	}
	if slices.Equal(current, next) {
		return false, nil
	}
	data, err := patchDefaultPostures(path, raw, next, remove)
	if err != nil {
		return false, err
	}
	err = WriteRaw(path, data)
	return err == nil, err
}

func patchDefaultPostures(path string, raw []byte, names []string, remove bool) ([]byte, error) {
	const field = "defaultSrcPosture"
	tree, err := hujsonedit.Parse(path, raw)
	if err != nil {
		return nil, err
	}
	node := tree.Find(JSONPointer(resolveTopLevelKey(tree, field)))
	var array *hujson.Array
	if node != nil {
		array, _ = node.Value.(*hujson.Array)
	}
	if array == nil {
		return hujsonedit.PatchBytes(raw, resolveTopLevelKey, PatchAdd(names, field))
	}
	// Replacing the array wholesale would discard comments inside it.
	// Removal leaves an ordered subsequence, so match surviving slots in order.
	kept := array.Elements[:0]
	var comments hujson.Extra
	for _, element := range array.Elements {
		i := len(kept)
		literal, _ := element.Value.(hujson.Literal)
		if i >= len(names) || remove && literal.String() != names[i] {
			comments = append(comments, element.BeforeExtra...)
			comments = append(comments, element.AfterExtra...)
			continue
		}
		if !remove {
			element.Value = hujson.String(names[i])
		}
		kept = append(kept, element)
	}
	array.AfterExtra = append(comments, array.AfterExtra...)
	array.Elements = kept
	for len(array.Elements) < len(names) {
		array.Elements = append(array.Elements, hujson.Value{Value: hujson.String(names[len(array.Elements)])})
	}
	var ops []PatchOperation
	if remove {
		ops = append(ops, PatchPruneEmpty(field))
	}
	return hujsonedit.PatchBytes(tree.Pack(), resolveTopLevelKey, ops...)
}
