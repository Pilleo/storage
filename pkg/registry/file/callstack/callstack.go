package callstack

import (
	"sort"
	"strconv"
	"strings"

	"github.com/dghubble/trie"
	types "github.com/kubescape/storage/pkg/apis/softwarecomposition"
)

// normalizeContext returns nil if ctx is nil or all fields are empty.
// Otherwise it returns a copy with OpenFlags sorted and deduplicated.
func normalizeContext(ctx *types.CallStackContext) *types.CallStackContext {
	if ctx == nil {
		return nil
	}
	var flags []string
	if len(ctx.OpenFlags) > 0 {
		sorted := make([]string, len(ctx.OpenFlags))
		copy(sorted, ctx.OpenFlags)
		sort.Strings(sorted)
		dedup := sorted[:0]
		for _, f := range sorted {
			if f == "" {
				continue
			}
			if len(dedup) == 0 || dedup[len(dedup)-1] != f {
				dedup = append(dedup, f)
			}
		}
		if len(dedup) > 0 {
			flags = dedup
		}
	}
	if ctx.Syscall == "" && ctx.Path == "" && len(flags) == 0 && ctx.NetProto == "" && ctx.Endpoint == "" {
		return nil
	}
	return &types.CallStackContext{
		Syscall:   ctx.Syscall,
		Path:      ctx.Path,
		OpenFlags: flags,
		NetProto:  ctx.NetProto,
		Endpoint:  ctx.Endpoint,
	}
}

// canonicalContextKey produces a collision-free, length-prefixed serialization
// of a normalized CallStackContext. A nil or all-empty context yields "".
func canonicalContextKey(ctx *types.CallStackContext) string {
	norm := normalizeContext(ctx)
	if norm == nil {
		return ""
	}
	var b strings.Builder
	writeField := func(s string) {
		b.WriteString(strconv.Itoa(len(s)))
		b.WriteByte(':')
		b.WriteString(s)
		b.WriteByte('|')
	}
	writeField(norm.Syscall)
	writeField(norm.Path)
	b.WriteString(strconv.Itoa(len(norm.OpenFlags)))
	b.WriteByte('#')
	for _, f := range norm.OpenFlags {
		writeField(f)
	}
	writeField(norm.NetProto)
	writeField(norm.Endpoint)
	return b.String()
}

// compareContext orders normalized CallStackContexts deterministically by
// structured fields (nil < non-nil, then Syscall, Path, NetProto, Endpoint,
// then lexicographical OpenFlags).
func compareContext(a, b *types.CallStackContext) int {
	if a == nil && b == nil {
		return 0
	}
	if a == nil {
		return -1
	}
	if b == nil {
		return 1
	}
	if c := strings.Compare(a.Syscall, b.Syscall); c != 0 {
		return c
	}
	if c := strings.Compare(a.Path, b.Path); c != 0 {
		return c
	}
	if c := strings.Compare(a.NetProto, b.NetProto); c != 0 {
		return c
	}
	if c := strings.Compare(a.Endpoint, b.Endpoint); c != 0 {
		return c
	}
	n := min(len(a.OpenFlags), len(b.OpenFlags))
	for i := 0; i < n; i++ {
		if c := strings.Compare(a.OpenFlags[i], b.OpenFlags[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(a.OpenFlags) < len(b.OpenFlags):
		return -1
	case len(a.OpenFlags) > len(b.OpenFlags):
		return 1
	default:
		return 0
	}
}

// escapeFramePart percent-escapes %, :, and / so trie.PathTrie (which splits
// segments on '/') cannot collide or split on arbitrary FileID/Lineno values.
func escapeFramePart(s string) string {
	if !strings.ContainsAny(s, "%:/") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '%':
			b.WriteString("%25")
		case ':':
			b.WriteString("%3A")
		case '/':
			b.WriteString("%2F")
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// framesEqual checks if two StackFrames are equal
func framesEqual(f1, f2 types.StackFrame) bool {
	return f1.FileID == f2.FileID && f1.Lineno == f2.Lineno && f1.FrameType == f2.FrameType
}

// isEmptyFrame checks if a StackFrame is empty
func isEmptyFrame(frame types.StackFrame) bool {
	return frame.FileID == "" && frame.Lineno == ""
}

// frameKey returns a collision-free string key representing a stack frame
func frameKey(frame types.StackFrame) string {
	return escapeFramePart(frame.FileID) + ":" + escapeFramePart(frame.Lineno) + ":" + strconv.Itoa(int(frame.FrameType))
}

// pathKey converts a call stack path to a single string key
func pathKey(nodes []types.CallStackNode) string {
	parts := make([]string, len(nodes))
	for i, node := range nodes {
		parts[i] = frameKey(node.Frame)
	}
	return strings.Join(parts, "/")
}

// getCallStackPaths returns all complete paths in a call stack
func getCallStackPaths(cs types.CallStack) [][]types.CallStackNode {
	var paths [][]types.CallStackNode
	var traverse func(node types.CallStackNode, currentPath []types.CallStackNode)

	traverse = func(node types.CallStackNode, currentPath []types.CallStackNode) {
		path := append([]types.CallStackNode{}, currentPath...)
		path = append(path, node)

		if len(node.Children) == 0 {
			paths = append(paths, path)
			return
		}
		for _, child := range node.Children {
			traverse(child, path)
		}
	}

	if isEmptyFrame(cs.Root.Frame) {
		for _, child := range cs.Root.Children {
			traverse(child, nil)
		}
	} else {
		traverse(cs.Root, nil)
	}

	return paths
}

// reconstructCallStack builds a CallStack from a trie
func reconstructCallStack(t *trie.PathTrie) types.CallStack {
	var allPaths [][]types.StackFrame
	_ = t.Walk(func(_ string, value interface{}) error {
		// Take the frames from the stored path, not from the key: the key
		// only carries FileID and Lineno, and parsing it back dropped every
		// other field of the frame (FrameType).
		nodes, ok := value.([]types.CallStackNode)
		if !ok || len(nodes) == 0 {
			return nil
		}
		frames := make([]types.StackFrame, len(nodes))
		for i, node := range nodes {
			frames[i] = node.Frame
		}
		allPaths = append(allPaths, frames)
		return nil
	})

	// Sort paths by length (longest first) then by content
	sort.Slice(allPaths, func(i, j int) bool {
		if len(allPaths[i]) != len(allPaths[j]) {
			return len(allPaths[i]) > len(allPaths[j])
		}
		// If same length, sort by content for consistency
		for k := 0; k < len(allPaths[i]); k++ {
			if allPaths[i][k].FileID != allPaths[j][k].FileID {
				return allPaths[i][k].FileID < allPaths[j][k].FileID
			}
			if allPaths[i][k].Lineno != allPaths[j][k].Lineno {
				return allPaths[i][k].Lineno < allPaths[j][k].Lineno
			}
		}
		return false
	})

	result := types.CallStack{
		Root: types.CallStackNode{
			Children: make([]types.CallStackNode, 0),
			Frame:    types.StackFrame{},
		},
	}

	// Helper function to find or create a node
	getNode := func(parent *types.CallStackNode, frame types.StackFrame) *types.CallStackNode {
		for i := range parent.Children {
			if framesEqual(parent.Children[i].Frame, frame) {
				return &parent.Children[i]
			}
		}
		parent.Children = append(parent.Children, types.CallStackNode{
			Frame:    frame,
			Children: make([]types.CallStackNode, 0),
		})
		return &parent.Children[len(parent.Children)-1]
	}

	// Build tree from sorted paths
	for _, path := range allPaths {
		current := &result.Root
		for _, frame := range path {
			current = getNode(current, frame)
		}
	}

	return result
}

// canonicalCallStackKey returns a deterministic, order-independent encoding of
// all root-to-leaf paths in cs.
func canonicalCallStackKey(cs types.CallStack) string {
	paths := getCallStackPaths(cs)
	keys := make([]string, len(paths))
	for i, path := range paths {
		keys[i] = pathKey(path)
	}
	sort.Strings(keys)
	return strings.Join(keys, "\n")
}

// contextContainsAnyMarker reports whether ctx carries any non-empty dynamic
// collapse marker in Path or Endpoint.
func contextContainsAnyMarker(ctx *types.CallStackContext, markers []string) bool {
	if ctx == nil {
		return false
	}
	for _, m := range markers {
		if m == "" {
			continue
		}
		if strings.Contains(ctx.Path, m) || strings.Contains(ctx.Endpoint, m) {
			return true
		}
	}
	return false
}

// DeduplicateCollapsedCallStacks removes duplicate IdentifiedCallStack entries
// whose Context contains any of markers (for example "⋯" or "*") and whose
// canonicalized (Context, CallStack) matches an earlier entry.
//
// Callers should pass the output of UnifyIdentifiedCallStacks so entries are
// already sorted ascending by (CallID, canonicalContextKey(Context)); the
// lexicographically smallest CallID then wins deterministically and repeated
// calls are idempotent.
func DeduplicateCollapsedCallStacks(stacks []types.IdentifiedCallStack, markers ...string) []types.IdentifiedCallStack {
	if len(stacks) <= 1 || len(markers) == 0 {
		return stacks
	}
	seen := make(map[string]struct{}, len(stacks))
	out := make([]types.IdentifiedCallStack, 0, len(stacks))
	for _, s := range stacks {
		if !contextContainsAnyMarker(s.Context, markers) {
			out = append(out, s)
			continue
		}
		dedupKey := canonicalContextKey(s.Context) + "\x00" + canonicalCallStackKey(s.CallStack)
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}
		out = append(out, s)
	}
	return out
}

// UnifyIdentifiedCallStacks takes a list of IdentifiedCallStack and returns a
// deterministically sorted list of unified CallStacks grouped by
// (CallID, canonicalContextKey(Context)).
//
// Contexts are normalized before grouping: an all-empty CallStackContext is
// treated as nil, and OpenFlags are sorted and deduplicated.
//
// At most types.MaxContextsPerCallID entries are retained per CallID. When a
// CallID exceeds that cap, contexts are ordered by canonicalContextKey; any
// overflow contexts are merged into the context-less (Context: nil) bucket so
// call stack paths are preserved while total cardinality stays strictly bounded.
func UnifyIdentifiedCallStacks(stacks []types.IdentifiedCallStack) []types.IdentifiedCallStack {
	type contextGroup struct {
		ctx    *types.CallStackContext
		stacks []types.CallStack
	}
	byID := make(map[types.CallID]map[string]*contextGroup)
	for _, stack := range stacks {
		normCtx := normalizeContext(stack.Context)
		ctxKey := canonicalContextKey(normCtx)
		ctxMap, ok := byID[stack.CallID]
		if !ok {
			ctxMap = make(map[string]*contextGroup)
			byID[stack.CallID] = ctxMap
		}
		g, ok := ctxMap[ctxKey]
		if !ok {
			g = &contextGroup{ctx: normCtx}
			ctxMap[ctxKey] = g
		}
		g.stacks = append(g.stacks, stack.CallStack)
	}

	unifyStacks := func(groupStacks []types.CallStack) types.CallStack {
		t := trie.NewPathTrie()
		for _, cs := range groupStacks {
			paths := getCallStackPaths(cs)
			for _, path := range paths {
				key := pathKey(path)
				t.Put(key, path)
			}
		}
		return reconstructCallStack(t)
	}

	var result []types.IdentifiedCallStack
	for id, ctxMap := range byID {
		if len(ctxMap) == 0 {
			continue
		}
		keys := make([]string, 0, len(ctxMap))
		for k := range ctxMap {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareContext(ctxMap[keys[i]].ctx, ctxMap[keys[j]].ctx) < 0
		})

		if len(keys) > types.MaxContextsPerCallID {
			if keys[0] == "" {
				// Existing context-less bucket absorbs overflow beyond MaxContextsPerCallID.
				overflow := ctxMap[keys[0]]
				for _, k := range keys[types.MaxContextsPerCallID:] {
					overflow.stacks = append(overflow.stacks, ctxMap[k].stacks...)
					delete(ctxMap, k)
				}
				keys = keys[:types.MaxContextsPerCallID]
			} else {
				// Reserve one slot for the context-less overflow bucket so total count stays <= MaxContextsPerCallID.
				keep := types.MaxContextsPerCallID - 1
				var overflowStacks []types.CallStack
				for _, k := range keys[keep:] {
					overflowStacks = append(overflowStacks, ctxMap[k].stacks...)
					delete(ctxMap, k)
				}
				ctxMap[""] = &contextGroup{ctx: nil, stacks: overflowStacks}
				newKeys := make([]string, 0, types.MaxContextsPerCallID)
				newKeys = append(newKeys, "")
				newKeys = append(newKeys, keys[:keep]...)
				keys = newKeys
			}
		}

		for _, k := range keys {
			g := ctxMap[k]
			if len(g.stacks) == 0 {
				continue
			}
			result = append(result, types.IdentifiedCallStack{
				CallID:    id,
				CallStack: unifyStacks(g.stacks),
				Context:   g.ctx,
			})
		}
	}

	// Sort deterministically by (CallID, structured Context) so saving the same
	// profile again stores the exact same list order.
	sort.Slice(result, func(i, j int) bool {
		if result[i].CallID != result[j].CallID {
			return result[i].CallID < result[j].CallID
		}
		return compareContext(result[i].Context, result[j].Context) < 0
	})

	return result
}
