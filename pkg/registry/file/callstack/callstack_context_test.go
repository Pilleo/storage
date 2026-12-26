package callstack

import (
	"fmt"
	"testing"

	types "github.com/kubescape/storage/pkg/apis/softwarecomposition"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeSimpleStack(fileID, lineno string) types.CallStack {
	return types.CallStack{
		Root: types.CallStackNode{
			Frame: types.StackFrame{},
			Children: []types.CallStackNode{
				{
					Frame: types.StackFrame{
						FileID: fileID,
						Lineno: lineno,
					},
				},
			},
		},
	}
}

func makeTwoFrameStack(f1, l1, f2, l2 string) types.CallStack {
	return types.CallStack{
		Root: types.CallStackNode{
			Frame: types.StackFrame{},
			Children: []types.CallStackNode{
				{
					Frame: types.StackFrame{FileID: f1, Lineno: l1},
					Children: []types.CallStackNode{
						{Frame: types.StackFrame{FileID: f2, Lineno: l2}},
					},
				},
			},
		},
	}
}

func TestUnifyIdentifiedCallStacks_ContextStability100x(t *testing.T) {
	input := []types.IdentifiedCallStack{
		{
			CallID:    "cid-1",
			CallStack: makeSimpleStack("sym:00000000000000000000000000000001", "42"),
			Context: &types.CallStackContext{
				Syscall:   "openat",
				Path:      "/etc/app/config.yaml",
				OpenFlags: []string{"O_CLOEXEC", "O_RDONLY", "O_RDONLY"},
			},
		},
		{
			CallID:    "cid-1",
			CallStack: makeSimpleStack("sym:00000000000000000000000000000002", "88"),
			Context: &types.CallStackContext{
				Syscall:  "connect",
				NetProto: "tcp",
				Endpoint: "10.0.0.1:443",
			},
		},
		{
			CallID:    "cid-1",
			CallStack: makeSimpleStack("sym:00000000000000000000000000000003", "10"),
			Context:   nil,
		},
	}

	baseline := UnifyIdentifiedCallStacks(input)
	require.Len(t, baseline, 3)

	// Nil context sorts first, then contexts ordered deterministically by
	// structured fields ("connect" < "openat").
	assert.Nil(t, baseline[0].Context)
	require.NotNil(t, baseline[1].Context)
	require.NotNil(t, baseline[2].Context)
	assert.Equal(t, "connect", baseline[1].Context.Syscall)
	assert.Equal(t, "openat", baseline[2].Context.Syscall)
	assert.Equal(t, []string{"O_CLOEXEC", "O_RDONLY"}, baseline[2].Context.OpenFlags)

	for i := 0; i < 100; i++ {
		got := UnifyIdentifiedCallStacks(input)
		assert.Equal(t, baseline, got, "iteration %d produced different order or content", i)
	}
}

func TestUnifyIdentifiedCallStacks_MergesDistinctPathsUnderSameContext(t *testing.T) {
	ctx := &types.CallStackContext{
		Syscall:   "openat",
		Path:      "/etc/hosts",
		OpenFlags: []string{"O_RDONLY"},
	}
	input := []types.IdentifiedCallStack{
		{
			CallID:    "cid-merge",
			CallStack: makeTwoFrameStack("sym:a", "1", "sym:b", "2"),
			Context:   ctx,
		},
		{
			CallID:    "cid-merge",
			CallStack: makeTwoFrameStack("sym:a", "1", "sym:c", "3"),
			Context: &types.CallStackContext{
				Syscall:   "openat",
				Path:      "/etc/hosts",
				OpenFlags: []string{"O_RDONLY", "O_RDONLY"},
			},
		},
	}

	got := UnifyIdentifiedCallStacks(input)
	require.Len(t, got, 1)
	require.Len(t, got[0].CallStack.Root.Children, 1)
	assert.Len(t, got[0].CallStack.Root.Children[0].Children, 2)
}

func TestUnifyIdentifiedCallStacks_NormalizesOpenFlagsAndEmptyContext(t *testing.T) {
	input := []types.IdentifiedCallStack{
		{
			CallID:    "cid-empty",
			CallStack: makeSimpleStack("sym:1", "1"),
			Context:   nil,
		},
		{
			CallID:    "cid-empty",
			CallStack: makeSimpleStack("sym:2", "2"),
			Context:   &types.CallStackContext{},
		},
		{
			CallID:    "cid-empty",
			CallStack: makeSimpleStack("sym:3", "3"),
			Context:   &types.CallStackContext{OpenFlags: []string{}},
		},
		{
			CallID:    "cid-flags",
			CallStack: makeSimpleStack("sym:4", "4"),
			Context: &types.CallStackContext{
				Syscall:   "openat",
				Path:      "/tmp/a",
				OpenFlags: []string{"O_WRONLY", "O_CREAT", "O_WRONLY", ""},
			},
		},
		{
			CallID:    "cid-flags",
			CallStack: makeSimpleStack("sym:5", "5"),
			Context: &types.CallStackContext{
				Syscall:   "openat",
				Path:      "/tmp/a",
				OpenFlags: []string{"O_CREAT", "O_WRONLY"},
			},
		},
	}

	got := UnifyIdentifiedCallStacks(input)
	require.Len(t, got, 2)

	assert.Equal(t, types.CallID("cid-empty"), got[0].CallID)
	assert.Nil(t, got[0].Context)
	assert.Len(t, got[0].CallStack.Root.Children, 3)

	assert.Equal(t, types.CallID("cid-flags"), got[1].CallID)
	require.NotNil(t, got[1].Context)
	assert.Equal(t, []string{"O_CREAT", "O_WRONLY"}, got[1].Context.OpenFlags)
	assert.Len(t, got[1].CallStack.Root.Children, 2)
}

func TestCanonicalContextKey_LengthPrefixedNoCollision(t *testing.T) {
	a := &types.CallStackContext{Syscall: "a|b", Path: "c"}
	b := &types.CallStackContext{Syscall: "a", Path: "b|c"}
	assert.NotEqual(t, canonicalContextKey(a), canonicalContextKey(b))

	c := &types.CallStackContext{Syscall: "openat", Path: "1:x|"}
	d := &types.CallStackContext{Syscall: "openat", Path: "1:x"}
	assert.NotEqual(t, canonicalContextKey(c), canonicalContextKey(d))
}

func TestUnifyIdentifiedCallStacks_CapsContextsPerCallID(t *testing.T) {
	total := types.MaxContextsPerCallID + 10
	input := make([]types.IdentifiedCallStack, 0, total)
	for i := 0; i < total; i++ {
		input = append(input, types.IdentifiedCallStack{
			CallID:    "cid-cap",
			CallStack: makeSimpleStack(fmt.Sprintf("sym:%032d", i), "1"),
			Context: &types.CallStackContext{
				Syscall: "openat",
				Path:    fmt.Sprintf("/var/data/file-%03d", i),
			},
		})
	}

	got := UnifyIdentifiedCallStacks(input)
	require.Len(t, got, types.MaxContextsPerCallID)
	assert.Nil(t, got[0].Context, "overflow should merge into context-less bucket")

	// Determinism check across repeated calls.
	assert.Equal(t, got, UnifyIdentifiedCallStacks(input))
}

func TestUnifyIdentifiedCallStacks_StructuredSortOrder(t *testing.T) {
	input := []types.IdentifiedCallStack{
		{
			CallID:    "cid-sort",
			CallStack: makeSimpleStack("sym:1", "1"),
			Context:   &types.CallStackContext{Syscall: "openat", Path: "/a/b/c/d/e/f/g"},
		},
		{
			CallID:    "cid-sort",
			CallStack: makeSimpleStack("sym:2", "1"),
			Context:   &types.CallStackContext{Syscall: "openat", Path: "/a/b"},
		},
	}

	got := UnifyIdentifiedCallStacks(input)
	require.Len(t, got, 2)
	assert.Equal(t, "/a/b", got[0].Context.Path)
	assert.Equal(t, "/a/b/c/d/e/f/g", got[1].Context.Path)
}

func TestUnifyIdentifiedCallStacks_FrameTypeAndDelimiterSafety(t *testing.T) {
	input := []types.IdentifiedCallStack{
		{
			CallID: "cid-ft",
			CallStack: types.CallStack{
				Root: types.CallStackNode{
					Children: []types.CallStackNode{
						{Frame: types.StackFrame{FileID: "a/b:1", Lineno: "2", FrameType: 1}},
					},
				},
			},
		},
		{
			CallID: "cid-ft",
			CallStack: types.CallStack{
				Root: types.CallStackNode{
					Children: []types.CallStackNode{
						{Frame: types.StackFrame{FileID: "a/b:1", Lineno: "2", FrameType: 2}},
					},
				},
			},
		},
		{
			CallID: "cid-ft",
			CallStack: types.CallStack{
				Root: types.CallStackNode{
					Children: []types.CallStackNode{
						{
							Frame: types.StackFrame{FileID: "a", Lineno: "1", FrameType: 0},
							Children: []types.CallStackNode{
								{Frame: types.StackFrame{FileID: "b", Lineno: "2", FrameType: 0}},
							},
						},
					},
				},
			},
		},
	}

	got := UnifyIdentifiedCallStacks(input)
	require.Len(t, got, 1)
	assert.Len(t, got[0].CallStack.Root.Children, 3)
}
