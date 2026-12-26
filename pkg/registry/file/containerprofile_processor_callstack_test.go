package file

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"testing"

	"github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/kubescape/storage/pkg/registry/file/dynamicpathdetector"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type stubMetadataStorage struct {
	ContainerProfileStorage
}

func (stubMetadataStorage) GetContainerProfileMetadataNoLock(_ context.Context, _ string) (softwarecomposition.ContainerProfile, error) {
	return softwarecomposition.ContainerProfile{}, errNotFound
}

func (stubMetadataStorage) GetSbom(_ context.Context, _ string) (softwarecomposition.SBOMSyft, error) {
	return softwarecomposition.SBOMSyft{}, errNotFound
}

var errNotFound = errors.New("not found")

func TestPreSave_AccountsCallStackSymbolsSize(t *testing.T) {
	proc := &ContainerProfileProcessor{
		MaxContainerProfileSize: 100,
		ContainerProfileStorage: stubMetadataStorage{},
	}
	cp := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "app-profile",
			Namespace: "default",
		},
		Spec: softwarecomposition.ContainerProfileSpec{
			Syscalls: []string{"openat"},
			CallStackSymbols: map[string]softwarecomposition.CallStackSymbol{
				"sym:00000000000000000000000000000001": {
					FrameType:    "hotspot",
					FunctionName: "com.example.ConfigReader.readConfig",
					SourceFile:   "ConfigReader.java",
				},
				"sym:00000000000000000000000000000002": {
					FrameType:    "native",
					FunctionName: "openat64",
				},
			},
		},
	}

	require.NoError(t, proc.PreSave(context.Background(), cp))
	assert.Equal(t, strconv.Itoa(3), cp.Annotations[helpers.ResourceSizeMetadataKey])
}

func TestDeflateContainerProfileSpec_CallStackSymbolsCapPreservesReferenced(t *testing.T) {
	const total = softwarecomposition.MaxCallStackSymbols + 25
	symbols := make(map[string]softwarecomposition.CallStackSymbol, total)
	for i := 0; i < total; i++ {
		key := fmt.Sprintf("sym:%032d", i)
		symbols[key] = softwarecomposition.CallStackSymbol{
			FrameType:    "hotspot",
			FunctionName: fmt.Sprintf("com.example.ConfigReader.fn%d", i),
			SourceFile:   "ConfigReader.java",
		}
	}
	// Reference keys at the very end of the sorted range so they would be dropped
	// by naive lexicographical truncation.
	refA := fmt.Sprintf("sym:%032d", total-1)
	refB := fmt.Sprintf("sym:%032d", total-2)

	spec := softwarecomposition.ContainerProfileSpec{
		CallStackSymbols: symbols,
		IdentifiedCallStacks: []softwarecomposition.IdentifiedCallStack{
			{
				CallID: "cid-1",
				CallStack: softwarecomposition.CallStack{
					Root: softwarecomposition.CallStackNode{
						Children: []softwarecomposition.CallStackNode{
							{
								Frame: softwarecomposition.StackFrame{FileID: refA, Lineno: "42"},
								Children: []softwarecomposition.CallStackNode{
									{Frame: softwarecomposition.StackFrame{FileID: refB, Lineno: "10"}},
								},
							},
						},
					},
				},
			},
		},
	}

	deflated := DeflateContainerProfileSpec(spec, nil, dynamicpathdetector.DefaultCollapseSettings())
	require.Len(t, deflated.CallStackSymbols, softwarecomposition.MaxCallStackSymbols)
	assert.Contains(t, deflated.CallStackSymbols, refA)
	assert.Contains(t, deflated.CallStackSymbols, refB)

	// Determinism across repeated runs.
	deflated2 := DeflateContainerProfileSpec(spec, nil, dynamicpathdetector.DefaultCollapseSettings())
	assert.Equal(t, deflated.CallStackSymbols, deflated2.CallStackSymbols)
}

func TestMergeContainerProfileTS_CallStackSymbolsKeepsNewestAndAtomicCap(t *testing.T) {
	baseSymbols := make(map[string]softwarecomposition.CallStackSymbol, softwarecomposition.MaxCallStackSymbols)
	for i := 0; i < softwarecomposition.MaxCallStackSymbols; i++ {
		key := fmt.Sprintf("sym:%032d", i)
		baseSymbols[key] = softwarecomposition.CallStackSymbol{
			FrameType:    "hotspot",
			FunctionName: fmt.Sprintf("newest.%d", i),
			SourceFile:   "ConfigReader.java",
		}
	}
	base := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default"},
		Spec: softwarecomposition.ContainerProfileSpec{
			CallStackSymbols: baseSymbols,
		},
	}

	existingKey := fmt.Sprintf("sym:%032d", softwarecomposition.MaxCallStackSymbols-1)
	newKey := "sym:00000000000000000000000000000000-new-a"
	ts := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "app-ts1", Namespace: "default"},
		Spec: softwarecomposition.ContainerProfileSpec{
			CallStackSymbols: map[string]softwarecomposition.CallStackSymbol{
				newKey: {FrameType: "native", FunctionName: "newA"},
				existingKey: {
					FrameType:    "hotspot",
					FunctionName: "older.should.not.overwrite",
					SourceFile:   "ConfigReader.java",
				},
			},
			IdentifiedCallStacks: []softwarecomposition.IdentifiedCallStack{
				{
					CallID: "cid-existing-only",
					CallStack: softwarecomposition.CallStack{
						Root: softwarecomposition.CallStackNode{
							Frame: softwarecomposition.StackFrame{FileID: existingKey, Lineno: "10"},
						},
					},
				},
				{
					CallID: "cid-would-dangle",
					CallStack: softwarecomposition.CallStack{
						Root: softwarecomposition.CallStackNode{
							Frame: softwarecomposition.StackFrame{FileID: newKey, Lineno: "20"},
						},
					},
				},
			},
		},
	}

	mergeContainerProfileTS(base, ts)

	require.Len(t, base.Spec.CallStackSymbols, softwarecomposition.MaxCallStackSymbols)
	assert.Equal(t, fmt.Sprintf("newest.%d", softwarecomposition.MaxCallStackSymbols-1), base.Spec.CallStackSymbols[existingKey].FunctionName)
	assert.NotContains(t, base.Spec.CallStackSymbols, newKey)
	require.Len(t, base.Spec.IdentifiedCallStacks, 1)
	assert.Equal(t, softwarecomposition.CallID("cid-existing-only"), base.Spec.IdentifiedCallStacks[0].CallID)
}

func TestDeflateContainerProfileSpec_CollapsesDynamicCallStackContextPaths(t *testing.T) {
	const count = dynamicpathdetector.OpenDynamicThreshold + 5
	stacks := make([]softwarecomposition.IdentifiedCallStack, 0, count)
	for i := 0; i < count; i++ {
		stacks = append(stacks, softwarecomposition.IdentifiedCallStack{
			CallID: "cid-dynamic",
			CallStack: softwarecomposition.CallStack{
				Root: softwarecomposition.CallStackNode{
					Children: []softwarecomposition.CallStackNode{
						{Frame: softwarecomposition.StackFrame{FileID: "sym:00000000000000000000000000000001", Lineno: "7"}},
					},
				},
			},
			Context: &softwarecomposition.CallStackContext{
				Syscall:  "openat",
				Path:     fmt.Sprintf("/tmp/session-%d", i),
				Endpoint: "10.0.0.1:443",
			},
		})
	}
	spec := softwarecomposition.ContainerProfileSpec{
		IdentifiedCallStacks: stacks,
	}
	deflated := DeflateContainerProfileSpec(spec, nil, dynamicpathdetector.DefaultCollapseSettings())
	require.Len(t, deflated.IdentifiedCallStacks, 1)
	require.NotNil(t, deflated.IdentifiedCallStacks[0].Context)
	assert.NotEqual(t, "/tmp/session-0", deflated.IdentifiedCallStacks[0].Context.Path)
	assert.Equal(t, "10.0.0.1:443", deflated.IdentifiedCallStacks[0].Context.Endpoint)
}

func TestDeflateContainerProfileSpec_CollapsesDynamicPathsWithDistinctCallIDs(t *testing.T) {
	const count = dynamicpathdetector.OpenDynamicThreshold + 5
	syms := map[string]softwarecomposition.CallStackSymbol{
		"sym:00000000000000000000000000000001": {FunctionName: "main.burstDynamicRequests"},
		"sym:00000000000000000000000000000002": {FunctionName: "main.readOrderConfig"},
		"sym:00000000000000000000000000000003": {FunctionName: "main.writeAuditEntry"},
	}
	makeStack := func(id, path string, flags []string, fileID string) softwarecomposition.IdentifiedCallStack {
		return softwarecomposition.IdentifiedCallStack{
			CallID: softwarecomposition.CallID(id),
			CallStack: softwarecomposition.CallStack{
				Root: softwarecomposition.CallStackNode{
					Children: []softwarecomposition.CallStackNode{
						{Frame: softwarecomposition.StackFrame{FileID: fileID, Lineno: "7"}},
					},
				},
			},
			Context: &softwarecomposition.CallStackContext{
				Syscall:   "openat",
				Path:      path,
				OpenFlags: flags,
			},
		}
	}

	stacks := make([]softwarecomposition.IdentifiedCallStack, 0, count*2+2)
	for i := 0; i < count; i++ {
		p := fmt.Sprintf("/tmp/dyn-requests/req-%03d.txt", i)
		stacks = append(stacks,
			makeStack(fmt.Sprintf("cs:w-%03d", i), p, []string{"O_CLOEXEC", "O_CREAT", "O_TRUNC", "O_WRONLY"}, "sym:00000000000000000000000000000001"),
			makeStack(fmt.Sprintf("cs:r-%03d", i), p, []string{"O_CLOEXEC", "O_RDONLY"}, "sym:00000000000000000000000000000001"),
		)
	}
	stacks = append(stacks,
		makeStack("cs:static-hosts", "/etc/hosts", []string{"O_CLOEXEC", "O_RDONLY"}, "sym:00000000000000000000000000000002"),
		makeStack("cs:static-audit", "/tmp/static-audit.log", []string{"O_APPEND", "O_CLOEXEC", "O_CREAT", "O_WRONLY"}, "sym:00000000000000000000000000000003"),
	)

	spec := softwarecomposition.ContainerProfileSpec{
		IdentifiedCallStacks: stacks,
		CallStackSymbols:     syms,
	}
	settings := dynamicpathdetector.DefaultCollapseSettings()
	deflated := DeflateContainerProfileSpec(spec, nil, settings)
	require.Len(t, deflated.IdentifiedCallStacks, 4)

	var collapsedWrite, collapsedRead bool
	for _, s := range deflated.IdentifiedCallStacks {
		require.NotNil(t, s.Context)
		for _, child := range s.CallStack.Root.Children {
			assert.Contains(t, deflated.CallStackSymbols, child.Frame.FileID)
		}
		if s.Context.Path == "/tmp/dyn-requests/"+dynamicpathdetector.DynamicIdentifier {
			if len(s.Context.OpenFlags) == 4 {
				collapsedWrite = true
			} else if len(s.Context.OpenFlags) == 2 {
				collapsedRead = true
			}
		}
	}
	assert.True(t, collapsedWrite, "expected collapsed write entry")
	assert.True(t, collapsedRead, "expected collapsed read entry")

	deflated2 := DeflateContainerProfileSpec(deflated, nil, settings)
	assert.Equal(t, deflated, deflated2)
}

func TestDeflateContainerProfileSpec_SubsumesInnerWildcardAcrossFlushes(t *testing.T) {
	settings := dynamicpathdetector.DefaultCollapseSettings()
	syms := map[string]softwarecomposition.CallStackSymbol{
		"sym:1": {FunctionName: "app.readShard"},
	}
	makeStack := func(path string) softwarecomposition.IdentifiedCallStack {
		return softwarecomposition.IdentifiedCallStack{
			CallID: "cid-shard",
			CallStack: softwarecomposition.CallStack{
				Root: softwarecomposition.CallStackNode{
					Children: []softwarecomposition.CallStackNode{
						{Frame: softwarecomposition.StackFrame{FileID: "sym:1", Lineno: "1"}},
					},
				},
			},
			Context: &softwarecomposition.CallStackContext{
				Syscall:   "openat",
				Path:      path,
				OpenFlags: []string{"O_RDONLY"},
			},
		}
	}

	const n = dynamicpathdetector.OpenDynamicThreshold + 5
	flush1 := make([]softwarecomposition.IdentifiedCallStack, 0, n)
	for i := 0; i < n; i++ {
		flush1 = append(flush1, makeStack(fmt.Sprintf("/tmp/work/job-%02d/shard-%02d/data.bin", i, i)))
	}
	spec1 := DeflateContainerProfileSpec(softwarecomposition.ContainerProfileSpec{
		IdentifiedCallStacks: flush1,
		CallStackSymbols:     syms,
	}, nil, settings)
	require.Len(t, spec1.IdentifiedCallStacks, 1)
	assert.Equal(t, "/tmp/work/*/data.bin", spec1.IdentifiedCallStacks[0].Context.Path)

	// Second flush with 10 literal paths must be subsumed by /tmp/work/*/data.bin.
	combined := append([]softwarecomposition.IdentifiedCallStack{}, spec1.IdentifiedCallStacks...)
	for i := 0; i < 10; i++ {
		combined = append(combined, makeStack(fmt.Sprintf("/tmp/work/job-99/shard-%02d/data.bin", i)))
	}
	spec2 := DeflateContainerProfileSpec(softwarecomposition.ContainerProfileSpec{
		IdentifiedCallStacks: combined,
		CallStackSymbols:     syms,
	}, nil, settings)
	require.Len(t, spec2.IdentifiedCallStacks, 1)
	assert.Equal(t, "/tmp/work/*/data.bin", spec2.IdentifiedCallStacks[0].Context.Path)
}

func TestDeflateContainerProfileSpec_PreservesNonHTTPEndpoints(t *testing.T) {
	settings := dynamicpathdetector.DefaultCollapseSettings()
	makeEP := func(id, ep string) softwarecomposition.IdentifiedCallStack {
		return softwarecomposition.IdentifiedCallStack{
			CallID: softwarecomposition.CallID(id),
			CallStack: softwarecomposition.CallStack{
				Root: softwarecomposition.CallStackNode{
					Children: []softwarecomposition.CallStackNode{
						{Frame: softwarecomposition.StackFrame{FileID: "sym:1", Lineno: "1"}},
					},
				},
			},
			Context: &softwarecomposition.CallStackContext{
				Syscall:  "connect",
				Endpoint: ep,
			},
		}
	}

	nonHTTP := []string{
		"https://a.example.com:8443/v1/items",
		"https://b.example.com:8443/v1/items",
		"/var/run/docker.sock",
		"10.0.0.0/24",
	}
	stacks := make([]softwarecomposition.IdentifiedCallStack, 0, len(nonHTTP)+dynamicpathdetector.EndpointDynamicThreshold+5)
	for i, ep := range nonHTTP {
		stacks = append(stacks, makeEP(fmt.Sprintf("cid-nonhttp-%d", i), ep))
	}
	for i := 0; i < dynamicpathdetector.EndpointDynamicThreshold+5; i++ {
		stacks = append(stacks, makeEP("cid-http", fmt.Sprintf(":8080/users/%d", i)))
	}

	deflated := DeflateContainerProfileSpec(softwarecomposition.ContainerProfileSpec{
		IdentifiedCallStacks: stacks,
	}, nil, settings)

	gotEndpoints := make(map[string]bool)
	for _, s := range deflated.IdentifiedCallStacks {
		if s.Context != nil {
			gotEndpoints[s.Context.Endpoint] = true
		}
	}
	for _, ep := range nonHTTP {
		assert.True(t, gotEndpoints[ep], "expected non-HTTP endpoint %q preserved, got %v", ep, gotEndpoints)
	}
	assert.True(t, gotEndpoints[":8080/users/"+dynamicpathdetector.DynamicIdentifier], "expected HTTP-style endpoint collapsed, got %v", gotEndpoints)
}

func TestMergeContainerProfileTS_RejectedStackDoesNotStarveLaterStacks(t *testing.T) {
	const existingCount = softwarecomposition.MaxCallStackSymbols - 8 // 2040
	baseSyms := make(map[string]softwarecomposition.CallStackSymbol, existingCount)
	for i := 0; i < existingCount; i++ {
		baseSyms[fmt.Sprintf("sym:%032d", i)] = softwarecomposition.CallStackSymbol{FunctionName: fmt.Sprintf("existing.%d", i)}
	}
	base := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default"},
		Spec:       softwarecomposition.ContainerProfileSpec{CallStackSymbols: baseSyms},
	}

	// TS chunk 1: stack needs 12 new symbols (2040 + 12 > 2048 -> rejected).
	ts1Syms := make(map[string]softwarecomposition.CallStackSymbol, 12)
	var ts1Children []softwarecomposition.CallStackNode
	for i := 0; i < 12; i++ {
		k := fmt.Sprintf("sym:rej-%028d", i)
		ts1Syms[k] = softwarecomposition.CallStackSymbol{FunctionName: fmt.Sprintf("rej.%d", i)}
		ts1Children = append(ts1Children, softwarecomposition.CallStackNode{Frame: softwarecomposition.StackFrame{FileID: k}})
	}
	ts1 := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "app-ts1", Namespace: "default"},
		Spec: softwarecomposition.ContainerProfileSpec{
			CallStackSymbols: ts1Syms,
			IdentifiedCallStacks: []softwarecomposition.IdentifiedCallStack{
				{CallID: "cid-rejected", CallStack: softwarecomposition.CallStack{Root: softwarecomposition.CallStackNode{Children: ts1Children}}},
			},
		},
	}
	mergeContainerProfileTS(base, ts1)
	assert.Len(t, base.Spec.CallStackSymbols, existingCount, "rejected stack must not leak orphaned symbols")
	assert.Empty(t, base.Spec.IdentifiedCallStacks)

	// TS chunk 2: stack needs 5 new symbols (2040 + 5 <= 2048 -> admitted!).
	ts2Syms := make(map[string]softwarecomposition.CallStackSymbol, 5)
	var ts2Children []softwarecomposition.CallStackNode
	for i := 0; i < 5; i++ {
		k := fmt.Sprintf("sym:ok-%029d", i)
		ts2Syms[k] = softwarecomposition.CallStackSymbol{FunctionName: fmt.Sprintf("ok.%d", i)}
		ts2Children = append(ts2Children, softwarecomposition.CallStackNode{Frame: softwarecomposition.StackFrame{FileID: k}})
	}
	ts2 := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "app-ts2", Namespace: "default"},
		Spec: softwarecomposition.ContainerProfileSpec{
			CallStackSymbols: ts2Syms,
			IdentifiedCallStacks: []softwarecomposition.IdentifiedCallStack{
				{CallID: "cid-ok", CallStack: softwarecomposition.CallStack{Root: softwarecomposition.CallStackNode{Children: ts2Children}}},
			},
		},
	}
	mergeContainerProfileTS(base, ts2)
	assert.Len(t, base.Spec.CallStackSymbols, existingCount+5)
	require.Len(t, base.Spec.IdentifiedCallStacks, 1)
	assert.Equal(t, softwarecomposition.CallID("cid-ok"), base.Spec.IdentifiedCallStacks[0].CallID)
}

func TestContainerProfile_CallStackSymbols_SMDConversion(t *testing.T) {
	parser := generatedProfileParser(t)
	spec := map[string]interface{}{
		"callStackSymbols": map[string]interface{}{
			"sym:00000000000000000000000000000001": map[string]interface{}{
				"frameType":    "hotspot",
				"functionName": "com.example.ConfigReader.readConfig",
				"sourceFile":   "ConfigReader.java",
			},
		},
		"identifiedCallStacks": []interface{}{
			map[string]interface{}{
				"callID": "cid-1",
				"callStack": map[string]interface{}{
					"root": map[string]interface{}{
						"frame": map[string]interface{}{
							"fileID":    "sym:00000000000000000000000000000001",
							"lineno":    "42",
							"frameType": int64(1),
						},
					},
				},
				"context": map[string]interface{}{
					"syscall":   "openat",
					"path":      "/etc/app/config.yaml",
					"openFlags": []interface{}{"O_RDONLY", "O_CLOEXEC"},
					"netProto":  "tcp",
					"endpoint":  "10.0.0.1:443",
				},
			},
		},
	}

	value, err := parser.Type(v1beta1.ContainerProfile{}.OpenAPIModelName()).FromUnstructured(profileWithSpec(spec))
	require.NoError(t, err)
	assert.Equal(t, profileWithSpec(spec), value.AsValue().Unstructured())
}
