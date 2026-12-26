package containerprofile

// Admission-boundary tests for the restored ContainerProfile strategy
// behaviour: completed-profile immutability, complete->partial transition
// rejection, and network entry grammar validation. The deleted
// ApplicationProfile/NetworkNeighborhood strategies enforced these contracts;
// their removal left Validate/ValidateUpdate/PrepareForUpdate as no-ops.

import (
	"context"
	"strings"
	"testing"

	"github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition"
)

func completedProfile() *softwarecomposition.ContainerProfile {
	return &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "replicaset-nginx-aaaa-nginx-1111-2222",
			Namespace: "default",
			Annotations: map[string]string{
				helpers.StatusMetadataKey:     helpers.Completed,
				helpers.CompletionMetadataKey: helpers.Full,
			},
		},
		Spec: softwarecomposition.ContainerProfileSpec{
			Syscalls: []string{"read"},
		},
	}
}

func TestPrepareForUpdate_CompletedProfileIsImmutable(t *testing.T) {
	s := NewStrategy(nil)
	old := completedProfile()

	updated := old.DeepCopy()
	updated.Spec.Syscalls = append(updated.Spec.Syscalls, "ptrace")
	updated.Labels = map[string]string{"tampered": "yes"}

	s.PrepareForUpdate(context.TODO(), updated, old)

	assert.Equal(t, old, updated,
		"an update to a completed profile must be reset to the stored object")
}

func TestPrepareForUpdate_CompleteToPartialRejected(t *testing.T) {
	s := NewStrategy(nil)
	old := completedProfile()
	// Only the completion annotation is Full; status differs so the
	// completed-immutability guard does not trigger and the transition
	// guard is exercised on its own.
	old.Annotations[helpers.StatusMetadataKey] = helpers.Learning

	updated := old.DeepCopy()
	updated.Annotations[helpers.CompletionMetadataKey] = helpers.Partial
	updated.Annotations[helpers.StatusMetadataKey] = helpers.Learning

	s.PrepareForUpdate(context.TODO(), updated, old)

	assert.Equal(t, helpers.Full, updated.Annotations[helpers.CompletionMetadataKey],
		"completion must not transition from complete to partial")
	assert.Equal(t, helpers.Learning, updated.Annotations[helpers.StatusMetadataKey],
		"status must be restored from the stored object")
}

func TestPrepareForUpdate_AuthoredProfileStaysEditable(t *testing.T) {
	s := NewStrategy(nil)
	// User-authored profiles carry no lifecycle annotations, so neither
	// guard applies and edits go through.
	old := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "redis-client", Namespace: "redis"},
		Spec: softwarecomposition.ContainerProfileSpec{
			Syscalls: []string{"read"},
		},
	}

	updated := old.DeepCopy()
	updated.Spec.Syscalls = append(updated.Spec.Syscalls, "write")
	want := updated.DeepCopy()

	s.PrepareForUpdate(context.TODO(), updated, old)

	assert.Equal(t, want, updated, "authored profile edits must not be reset")
}

func TestValidate_RejectsMalformedNetworkEntries(t *testing.T) {
	s := NewStrategy(nil)
	cp := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "default"},
		Spec: softwarecomposition.ContainerProfileSpec{
			Ingress: []softwarecomposition.NetworkNeighbor{
				{
					Identifier:  "bad-ip",
					IPAddresses: []string{"999.999.1.2"},
				},
			},
			Egress: []softwarecomposition.NetworkNeighbor{
				{
					Identifier: "bad-dns",
					DNSNames:   []string{"foo..bar"},
				},
				{
					Identifier: "bad-legacy-ip",
					IPAddress:  "not-an-ip",
				},
			},
		},
	}

	errs := s.Validate(context.TODO(), cp)
	require.Len(t, errs, 3)
	fieldsSeen := []string{errs[0].Field, errs[1].Field, errs[2].Field}
	assert.Contains(t, fieldsSeen, "spec.ingress[0].ipAddresses[0]")
	assert.Contains(t, fieldsSeen, "spec.egress[0].dnsNames[0]")
	assert.Contains(t, fieldsSeen, "spec.egress[1].ipAddress")

	// ValidateUpdate applies the same grammar.
	updErrs := s.ValidateUpdate(context.TODO(), cp, completedProfile())
	assert.Len(t, updErrs, 3)
}

func TestValidate_WalksContainerSubtypeGroups(t *testing.T) {
	s := NewStrategy(nil)
	cp := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "mc", Namespace: "default"},
		Spec: softwarecomposition.ContainerProfileSpec{
			Containers: []softwarecomposition.ContainerProfileContainer{
				{Name: "app", Egress: []softwarecomposition.NetworkNeighbor{
					{Identifier: "ok", DNSNames: []string{"db.example.com."}},
				}},
			},
			InitContainers: []softwarecomposition.ContainerProfileContainer{
				{Name: "setup", Egress: []softwarecomposition.NetworkNeighbor{
					{Identifier: "bad", DNSNames: []string{"foo..bar"}},
				}},
			},
			EphemeralContainers: []softwarecomposition.ContainerProfileContainer{
				{Name: "debug", Ingress: []softwarecomposition.NetworkNeighbor{
					{Identifier: "bad-ip", IPAddresses: []string{"not-an-ip"}},
				}},
			},
		},
	}

	errs := s.Validate(context.TODO(), cp)
	require.Len(t, errs, 2)
	fieldsSeen := []string{errs[0].Field, errs[1].Field}
	assert.Contains(t, fieldsSeen, "spec.initContainers[0].egress[0].dnsNames[0]")
	assert.Contains(t, fieldsSeen, "spec.ephemeralContainers[0].ingress[0].ipAddresses[0]")
}

func TestValidate_AcceptsWildcardGrammar(t *testing.T) {
	s := NewStrategy(nil)
	cp := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "default"},
		Spec: softwarecomposition.ContainerProfileSpec{
			Ingress: []softwarecomposition.NetworkNeighbor{
				{Identifier: "any", IPAddresses: []string{"*", "10.0.0.0/8", "10.1.2.3"}},
			},
			Egress: []softwarecomposition.NetworkNeighbor{
				{Identifier: "dns", DNSNames: []string{"*.example.com.", "kube-dns.kube-system.svc.cluster.local."}},
			},
		},
	}
	assert.Empty(t, s.Validate(context.TODO(), cp))
}

func TestValidate_RejectsInvalidLifecycleAnnotations(t *testing.T) {
	s := NewStrategy(nil)
	cp := completedProfile()
	cp.Annotations[helpers.CompletionMetadataKey] = "half-done"
	cp.Annotations[helpers.StatusMetadataKey] = "sort-of-ready"

	errs := s.Validate(context.TODO(), cp)
	assert.Len(t, errs, 2, "invalid completion and status annotation values must both be rejected")
}

func TestValidate_RejectsEmptyCallStackSymbolKey(t *testing.T) {
	s := NewStrategy(nil)
	cp := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "default"},
		Spec: softwarecomposition.ContainerProfileSpec{
			CallStackSymbols: map[string]softwarecomposition.CallStackSymbol{
				"": {FrameType: "hotspot", FunctionName: "com.example.ConfigReader.readConfig"},
			},
			InitContainers: []softwarecomposition.ContainerProfileContainer{
				{
					Name: "init",
					CallStackSymbols: map[string]softwarecomposition.CallStackSymbol{
						"": {FrameType: "native", FunctionName: "openat"},
					},
				},
			},
			EphemeralContainers: []softwarecomposition.ContainerProfileContainer{
				{
					Name: "debug",
					CallStackSymbols: map[string]softwarecomposition.CallStackSymbol{
						"": {FrameType: "go", FunctionName: "os.Open"},
					},
				},
			},
		},
	}

	errs := s.Validate(context.TODO(), cp)
	require.Len(t, errs, 3)
	fieldsSeen := []string{errs[0].Field, errs[1].Field, errs[2].Field}
	assert.Contains(t, fieldsSeen, "spec.callStackSymbols[]")
	assert.Contains(t, fieldsSeen, "spec.initContainers[0].callStackSymbols[]")
	assert.Contains(t, fieldsSeen, "spec.ephemeralContainers[0].callStackSymbols[]")
}

func TestValidate_RejectsTooManyCallStackSymbols(t *testing.T) {
	s := NewStrategy(nil)
	symbols := make(map[string]softwarecomposition.CallStackSymbol, softwarecomposition.MaxCallStackSymbols+1)
	for i := 0; i <= softwarecomposition.MaxCallStackSymbols; i++ {
		symbols[string(rune('a'+(i%26)))+string(rune('0'+(i/26)))] = softwarecomposition.CallStackSymbol{
			FrameType: "native",
		}
	}
	cp := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "default"},
		Spec: softwarecomposition.ContainerProfileSpec{
			CallStackSymbols: symbols,
		},
	}

	errs := s.Validate(context.TODO(), cp)
	require.Len(t, errs, 1)
	assert.Equal(t, "spec.callStackSymbols", errs[0].Field)
	assert.Len(t, s.ValidateUpdate(context.TODO(), cp, cp), 1)
}

func TestValidate_RejectsInvalidCallStackFields(t *testing.T) {
	s := NewStrategy(nil)
	cp := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "default"},
		Spec: softwarecomposition.ContainerProfileSpec{
			CallStackSymbols: map[string]softwarecomposition.CallStackSymbol{
				"sym:01": {
					FrameType:    "INVALID TYPE!",
					FunctionName: strings.Repeat("a", maxFunctionNameLen+1),
					SourceFile:   strings.Repeat("b", maxSourceFileLen+1),
				},
			},
			IdentifiedCallStacks: []softwarecomposition.IdentifiedCallStack{
				{
					CallID: "cid-1",
					Context: &softwarecomposition.CallStackContext{
						Syscall:   strings.Repeat("s", maxContextSyscall+1),
						Path:      strings.Repeat("p", maxContextPath+1),
						NetProto:  strings.Repeat("n", maxContextNetProto+1),
						Endpoint:  strings.Repeat("e", maxContextEndpoint+1),
						OpenFlags: []string{""},
					},
				},
			},
		},
	}

	errs := s.Validate(context.TODO(), cp)
	assert.Len(t, errs, 8)
}

func TestValidate_CallStackSymbolsDeterministicErrorsAndTreeBounds(t *testing.T) {
	s := NewStrategy(nil)
	cp := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "default"},
		Spec: softwarecomposition.ContainerProfileSpec{
			CallStackSymbols: map[string]softwarecomposition.CallStackSymbol{
				"sym:z": {FrameType: "BAD!"},
				"sym:a": {FrameType: "BAD!"},
				"sym:m": {FrameType: "BAD!"},
			},
		},
	}
	baseline := s.Validate(context.TODO(), cp)
	require.Len(t, baseline, 3)
	for i := 0; i < 50; i++ {
		got := s.Validate(context.TODO(), cp)
		require.Len(t, got, 3)
		for j := range got {
			assert.Equal(t, baseline[j].Field, got[j].Field)
		}
	}

	// Build a linear tree exceeding maxCallStackDepth (256).
	node := softwarecomposition.CallStackNode{Frame: softwarecomposition.StackFrame{FileID: "sym:leaf"}}
	for i := 0; i < maxCallStackDepth+20; i++ {
		node = softwarecomposition.CallStackNode{
			Frame:    softwarecomposition.StackFrame{FileID: "sym:n"},
			Children: []softwarecomposition.CallStackNode{node},
		}
	}
	badTreeCP := &softwarecomposition.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "p", Namespace: "default"},
		Spec: softwarecomposition.ContainerProfileSpec{
			IdentifiedCallStacks: []softwarecomposition.IdentifiedCallStack{
				{
					CallID:    softwarecomposition.CallID(strings.Repeat("c", maxCallIDLen+1)),
					CallStack: softwarecomposition.CallStack{Root: node},
					Context: &softwarecomposition.CallStackContext{
						Syscall:   "openat",
						OpenFlags: []string{"O_RDONLY", "O_RDONLY"},
					},
				},
			},
		},
	}
	treeErrs := s.Validate(context.TODO(), badTreeCP)
	var fields []string
	for _, e := range treeErrs {
		fields = append(fields, e.Field)
	}
	assert.Contains(t, fields, "spec.identifiedCallStacks[0].callID")
	assert.Contains(t, fields, "spec.identifiedCallStacks[0].context.openFlags[1]")
	assert.GreaterOrEqual(t, len(treeErrs), 3)
}
