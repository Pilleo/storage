package v1beta1_test

import (
	"bytes"
	"encoding/gob"
	"testing"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/install"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

func sampleV1Beta1ContainerProfile() *v1beta1.ContainerProfile {
	return &v1beta1.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "default"},
		Spec: v1beta1.ContainerProfileSpec{
			CallStackSymbols: map[string]v1beta1.CallStackSymbol{
				"sym:00000000000000000000000000000001": {
					FrameType:    "hotspot",
					FunctionName: "com.example.ConfigReader.readConfig",
					SourceFile:   "ConfigReader.java",
				},
			},
			IdentifiedCallStacks: []v1beta1.IdentifiedCallStack{
				{
					CallID: "cid-1",
					CallStack: v1beta1.CallStack{
						Root: v1beta1.CallStackNode{
							Frame: v1beta1.StackFrame{
								FileID:    "sym:00000000000000000000000000000001",
								Lineno:    "42",
								FrameType: 1,
							},
						},
					},
					Context: &v1beta1.CallStackContext{
						Syscall:   "openat",
						Path:      "/etc/app/config.yaml",
						OpenFlags: []string{"O_CLOEXEC", "O_RDONLY"},
						NetProto:  "tcp",
						Endpoint:  "[::1]:8443",
					},
				},
			},
			InitContainers: []v1beta1.ContainerProfileContainer{
				{
					Name: "init",
					CallStackSymbols: map[string]v1beta1.CallStackSymbol{
						"sym:00000000000000000000000000000002": {
							FrameType:    "native",
							FunctionName: "openat64",
						},
					},
				},
			},
			EphemeralContainers: []v1beta1.ContainerProfileContainer{
				{
					Name: "debug",
					CallStackSymbols: map[string]v1beta1.CallStackSymbol{
						"sym:00000000000000000000000000000003": {
							FrameType:    "go",
							FunctionName: "os.OpenFile",
							SourceFile:   "os/file.go",
						},
					},
				},
			},
		},
	}
}

func TestCallStackSymbols_SchemeConvertRoundTrip(t *testing.T) {
	scheme := runtime.NewScheme()
	install.Install(scheme)

	in := sampleV1Beta1ContainerProfile()
	internal := &softwarecomposition.ContainerProfile{}
	require.NoError(t, scheme.Convert(in, internal, nil))

	out := &v1beta1.ContainerProfile{}
	require.NoError(t, scheme.Convert(internal, out, nil))

	assert.Equal(t, in.Spec.CallStackSymbols, out.Spec.CallStackSymbols)
	assert.Equal(t, in.Spec.IdentifiedCallStacks, out.Spec.IdentifiedCallStacks)
	assert.Equal(t, in.Spec.InitContainers[0].CallStackSymbols, out.Spec.InitContainers[0].CallStackSymbols)
	assert.Equal(t, in.Spec.EphemeralContainers[0].CallStackSymbols, out.Spec.EphemeralContainers[0].CallStackSymbols)
}

func TestCallStackSymbols_ProtobufRoundTrip(t *testing.T) {
	in := sampleV1Beta1ContainerProfile()
	data, err := in.Marshal()
	require.NoError(t, err)

	out := &v1beta1.ContainerProfile{}
	require.NoError(t, out.Unmarshal(data))

	assert.Equal(t, in.Spec.CallStackSymbols, out.Spec.CallStackSymbols)
	assert.Equal(t, in.Spec.IdentifiedCallStacks, out.Spec.IdentifiedCallStacks)
	assert.Equal(t, in.Spec.InitContainers[0].CallStackSymbols, out.Spec.InitContainers[0].CallStackSymbols)
	assert.Equal(t, in.Spec.EphemeralContainers[0].CallStackSymbols, out.Spec.EphemeralContainers[0].CallStackSymbols)
	assert.NotEmpty(t, out.String())
}

func TestCallStackSymbols_ProtobufLegacyUnmarshal(t *testing.T) {
	legacy := &v1beta1.ContainerProfile{
		ObjectMeta: metav1.ObjectMeta{Name: "legacy", Namespace: "default"},
		Spec: v1beta1.ContainerProfileSpec{
			IdentifiedCallStacks: []v1beta1.IdentifiedCallStack{
				{
					CallID: "legacy-cid",
					CallStack: v1beta1.CallStack{
						Root: v1beta1.CallStackNode{
							Frame: v1beta1.StackFrame{FileID: "123", Lineno: "4"},
						},
					},
				},
			},
		},
	}
	data, err := legacy.Marshal()
	require.NoError(t, err)

	out := &v1beta1.ContainerProfile{}
	require.NoError(t, out.Unmarshal(data))
	assert.Empty(t, out.Spec.CallStackSymbols)
	require.Len(t, out.Spec.IdentifiedCallStacks, 1)
	assert.Nil(t, out.Spec.IdentifiedCallStacks[0].Context)
}

func TestCallStackSymbols_GobRoundTrip(t *testing.T) {
	in := sampleV1Beta1ContainerProfile()
	var buf bytes.Buffer
	require.NoError(t, gob.NewEncoder(&buf).Encode(in))

	out := &v1beta1.ContainerProfile{}
	require.NoError(t, gob.NewDecoder(&buf).Decode(out))

	assert.Equal(t, in.Spec.CallStackSymbols, out.Spec.CallStackSymbols)
	assert.Equal(t, in.Spec.IdentifiedCallStacks, out.Spec.IdentifiedCallStacks)
	assert.Equal(t, in.Spec.InitContainers[0].CallStackSymbols, out.Spec.InitContainers[0].CallStackSymbols)
	assert.Equal(t, in.Spec.EphemeralContainers[0].CallStackSymbols, out.Spec.EphemeralContainers[0].CallStackSymbols)
}

func TestCallStackConstantsParity(t *testing.T) {
	assert.Equal(t, softwarecomposition.MaxCallStackSymbols, v1beta1.MaxCallStackSymbols)
	assert.Equal(t, softwarecomposition.MaxContextsPerCallID, v1beta1.MaxContextsPerCallID)
}

func TestCallStackSymbols_ProtobufSizeMatchesMarshal(t *testing.T) {
	in := sampleV1Beta1ContainerProfile()
	data, err := in.Marshal()
	require.NoError(t, err)
	assert.Equal(t, in.Size(), len(data))

	out := &v1beta1.ContainerProfile{}
	require.NoError(t, out.Unmarshal(data))
	assert.Equal(t, in.Spec.CallStackSymbols, out.Spec.CallStackSymbols)
	assert.Equal(t, in.Spec.IdentifiedCallStacks, out.Spec.IdentifiedCallStacks)
	assert.Equal(t, in.Spec.InitContainers[0].CallStackSymbols, out.Spec.InitContainers[0].CallStackSymbols)
	assert.Equal(t, in.Spec.EphemeralContainers[0].CallStackSymbols, out.Spec.EphemeralContainers[0].CallStackSymbols)
}
