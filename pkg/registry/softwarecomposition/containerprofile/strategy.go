package containerprofile

import (
	"context"
	"fmt"
	"regexp"
	"sort"

	"github.com/kubescape/go-logger"
	logHelpers "github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/instanceidhandler/v1/helpers"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation/field"
	"k8s.io/apiserver/pkg/registry/generic"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/apiserver/pkg/storage/names"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition"
	"github.com/kubescape/storage/pkg/registry/file/networkmatch"
	"github.com/kubescape/storage/pkg/registry/softwarecomposition/common"
	"github.com/kubescape/storage/pkg/utils"
)

// NewStrategy creates and returns a ContainerProfileStrategy instance
func NewStrategy(typer runtime.ObjectTyper) ContainerProfileStrategy {
	return ContainerProfileStrategy{typer, names.SimpleNameGenerator}
}

// GetAttrs returns labels.Set, fields.Set, and error in case the given runtime.Object is not a ContainerProfile
func GetAttrs(obj runtime.Object) (labels.Set, fields.Set, error) {
	apiserver, ok := obj.(*softwarecomposition.ContainerProfile)
	if !ok {
		return nil, nil, fmt.Errorf("given object is not an ContainerProfile")
	}
	return apiserver.ObjectMeta.Labels, SelectableFields(apiserver), nil
}

// MatchContainerProfile is the filter used by the generic etcd backend to watch events
// from etcd to clients of the apiserver only interested in specific labels/fields.
func MatchContainerProfile(label labels.Selector, field fields.Selector) storage.SelectionPredicate {
	return storage.SelectionPredicate{
		Label:    label,
		Field:    field,
		GetAttrs: GetAttrs,
	}
}

// SelectableFields returns a field set that represents the object.
func SelectableFields(obj *softwarecomposition.ContainerProfile) fields.Set {
	return generic.ObjectMetaFieldsSet(&obj.ObjectMeta, true)
}

type ContainerProfileStrategy struct {
	runtime.ObjectTyper
	names.NameGenerator
}

func (ContainerProfileStrategy) NamespaceScoped() bool {
	return true
}

func (ContainerProfileStrategy) PrepareForCreate(_ context.Context, _ runtime.Object) {
}

func (ContainerProfileStrategy) PrepareForUpdate(_ context.Context, obj, old runtime.Object) {
	newCP := obj.(*softwarecomposition.ContainerProfile)
	oldCP := old.(*softwarecomposition.ContainerProfile)

	// A container profile that is marked as completed is immutable: reset any
	// incoming update to the stored object. (User-authored profiles carry no
	// lifecycle annotations, so they are never caught by this guard and stay
	// editable.) The deleted ApplicationProfile/NetworkNeighborhood strategies
	// enforced the same contract at this boundary.
	if common.IsComplete(oldCP.Annotations, newCP.Annotations) {
		logger.L().Debug("container profile is marked as completed, rejecting update",
			logHelpers.String("name", oldCP.Name),
			logHelpers.String("namespace", oldCP.Namespace))
		*newCP = *oldCP // reset the new object to the old object
		return
	}

	// completion status cannot be transitioned from 'complete' -> 'partial'
	// in such case, we reject status updates
	if oldCP.Annotations[helpers.CompletionMetadataKey] == helpers.Full && newCP.Annotations[helpers.CompletionMetadataKey] == helpers.Partial {
		logger.L().Debug("container profile completion status cannot be transitioned from 'complete' to 'partial', rejecting status updates",
			logHelpers.String("name", oldCP.Name),
			logHelpers.String("namespace", oldCP.Namespace))

		newCP.Annotations[helpers.CompletionMetadataKey] = helpers.Full

		if v, ok := oldCP.Annotations[helpers.StatusMetadataKey]; ok {
			newCP.Annotations[helpers.StatusMetadataKey] = v
		} else {
			delete(newCP.Annotations, helpers.StatusMetadataKey)
		}
	}
}

func (ContainerProfileStrategy) Validate(_ context.Context, obj runtime.Object) field.ErrorList {
	cp := obj.(*softwarecomposition.ContainerProfile)

	allErrors := field.ErrorList{}

	if err := utils.ValidateCompletionAnnotation(cp.Annotations); err != nil {
		allErrors = append(allErrors, err)
	}

	if err := utils.ValidateStatusAnnotation(cp.Annotations); err != nil {
		allErrors = append(allErrors, err)
	}

	allErrors = append(allErrors, utils.ValidateProfileScopeAnnotations(cp.Annotations)...)

	allErrors = append(allErrors, validateNetworkProfileEntries(&cp.Spec)...)
	allErrors = append(allErrors, validateCallStackEntries(&cp.Spec)...)

	return allErrors
}

// validateNetworkProfileEntries walks every NetworkNeighbor in the spec and
// validates each IPAddresses[] and DNSNames[] entry against the wildcard token
// grammar (see pkg/registry/file/networkmatch).
//
// This is the admission-time defence; runtime matchers also tolerate malformed
// entries so a misconfigured profile doesn't kill the detection path entirely.
func validateNetworkProfileEntries(spec *softwarecomposition.ContainerProfileSpec) field.ErrorList {
	var errs field.ErrorList
	specPath := field.NewPath("spec")
	errs = append(errs, validateNeighborList(specPath.Child("ingress"), spec.Ingress)...)
	errs = append(errs, validateNeighborList(specPath.Child("egress"), spec.Egress)...)
	// User-authored multi-container documents carry per-container subtype
	// groups; validate their network entries with the same grammar. Ordered
	// slice rather than a map: Go map iteration is non-deterministic, and
	// admission errors flow back to clients via the apiserver - stable
	// ordering keeps error messages reproducible.
	groups := []struct {
		name  string
		items []softwarecomposition.ContainerProfileContainer
	}{
		{name: "containers", items: spec.Containers},
		{name: "initContainers", items: spec.InitContainers},
		{name: "ephemeralContainers", items: spec.EphemeralContainers},
	}
	for _, g := range groups {
		groupPath := specPath.Child(g.name)
		for ci, c := range g.items {
			containerPath := groupPath.Index(ci)
			errs = append(errs, validateNeighborList(containerPath.Child("ingress"), c.Ingress)...)
			errs = append(errs, validateNeighborList(containerPath.Child("egress"), c.Egress)...)
		}
	}
	return errs
}

func validateNeighborList(parent *field.Path, list []softwarecomposition.NetworkNeighbor) field.ErrorList {
	var errs field.ErrorList
	for ni, n := range list {
		nPath := parent.Index(ni)
		ipsPath := nPath.Child("ipAddresses")
		for ei, e := range n.IPAddresses {
			if err := networkmatch.ValidateIPEntry(e); err != nil {
				errs = append(errs, field.Invalid(ipsPath.Index(ei), e, err.Error()))
			}
		}
		// Deprecated singular IPAddress is still accepted; validate it too
		// so malformed values can't slip past admission via the old form.
		if n.IPAddress != "" {
			if err := networkmatch.ValidateIPEntry(n.IPAddress); err != nil {
				errs = append(errs, field.Invalid(nPath.Child("ipAddress"), n.IPAddress, err.Error()))
			}
		}
		dnsPath := nPath.Child("dnsNames")
		for ei, e := range n.DNSNames {
			if err := networkmatch.ValidateDNSEntry(e); err != nil {
				errs = append(errs, field.Invalid(dnsPath.Index(ei), e, err.Error()))
			}
		}
		// Deprecated singular DNS is still accepted; validate it too,
		// mirroring the IPAddress pattern above.
		if n.DNS != "" {
			if err := networkmatch.ValidateDNSEntry(n.DNS); err != nil {
				errs = append(errs, field.Invalid(nPath.Child("dns"), n.DNS, err.Error()))
			}
		}
	}
	return errs
}

// WarningsOnCreate returns warnings for the creation of the given object.
func (ContainerProfileStrategy) WarningsOnCreate(_ context.Context, _ runtime.Object) []string {
	return nil
}

func (ContainerProfileStrategy) AllowCreateOnUpdate(_ context.Context) bool {
	return false
}

func (ContainerProfileStrategy) AllowUnconditionalUpdate(_ context.Context) bool {
	return false
}

func (ContainerProfileStrategy) Canonicalize(_ runtime.Object) {
}

func (ContainerProfileStrategy) ValidateUpdate(_ context.Context, obj, _ runtime.Object) field.ErrorList {
	cp := obj.(*softwarecomposition.ContainerProfile)

	allErrors := field.ErrorList{}

	if err := utils.ValidateCompletionAnnotation(cp.Annotations); err != nil {
		allErrors = append(allErrors, err)
	}

	if err := utils.ValidateStatusAnnotation(cp.Annotations); err != nil {
		allErrors = append(allErrors, err)
	}

	allErrors = append(allErrors, utils.ValidateProfileScopeAnnotations(cp.Annotations)...)

	allErrors = append(allErrors, validateNetworkProfileEntries(&cp.Spec)...)
	allErrors = append(allErrors, validateCallStackEntries(&cp.Spec)...)

	return allErrors
}

var validFrameTypeRe = regexp.MustCompile(`^[a-z0-9_-]+$`)

const (
	maxSymbolKeyLen     = 256
	maxFunctionNameLen  = 1024
	maxSourceFileLen    = 1024
	maxFrameTypeLen     = 64
	maxContextSyscall   = 64
	maxContextPath      = 4096
	maxContextNetProto  = 32
	maxContextEndpoint  = 1024
	maxContextOpenFlags = 32
	maxOpenFlagLen      = 64
	maxCallIDLen        = 256
	maxCallStackDepth   = 256
	maxCallStackNodes   = 4096
	maxFileIDLen        = 256
	maxLinenoLen        = 64
)

// validateCallStackEntries validates CallStackSymbols and CallStackContext
// fields on the flat spec and every container subtype group.
func validateCallStackEntries(spec *softwarecomposition.ContainerProfileSpec) field.ErrorList {
	var errs field.ErrorList
	specPath := field.NewPath("spec")
	errs = append(errs, validateCallStackSymbolsMap(specPath.Child("callStackSymbols"), spec.CallStackSymbols)...)
	errs = append(errs, validateCallStackContexts(specPath.Child("identifiedCallStacks"), spec.IdentifiedCallStacks)...)
	groups := []struct {
		name  string
		items []softwarecomposition.ContainerProfileContainer
	}{
		{name: "containers", items: spec.Containers},
		{name: "initContainers", items: spec.InitContainers},
		{name: "ephemeralContainers", items: spec.EphemeralContainers},
	}
	for _, g := range groups {
		groupPath := specPath.Child(g.name)
		for ci, c := range g.items {
			errs = append(errs, validateCallStackSymbolsMap(groupPath.Index(ci).Child("callStackSymbols"), c.CallStackSymbols)...)
			errs = append(errs, validateCallStackContexts(groupPath.Index(ci).Child("identifiedCallStacks"), c.IdentifiedCallStacks)...)
		}
	}
	return errs
}

func validateCallStackSymbolsMap(p *field.Path, symbols map[string]softwarecomposition.CallStackSymbol) field.ErrorList {
	var errs field.ErrorList
	if len(symbols) > softwarecomposition.MaxCallStackSymbols {
		errs = append(errs, field.TooMany(p, len(symbols), softwarecomposition.MaxCallStackSymbols))
	}
	keys := make([]string, 0, len(symbols))
	for k := range symbols {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		sym := symbols[k]
		if k == "" {
			errs = append(errs, field.Invalid(p.Key(""), "", "callStackSymbols key must not be empty"))
			continue
		}
		kp := p.Key(k)
		if len(k) > maxSymbolKeyLen {
			errs = append(errs, field.TooLong(kp, k, maxSymbolKeyLen))
		}
		if len(sym.FunctionName) > maxFunctionNameLen {
			errs = append(errs, field.TooLong(kp.Child("functionName"), sym.FunctionName, maxFunctionNameLen))
		}
		if len(sym.SourceFile) > maxSourceFileLen {
			errs = append(errs, field.TooLong(kp.Child("sourceFile"), sym.SourceFile, maxSourceFileLen))
		}
		if len(sym.FrameType) > maxFrameTypeLen {
			errs = append(errs, field.TooLong(kp.Child("frameType"), sym.FrameType, maxFrameTypeLen))
		} else if sym.FrameType != "" && !validFrameTypeRe.MatchString(sym.FrameType) {
			errs = append(errs, field.Invalid(kp.Child("frameType"), sym.FrameType, "frameType must match ^[a-z0-9_-]+$"))
		}
	}
	return errs
}

func validateCallStackNodeTree(p *field.Path, root softwarecomposition.CallStackNode) field.ErrorList {
	var errs field.ErrorList
	nodes := 0
	depthReported := false
	nodesReported := false
	var walk func(np *field.Path, n softwarecomposition.CallStackNode, depth int)
	walk = func(np *field.Path, n softwarecomposition.CallStackNode, depth int) {
		if depthReported || nodesReported {
			return
		}
		nodes++
		if nodes > maxCallStackNodes {
			errs = append(errs, field.TooMany(p, nodes, maxCallStackNodes))
			nodesReported = true
			return
		}
		if depth > maxCallStackDepth {
			errs = append(errs, field.Invalid(np, depth, "callStack depth must not exceed 256"))
			depthReported = true
			return
		}
		if len(n.Frame.FileID) > maxFileIDLen {
			errs = append(errs, field.TooLong(np.Child("frame").Child("fileID"), n.Frame.FileID, maxFileIDLen))
		}
		if len(n.Frame.Lineno) > maxLinenoLen {
			errs = append(errs, field.TooLong(np.Child("frame").Child("lineno"), n.Frame.Lineno, maxLinenoLen))
		}
		childrenPath := np.Child("children")
		for ci, child := range n.Children {
			walk(childrenPath.Index(ci), child, depth+1)
			if depthReported || nodesReported {
				return
			}
		}
	}
	walk(p, root, 0)
	return errs
}

func validateCallStackContexts(p *field.Path, stacks []softwarecomposition.IdentifiedCallStack) field.ErrorList {
	var errs field.ErrorList
	for i, s := range stacks {
		sp := p.Index(i)
		if len(s.CallID) > maxCallIDLen {
			errs = append(errs, field.TooLong(sp.Child("callID"), string(s.CallID), maxCallIDLen))
		}
		errs = append(errs, validateCallStackNodeTree(sp.Child("callStack").Child("root"), s.CallStack.Root)...)
		ctx := s.Context
		if ctx == nil {
			continue
		}
		cp := sp.Child("context")
		if len(ctx.Syscall) > maxContextSyscall {
			errs = append(errs, field.TooLong(cp.Child("syscall"), ctx.Syscall, maxContextSyscall))
		}
		if len(ctx.Path) > maxContextPath {
			errs = append(errs, field.TooLong(cp.Child("path"), ctx.Path, maxContextPath))
		}
		if len(ctx.NetProto) > maxContextNetProto {
			errs = append(errs, field.TooLong(cp.Child("netProto"), ctx.NetProto, maxContextNetProto))
		}
		if len(ctx.Endpoint) > maxContextEndpoint {
			errs = append(errs, field.TooLong(cp.Child("endpoint"), ctx.Endpoint, maxContextEndpoint))
		}
		if len(ctx.OpenFlags) > maxContextOpenFlags {
			errs = append(errs, field.TooMany(cp.Child("openFlags"), len(ctx.OpenFlags), maxContextOpenFlags))
		}
		seenFlags := make(map[string]struct{}, len(ctx.OpenFlags))
		for fi, flag := range ctx.OpenFlags {
			fp := cp.Child("openFlags").Index(fi)
			if flag == "" {
				errs = append(errs, field.Invalid(fp, flag, "openFlags entry must not be empty"))
				continue
			}
			if len(flag) > maxOpenFlagLen {
				errs = append(errs, field.TooLong(fp, flag, maxOpenFlagLen))
			}
			if _, dup := seenFlags[flag]; dup {
				errs = append(errs, field.Duplicate(fp, flag))
			}
			seenFlags[flag] = struct{}{}
		}
	}
	return errs
}

// WarningsOnUpdate returns warnings for the given update.
func (ContainerProfileStrategy) WarningsOnUpdate(_ context.Context, _, _ runtime.Object) []string {
	return nil
}
