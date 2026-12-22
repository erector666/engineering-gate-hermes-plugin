package shim

import (
	"path/filepath"
	"regexp"
	"strings"
)

// Bounded payload limits. Every operation-specific payload is bounded so a
// hostile caller cannot smuggle unbounded data through the authorization path.
const (
	MaxContentBytes  = 1 << 20 // 1 MiB
	MaxHunks         = 64
	MaxHunkLines     = 4096
	MaxSpecItems     = 256
	MaxSpecString    = 4096
	MaxCommitMessage = 8192
)

// identRe matches a conservative identifier: starts alphanumeric, then
// alphanumerics, dots, underscores, and hyphens. It deliberately excludes
// whitespace, path separators, and shell metacharacters.
var identRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

func validIdent(s string) bool {
	return len(s) <= MaxSpecString && identRe.MatchString(s)
}

// validRelPath reports whether s is a safe repository-relative path: not
// absolute, no ".." escape, no control characters, and cleaned to itself.
func validRelPath(s string) bool {
	if s == "" || len(s) > MaxSpecString {
		return false
	}
	if strings.HasPrefix(s, "/") || filepath.IsAbs(s) {
		return false
	}
	if strings.ContainsAny(s, "\x00\n\r") {
		return false
	}
	// Enforce the documented "cleaned to itself" contract: any redundant
	// separator, "." / ".." component, or traversal that Clean would rewrite
	// makes Clean(s) != s and is rejected here, so a caller cannot smuggle a
	// traversal ("a/../b") or an ambiguous path ("a//b", "a/./b") through.
	clean := filepath.ToSlash(filepath.Clean(s))
	if clean != s {
		return false
	}
	// Even a self-clean "." / ".." / "../x" is not a safe target.
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return false
	}
	return true
}

// containsShellMeta reports whether s contains a shell metacharacter or
// control byte that would let a token be reinterpreted as a command.
func containsShellMeta(s string) bool {
	return strings.ContainsAny(s, ";&|<>$`\n\r\t\x00")
}

// Spec is the operation-specific bounded payload. Exactly one field is set,
// and it must correspond to the request's Operation. Every other field is nil;
// carrying two payloads, or a payload that does not match the operation, is a
// validation error.
type Spec struct {
	WriteFile        *WriteFileSpec        `json:"write_file,omitempty"`
	PatchFile        *PatchFileSpec        `json:"patch_file,omitempty"`
	CreateFile       *CreateFileSpec       `json:"create_file,omitempty"`
	DeleteFile       *DeleteFileSpec       `json:"delete_file,omitempty"`
	GitAdd           *GitAddSpec           `json:"git_add,omitempty"`
	GitCommit        *GitCommitSpec        `json:"git_commit,omitempty"`
	PackageInstall   *PackageInstallSpec   `json:"package_install,omitempty"`
	Build            *BuildSpec            `json:"build,omitempty"`
	Deploy           *DeploySpec           `json:"deploy,omitempty"`
	DBMigration      *DBMigrationSpec      `json:"db_migration,omitempty"`
	ExternalMutation *ExternalMutationSpec `json:"external_mutation,omitempty"`
}

// WriteFileSpec writes Content to the canonical path with an optional mode.
type WriteFileSpec struct {
	Mode    uint32 `json:"mode,omitempty"`
	Content []byte `json:"content"`
}

// PatchFileSpec applies a bounded set of line hunks to the canonical path.
type PatchFileSpec struct {
	Hunks []Hunk `json:"hunks"`
}

// Hunk is a single line-range replacement within a patch.
type Hunk struct {
	StartLine int      `json:"start_line"`
	Lines     []string `json:"lines"`
}

// CreateFileSpec creates the canonical path (fails if it already exists).
type CreateFileSpec struct {
	Mode    uint32 `json:"mode,omitempty"`
	Content []byte `json:"content"`
}

// DeleteFileSpec deletes the canonical path.
type DeleteFileSpec struct {
	Recursive bool `json:"recursive,omitempty"`
}

// GitAddSpec stages repository-relative files in the repo at the canonical
// path.
type GitAddSpec struct {
	Files []string `json:"files"`
}

// GitCommitSpec commits staged changes in the repo at the canonical path.
type GitCommitSpec struct {
	Message string `json:"message"`
}

// PackageInstallSpec installs a bounded list of named packages. Names must be
// identifiers — never command fragments.
type PackageInstallSpec struct {
	Packages []string `json:"packages"`
}

// BuildSpec runs a named build profile with bounded arguments. Profile is an
// identifier (a configured build target), and Args are argv elements that must
// contain no shell metacharacters (the concrete executor runs them directly,
// never through a shell).
type BuildSpec struct {
	Profile string   `json:"profile"`
	Args    []string `json:"args,omitempty"`
}

// DeploySpec deploys a named release to a named environment. Both fields are
// identifiers.
type DeploySpec struct {
	Environment string `json:"environment"`
	Release     string `json:"release"`
}

// DBMigrationSpec applies the named migration version under the canonical
// migration directory path.
type DBMigrationSpec struct {
	Version string `json:"version"`
}

// ExternalMutationSpec performs a named action on a named external service
// with a bounded set of key/value parameters. Service and Action are
// identifiers; Params are bounded scalar strings.
type ExternalMutationSpec struct {
	Service string            `json:"service"`
	Action  string            `json:"action"`
	Params  map[string]string `json:"params,omitempty"`
}

// validate checks that exactly one payload is set, that it matches op, and
// that its contents respect the bounds for that operation.
func (s *Spec) validate(op Operation) error {
	if s == nil {
		return newError(CodeInvalidRequest, "spec is required")
	}
	set := 0
	if s.WriteFile != nil {
		set++
	}
	if s.PatchFile != nil {
		set++
	}
	if s.CreateFile != nil {
		set++
	}
	if s.DeleteFile != nil {
		set++
	}
	if s.GitAdd != nil {
		set++
	}
	if s.GitCommit != nil {
		set++
	}
	if s.PackageInstall != nil {
		set++
	}
	if s.Build != nil {
		set++
	}
	if s.Deploy != nil {
		set++
	}
	if s.DBMigration != nil {
		set++
	}
	if s.ExternalMutation != nil {
		set++
	}
	if set == 0 {
		return newErrorf(CodeInvalidRequest, "operation %q requires a matching spec", op)
	}
	if set > 1 {
		return newError(CodeInvalidRequest, "spec must carry exactly one operation payload")
	}

	mismatch := func() error {
		return newErrorf(CodeInvalidRequest, "spec does not match operation %q", op)
	}

	switch op {
	case OpWriteFile:
		if s.WriteFile == nil {
			return mismatch()
		}
		return s.WriteFile.validate()
	case OpPatchFile:
		if s.PatchFile == nil {
			return mismatch()
		}
		return s.PatchFile.validate()
	case OpCreateFile:
		if s.CreateFile == nil {
			return mismatch()
		}
		return s.CreateFile.validate()
	case OpDeleteFile:
		if s.DeleteFile == nil {
			return mismatch()
		}
		return s.DeleteFile.validate()
	case OpGitAdd:
		if s.GitAdd == nil {
			return mismatch()
		}
		return s.GitAdd.validate()
	case OpGitCommit:
		if s.GitCommit == nil {
			return mismatch()
		}
		return s.GitCommit.validate()
	case OpPackageInstall:
		if s.PackageInstall == nil {
			return mismatch()
		}
		return s.PackageInstall.validate()
	case OpBuild:
		if s.Build == nil {
			return mismatch()
		}
		return s.Build.validate()
	case OpDeploy:
		if s.Deploy == nil {
			return mismatch()
		}
		return s.Deploy.validate()
	case OpDBMigration:
		if s.DBMigration == nil {
			return mismatch()
		}
		return s.DBMigration.validate()
	case OpExternalMutation:
		if s.ExternalMutation == nil {
			return mismatch()
		}
		return s.ExternalMutation.validate()
	default:
		return newErrorf(CodeUnknownOperation, "unknown operation %q", op)
	}
}

func (w *WriteFileSpec) validate() error {
	if len(w.Content) > MaxContentBytes {
		return newErrorf(CodeInvalidRequest, "write_file content exceeds %d bytes", MaxContentBytes)
	}
	return nil
}

func (p *PatchFileSpec) validate() error {
	if len(p.Hunks) == 0 || len(p.Hunks) > MaxHunks {
		return newErrorf(CodeInvalidRequest, "patch_file hunks must be 1..%d", MaxHunks)
	}
	for i, h := range p.Hunks {
		if h.StartLine < 1 {
			return newErrorf(CodeInvalidRequest, "hunk %d: start_line must be >= 1", i)
		}
		if len(h.Lines) == 0 || len(h.Lines) > MaxHunkLines {
			return newErrorf(CodeInvalidRequest, "hunk %d: lines must be 1..%d", i, MaxHunkLines)
		}
		for j, ln := range h.Lines {
			if len(ln) > MaxSpecString {
				return newErrorf(CodeInvalidRequest, "hunk %d line %d exceeds %d bytes", i, j, MaxSpecString)
			}
		}
	}
	return nil
}

func (c *CreateFileSpec) validate() error {
	if len(c.Content) > MaxContentBytes {
		return newErrorf(CodeInvalidRequest, "create_file content exceeds %d bytes", MaxContentBytes)
	}
	return nil
}

func (d *DeleteFileSpec) validate() error {
	return nil
}

func (g *GitAddSpec) validate() error {
	if len(g.Files) == 0 || len(g.Files) > MaxSpecItems {
		return newErrorf(CodeInvalidRequest, "git_add files must be 1..%d", MaxSpecItems)
	}
	for _, f := range g.Files {
		if !validRelPath(f) {
			return newErrorf(CodeInvalidRequest, "git_add file %q is not a safe repository-relative path", f)
		}
	}
	return nil
}

func (g *GitCommitSpec) validate() error {
	if g.Message == "" || len(g.Message) > MaxCommitMessage {
		return newErrorf(CodeInvalidRequest, "git_commit message must be 1..%d bytes", MaxCommitMessage)
	}
	if strings.ContainsRune(g.Message, '\x00') {
		return newError(CodeInvalidRequest, "git_commit message contains a NUL byte")
	}
	return nil
}

func (p *PackageInstallSpec) validate() error {
	if len(p.Packages) == 0 || len(p.Packages) > MaxSpecItems {
		return newErrorf(CodeInvalidRequest, "package_install packages must be 1..%d", MaxSpecItems)
	}
	for _, pkg := range p.Packages {
		if !validIdent(pkg) {
			return newErrorf(CodeInvalidRequest, "package %q is not a valid identifier", pkg)
		}
	}
	return nil
}

func (b *BuildSpec) validate() error {
	if !validIdent(b.Profile) {
		return newErrorf(CodeInvalidRequest, "build profile %q is not a valid identifier", b.Profile)
	}
	return validateArgs("build", b.Args)
}

func (d *DeploySpec) validate() error {
	if !validIdent(d.Environment) {
		return newErrorf(CodeInvalidRequest, "deploy environment %q is not a valid identifier", d.Environment)
	}
	if !validIdent(d.Release) {
		return newErrorf(CodeInvalidRequest, "deploy release %q is not a valid identifier", d.Release)
	}
	return nil
}

func (m *DBMigrationSpec) validate() error {
	if !validIdent(m.Version) {
		return newErrorf(CodeInvalidRequest, "db_migration version %q is not a valid identifier", m.Version)
	}
	return nil
}

func (e *ExternalMutationSpec) validate() error {
	if !validIdent(e.Service) {
		return newErrorf(CodeInvalidRequest, "external_mutation service %q is not a valid identifier", e.Service)
	}
	if !validIdent(e.Action) {
		return newErrorf(CodeInvalidRequest, "external_mutation action %q is not a valid identifier", e.Action)
	}
	if len(e.Params) > MaxSpecItems {
		return newErrorf(CodeInvalidRequest, "external_mutation params exceed %d", MaxSpecItems)
	}
	for k, v := range e.Params {
		if !validIdent(k) {
			return newErrorf(CodeInvalidRequest, "external_mutation param key %q is not a valid identifier", k)
		}
		if len(v) > MaxSpecString || strings.ContainsRune(v, '\x00') {
			return newErrorf(CodeInvalidRequest, "external_mutation param %q value out of bounds", k)
		}
	}
	return nil
}

// validateArgs checks argv elements used by the (non-shell) build executor:
// each must be non-empty, bounded, and free of shell metacharacters and
// control bytes.
func validateArgs(what string, args []string) error {
	if len(args) > MaxSpecItems {
		return newErrorf(CodeInvalidRequest, "%s args exceed %d", what, MaxSpecItems)
	}
	for i, a := range args {
		if a == "" {
			return newErrorf(CodeInvalidRequest, "%s arg %d is empty", what, i)
		}
		if len(a) > MaxSpecString {
			return newErrorf(CodeInvalidRequest, "%s arg %d exceeds %d bytes", what, i, MaxSpecString)
		}
		if containsShellMeta(a) {
			return newErrorf(CodeInvalidRequest, "%s arg %d contains a shell metacharacter", what, i)
		}
	}
	return nil
}
