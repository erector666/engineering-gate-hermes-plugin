package shim

// ShimVersion is the version of the shim's semantic mutation request model.
// It is deliberately independent of the daemon protocol version: a peer must
// agree on both before any mutation is authorized. A version mismatch fails
// closed in Validate.
const ShimVersion = "1.0"

// Size and identifier bounds. Every identifier and free-text field is bounded
// to keep hostile input from forcing unbounded allocation or log injection.
const (
	// MaxIDLen bounds request/session/task/turn IDs and capability nonces.
	MaxIDLen = 256
	// MaxEnvelopeBytes bounds the serialized request/response of the HTTP
	// authorization client.
	MaxEnvelopeBytes = 1 << 20 // 1 MiB
)

// Operation names an explicit, enumerated semantic mutation. The set is
// closed: there is intentionally no generic "execute", "run", "shell", or
// "eval" operation that would let a caller hand arbitrary commands to the
// daemon or executor. Every side effect goes through a narrowly named
// operation with its own bounded payload contract (see Spec).
type Operation string

const (
	OpWriteFile        Operation = "WRITE_FILE"
	OpPatchFile        Operation = "PATCH_FILE"
	OpCreateFile       Operation = "CREATE_FILE"
	OpDeleteFile       Operation = "DELETE_FILE"
	OpGitAdd           Operation = "GIT_ADD"
	OpGitCommit        Operation = "GIT_COMMIT"
	OpPackageInstall   Operation = "PACKAGE_INSTALL"
	OpBuild            Operation = "BUILD"
	OpDeploy           Operation = "DEPLOY"
	OpDBMigration      Operation = "DB_MIGRATION"
	OpExternalMutation Operation = "EXTERNAL_MUTATION"
)

// validOps is the closed set of operations the shim will forward. Adding one
// requires a bounded spec contract and a daemon-side authorization decision —
// never a one-off escape hatch.
var validOps = map[Operation]struct{}{
	OpWriteFile: {},
}

// Valid reports whether op is one of the enumerated operations.
func (o Operation) Valid() bool {
	_, ok := validOps[o]
	return ok
}

// PathScoped reports whether op requires a canonical filesystem path that must
// lie within the declared scope. File, repository, and migration operations
// are path-scoped; the remaining operations have no filesystem target and
// carry only bounded, non-shell payloads.
func (o Operation) PathScoped() bool {
	switch o {
	case OpWriteFile:
		return true
	}
	return false
}
