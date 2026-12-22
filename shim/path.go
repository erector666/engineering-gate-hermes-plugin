package shim

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CanonicalPath resolves p to an absolute, cleaned, symlink-free path. It
// tolerates a p whose leaf components do not yet exist (the target of a
// CREATE_FILE or WRITE_FILE, for example): the deepest existing ancestor is
// resolved and the non-existent tail is re-appended. Any symlink encountered
// along the way is resolved, so a caller cannot smuggle a target outside the
// allowed scope by way of a link.
func CanonicalPath(p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("shim: empty path")
	}
	cleaned := filepath.Clean(p)
	if !filepath.IsAbs(cleaned) {
		abs, err := filepath.Abs(cleaned)
		if err != nil {
			return "", fmt.Errorf("shim: absolutize %q: %w", p, err)
		}
		cleaned = abs
	}
	return resolveExisting(cleaned)
}

// resolveExisting walks from the full path upward to find the deepest
// component that exists on disk, resolves symlinks there, and re-appends the
// non-existent tail in order.
func resolveExisting(abs string) (string, error) {
	var tail []string
	cur := abs
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			if len(tail) == 0 {
				return resolved, nil
			}
			parts := append([]string{resolved}, reverseStrings(tail)...)
			return filepath.Join(parts...), nil
		}
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("shim: resolve %q: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("shim: no existing ancestor for %q", abs)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func reverseStrings(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[len(s)-1-i] = v
	}
	return out
}

// InScope reports whether canonical path is equal to or strictly inside
// canonical scope. Both arguments must already be canonical (see
// CanonicalPath). The component-boundary check rejects sibling-prefix
// collisions such as /a/foo vs /a/foobar, which a naive strings.HasPrefix on
// the bare strings would wrongly allow.
func InScope(scope, path string) bool {
	if scope == path {
		return true
	}
	// A root scope (the filesystem root "/" or a Windows drive root "C:\")
	// contains every canonical absolute path. The naive scope+separator
	// construction below would produce a doubled separator ("//") and wrongly
	// reject every path beneath the root, so handle it explicitly. The
	// component-boundary check for every non-root scope is unchanged.
	if scope == filepath.VolumeName(scope)+string(filepath.Separator) {
		return filepath.IsAbs(path)
	}
	return strings.HasPrefix(path, scope+string(filepath.Separator))
}
