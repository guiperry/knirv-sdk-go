package cortexrecord

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestNoV1EnableInNonTestCode is a source scan of this package: outside
// _test.go files, AcceptV1 appears only as the field and the step-5 refusal;
// nothing sets it true.
func TestNoV1EnableInNonTestCode(t *testing.T) {
	files, err := filepath.Glob("*.go")
	wantNil(t, err, "glob")
	allowed := []*regexp.Regexp{
		regexp.MustCompile(`^AcceptV1\s+bool$`),
		regexp.MustCompile(`^case g\.Schema == ChildGrantSchema && !v\.AcceptV1:$`),
	}
	seen := make([]int, len(allowed))
	scanned := 0
	for _, fn := range files {
		if strings.HasSuffix(fn, "_test.go") {
			continue
		}
		scanned++
		src, err := os.ReadFile(fn)
		wantNil(t, err, "read")
		for i, line := range strings.Split(string(src), "\n") {
			l := strings.TrimSpace(line)
			if !strings.Contains(l, "AcceptV1") || strings.HasPrefix(l, "//") {
				continue
			}
			ok := false
			for k, re := range allowed {
				if re.MatchString(l) {
					seen[k]++
					ok = true
				}
			}
			if !ok {
				t.Fatalf("%s:%d unexpected AcceptV1 use in non-test code: %s", fn, i+1, l)
			}
		}
	}
	if scanned < 4 {
		t.Fatalf("scan saw %d non-test files, want at least 4", scanned)
	}
	for k, n := range seen {
		if n != 1 {
			t.Fatalf("allowed use %d occurs %d times, want exactly 1", k, n)
		}
	}
}

// TestPackageImportsStayLeaf keeps the package standard-library plus the SDK
// signing package: no host module, registry or store may be imported.
func TestPackageImportsStayLeaf(t *testing.T) {
	files, err := filepath.Glob("*.go")
	wantNil(t, err, "glob")
	fset := token.NewFileSet()
	for _, fn := range files {
		if strings.HasSuffix(fn, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, fn, nil, parser.ImportsOnly)
		wantNil(t, err, "parse "+fn)
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			wantNil(t, err, "unquote")
			if path == "github.com/guiperry/knirv-sdk-go/signing" {
				continue
			}
			if strings.Contains(strings.SplitN(path, "/", 2)[0], ".") {
				t.Fatalf("%s imports %s: only the standard library and SDK signing are allowed", fn, path)
			}
		}
	}
}
