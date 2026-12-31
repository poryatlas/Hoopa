package ring_test

import (
	"bufio"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

var forbiddenImportPrefixes = []string{
	"tailscale.com",
	"github.com/poryatlas/hoopa/plugins/hoopa-ring",
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	dir := wd
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			if _, err := os.Stat(filepath.Join(dir, "cmd", "hoopa")); err == nil {
				return dir
			}
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("could not locate repository root from %s", wd)
		}
		dir = parent
	}
}

func isForbiddenImport(path string) bool {
	for _, prefix := range forbiddenImportPrefixes {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

func TestRingIsolation(t *testing.T) {
	root := repoRoot(t)

	t.Run("no_go_work", func(t *testing.T) {
		for _, name := range []string{"go.work", "go.work.sum"} {
			if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
				t.Fatalf("forbidden workspace file %s exists at repository root", name)
			}
		}
	})

	t.Run("root_go_mod_and_vendor_clean", func(t *testing.T) {
		for _, rel := range []string{"go.mod", filepath.Join("vendor", "modules.txt")} {
			path := filepath.Join(root, rel)
			f, err := os.Open(path)
			if err != nil {
				t.Fatalf("open %s: %v", rel, err)
			}
			sc := bufio.NewScanner(f)
			lineNo := 0
			for sc.Scan() {
				lineNo++
				line := sc.Text()
				for _, prefix := range forbiddenImportPrefixes {
					if strings.Contains(line, prefix) {
						_ = f.Close()
						t.Fatalf("%s:%d contains forbidden module reference %q: %s", rel, lineNo, prefix, strings.TrimSpace(line))
					}
				}
			}
			if err := sc.Err(); err != nil {
				_ = f.Close()
				t.Fatalf("scan %s: %v", rel, err)
			}
			_ = f.Close()
		}
	})

	t.Run("all_root_go_files_including_inactive_build_tags", func(t *testing.T) {
		fset := token.NewFileSet()
		for _, top := range []string{"cmd", "internal"} {
			base := filepath.Join(root, top)
			err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					return nil
				}
				if !strings.HasSuffix(d.Name(), ".go") {
					return nil
				}
				file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
				if err != nil {
					return err
				}
				for _, imp := range file.Imports {
					importPath := strings.Trim(imp.Path.Value, `"`)
					if isForbiddenImport(importPath) {
						rel, _ := filepath.Rel(root, path)
						t.Errorf("%s imports forbidden package %q (inactive build tags are also prohibited)", rel, importPath)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("walk %s: %v", top, err)
			}
		}
	})

	t.Run("runtime_build_info_clean", func(t *testing.T) {
		info, ok := debug.ReadBuildInfo()
		if !ok {
			t.Fatal("debug.ReadBuildInfo unavailable")
		}
		for _, dep := range info.Deps {
			if isForbiddenImport(dep.Path) {
				t.Fatalf("root binary build info includes forbidden dependency %q (%s)", dep.Path, dep.Version)
			}
			if dep.Replace != nil && isForbiddenImport(dep.Replace.Path) {
				t.Fatalf("root binary build info replaces dependency with forbidden path %q", dep.Replace.Path)
			}
		}
	})
}
