package binselect

import (
	"runtime"
	"strings"
	"testing"

	"github.com/poryatlas/hoopa/internal/store"
)

func TestDarwinMihomoCatalog(t *testing.T) {
	archive := store.SHA256Hex([]byte("fixture archive"))
	image := store.SHA256Hex([]byte("fixture executable"))
	for _, bad := range []string{"", "invalid", strings.Repeat("0", 64), strings.ToUpper(archive)} {
		if got := darwinMihomoCatalog(bad, image, archive, bad); len(got) != 0 {
			t.Fatal("accepted incomplete digest pair")
		}
	}
	original := catalog
	defer func() { catalog = original }()
	catalog = darwinMihomoCatalog(archive, image, archive, image)
	for _, arch := range []string{"arm64", "amd64"} {
		rows := Catalog(arch)
		want := "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-darwin-" + arch + "-v1.19.36.gz"
		if len(rows) != 1 || rows[0].URL() != want || rows[0].SHA256 != archive || rows[0].Files["mihomo"] != image {
			t.Fatalf("catalog: %+v", rows)
		}
		delete(rows[0].Files, "mihomo")
	}
	if r, ok := Find("mihomo", ""); !ok || r.Arch != runtime.GOARCH || r.Files["mihomo"] != image {
		t.Fatal("missing native pin")
	}
	if _, ok := Find("mihomo", "1.19.35"); ok {
		t.Fatal("accepted Linux version")
	}
	if _, ok := Find("tailscale", ""); ok {
		t.Fatal("accepted Linux-only tool")
	}
}
