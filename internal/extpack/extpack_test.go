package extpack

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/max-zit/passzit/internal/licenses"
)

// Every package carries the extension's license and the notices of all
// third-party code in it (Apache-2.0 and BSD require them with each copy).
func TestPackagesCarryLicenses(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "internal", "web", "static", "pz", "wasm-licenses.txt")); err != nil {
		t.Skip("the WebAssembly modules are not built (go run ./tools/buildwasm)")
	}
	agpl, err := os.ReadFile(filepath.Join(root, "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, pkg := range []string{"github.com/max-zit/passzit/tools/argon2wasm", "github.com/max-zit/passzit/tools/qrwasm"} {
		mods, err := licenses.WasmModules(pkg)
		if err != nil {
			t.Fatal(err)
		}
		for p, v := range mods {
			want = append(want, p+" "+v)
		}
	}
	want = append(want, "Go standard library and runtime", "Public Suffix List (MPL-2.0)", "Mozilla Public License Version 2.0",
		"EFF Large Wordlist (CC BY 3.0 US)", "creativecommons.org/licenses/by/3.0/us",
		"Feather Icons (MIT)", "Copyright (c) 2013-2017 Cole Bemis")
	for _, target := range Targets {
		files, err := Files(DirSources(root), Options{Target: target, Version: "1.2.3"})
		if err != nil {
			t.Fatal(err)
		}
		if string(files["LICENSE"]) != string(agpl) {
			t.Errorf("%s: LICENSE is not the repository's AGPL-3.0 text", target)
		}
		tp := string(files["THIRD_PARTY_LICENSES.txt"])
		for _, w := range want {
			if !strings.Contains(tp, w) {
				t.Errorf("%s: THIRD_PARTY_LICENSES.txt does not name %q", target, w)
			}
		}
	}
}

// Test builds never talk to the helper installed on the test computer (it
// would open real PuTTY/RDP windows); release builds keep the real one.
func TestTestBuildsUseNoInstalledHelper(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "internal", "web", "static", "pz", "wasm-licenses.txt")); err != nil {
		t.Skip("the WebAssembly modules are not built (go run ./tools/buildwasm)")
	}
	for _, target := range Targets {
		test, err := Files(DirSources(root), Options{Target: target, Version: "1.2.3", Test: true})
		if err != nil {
			t.Fatal(err)
		}
		if bg := string(test["background.js"]); !strings.Contains(bg, TestHelper) || strings.Contains(bg, testHelperFrom) {
			t.Errorf("%s test build still names the installed helper", target)
		}
		real, err := Files(DirSources(root), Options{Target: target, Version: "1.2.3"})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(real["background.js"]), testHelperFrom) {
			t.Errorf("%s release build lost the helper", target)
		}
	}
}
