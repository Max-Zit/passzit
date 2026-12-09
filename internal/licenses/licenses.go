// Package licenses finds the license texts of Go modules in the module
// cache and tells whether they are compatible with the AGPL-3.0. It serves
// tools/licenses (THIRD_PARTY_LICENSES.md of the programs) and
// tools/buildwasm (the notices of the WebAssembly modules that ship in the
// browser extension).
package licenses

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// kinds maps a phrase of the license text to its name; all are compatible
// with the AGPL-3.0.
var kinds = []struct{ phrase, name string }{
	{"Apache License", "Apache-2.0"},
	{"Mozilla Public License", "MPL-2.0"},
	{"Redistribution and use in source and binary forms", "BSD"},
	{"Permission is hereby granted, free of charge", "MIT"},
	{"Permission to use, copy, modify, and", "ISC"},
	{"public domain", "Public domain"},
}

// refusedPhrases mark licenses that are not free software or that limit
// selling or commercial use, also as a rider on a permissive license (a
// Business Source License that later turns into the Apache License, the
// Commons Clause on top of one). A text with one of them is never accepted;
// a GNU license (also offered next to a permissive one) needs a choice
// written down by hand.
var refusedPhrases = []string{
	"business source license", "busl-1", "server side public license", "server-side public license", "sspl",
	"commons clause", "right to sell the software", "elastic license", "functional source license",
	"polyform", "fair source", "confluent community license", "sustainable use license",
	"non-commercial", "noncommercial", "shall be used for good, not evil",
}

// mplSecondary is the MPL 2.0 definition of "Secondary License": it names
// the GNU licenses without putting the code under them.
const mplSecondary = "\"secondary license\" means either the gnu general public license, version 2.0, the gnu lesser general public license, version 2.1, the gnu affero general public license, version 3.0, or any later versions of those licenses."

// refused reports a text that is not accepted without a check by hand.
func refused(text string) bool {
	t := strings.ToLower(strings.Join(strings.Fields(text), " "))
	for _, p := range refusedPhrases {
		if strings.Contains(t, p) {
			return true
		}
	}
	t = strings.ReplaceAll(t, mplSecondary, "")
	return strings.Contains(t, "general public license") || strings.Contains(t, "gpl")
}

// Detect names the license of a text, or "" when it is not a known
// AGPL-compatible one.
func Detect(text string) string {
	if refused(text) {
		return ""
	}
	for _, k := range kinds {
		if strings.Contains(text, k.phrase) {
			if k.name == "BSD" && strings.Contains(text, "Neither the name") {
				return "BSD-3-Clause"
			}
			if k.name == "BSD" {
				return "BSD-2-Clause"
			}
			return k.name
		}
	}
	return ""
}

// Of names the license of a module directory and returns its text. A
// README that only mentions "public domain" is not accepted: that says
// nothing about the code (the LICENSE file of xi2/xz does).
func Of(dir string) (kind, text string, err error) {
	text, readme, err := find(dir)
	if err != nil {
		return "", "", err
	}
	kind = Detect(text)
	if readme && kind == "Public domain" {
		kind = ""
	}
	return kind, text, nil
}

// Text finds the license file of a module directory.
func Text(dir string) (string, error) {
	t, _, err := find(dir)
	return t, err
}

// find reads the license file of a module directory, or its README when
// there is none (readme true).
func find(dir string) (text string, readme bool, err error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", false, err
	}
	for _, e := range ents {
		n := strings.ToUpper(e.Name())
		if !e.IsDir() && (strings.HasPrefix(n, "LICENSE") || strings.HasPrefix(n, "LICENCE") || strings.HasPrefix(n, "COPYING")) {
			b, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- module cache
			return string(b), false, err
		}
	}
	// Some modules state it in the README only (Of does not accept
	// "public domain" from there).
	for _, name := range []string{"README.md", "README"} {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil { // #nosec G304 -- module cache
			return string(b), true, nil
		}
	}
	return "", false, fmt.Errorf("no license file in %s", dir)
}

// Notice returns the NOTICE file of a module (Apache-2.0 §4d), or "".
func Notice(dir string) string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range ents {
		// Only the NOTICE file itself: lib/pq has notice.go (Postgres NOTICE
		// messages), which is code, not a notice.
		if n := strings.ToUpper(e.Name()); !e.IsDir() && (n == "NOTICE" || n == "NOTICE.TXT" || n == "NOTICE.MD") {
			if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil { // #nosec G304 -- module cache
				return string(b)
			}
		}
	}
	return ""
}

// WasmToolchain builds the WebAssembly modules of the browser extension and
// provides wasm_exec.js. They are part of the extension, so a new Go version
// changes it and needs a new extension version (and store review). The
// server's toolchain (go.mod) can move on for fixes that do not concern the
// modules (net/http, crypto/tls …); raise this together with
// extension/VERSION when a Go fix concerns them.
const WasmToolchain = "go1.27.3"

// WasmModFile is the go.mod of the browser extension's WebAssembly modules
// (tools/buildwasm/wasm.mod): their dependencies are kept apart from the
// server's, so a server dependency update does not change the extension.
func WasmModFile() (string, error) {
	gomod, err := GoEnv("GOMOD")
	if err != nil || gomod == "" || gomod == os.DevNull {
		return "", fmt.Errorf("not inside the PassZit module (%v)", err)
	}
	return filepath.Join(filepath.Dir(gomod), "tools", "buildwasm", "wasm.mod"), nil
}

// WasmModules lists the modules (outside the main module) of a package
// built for the browser (GOOS=js GOARCH=wasm, with WasmModFile), path →
// version.
func WasmModules(pkg string) (map[string]string, error) {
	mf, err := WasmModFile()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("go", "list", "-modfile="+mf, "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}{{end}}{{end}}", pkg) // #nosec G204 -- a package of this repository
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pkg, err)
	}
	mods := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			mods[f[0]] = f[1]
		}
	}
	return mods, nil
}

// GoEnv returns a value of `go env`.
func GoEnv(name string) (string, error) {
	out, err := exec.Command("go", "env", name).Output() // #nosec G204 -- fixed command
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// ModuleDir is the directory of a module version in the module cache.
func ModuleDir(cache, path, version string) string {
	return filepath.Join(cache, EscapePath(path)+"@"+version)
}

// EscapePath applies the module cache case encoding (!x for X).
func EscapePath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + 'a' - 'A')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
