package licenses

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDetect(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{"MIT", "Permission is hereby granted, free of charge, to any person", "MIT"},
		{"BSD-3", "Redistribution and use in source and binary forms ... Neither the name", "BSD-3-Clause"},
		{"Apache", "Apache License\nVersion 2.0", "Apache-2.0"},
		{"MPL with its GNU definition", "Mozilla Public License Version 2.0\n\"Secondary License\" means either the GNU General Public\nLicense, Version 2.0, the GNU Lesser General Public License, Version 2.1,\nthe GNU Affero General Public License, Version 3.0, or any later versions\nof those licenses.", "MPL-2.0"},
		{"Apache with the Commons Clause", "Apache License\nVersion 2.0\n\n\"Commons Clause\" License Condition v1.0", ""},
		{"BUSL changing to Apache", "Business Source License 1.1\nChange License: Apache License, Version 2.0", ""},
		{"MIT next to the GPL", "Permission is hereby granted, free of charge\nor, at your option, the GNU General Public License", ""},
		{"non-commercial", "Permission is hereby granted, free of charge, for non-commercial use", ""},
		{"unknown", "All rights reserved.", ""},
	} {
		if got := Detect(c.text); got != c.want {
			t.Errorf("%s: Detect = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestOfPublicDomain(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("README.md", "Some text that mentions the public domain.")
	if kind, _, err := Of(dir); err != nil || kind != "" {
		t.Fatalf("README only: kind %q, err %v; want not accepted", kind, err)
	}
	write("LICENSE", "This package is in the public domain.")
	if kind, _, err := Of(dir); err != nil || kind != "Public domain" {
		t.Fatalf("LICENSE: kind %q, err %v", kind, err)
	}
}

func TestNotice(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notice.go"), []byte("package pq"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := Notice(dir); n != "" {
		t.Fatalf("notice.go taken for a NOTICE file: %q", n)
	}
	if err := os.WriteFile(filepath.Join(dir, "NOTICE"), []byte("CoreOS Project"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := Notice(dir); n != "CoreOS Project" {
		t.Fatalf("Notice = %q", n)
	}
}
