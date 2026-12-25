package main

import (
	"strings"
	"testing"
)

func TestInputMustComeFromGovulncheck(t *testing.T) {
	const cfg = `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck"}}`
	for _, in := range []string{"", "\n", "{}", `{"progress":{"message":"x"}}`} {
		if _, err := run(strings.NewReader(in), nil); err == nil {
			t.Errorf("%q passed", in)
		}
	}
	if got, err := run(strings.NewReader(cfg), nil); err != nil || len(got) != 0 {
		t.Errorf("a clean run: %v %v", got, err)
	}
	const f = `{"finding":{"osv":"GO-1","trace":[{"module":"m","function":"F"}]}}`
	if got, err := run(strings.NewReader(cfg+f), nil); err != nil || len(got) != 1 {
		t.Errorf("a finding: %v %v", got, err)
	}
	if got, err := run(strings.NewReader(cfg+f), map[string]string{"GO-1": "ok"}); err != nil || len(got) != 0 {
		t.Errorf("an accepted finding: %v %v", got, err)
	}
}
