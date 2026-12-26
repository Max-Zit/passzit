package passzit

import (
	"strings"
	"testing"
)

func TestNotices(t *testing.T) {
	n := Notices()
	for _, want := range []string{"GNU AFFERO GENERAL PUBLIC LICENSE", "https://github.com/Max-Zit/passzit", "github.com/jackc/pgx", "golang.org/x/crypto"} {
		if !strings.Contains(n, want) {
			t.Errorf("the notices do not name %q", want)
		}
	}
}
