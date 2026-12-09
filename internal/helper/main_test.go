package helper

import (
	"os"
	"runtime"
	"testing"

	"github.com/max-zit/passzit/internal/testdb"
)

func TestMain(m *testing.M) {
	// The test files belong to the user running the tests, not root.
	if runtime.GOOS != "windows" {
		rootUID = uint32(os.Getuid()) // #nosec G115 -- a user ID
	}
	os.Exit(testdb.Main(m))
}
