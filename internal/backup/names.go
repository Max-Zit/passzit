package backup

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Backups are named passzit-backup-YYYYMMDD-HHMMSS.pzb on the server. Their
// copies in an SFTP folder also hold a short id of the server
// (passzit-backup-1a2b3c4d-YYYYMMDD-HHMMSS.pzb), because several servers may
// use one folder. Copies made before 0.9.16 have no id.

// NamePrefix starts the name of every backup.
const NamePrefix = "passzit-backup-"

const stampLayout = "20060102-150405"

// An id may consist of digits only, so the whole name decides, not its start.
var nameRE = regexp.MustCompile(`^` + NamePrefix + `(?:([0-9a-f]{8})-)?([0-9]{8}-[0-9]{6})` + regexp.QuoteMeta(Ext) + `$`)

// FileName is the local name of a backup started at the time at.
func FileName(at time.Time) string { return NamePrefix + at.Format(stampLayout) + Ext }

// parseName splits a backup name into the server id (empty in local names
// and old copies) and the time in it, which sorts by age as text.
func parseName(name string) (id, stamp string, ok bool) {
	m := nameRE.FindStringSubmatch(name)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// CompareNames orders backup names by the time in them, oldest first; names
// with and without a server id mix.
func CompareNames(a, b string) int {
	return strings.Compare(withoutID(a), withoutID(b))
}

func withoutID(name string) string {
	if id, stamp, _ := parseName(name); id != "" {
		return NamePrefix + stamp + Ext
	}
	return name
}

// Superfluous chooses which of these backups are not among the newest keep.
// current, the one just written, always stays, whatever its age by name (a
// clock that was wrong once leaves names from the future), and so does what
// does not have the name of a backup.
func Superfluous(names []string, current string, keep int) []string {
	var others []string
	for _, n := range names {
		if _, _, ok := parseName(n); ok && n != current {
			others = append(others, n)
		}
	}
	slices.SortFunc(others, CompareNames)
	return others[:max(len(others)-max(keep-1, 0), 0)]
}

// RemoteName is the name of the local backup name in an SFTP folder.
// instance is the id of this server (store.InstanceID); its first 8
// characters are used.
func RemoteName(name, instance string) (string, error) {
	_, stamp, ok := parseName(name)
	if !ok || len(instance) < 8 {
		return "", errors.New("the backup has no name for the SFTP folder")
	}
	remote := NamePrefix + instance[:8] + "-" + stamp + Ext
	if id, _, _ := parseName(remote); id != instance[:8] {
		return "", errors.New("the backup has no name for the SFTP folder")
	}
	return remote, nil
}

// pruneRemote chooses what to remove from an SFTP folder with these names
// after the copy current was written: this server's backups beyond the
// newest keep, and its unfinished copies older than a day (a connection
// that ended in the middle leaves one). Backups without an id count as this
// server's only while no other server's id is in the folder.
func pruneRemote(names []string, current string, keep int) []string {
	own, now, ok := parseName(current)
	if !ok || keep < 1 {
		return nil
	}
	var ours, old, parts []string
	alone := true
	for _, n := range names {
		full, part := strings.CutSuffix(n, ".part")
		id, stamp, ok := parseName(full)
		switch {
		case !ok:
		case id != "" && id != own:
			alone = false
		case part:
			if id == own && olderThanDay(stamp, now) {
				parts = append(parts, n)
			}
		case id == own:
			ours = append(ours, n)
		default:
			old = append(old, n)
		}
	}
	if alone {
		ours = append(ours, old...)
	}
	return append(parts, Superfluous(ours, current, keep)...)
}

func olderThanDay(stamp, now string) bool {
	a, err1 := time.Parse(stampLayout, stamp)
	b, err2 := time.Parse(stampLayout, now)
	return err1 == nil && err2 == nil && b.Sub(a) > 24*time.Hour
}
