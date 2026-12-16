package cryptofs

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/tneilc/cryptik/internal/vault"
)

// put creates a cleartext file through the API and returns its entry.
func put(t *testing.T, fsys *FS, dirID, name, data string) Entry {
	t.Helper()
	writeFile(t, fsys, dirID, name, []byte(data))
	e, err := fsys.Lookup(dirID, name)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// syncCopy makes what a sync tool leaves behind: a copy of node with
// suffix added to its name before the extension.
func syncCopy(t *testing.T, node, suffix string) string {
	t.Helper()
	dst := conflictName(node, suffix)
	if out, err := exec.Command("cp", "-R", node, dst).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v %s", err, out)
	}
	return dst
}

func dataFiles(t *testing.T, fsys *FS, dirID string) []string {
	t.Helper()
	ents, err := os.ReadDir(fsys.v.DataPath(dirID))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func TestConflictFileRenamed(t *testing.T) {
	for _, suffix := range []string{" (1)", " (Conflict 2026-12-16 1043)", " (Tom's conflicted copy)"} {
		t.Run(suffix, func(t *testing.T) {
			fsys := emptyFS(t, vault.CipherComboGCM)
			e := put(t, fsys, vault.RootDirID, "notes.txt", "mine")
			copied := syncCopy(t, e.Node, suffix)
			os.WriteFile(copied, mustEncrypt(t, fsys, "theirs"), 0o600)

			want := []string{"notes" + suffix + ".txt", "notes.txt"}
			if got := listNames(t, fsys, vault.RootDirID); !slices.Equal(got, want) {
				t.Fatalf("listing %q, want %q", got, want)
			}
			if got := string(readAll(t, fsys, "notes"+suffix+".txt")); got != "theirs" {
				t.Errorf("conflict copy reads %q", got)
			}
			if got := string(readAll(t, fsys, "notes.txt")); got != "mine" {
				t.Errorf("original reads %q", got)
			}
			if _, err := os.Lstat(copied); !os.IsNotExist(err) {
				t.Error("conflict name still on disk")
			}
			// Stable: a second listing changes nothing.
			if got := listNames(t, fsys, vault.RootDirID); !slices.Equal(got, want) {
				t.Fatalf("second listing %q", got)
			}
		})
	}
}

func mustEncrypt(t *testing.T, fsys *FS, s string) []byte {
	t.Helper()
	b, err := fsys.v.EncryptContent([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestConflictTakesFreeName(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	e := put(t, fsys, vault.RootDirID, "a.txt", "only copy")
	syncCopy(t, e.Node, " (1)")
	os.Remove(e.Node) // the original is gone, only the copy is left
	if got := listNames(t, fsys, vault.RootDirID); !slices.Equal(got, []string{"a.txt"}) {
		t.Fatalf("listing %q", got)
	}
	if got := string(readAll(t, fsys, "a.txt")); got != "only copy" {
		t.Errorf("reads %q", got)
	}
}

func TestConflictNumberedFallback(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	e := put(t, fsys, vault.RootDirID, "x.md", "0")
	put(t, fsys, vault.RootDirID, "x (1).md", "taken")
	c := syncCopy(t, e.Node, " (1)") // its natural alternative is taken
	os.WriteFile(c, mustEncrypt(t, fsys, "conflict"), 0o600)
	got := listNames(t, fsys, vault.RootDirID)
	if !slices.Equal(got, []string{"x (1).md", "x (2).md", "x.md"}) {
		t.Fatalf("listing %q", got)
	}
	if s := string(readAll(t, fsys, "x (2).md")); s != "conflict" {
		t.Errorf("x (2).md = %q", s)
	}
	if s := string(readAll(t, fsys, "x (1).md")); s != "taken" {
		t.Errorf("x (1).md = %q", s)
	}
}

func TestConflictDelimiterSuffix(t *testing.T) {
	// "-conflict" is made of base64 characters, so the ciphertext has to be
	// found by trimming at '-' as Cryptomator does.
	fsys := emptyFS(t, vault.CipherComboGCM)
	e := put(t, fsys, vault.RootDirID, "report.pdf", "v1")
	c := syncCopy(t, e.Node, "-conflict_2026")
	os.WriteFile(c, mustEncrypt(t, fsys, "v2"), 0o600)
	got := listNames(t, fsys, vault.RootDirID)
	if len(got) != 2 || !slices.Contains(got, "report.pdf") {
		t.Fatalf("listing %q", got)
	}
	other := got[0]
	if other == "report.pdf" {
		other = got[1]
	}
	if !strings.HasPrefix(other, "report") || !strings.HasSuffix(other, ".pdf") {
		t.Errorf("alternative name %q", other)
	}
	if s := string(readAll(t, fsys, other)); s != "v2" {
		t.Errorf("%s = %q", other, s)
	}
}

func TestConflictDuplicateDirRemoved(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	e, id, err := fsys.Mkdir(vault.RootDirID, "Photos")
	if err != nil {
		t.Fatal(err)
	}
	put(t, fsys, id, "inside.jpg", "jpeg")
	c := syncCopy(t, e.Node, " (1)") // same dir.c9r: the same directory
	if got := listNames(t, fsys, vault.RootDirID); !slices.Equal(got, []string{"Photos"}) {
		t.Fatalf("listing %q", got)
	}
	if _, err := os.Lstat(c); !os.IsNotExist(err) {
		t.Error("duplicate folder not removed")
	}
	if s := string(readAll(t, fsys, "Photos/inside.jpg")); s != "jpeg" {
		t.Errorf("content %q", s)
	}
}

func TestConflictDirWithExtraFilesKept(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	e, _, _ := fsys.Mkdir(vault.RootDirID, "Photos")
	c := syncCopy(t, e.Node, " (1)")
	os.WriteFile(filepath.Join(c, "unexpected"), []byte("?"), 0o600)
	got := listNames(t, fsys, vault.RootDirID)
	if !slices.Equal(got, []string{"Photos", "Photos (1)"}) {
		t.Fatalf("listing %q (a folder with unknown contents must not be deleted)", got)
	}
}

func TestConflictDifferentDirsRenamed(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	e, _, _ := fsys.Mkdir(vault.RootDirID, "Work")
	// Another device made its own "Work": same name, different ID.
	other := emptyDirNode(t, fsys, conflictName(e.Node, " (1)"))
	_ = other
	got := listNames(t, fsys, vault.RootDirID)
	if !slices.Equal(got, []string{"Work", "Work (1)"}) {
		t.Fatalf("listing %q", got)
	}
	if _, id, err := fsys.Resolve("Work (1)"); err != nil || id == "" {
		t.Fatalf("Work (1): %v", err)
	}
}

// conflictName is node with suffix inserted before the extension.
func conflictName(node, suffix string) string {
	ext := filepath.Ext(node)
	return strings.TrimSuffix(node, ext) + suffix + ext
}

// emptyDirNode creates a ciphertext directory node at node for a new,
// empty directory.
func emptyDirNode(t *testing.T, fsys *FS, node string) string {
	t.Helper()
	id := vault.NewDirID()
	os.MkdirAll(node, 0o700)
	os.WriteFile(filepath.Join(node, vault.DirFile), []byte(id), 0o600)
	os.MkdirAll(fsys.v.DataPath(id), 0o700)
	return id
}

func TestConflictIncompleteDirPostponed(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	e, _, _ := fsys.Mkdir(vault.RootDirID, "Docs")
	c := conflictName(e.Node, " (1)")
	os.MkdirAll(c, 0o700)
	os.WriteFile(filepath.Join(c, vault.DirFile), []byte("half-written"), 0o600) // < 36 bytes
	if got := listNames(t, fsys, vault.RootDirID); !slices.Equal(got, []string{"Docs"}) {
		t.Fatalf("listing %q", got)
	}
	if _, err := os.Lstat(c); err != nil {
		t.Error("a folder still syncing was touched")
	}
}

func TestConflictShortened(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	long := strings.Repeat("long name ", 25) + ".txt"
	e := put(t, fsys, vault.RootDirID, long, "mine")
	if !e.shortened {
		t.Fatal("fixture: expected a shortened name")
	}
	c := syncCopy(t, e.Node, " (1)")
	os.WriteFile(filepath.Join(c, vault.ContentsFile), mustEncrypt(t, fsys, "theirs"), 0o600)
	got := listNames(t, fsys, vault.RootDirID)
	if len(got) != 2 || !slices.Contains(got, long) {
		t.Fatalf("listing %q", got)
	}
	alt := got[0]
	if alt == long {
		alt = got[1]
	}
	if !strings.HasSuffix(alt, " (1).txt") {
		t.Errorf("alternative %q", alt)
	}
	if s := string(readAll(t, fsys, alt)); s != "theirs" {
		t.Errorf("%q", s)
	}
	if s := string(readAll(t, fsys, long)); s != "mine" {
		t.Errorf("original %q", s)
	}
}

func TestConflictSymlinkDuplicate(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	e, err := fsys.Symlink(vault.RootDirID, "ln", "target")
	if err != nil {
		t.Fatal(err)
	}
	syncCopy(t, e.Node, " (1)")
	if got := listNames(t, fsys, vault.RootDirID); !slices.Equal(got, []string{"ln"}) {
		t.Fatalf("listing %q", got)
	}
}

func TestConflictReadOnlyUntouched(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	e := put(t, fsys, vault.RootDirID, "a.txt", "x")
	syncCopy(t, e.Node, " (1)")
	before := dataFiles(t, fsys, vault.RootDirID)
	ro := New(fsys.v, true)
	if got := listNames(t, ro, vault.RootDirID); !slices.Equal(got, []string{"a.txt"}) {
		t.Fatalf("listing %q", got)
	}
	if after := dataFiles(t, fsys, vault.RootDirID); !slices.Equal(before, after) {
		t.Errorf("read-only listing changed the vault: %q -> %q", before, after)
	}
}

func TestConflictIgnoresOthers(t *testing.T) {
	fsys := emptyFS(t, vault.CipherComboGCM)
	put(t, fsys, vault.RootDirID, "a.txt", "x")
	dp := fsys.v.DataPath(vault.RootDirID)
	junk := []string{
		"." + fsys.v.Names.EncryptName("a.txt", vault.RootDirID) + " (1).c9r", // hidden: ignored
		"._" + fsys.v.Names.EncryptName("a.txt", vault.RootDirID) + ".c9r",    // macOS metadata
		"desktop.ini",
		"not base64 at all.c9r",
		strings.Repeat("A", 40) + ".c9r",        // base64, but not a name
		strings.Repeat("-", 200) + ".c9r",       // worst case for the search
		strings.Repeat("ab_-", 50) + " (1).c9r", // many delimiters
	}
	for _, j := range junk {
		os.WriteFile(filepath.Join(dp, j), []byte("x"), 0o600)
	}
	if got := listNames(t, fsys, vault.RootDirID); !slices.Equal(got, []string{"a.txt"}) {
		t.Fatalf("listing %q", got)
	}
	for _, j := range junk {
		if _, err := os.Lstat(filepath.Join(dp, j)); err != nil {
			t.Errorf("%s was touched", j)
		}
	}
}

func TestAlternativeNames(t *testing.T) {
	cases := []struct{ name, suffix, want string }{
		{"notes.txt", " (1)", "notes (1).txt"},
		{"notes", " (1)", "notes (1)"},
		{".bashrc", " (1)", ".bashrc (1)"}, // a leading dot is not an extension
		{"archive.tar.gz", "-x", "archive.tar-x.gz"},
		{"a.txt", "", "a.txt"},
		{strings.Repeat("n", 300) + ".txt", " (1)", strings.Repeat("n", 146-4-4) + " (1).txt"},
		{"emoji 🔐.md", " (1)", "emoji 🔐 (1).md"},
	}
	for _, c := range cases {
		if got := alternativeNames(c.name, c.suffix, 220)[0]; got != c.want {
			t.Errorf("%q + %q: got %q, want %q", c.name, c.suffix, got, c.want)
		}
	}
	// Never splits a character, even when the cut lands inside one.
	for n := 130; n < 150; n++ {
		name := strings.Repeat("x", n) + strings.Repeat("🔐", 20)
		for _, alt := range alternativeNames(name, " (1)", 220) {
			if strings.ContainsRune(alt, '�') {
				t.Fatalf("broken character in %q", alt)
			}
		}
	}
}
