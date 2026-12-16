package thumbs

import (
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzThumbnail feeds arbitrary files to the cleaner: it must never delete
// one that isn't a thumbnail of a file inside the mount folder.
func FuzzThumbnail(f *testing.F) {
	f.Add(png("Thumb::URI", "file:///home/u/Vaults/V/a.jpg"), "file:///home/u/Vaults/V/a.jpg")
	f.Add([]byte("\x89PNG\r\n\x1a\n\xff\xff\xff\xfftEXt"), "x")
	f.Add(png("Thumb::URI", "file:///home/u/Vaults/V/../a"), "file:///home/u/Vaults/V/../a")
	f.Add(png("Thumb::URI", "file:///home/u/Vaults/V%2F..%2Fa"), "file:///home/u/Vaults/V%2F..%2Fa")
	f.Fuzz(func(t *testing.T, data []byte, nameURI string) {
		dir := t.TempDir()
		p := filepath.Join(dir, "normal", md5name(nameURI))
		os.MkdirAll(filepath.Dir(p), 0o700)
		os.WriteFile(p, data, 0o600)
		uri, uerr := thumbURI(p)
		n, _ := Clean(dir, "/home/u/Vaults/V")
		if n == 0 {
			return
		}
		u, err := url.Parse(uri)
		if uerr != nil || err != nil || u.Scheme != "file" || md5name(uri) != filepath.Base(p) ||
			!strings.HasPrefix(path.Clean(u.Path), "/home/u/Vaults/V/") {
			t.Fatalf("deleted a file whose URI (%q, %v) doesn't qualify", uri, uerr)
		}
	})
}
