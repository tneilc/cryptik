package thumbs

import (
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func chunk(typ string, data []byte) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, uint32(len(data)))
	b.WriteString(typ)
	b.Write(data)
	b.Write([]byte{0, 0, 0, 0}) // CRC: not checked
	return b.Bytes()
}

// png builds a minimal thumbnail with the given tEXt entries (key, value...).
func png(text ...string) []byte {
	b := bytes.NewBuffer(slices.Clone(pngMagic))
	b.Write(chunk("IHDR", make([]byte, 13)))
	for i := 0; i < len(text); i += 2 {
		b.Write(chunk("tEXt", []byte(text[i]+"\x00"+text[i+1])))
	}
	b.Write(chunk("IDAT", []byte("pixels")))
	b.Write(chunk("IEND", nil))
	return b.Bytes()
}

func md5name(uri string) string {
	s := md5.Sum([]byte(uri))
	return hex.EncodeToString(s[:]) + ".png"
}

func TestClean(t *testing.T) {
	dir := t.TempDir()
	mp := "/home/u/Vaults/My Vault"
	put := func(rel string, data []byte) string {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	thumb := func(folder, uri string) string {
		return put(filepath.Join(folder, md5name(uri)), png("Software", "GNOME", "Thumb::URI", uri, "Thumb::MTime", "1"))
	}

	gone := []string{
		thumb("normal", "file:///home/u/Vaults/My%20Vault/photo.jpg"),
		thumb("large", "file:///home/u/Vaults/My%20Vault/sub/dir/a%20b%20%C3%BC.pdf"),
		thumb("xx-large", "file:///home/u/Vaults/My Vault/unescaped.png"),
		thumb("fail/gnome-thumbnail-factory", "file:///home/u/Vaults/My%20Vault/broken.mp4"),
		thumb("normal", "file://localhost/home/u/Vaults/My%20Vault/host.jpg"),
	}
	outside := "file:///home/u/Pictures/x.jpg"
	kept := []string{
		thumb("normal", "file:///home/u/Vaults/My%20Vault2/sibling.jpg"),
		thumb("normal", "file:///home/u/Vaults/My%20Vault"), // the folder itself
		thumb("normal", "file:///home/u/Vaults/other.jpg"),
		thumb("normal", outside),
		thumb("normal", "file:///home/u/Vaults/My%20Vault/../escape.jpg"),
		thumb("normal", "file:///home/u/Vaults/My%20Vault//double.jpg"),
		thumb("normal", "sftp:///home/u/Vaults/My%20Vault/remote.jpg"),
		thumb("normal", "file://otherhost/home/u/Vaults/My%20Vault/x.jpg"),
		thumb("other-folder", "file:///home/u/Vaults/My%20Vault/not-a-spec-folder.jpg"),
		// name isn't the MD5 of the URI inside
		put("normal/"+md5name("something else"), png("Thumb::URI", "file:///home/u/Vaults/My%20Vault/a.jpg")),
		// right name, but no URI / not a PNG / upper-case name
		put("normal/"+md5name("file:///home/u/Vaults/My%20Vault/n.jpg"), png("Software", "x")),
		put("normal/"+md5name("file:///home/u/Vaults/My%20Vault/t.jpg"), []byte("file:///home/u/Vaults/My%20Vault/t.jpg")),
		put("normal/README", []byte("hi")),
	}
	upURI := "file:///home/u/Vaults/My%20Vault/upper.jpg"
	kept = append(kept, put("normal/"+strings.ToUpper(md5name(upURI)[:32])+".png", png("Thumb::URI", upURI)))

	// A link named like a matching thumbnail, pointing at one outside the cache.
	target := filepath.Join(t.TempDir(), "target.png")
	linkURI := "file:///home/u/Vaults/My%20Vault/linked.jpg"
	os.WriteFile(target, png("Thumb::URI", linkURI), 0o600)
	link := filepath.Join(dir, "normal", md5name(linkURI))
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	kept = append(kept, link, target)

	n, err := Clean(dir, mp)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(gone) {
		t.Errorf("deleted %d, want %d", n, len(gone))
	}
	for _, p := range gone {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s: should be deleted", p)
		}
	}
	for _, p := range kept {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s: should be kept: %v", p, err)
		}
	}
}

func TestCleanRefuses(t *testing.T) {
	dir := t.TempDir()
	if _, err := Clean(dir, "/"); err == nil {
		t.Error("cleaned for /")
	}
	if _, err := Clean(dir, "Vaults/x"); err == nil {
		t.Error("accepted a relative mountpoint")
	}
	if n, err := Clean(filepath.Join(dir, "missing"), "/home/u/Vaults/x"); n != 0 || err != nil {
		t.Errorf("missing cache dir: %d, %v", n, err)
	}
}
