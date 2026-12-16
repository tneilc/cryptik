// Package thumbs removes the thumbnails file managers saved for files inside
// a vault. Nautilus treats a mounted vault like any local folder and keeps
// unencrypted previews of its pictures, videos and PDFs in
// ~/.cache/thumbnails, where they outlive the unlock.
//
// Thumbnails follow the freedesktop.org thumbnail spec: each one is
// <size>/<md5 of the file's URI>.png (or fail/<app>/<md5>.png for failed
// attempts) and stores that URI in a PNG tEXt chunk, "Thumb::URI".
//
// A file is deleted only if all of these hold, so nothing else can match:
//   - it sits directly in one of the spec's folders and is a regular file
//     named <32 hex digits>.png
//   - it is a valid PNG whose Thumb::URI is a file:// URI
//   - that URI, decoded, is a path strictly inside the mountpoint folder
//   - the file's name is the MD5 of that exact URI string
package thumbs

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Dir is $XDG_CACHE_HOME/thumbnails.
func Dir() (string, error) {
	c, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(c, "thumbnails"), nil
}

// Clean deletes the thumbnails under dir (see Dir) of files inside
// mountpoint, which must be an absolute path. It returns how many it
// deleted. Files it can't read are skipped, not deleted.
func Clean(dir, mountpoint string) (int, error) {
	if !filepath.IsAbs(mountpoint) {
		return 0, errors.New("thumbs: mountpoint must be absolute")
	}
	prefixes := []string{filepath.Clean(mountpoint)}
	// Nautilus may know the folder by its real path if part of it is a link.
	if real, err := filepath.EvalSymlinks(mountpoint); err == nil && real != prefixes[0] {
		prefixes = append(prefixes, real)
	}
	for i, p := range prefixes {
		if p == "/" {
			return 0, errors.New("thumbs: refusing to clean for /")
		}
		prefixes[i] = p + "/"
	}

	var folders []string
	for _, size := range []string{"normal", "large", "x-large", "xx-large"} {
		folders = append(folders, filepath.Join(dir, size))
	}
	if apps, err := os.ReadDir(filepath.Join(dir, "fail")); err == nil {
		for _, a := range apps {
			if a.IsDir() { // ReadDir doesn't follow links: a link is not IsDir
				folders = append(folders, filepath.Join(dir, "fail", a.Name()))
			}
		}
	}

	n := 0
	var firstErr error
	for _, folder := range folders {
		ents, err := os.ReadDir(folder)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, e := range ents {
			if !e.Type().IsRegular() || !isThumbName(e.Name()) {
				continue
			}
			p := filepath.Join(folder, e.Name())
			if !matches(p, e.Name(), prefixes) {
				continue
			}
			if err := os.Remove(p); err != nil {
				if !errors.Is(err, os.ErrNotExist) && firstErr == nil {
					firstErr = err
				}
				continue
			}
			n++
		}
	}
	return n, firstErr
}

func isThumbName(name string) bool {
	h, ok := strings.CutSuffix(name, ".png")
	if !ok || len(h) != 32 {
		return false
	}
	_, err := hex.DecodeString(h)
	return err == nil && strings.ToLower(h) == h
}

func matches(p, name string, prefixes []string) bool {
	raw, err := thumbURI(p)
	if err != nil {
		return false
	}
	sum := md5.Sum([]byte(raw))
	if hex.EncodeToString(sum[:])+".png" != name {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "file" || (u.Host != "" && u.Host != "localhost") {
		return false
	}
	path := u.Path
	if path != filepath.Clean(path) { // no "..", "//" or "." tricks
		return false
	}
	for _, pre := range prefixes {
		if strings.HasPrefix(path, pre) {
			return true
		}
	}
	return false
}

var pngMagic = []byte("\x89PNG\r\n\x1a\n")

// thumbURI returns the Thumb::URI text of a PNG. It reads chunk headers up
// to the image data, where the spec's text chunks come.
func thumbURI(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	r := bufio.NewReader(f)
	magic := make([]byte, 8)
	if _, err := io.ReadFull(r, magic); err != nil || !bytes.Equal(magic, pngMagic) {
		return "", errors.New("not a PNG")
	}
	for range 64 { // a thumbnail has a handful of chunks before IDAT
		var hdr [8]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return "", err
		}
		size := binary.BigEndian.Uint32(hdr[:4])
		typ := string(hdr[4:])
		if typ == "IDAT" || typ == "IEND" {
			break
		}
		if typ != "tEXt" || size > 64<<10 {
			if _, err := r.Discard(int(size) + 4); err != nil { // + CRC
				return "", err
			}
			continue
		}
		body := make([]byte, size+4)
		if _, err := io.ReadFull(r, body); err != nil {
			return "", err
		}
		if key, val, ok := bytes.Cut(body[:size], []byte{0}); ok && string(key) == "Thumb::URI" {
			return string(val), nil
		}
	}
	return "", errors.New("no Thumb::URI")
}
