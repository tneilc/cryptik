package cryptofs

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/tneilc/cryptik/internal/vault"
)

// Sync conflicts
//
// Sync tools (Dropbox, Nextcloud, iCloud, ...) keep both versions when two
// devices change the same file, by adding something to the second one's
// name: "<ciphertext> (1).c9r", "<ciphertext> (Conflict 2026-12-16).c9r",
// "<ciphertext>-conflict.c9r". Those names no longer decrypt. Like
// Cryptomator (cryptofs' C9rConflictResolver), cryptik finds the ciphertext
// inside such a name while listing a folder and resolves the conflict:
//
//  1. If the original name is free, the copy simply takes it.
//  2. If both are folders for the same directory or the same symlink, the
//     copy is a duplicate and is removed. (Stricter than Cryptomator: only
//     if it holds nothing but that marker file; otherwise it is renamed.)
//  3. Otherwise the copy is renamed to a readable alternative,
//     "name<conflict suffix>.ext", or "name (1).ext" ... "name (9).ext".
//  4. If the kind of either folder can't be told yet (a sync still in
//     progress), it is left alone and hidden until a later listing.
//
// Cryptomator doesn't check shortened (.c9s) names for conflicts; cryptik
// does the same steps for "<hash> (1).c9s" folders, which would otherwise
// show up as a second entry with the same name.
//
// Read-only vaults are never changed: conflict copies stay hidden there.

// base64Pattern is Cryptomator's Constants.BASE64_PATTERN.
var base64Pattern = regexp.MustCompile(`[a-zA-Z0-9\-_]{20}(?:[a-zA-Z0-9\-_]{4})*(?:[a-zA-Z0-9\-_]{4}|[a-zA-Z0-9\-_]{3}=|[a-zA-Z0-9\-_]{2}==)`)

// maxExtractAttempts bounds the decryption attempts for one file name: the
// search below branches at every '-' and '_', so a hostile name made of
// those could otherwise take forever.
const maxExtractAttempts = 256

// conflict is a ciphertext node whose name is not the canonical one.
type conflict struct {
	path      string // the conflicting node
	isDir     bool   // a folder (dir, symlink, or shortened anything)
	shortened bool   // a .c9s folder
	canonical string // where it belongs
	cleartext string // its decrypted name
	suffix    string // what the sync tool added, e.g. " (1)"
}

// findConflict checks a .c9r name that did not decrypt as a whole.
func (f *FS) findConflict(dataPath, dirID string, de fs.DirEntry) (conflict, bool) {
	name := de.Name()
	if strings.HasPrefix(name, ".") {
		return conflict{}, false // hidden files are ignored, like Cryptomator
	}
	base := strings.TrimSuffix(name, vault.EncryptedExt)
	attempts := 0
	tried := map[[2]int]bool{}
	start, end, plain, ok := f.extractCiphertext(base, dirID, 0, len(base), &attempts, tried)
	if !ok {
		return conflict{}, false
	}
	return conflict{
		path:      filepath.Join(dataPath, name),
		isDir:     de.IsDir(),
		canonical: filepath.Join(dataPath, base[start:end]+vault.EncryptedExt),
		cleartext: plain,
		suffix:    base[end:],
	}, true
}

// extractCiphertext ports cryptofs' C9rDecryptor.extractCiphertext: find
// the first base64 run in base[start:end] and decrypt it; if that fails,
// retry after the first '-'/'_' in the run, then before the last one.
func (f *FS) extractCiphertext(base, dirID string, start, end int, attempts *int, tried map[[2]int]bool) (int, int, string, bool) {
	if tried[[2]int{start, end}] || *attempts >= maxExtractAttempts {
		return 0, 0, "", false
	}
	tried[[2]int{start, end}] = true
	loc := base64Pattern.FindStringIndex(base[start:end])
	if loc == nil {
		return 0, 0, "", false
	}
	ms, me := start+loc[0], start+loc[1]
	cand := base[ms:me]
	*attempts++
	if plain, err := f.v.Names.DecryptName(cand, dirID); err == nil {
		return ms, me, plain, true
	}
	first, last := strings.IndexAny(cand, "-_"), strings.LastIndexAny(cand, "-_")
	if first == -1 {
		return 0, 0, "", false
	}
	if s, e, p, ok := f.extractCiphertext(base, dirID, ms+max(1, first), end, attempts, tried); ok {
		return s, e, p, true
	}
	return f.extractCiphertext(base, dirID, start, me-max(1, len(cand)-last), attempts, tried)
}

// shortenedConflict checks a .c9s folder whose name doesn't match the hash
// of the long name inside it.
func shortenedConflict(dataPath, name, longName, cleartext string) (conflict, bool) {
	want := vault.ShortenName(longName)
	if name == want {
		return conflict{}, false
	}
	hash := strings.TrimSuffix(want, vault.ShortenedExt)
	suffix := ""
	if rest, ok := strings.CutPrefix(strings.TrimSuffix(name, vault.ShortenedExt), hash); ok {
		suffix = rest
	}
	return conflict{
		path:      filepath.Join(dataPath, name),
		isDir:     true,
		shortened: true,
		canonical: filepath.Join(dataPath, want),
		cleartext: cleartext,
		suffix:    suffix,
	}, true
}

// resolveConflicts resolves what listDir found and returns the entries to
// add to the listing. The caller holds nsMu.
func (f *FS) resolveConflicts(dirID string, cs []conflict) []Entry {
	var out []Entry
	for _, c := range cs {
		if e, ok := f.resolveConflict(dirID, c); ok {
			out = append(out, e)
		}
	}
	return out
}

func (f *FS) resolveConflict(dirID string, c conflict) (Entry, bool) {
	if _, err := os.Lstat(c.path); err != nil {
		return Entry{}, false // resolved by someone else meanwhile
	}
	defer func() {
		f.mu.Lock()
		delete(f.dirIDs, c.path)
		f.mu.Unlock()
	}()

	// 1. The original name is free: take it.
	if _, err := os.Lstat(c.canonical); errors.Is(err, fs.ErrNotExist) {
		if err := os.Rename(c.path, c.canonical); err != nil {
			return Entry{}, false
		}
		e := Entry{Name: c.cleartext, Node: c.canonical, shortened: c.shortened}
		if !c.isDir {
			e.Kind, e.resolved = KindFile, true
		} else if f.resolveKind(&e) != nil {
			return Entry{}, false
		}
		return e, true
	} else if err != nil {
		return Entry{}, false
	}

	canonDir := isDir(c.canonical)
	if c.isDir && canonDir {
		mine, theirs := folderType(c.path, c.shortened), folderType(c.canonical, c.shortened)
		switch {
		case mine.kind == unknownType || theirs.kind == unknownType:
			return Entry{}, false // 4. still syncing: try again next listing
		case mine.kind == theirs.kind && mine.kind != KindFile && bytes.Equal(mine.content, theirs.content):
			// 2. A duplicate of the same directory or symlink.
			if onlyHolds(c.path, mine.file, vault.LongNameFile) {
				os.RemoveAll(c.path)
				return Entry{}, false // the original is listed already
			}
		}
	}

	// 3. Rename to an alternative name.
	kind := KindFile
	if c.isDir {
		e := Entry{Node: c.path, shortened: c.shortened}
		if f.resolveKind(&e) != nil {
			return Entry{}, false
		}
		kind = e.Kind
	}
	for _, alt := range alternativeNames(c.cleartext, c.suffix, f.v.Config.ShorteningThreshold) {
		if validName(alt) != nil {
			continue
		}
		dst := f.targetFor(dirID, alt)
		if _, err := os.Lstat(dst.node); !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		src := Entry{Node: c.path, Kind: kind, shortened: c.shortened, resolved: true}
		if err := f.move(src, dst); err != nil {
			return Entry{}, false
		}
		return dst.entry(alt, kind), true
	}
	return Entry{}, false // no free name: leave it, hidden
}

func isDir(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.IsDir()
}

const unknownType Kind = -1

type typeFile struct {
	kind    Kind
	file    string
	content []byte
}

// folderType tells what a ciphertext folder holds from its type file,
// following cryptofs: dir.c9r must be a full 36-byte ID, symlink.c9r must
// be non-empty; anything less may be a sync in progress.
func folderType(p string, shortened bool) typeFile {
	if b := readUpTo(filepath.Join(p, vault.DirFile), 36); len(b) == 36 {
		return typeFile{KindDir, vault.DirFile, b}
	}
	if b := readUpTo(filepath.Join(p, vault.SymlinkFile), maxSmallFile); len(b) > 0 {
		return typeFile{KindSymlink, vault.SymlinkFile, b}
	}
	if shortened {
		if _, err := os.Stat(filepath.Join(p, vault.ContentsFile)); err == nil {
			return typeFile{kind: KindFile, file: vault.ContentsFile}
		}
	}
	return typeFile{kind: unknownType}
}

func readUpTo(p string, n int) []byte {
	fh, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer fh.Close()
	b, _ := io.ReadAll(io.LimitReader(fh, int64(n)))
	return b
}

// onlyHolds reports whether folder p contains only files from allowed.
func onlyHolds(p string, allowed ...string) bool {
	ents, err := os.ReadDir(p)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || !contains(allowed, e.Name()) {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// alternativeNames ports cryptofs' renameConflictingFile naming: keep the
// extension, give the sync tool's suffix at most half of the room, then
// fall back to " (1)" ... " (9)". Lengths are in UTF-16 units, as in Java,
// so both pick the same names.
func alternativeNames(cleartext, suffix string, threshold int) []string {
	maxLen := (threshold-4)/4*3 - 16
	u := utf16.Encode([]rune(cleartext))
	ext, base := []uint16(nil), u
	if i := lastIndex16(u, '.'); i > 0 {
		ext, base = u[i:], u[:i]
	}
	suf := utf16.Encode([]rune(suffix))
	net := maxLen - len(ext)
	suf = cut16(suf, min(len(suf), max(0, net/2)))
	sufLen := max(4, len(suf))
	base = cut16(base, min(len(base), max(0, net-sufLen)))

	baseStr := string(utf16.Decode(base))
	extStr := string(utf16.Decode(ext))
	sufStr := string(utf16.Decode(suf))
	fit := func(suffix string) string {
		extStr := truncateUTF8(extStr, maxNameBytes)
		room := maxNameBytes - len(extStr)
		suffix = truncateUTF8(suffix, room)
		room -= len(suffix)
		return truncateUTF8(baseStr, room) + suffix + extStr
	}
	out := []string{fit(sufStr)}
	for i := 1; i < 10; i++ {
		out = append(out, fit(" ("+strconv.Itoa(i)+")"))
	}
	return out
}

// truncateUTF8 returns the longest prefix of s that is at most maxBytes long
// without splitting a UTF-8 sequence.
func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	i := 0
	for i < len(s) {
		_, size := utf8.DecodeRuneInString(s[i:])
		if i+size > maxBytes {
			break
		}
		i += size
	}
	return s[:i]
}

func lastIndex16(u []uint16, c uint16) int {
	for i := len(u) - 1; i >= 0; i-- {
		if u[i] == c {
			return i
		}
	}
	return -1
}

// cut16 returns u[:n] without splitting a surrogate pair.
func cut16(u []uint16, n int) []uint16 {
	if n > 0 && n < len(u) && utf16.IsSurrogate(rune(u[n-1])) && u[n-1] < 0xDC00 {
		n--
	}
	return u[:n]
}
