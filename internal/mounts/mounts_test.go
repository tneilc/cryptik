package mounts

import (
	"strings"
	"testing"
)

const sample = `22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw
40 22 0:35 / /home/u/Storage\040Box rw,nosuid,nodev,relatime shared:20 - fuse.rclone hetzner: rw,user_id=1000
41 40 0:36 / /home/u/Storage\040Box/inner rw shared:21 - ext4 /dev/sdb1 rw
42 22 0:37 / /home/u/Vaults/Work rw,nosuid,nodev shared:22 - fuse cryptik:Work rw,user_id=1000
43 22 0:38 / /mnt/nas rw - nfs4 nas:/export rw
bad line
`

func TestFind(t *testing.T) {
	ms, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"/home/u/Storage Box":              "fuse.rclone",
		"/home/u/Storage Box/backups/2026": "fuse.rclone",
		"/home/u/Storage Box/inner/x":      "ext4",
		"/home/u/Storage Boxed":            "ext4", // not inside, just a similar name
		"/home/u/Vaults/Work/docs":         "fuse",
		"/mnt/nas/a":                       "nfs4",
		"/home/u":                          "ext4",
	}
	for p, want := range cases {
		m, ok := Find(ms, p)
		if !ok || m.FSType != want {
			t.Errorf("%s: got %q (%v), want %q", p, m.FSType, ok, want)
		}
	}
	if !IsNetwork("fuse.rclone") || IsNetwork("fuse") || IsNetwork("ext4") {
		t.Error("IsNetwork")
	}
}

func TestUnescape(t *testing.T) {
	for in, want := range map[string]string{`a\040b`: "a b", `x\134y`: `x\y`, `end\04`: `end\04`, `plain`: "plain"} {
		if got := unescape(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
