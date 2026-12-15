package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestMissingFileGivesDefaults(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "nope.toml"))
	if err != nil {
		t.Fatal(err)
	}
	home, _ := os.UserHomeDir()
	if c.MountDir != filepath.Join(home, "Vaults") || !c.OpenAfterUnlock || !c.AutoLock.OnSuspend || c.Path != "" {
		t.Fatalf("defaults = %+v", c)
	}
}

func TestFullConfig(t *testing.T) {
	home, _ := os.UserHomeDir()
	c, err := Load(write(t, `
mount_dir = "~/Mounts"
open_after_unlock = false

[auto_lock]
on_suspend = false
on_screen_lock = true
idle_minutes = 15
force = true

[[vault]]
path = "~/StorageBox/Personal/"
name = "Private"
read_only = true

[[vault]]
path = "/data/Work"
mount_point = "~/Documents/Work"
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.MountDir != home+"/Mounts" || c.OpenAfterUnlock || c.AutoLock != (AutoLock{false, true, 15, true}) {
		t.Fatalf("got %+v", c)
	}
	if got := c.TargetFor(home + "/StorageBox/Personal"); got != (Target{"Private", home + "/Mounts/Private", true}) {
		t.Errorf("Personal target = %+v", got)
	}
	if got := c.TargetFor("/data/Work"); got != (Target{"Work", home + "/Documents/Work", false}) {
		t.Errorf("Work target = %+v", got)
	}
	if got := c.TargetFor("/elsewhere/Other"); got != (Target{"Other", home + "/Mounts/Other", false}) {
		t.Errorf("unlisted target = %+v", got)
	}
}

func TestPartialKeepsDefaults(t *testing.T) {
	c, err := Load(write(t, "[auto_lock]\nidle_minutes = 5\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.AutoLock.OnSuspend || !c.OpenAfterUnlock || c.AutoLock.IdleMinutes != 5 {
		t.Fatalf("got %+v", c)
	}
}

func TestErrors(t *testing.T) {
	cases := map[string]string{
		"mount_dr = \"~/x\"":                                  "unknown setting",
		"mount_dir = \"relative\"":                            "absolute",
		"[auto_lock]\nidle_minutes = -1":                      "idle_minutes",
		"[[vault]]\nname = \"x\"":                             "path is required",
		"[[vault]]\npath = \"/a\"\nname = \"a/b\"":            "plain folder name",
		"[[vault]]\npath = \"/a\"\n[[vault]]\npath = \"/a/\"": "listed twice",
		"mount_dir = ":                                        "config.toml",
	}
	for body, want := range cases {
		if _, err := Load(write(t, body)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want %q", body, err, want)
		}
	}
}
