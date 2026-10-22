package app

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestDefaultConfigInDotConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows keeps the user config directory")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	if got, _ := configPath(""); got != filepath.Join(home, ".config", "aruba-sign", "profiles.json") {
		t.Fatal("default config", got)
	}
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	if got, _ := configPath(""); got != filepath.Join(xdg, "aruba-sign", "profiles.json") {
		t.Fatal("XDG config", got)
	}
	if got, _ := configPath("x.json"); got != "x.json" {
		t.Fatal("explicit config", got)
	}
}
