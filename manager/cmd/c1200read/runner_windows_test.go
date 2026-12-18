package main

import (
	"path/filepath"
	"testing"
)

func TestSwitchExclusion(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "same.lock")
	a, err := lockSwitch(path)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if second, err := lockSwitch(path); err == nil {
		second.Close()
		t.Fatal("admitted overlapping owner")
	}
	b, err := lockSwitch(filepath.Join(dir, "different.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	after, err := lockSwitch(path)
	if err != nil {
		t.Fatal("lock did not release", err)
	}
	after.Close()
}
