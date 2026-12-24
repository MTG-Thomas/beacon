package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParseSeparatesPackagesAndTestFlags(t *testing.T) {
	opts, err := parse([]string{"-race", `manager\internal\c1200`, "./go-probe/", "--", "-run", "TestX"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if !opts.race || opts.fix || opts.postgres {
		t.Fatalf("flags: %+v", opts)
	}
	if want := []string{"./manager/internal/c1200", "./go-probe"}; !slices.Equal(opts.packages, want) {
		t.Fatalf("packages %q, want %q", opts.packages, want)
	}
	if want := []string{"-run", "TestX"}; !slices.Equal(opts.testArgs, want) {
		t.Fatalf("test flags %q, want %q", opts.testArgs, want)
	}
	if _, err := parse([]string{"-rase"}, io.Discard); err == nil {
		t.Fatal("a misspelled flag was accepted")
	}
}

func TestFolderWithoutGoFilesMeansAllPackagesBelow(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("manager/web", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("manager/web/web.go", []byte("package web\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"manager": "./manager/...", `manager\web\`: "./manager/web", "./manager/...": "./manager/...",
		"manager/web/web.go": "./manager/web",
	} {
		if got := pattern(name); got != want {
			t.Errorf("pattern(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestTheRootMeansAllModules(t *testing.T) {
	all := []string{"./contracts/...", "./go-probe/...", "./manager/...", "./tools/..."}
	for _, args := range [][]string{nil, {""}, {"."}, {"./"}, {"./..."}, {"...", "manager"}, {"manager", "."}} {
		if got := patterns(args); !slices.Equal(got, all) {
			t.Errorf("patterns(%q) = %q, want every module", args, got)
		}
	}
}

func TestARunWithoutTestsIsNotASuccess(t *testing.T) {
	none := "ok  \ta\t0.1s [no tests to run]\n?   \tb\t[no test files]\n"
	if text, err := testResult("go: downloading x\n"+none, nil); err == nil || !strings.Contains(text, "no test ran") {
		t.Errorf("no test ran, but the result is %q, %v", text, err)
	}
	if _, err := testResult(none+"ok  \tc\t0.1s\n", nil); err != nil {
		t.Errorf("one package ran a test: %v", err)
	}
	if text, err := testResult("?   \tb\t[no test files]\n", nil); err != nil || !strings.Contains(text, "no test files") {
		t.Errorf("a package without tests: %q, %v", text, err)
	}
	if _, err := testResult("FAIL\tc\t0.1s\n", errors.New("exit 1")); err == nil {
		t.Error("a failure was lost")
	}
}

func TestLiveSettingsNeverReachTheTests(t *testing.T) {
	live := []string{"PATH=x", "BEACON_PG_DSN=postgres://live", "beacon_api_key=k", "BEACONX=1"}
	env, removed := testEnv(live, false)
	if want := []string{"PATH=x", "BEACONX=1"}; !slices.Equal(env, want) {
		t.Fatalf("environment %q, want %q", env, want)
	}
	if want := []string{"BEACON_PG_DSN", "beacon_api_key"}; !slices.Equal(removed, want) {
		t.Fatalf("removed %q, want names only: %q", removed, want)
	}
	env, removed = testEnv(live, true)
	if !slices.Contains(env, live[1]) || !slices.Equal(removed, []string{"beacon_api_key"}) {
		t.Fatalf("with -postgres: kept %q, removed %q", env, removed)
	}
}

func TestFindCompiler(t *testing.T) {
	look := func(present ...string) func(string) (string, error) {
		return func(name string) (string, error) {
			if slices.Contains(present, name) {
				return filepath.Join(t.TempDir(), filepath.Base(strings.ReplaceAll(name, `\`, "/"))), nil
			}
			return "", errors.New("missing")
		}
	}
	env := func(cc string) func(string) string {
		return func(name string) string { return map[string]string{"CC": cc, "SystemDrive": "C:"}[name] }
	}
	msys := `C:\msys64\ucrt64\bin\gcc.exe`
	for _, tc := range []struct {
		name, system, cc, want string
		present                []string
	}{
		{"CC wins", "linux", "mycc", "mycc", []string{"mycc", "gcc"}},
		{"on PATH", "linux", "", "gcc", []string{"gcc", "clang"}},
		{"clang on Linux", "linux", "", "clang", []string{"clang"}},
		{"MSYS2 outside PATH", "windows", "", "gcc.exe", []string{msys}},
		{"clang on Windows", "windows", "", "", []string{"clang"}},
		{"nothing", "linux", "", "", nil},
	} {
		got, err := findCompiler(tc.system, env(tc.cc), look(tc.present...))
		if tc.want == "" {
			if err == nil || !strings.Contains(err.Error(), "C compiler") {
				t.Errorf("%s: got %q, %v, want an explanation", tc.name, got, err)
			}
			continue
		}
		if err != nil || filepath.Base(got) != tc.want || !filepath.IsAbs(got) {
			t.Errorf("%s: got %q, %v, want %s", tc.name, got, err, tc.want)
		}
	}
}

func TestEveryFailureIsReported(t *testing.T) {
	var out bytes.Buffer
	err := runAll([]gate{
		{"one", func() (string, error) { return "first detail", errors.New("exit 1") }},
		{"two", func() (string, error) { return "", nil }},
		{"three", func() (string, error) { return "", errors.New("exit 3") }},
	}, &out)
	if err == nil || err.Error() != "failed: one, three" {
		t.Fatalf("error %v", err)
	}
	for _, want := range []string{"first detail", "ok   two", "exit 3"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %q in:\n%s", want, out.String())
		}
	}
}

func TestFailuresKeepsAllButPassedPackages(t *testing.T) {
	got := failures("ok  \ta\t0.1s\n?   \tb\t[no test files]\n--- FAIL: TestC (0.00s)\n    c_test.go:1: no\nFAIL\tc\t0.1s\n")
	if want := "--- FAIL: TestC (0.00s)\n    c_test.go:1: no\nFAIL\tc\t0.1s\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFormatSource(t *testing.T) {
	dir := t.TempDir()
	ugly := filepath.Join(dir, "a.go")
	write := func(path, text string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(ugly, "package a\nvar  x = 1\n")
	if text, err := formatSource([]string{dir}, false); err == nil || !strings.Contains(text, "a.go") {
		t.Fatalf("unformatted file: %q, %v", text, err)
	}
	if text, err := formatSource([]string{dir}, true); err != nil || !strings.Contains(text, "formatted") {
		t.Fatalf("fix: %q, %v", text, err)
	}
	if text, err := formatSource([]string{dir}, false); err != nil || text != "" {
		t.Fatalf("after the fix: %q, %v", text, err)
	}
	write(filepath.Join(dir, "b.go"), "package {\n")
	if text, err := formatSource([]string{dir}, true); err == nil || !strings.Contains(text, "b.go") {
		t.Fatalf("a file that does not parse: %q, %v", text, err)
	}
}
