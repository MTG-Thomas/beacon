// Command check runs every local gate from the repository root and reports all
// failures together. It behaves the same in every shell:
//
//	go run ./tools/check                                  every gate, every module
//	go run ./tools/check -fix                             format the source first
//	go run ./tools/check -race                            add the race detector
//	go run ./tools/check manager/internal/c1200           vet and test one package
//	go run ./tools/check -race manager/internal/c1200 -- -run TestPort -count=20
//
// Arguments after -- go to go test.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"go/format"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

// sourceDirs holds all Go source. Each is also a package pattern.
var sourceDirs = []string{"contracts", "go-probe", "manager", "tools"}

const noCompiler = `the race detector needs a C compiler, and none was found.
  Windows: install MSYS2, then run "pacman -S mingw-w64-ucrt-x86_64-gcc" in its shell
  Linux:   install gcc
Without -race the other gates still run.`

type options struct {
	fix, race, postgres bool
	packages, testArgs  []string
}

type gate struct {
	name string
	run  func() (string, error)
}

func main() {
	opts, err := parse(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		os.Exit(2) // the flag package has already printed the reason
	}
	if err := check(opts, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "check:", err)
		os.Exit(1)
	}
}

func parse(args []string, out io.Writer) (options, error) {
	var opts options
	if i := slices.Index(args, "--"); i >= 0 {
		args, opts.testArgs = args[:i], args[i+1:]
	}
	flags := flag.NewFlagSet("check", flag.ContinueOnError)
	flags.SetOutput(out)
	flags.Usage = func() {
		fmt.Fprintln(out, "usage: go run ./tools/check [flags] [package ...] [-- go test flags]")
		flags.PrintDefaults()
	}
	flags.BoolVar(&opts.fix, "fix", false, "format the source before checking it")
	flags.BoolVar(&opts.race, "race", false, "run the tests with the race detector")
	flags.BoolVar(&opts.postgres, "postgres", false, "run the tests that write to the disposable database in BEACON_PG_DSN")
	if err := flags.Parse(args); err != nil {
		return opts, err
	}
	opts.packages = patterns(flags.Args())
	return opts, nil
}

// patterns returns the packages to check. No name, or the root itself, means
// all modules: a root pattern alone would silently skip two of the three.
func patterns(names []string) []string {
	var list []string
	for _, name := range names {
		if name = pattern(name); name == "./" || name == "./." || name == "./..." {
			names = nil
			break
		}
		list = append(list, name)
	}
	if len(names) == 0 {
		list = nil
		for _, dir := range sourceDirs {
			list = append(list, "./"+dir+"/...")
		}
	}
	return list
}

// pattern makes a path from the root a package pattern, so that
// manager\internal\c1200 and ./manager/internal/c1200 mean the same. A folder
// that holds packages but is none itself, such as manager, means all of them,
// and a file means its package.
func pattern(name string) string {
	name = strings.TrimPrefix(strings.ReplaceAll(name, `\`, "/"), "./")
	if strings.HasSuffix(name, ".go") {
		name = path.Dir(name)
	}
	name = "./" + strings.TrimSuffix(name, "/")
	if name == "./" || name == "./." {
		return name
	}
	if strings.HasSuffix(name, "...") { // Windows ignores the dots and would find the folder
		return name
	}
	if info, err := os.Stat(name); err == nil && info.IsDir() {
		if files, _ := filepath.Glob(name + "/*.go"); len(files) == 0 {
			name += "/..."
		}
	}
	return name
}

func check(opts options, out io.Writer) error {
	if _, err := os.Stat("go.work"); err != nil {
		return errors.New("run this from the repository root")
	}
	env, removed := testEnv(os.Environ(), opts.postgres)
	if len(removed) > 0 {
		fmt.Fprintln(out, "ignored for the tests:", strings.Join(removed, ", "))
	}
	if opts.postgres && strings.TrimSpace(os.Getenv("BEACON_PG_DSN")) == "" {
		return errors.New("-postgres needs BEACON_PG_DSN, set to a disposable database")
	}

	test, testName := []string{"test"}, "test"
	if opts.race {
		compiler, err := findCompiler(runtime.GOOS, os.Getenv, exec.LookPath)
		if err != nil {
			return err
		}
		test, testName = append(test, "-race"), "test -race"
		// gcc finds its own assembler, linker and libraries through PATH.
		env = append(env, "CGO_ENABLED=1", `CC="`+compiler+`"`,
			"PATH="+filepath.Dir(compiler)+string(os.PathListSeparator)+os.Getenv("PATH"))
	}
	gates := []gate{{"format", func() (string, error) { return formatSource(sourceDirs, opts.fix) }}}
	// Runner code differs per system, so one system alone misses half of it.
	for _, system := range []string{"linux", "windows"} {
		vetEnv := append(slices.Clone(env), "GOOS="+system, "CGO_ENABLED=0")
		gates = append(gates, gate{"vet " + system, goCommand(vetEnv, append([]string{"vet"}, opts.packages...))})
	}
	// The caller's flags come last, so they cannot swallow -race or a package.
	test = append(append(test, opts.packages...), opts.testArgs...)
	runTests := goCommand(env, test)
	gates = append(gates, gate{testName, func() (string, error) {
		output, err := runTests()
		return testResult(output, err)
	}})
	if opts.fix { // the other gates must see the formatted files
		first := gates[0].run
		text, err := first()
		gates[0].run = func() (string, error) { return text, err }
	}
	return runAll(gates, out)
}

// runAll runs the gates side by side and prints every failure, not only the first.
func runAll(gates []gate, out io.Writer) error {
	var wait sync.WaitGroup
	var lock sync.Mutex
	var failed []string
	for _, g := range gates {
		wait.Add(1)
		go func() {
			defer wait.Done()
			start := time.Now()
			text, err := g.run()
			lock.Lock()
			defer lock.Unlock()
			word := "ok  "
			if err != nil {
				word, failed = "FAIL", append(failed, g.name)
			}
			fmt.Fprintf(out, "%s %-12s %5.1fs\n", word, g.name, time.Since(start).Seconds())
			if text = strings.TrimSpace(text); text != "" {
				fmt.Fprintln(out, "  "+strings.ReplaceAll(text, "\n", "\n  "))
			}
			if err != nil && text == "" {
				fmt.Fprintln(out, "  "+err.Error())
			}
		}()
	}
	wait.Wait()
	if len(failed) > 0 {
		slices.Sort(failed)
		return errors.New("failed: " + strings.Join(failed, ", "))
	}
	return nil
}

func goCommand(env, args []string) func() (string, error) {
	return func() (string, error) {
		cmd := exec.Command("go", args...)
		cmd.Env = env // the last value of a repeated name wins
		output, err := cmd.CombinedOutput()
		return strings.ReplaceAll(string(output), "\r\n", "\n"), err
	}
}

// testResult fails a run in which no test ran, for example because -run matched
// nothing. Go itself reports that as a success.
func testResult(output string, err error) (string, error) {
	ran, empty := false, false
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, "ok  \t") {
			none := strings.Contains(line, "[no tests to run]")
			ran, empty = ran || !none, empty || none
		}
	}
	text := failures(output)
	switch {
	case err != nil || ran:
		return text, err
	case empty:
		return text + "\nno test ran: -run matched nothing in these packages", errors.New("no test ran")
	}
	return strings.TrimSpace(text + "\nno test files in these packages"), nil
}

// failures drops the lines about packages that passed, unless they report
// coverage, and keeps all others.
func failures(output string) string {
	var kept []string
	for _, line := range strings.Split(output, "\n") {
		passed := strings.HasPrefix(line, "ok  \t") && !strings.Contains(line, "coverage: ")
		if passed || strings.HasSuffix(line, "[no test files]") {
			continue
		}
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

// testEnv removes Beacon settings, so a test cannot reach a live system by
// accident. The database is kept only when the caller asked for it.
func testEnv(environ []string, postgres bool) (env, removed []string) {
	for _, entry := range environ {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(strings.ToUpper(name), "BEACON_") && !(postgres && name == "BEACON_PG_DSN") {
			removed = append(removed, name)
			continue
		}
		env = append(env, entry)
	}
	return env, removed
}

// findCompiler returns the C compiler for cgo: $CC, gcc or clang on PATH, or
// the gcc of a default MSYS2 installation, which is not on PATH.
func findCompiler(system string, getenv func(string) string, look func(string) (string, error)) (string, error) {
	names := []string{"gcc", "clang"}
	if system == "windows" { // clang for MSVC cannot build cgo code
		root := getenv("SystemDrive") + `\msys64\`
		names = []string{"gcc", root + `ucrt64\bin\gcc.exe`, root + `mingw64\bin\gcc.exe`}
	}
	if cc := getenv("CC"); cc != "" {
		names = append([]string{cc}, names...)
	}
	for _, name := range names {
		if found, err := look(name); err == nil {
			return filepath.Abs(found)
		}
	}
	return "", errors.New(noCompiler)
}

// formatSource lists the files gofmt would change, or rewrites them.
func formatSource(dirs []string, fix bool) (string, error) {
	var report []string
	unformatted := false
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(file string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || filepath.Ext(file) != ".go" {
				return err
			}
			source, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			want, err := format.Source(source)
			if err != nil {
				unformatted = true
				report = append(report, filepath.ToSlash(file)+": "+err.Error())
				return nil
			}
			if bytes.Equal(source, want) {
				return nil
			}
			if fix {
				report = append(report, "formatted "+filepath.ToSlash(file))
				return os.WriteFile(file, want, 0o644)
			}
			unformatted = true
			report = append(report, "not formatted: "+filepath.ToSlash(file))
			return nil
		})
		if err != nil {
			return strings.Join(report, "\n"), err
		}
	}
	if unformatted {
		if !fix {
			report = append(report, "run: go run ./tools/check -fix")
		}
		return strings.Join(report, "\n"), errors.New("source is not formatted")
	}
	return strings.Join(report, "\n"), nil
}
