// Command beacon-agent keeps one outbound connection to a Beacon manager and
// reads an assigned switch the moment the manager asks for it.
//
// It accepts one instruction: read a switch that its own configuration lists.
// It opens no port, runs no commands and writes nothing to a switch. Switch
// logins arrive sealed to this agent and stay in memory.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "beacon-agent:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("expected identity, check or run")
	}
	fs := flag.NewFlagSet("beacon-agent", flag.ContinueOnError)
	dir := fs.String("dir", "", "directory with "+configFile+" and "+identityFile)
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *dir == "" {
		return errors.New("expected --dir and no other arguments")
	}
	switch args[0] {
	case "identity":
		// Prints only the public halves, which the manager and the coordinator enroll.
		k, err := createKeys(*dir)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(k.public())
	case "check":
		if _, err := loadAgent(*dir, nil); err != nil {
			return err
		}
		_, err := fmt.Fprintln(out, "ready")
		return err
	case "run":
		if handled, err := runService(*dir); handled {
			return err
		}
		a, err := loadAgent(*dir, func(line string) { fmt.Fprintln(out, line) })
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		a.run(ctx)
		return nil
	}
	return errors.New("expected identity, check or run")
}

func loadAgent(dir string, log func(string)) (*agent, error) {
	c, targets, err := loadConfig(dir)
	if err != nil {
		return nil, err
	}
	k, err := loadKeys(dir)
	if err != nil {
		return nil, err
	}
	return newAgent(c, k, targets, log), nil
}
