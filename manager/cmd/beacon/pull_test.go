package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestPullObservationDispatch(t *testing.T) {
	for _, args := range [][]string{
		{"pull-observation"},
		{"pull-observation", "--endpoint-key=do-not-log"},
		{"pull-observation", "--request-signing-key=do-not-log"},
		{"pull-observation", "do-not-log"},
	} {
		var out, errOut bytes.Buffer
		err := run(args, &out, &errOut)
		if err == nil || !strings.Contains(err.Error(), "pull-observation") ||
			out.Len() != 0 || strings.Contains(err.Error()+errOut.String(), "do-not-log") {
			t.Fatalf("unexpected command result: %v %q %q", err, &out, &errOut)
		}
	}
}

func TestPullSigningFlag(t *testing.T) {
	var out, diag bytes.Buffer
	if err := runPullObservation([]string{"--help"}, &out, &diag); err != nil || !strings.Contains(diag.String(), "request-signing-key-file") {
		t.Fatal("request signing flag missing")
	}
	if err := runPullObservation([]string{"--request-signing-key-file="}, &out, &diag); err == nil || !strings.Contains(err.Error(), "invalid arguments") {
		t.Fatal("explicit empty signing file must not disable proof")
	}
}
