//go:build !windows

package main

import "errors"

func runDedicated(profile, request string) error {
	return errors.New("dedicated runner requires Windows")
}
