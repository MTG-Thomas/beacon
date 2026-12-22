//go:build !windows

package main

import "errors"

func runDedicated(profile, request string) (string, error) {
	return request, errors.New("dedicated runner requires Windows")
}
