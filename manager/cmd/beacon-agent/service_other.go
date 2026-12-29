//go:build !windows

package main

func runService(string) (bool, error) { return false, nil }
