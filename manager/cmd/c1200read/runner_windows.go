package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// No sharing: a competing launch cannot own the same switch, even if two
// profiles refer to it. Windows releases the handle when the process dies.
func lockSwitch(path string) (*os.File, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, errProfile
	}
	handle, err := syscall.CreateFile(name, syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, errors.New("switch lock unavailable")
	}
	return os.NewFile(uintptr(handle), path), nil
}

func runDedicated(profile, request string) (string, error) {
	const root = `C:\ProgramData\Beacon`
	data, err := readBounded(filepath.Join(root, "profiles", profile+".json"), 16<<10)
	if err != nil {
		return request, errProfile
	}
	cfg, err := parseConfig(data)
	if err != nil {
		return request, err
	}
	dir := filepath.Join(root, "receipts", profile)
	if os.MkdirAll(dir, 0700) != nil {
		return request, errReceipt
	}
	lock, err := lockSwitch(filepath.Join(root, "receipts", sum(cfg.ip)+".lock"))
	if err != nil {
		return request, err
	}
	defer lock.Close()
	prune(dir, time.Now())
	image, err := os.Executable()
	if err != nil || cfg.verifyImage(image) != nil {
		return request, errProfile
	}
	r := runner{profile: profile, request: request, cfg: cfg, client: exchangeClient(), interval: 2 * time.Second}
	defer r.client.CloseIdleConnections()
	if request == "" {
		if r.request, err = r.next(context.Background(), nextWindow, nextInterval); err != nil {
			return "", err
		}
	}
	// The collection budget starts once a request is known.
	ctx, cancel := context.WithTimeout(context.Background(), 170*time.Second)
	defer cancel()
	return r.request, r.execute(ctx, filepath.Join(dir, r.request+".json"), cfg.collect)
}
