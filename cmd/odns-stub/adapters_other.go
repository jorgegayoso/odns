//go:build !windows

package main

import (
	"errors"
	"os"
)

// Adapter management exists only on Windows. On other systems the stub can
// still run with -no-adapters and a fixed "upstream", which is how the
// tests and a Linux trial use it.

var errNotWindows = errors.New("adapter management is only implemented on Windows; use -no-adapters and set \"upstream\"")

func dataDir() string {
	if d := os.Getenv("ODNS_DATA"); d != "" {
		return d
	}
	return "."
}

func captureAdapters() ([]adapter, error) { return nil, errNotWindows }
func applyLoopback([]adapter) error       { return errNotWindows }
func restoreAdapters([]adapter) error     { return errNotWindows }
func resetLoopbackAdapters() error        { return errNotWindows }
func liveDHCPServers() []string           { return nil }
func installTask(string, string) error    { return errNotWindows }
func uninstallTask() error                { return errNotWindows }
