//go:build !linux

package main

// Non-Linux builds are limited to local UI preview.
func lockState(path string) (func(), error) { return func() {}, nil }
