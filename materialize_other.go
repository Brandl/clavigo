//go:build !linux

package main

import "errors"

func materialize(_, _, _ string) error {
	return errors.New("materialize requires Linux tmpfs")
}
