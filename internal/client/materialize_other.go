//go:build !linux

package client

import "errors"

func Materialize(_, _, _ string) error {
	return errors.New("borrow --file requires Linux tmpfs")
}
