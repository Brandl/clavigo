//go:build !linux

package client

import "errors"

func (Endpoint) Materialize(_, _ string) error {
	return errors.New("borrow --file requires Linux tmpfs")
}
