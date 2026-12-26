package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestLocalExpiry(t *testing.T) {
	path := filepath.Join(t.TempDir(), leaseName)
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		go watchLease(ctx, stop, path, time.Now().Add(time.Second))
		time.Sleep(750 * time.Millisecond)
		synctest.Wait()
		if ctx.Err() != nil {
			t.Fatal("lease expired early")
		}
		time.Sleep(250 * time.Millisecond)
		synctest.Wait()
		if ctx.Err() == nil {
			t.Fatal("broker remained active past lease deadline")
		}
	})
}

func TestLocalSocketRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "broker.sock")
	if err := os.WriteFile(path, []byte("not a socket"), 0600); err != nil {
		t.Fatal(err)
	}
	if removeAbandonedSocket(path) == nil {
		t.Fatal("replaced a regular file")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	if removeAbandonedSocket(path) == nil {
		t.Fatal("removed a live socket")
	}
	l.Close()
	if err := removeAbandonedSocket(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal("stale socket survived")
	}
}
