package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"github.com/Brandl/clavigo/internal/client"
	"github.com/Brandl/clavigo/internal/credential"
	"github.com/pelletier/go-toml/v2"
)

const connectionFile = "connection.toml"

type connection struct {
	Broker      string  `toml:"broker"`
	TokenFile   string  `toml:"token_file"`
	MachineFile *string `toml:"machine_file,omitempty"`
	ServerCert  *string `toml:"server_cert,omitempty"`
}

func (c connection) configure() error {
	if !credential.ValidOrigin(c.Broker) || !filepath.IsAbs(c.TokenFile) || filepath.Clean(c.TokenFile) != c.TokenFile {
		return errors.New("expected an HTTPS origin and an absolute client token file path")
	}
	if c.MachineFile != nil {
		if !filepath.IsAbs(*c.MachineFile) || filepath.Clean(*c.MachineFile) != *c.MachineFile {
			return errors.New("expected an absolute machine PEM file path")
		}
		if err := os.Setenv("CLAVIGO_MACHINE_FILE", *c.MachineFile); err != nil {
			return err
		}
	}
	if c.ServerCert != nil {
		if c.MachineFile == nil || !filepath.IsAbs(*c.ServerCert) || filepath.Clean(*c.ServerCert) != *c.ServerCert {
			return errors.New("direct mode requires machine_file and an absolute server_cert path")
		}
		if err := os.Setenv("CLAVIGO_SERVER_CERT", *c.ServerCert); err != nil {
			return err
		}
	}
	return errors.Join(os.Setenv("CLAVIGO_BROKER", c.Broker), os.Setenv("CLAVIGO_CLIENT_TOKEN_FILE", c.TokenFile))
}

// Standalone and connected defaults are mutually exclusive. Never look in a checkout.
func setupDir() (string, bool, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", false, errors.New("setup requires an absolute home directory")
	}
	dir := filepath.Join(home, ".clavigo")
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return dir, false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return "", false, errors.New("expected a private ~/.clavigo directory owned by the current user")
	}
	return dir, true, nil
}

func connect(args []string) error {
	if explicitSetting() != "" {
		return errors.New("connect requires a clean shell without explicit Clavigo settings")
	}
	if _, ok := os.LookupEnv("CLAVIGO_PASSWORD_FD"); ok {
		return errors.New("do not supply CLAVIGO_PASSWORD_FD to a client command")
	}
	dir, exists, err := setupDir()
	if err != nil {
		return err
	}
	if exists {
		return errors.New("connect never replaces ~/.clavigo; check clavigo status")
	}
	c := connection{Broker: args[0], TokenFile: args[1]}
	if len(args) >= 3 {
		c.MachineFile = &args[2]
	}
	if len(args) == 4 {
		c.ServerCert = &args[3]
	}
	if err := c.configure(); err != nil {
		return err
	}
	data, err := toml.Marshal(c)
	if err != nil || len(data) > 4096 {
		return errors.New("invalid or oversized connection settings")
	}
	identity, err := (client.Endpoint{Broker: c.Broker}).Identity()
	if err != nil {
		return err
	}
	if c.ServerCert != nil && !identity.Enrolled {
		return errors.New("broker did not confirm machine enrollment")
	}
	if identity.Session != "" {
		return errors.New("connect requires a client identity, not a temporary session")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	defer os.Remove(dir) // Only undo an empty directory on failure.
	if err := credential.WriteNew(filepath.Join(dir, connectionFile), data); err != nil {
		return err
	}
	fmt.Printf("Connected to %s as %s. Check permissions with clavigo access list.\n", c.Broker, identity.Client)
	return nil
}

func loadConnection() error {
	dir, exists, err := setupDir()
	if err != nil || !exists {
		return err
	}
	data, err := credential.ReadPrivate(filepath.Join(dir, connectionFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var c connection
	if len(data) > 4096 || toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&c) != nil {
		return errors.New("invalid ~/.clavigo/connection.toml")
	}
	return c.configure()
}
