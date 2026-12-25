package credential

import (
	"errors"
	"io"
	"os"
)

func ReadFile(file string) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return Read(f)
}

// Read a complete value before starting a process or publishing a file.
func Read(r io.Reader) ([]byte, error) {
	const limit = 64 << 10
	value, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if len(value) == 0 || len(value) > limit {
		return nil, errors.New("credential must contain 1 to 65536 bytes")
	}
	return value, nil
}
