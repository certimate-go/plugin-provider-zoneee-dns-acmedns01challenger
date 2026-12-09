package main

import (
	"fmt"
	"os"
)

// lego's CLI constructors use process environment variables for providers whose
// initialization cannot be expressed by assigning the published Config fields.
func withEnvironment(values map[string]string) (func(), error) {
	type entry struct {
		name, value string
		present     bool
	}
	previous := make([]entry, 0, len(values)*2)
	restore := func() {
		for _, item := range previous {
			if item.present {
				_ = os.Setenv(item.name, item.value)
			} else {
				_ = os.Unsetenv(item.name)
			}
		}
	}
	for name, value := range values {
		for _, key := range []string{name, name + "_FILE"} {
			old, found := os.LookupEnv(key)
			previous = append(previous, entry{key, old, found})
		}
		if err := os.Unsetenv(name + "_FILE"); err != nil {
			restore()
			return nil, fmt.Errorf("clear DNS setting %s_FILE", name)
		}
		var err error
		if value == "" {
			err = os.Unsetenv(name)
		} else {
			err = os.Setenv(name, value)
		}
		if err != nil {
			restore()
			return nil, fmt.Errorf("set DNS setting %s", name)
		}
	}
	return restore, nil
}
