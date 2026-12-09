package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

// setting accepts the JSON scalar values used by credential and provider forms.
type setting string

func (s *setting) UnmarshalJSON(raw []byte) error {
	var value string
	if err := json.Unmarshal(raw, &value); err == nil {
		*s = setting(value)
		return nil
	}
	literal := string(raw)
	if _, err := strconv.ParseInt(literal, 10, 64); err == nil || literal == "true" || literal == "false" {
		*s = setting(literal)
		return nil
	}
	return errors.New("expected a string, integer, or boolean")
}

func parseAccessConfig(raw string) (accessConfig, error) {
	var access accessConfig
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &access); err != nil {
			return access, fmt.Errorf("invalid DNS access configuration: %w", err)
		}
	}
	return access, nil
}
