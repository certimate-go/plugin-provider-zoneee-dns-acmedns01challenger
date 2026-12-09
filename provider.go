package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/zoneee"
)

const (
	providerType = "zoneee-dns"
	accessType   = "zoneee-dns"
)

type accessConfig struct {
	ApiUser setting `json:"apiUser"`
	ApiKey  setting `json:"apiKey"`
}

func (c accessConfig) validate() error {
	if c.ApiUser == "" {
		return fmt.Errorf("DNS access config requires %s", "apiUser")
	}
	if c.ApiKey == "" {
		return fmt.Errorf("DNS access config requires %s", "apiKey")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	Endpoint    setting `json:"endpoint"`
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"ZONEEE_API_USER":     string(access.ApiUser),
		"ZONEEE_API_KEY":      string(access.ApiKey),
		"ZONEEE_ENDPOINT":     string(opts.Endpoint),
		"ZONEEE_HTTP_TIMEOUT": string(opts.HttpTimeout),
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
