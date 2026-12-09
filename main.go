package main

import (
	"context"
	"embed"
	"os"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/plugin"
	githubplugin "github.com/hashicorp/go-plugin"
)

//go:embed schema
var schemaFS embed.FS

const displayNameKey = "plugin." + providerType + ".name"

func main() {
	_ = os.Setenv("LEGO_DEBUG_DNS_API_HTTP_CLIENT", "false")
	githubplugin.Serve(plugin.ServeConfig(&server{
		gate:        make(chan struct{}, 1),
		challengers: make(map[string]core.ACMEChallenger),
	}))
}

func (*server) GetMetadata(context.Context) (*plugin.Metadata, error) {
	return &plugin.Metadata{
		ProviderType:         providerType,
		AccessProviderType:   accessType,
		ProtocolVersion:      plugin.ProtocolVersion,
		Capability:           plugin.CapabilityDns,
		DisplayNameKey:       displayNameKey,
		AccessDisplayNameKey: displayNameKey,
	}, nil
}

func (*server) GetConfigSchema(context.Context) (*plugin.ConfigSchema, error) {
	access, err := plugin.LoadAccessSchema(schemaFS)
	if err != nil {
		return nil, err
	}
	config, err := plugin.LoadProviderSchema(schemaFS)
	if err != nil {
		return nil, err
	}
	i18n, err := plugin.LoadI18n(schemaFS)
	if err != nil {
		return nil, err
	}
	return &plugin.ConfigSchema{
		AccessSchemaJSON:   access,
		ProviderSchemaJSON: config,
		I18n:               i18n,
	}, nil
}
