package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"github.com/certimate-go/certimate/pkg/core"
	"github.com/certimate-go/certimate/pkg/plugin"
)

type server struct {
	gate        chan struct{}
	challengers map[string]core.ACMEChallenger
}

type dnsSettings struct {
	Name        string   `json:"recordName"`
	Value       string   `json:"recordValue"`
	Nameservers []string `json:"nameservers"`
	TTL         int      `json:"ttl"`
}

func (s *server) lock(ctx context.Context) error {
	select {
	case s.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			s.unlock()
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *server) unlock() { <-s.gate }

func (s *server) Process(ctx context.Context, req *plugin.Request, logger *slog.Logger) (*plugin.Result, error) {
	if err := s.lock(ctx); err != nil {
		return nil, err
	}
	defer s.unlock()

	if req.ExecutionID == "" || req.Dns == nil {
		return nil, errors.New("DNS challenge requires an execution ID and DNS payload")
	}
	if _, exists := s.challengers[req.ExecutionID]; exists {
		return &plugin.Result{Dns: &plugin.DnsResult{}}, nil
	}
	cfg, err := parseDNSConfig(req.ExtendedConfigJSON)
	if err != nil {
		return nil, err
	}
	access, err := parseAccessConfig(req.AccessConfigJSON)
	if err != nil {
		return nil, err
	}

	value := sha256.Sum256([]byte(req.Dns.KeyAuth))
	if cfg.Value != base64.RawURLEncoding.EncodeToString(value[:]) {
		return nil, errors.New("recordValue does not match the DNS challenge")
	}
	domain, restore, err := configureLego(cfg.dnsSettings, strings.TrimPrefix(req.Dns.Domain, "*."), logger)
	if err != nil {
		return nil, err
	}
	defer restore()

	challenger, err := newChallenger(access, cfg)
	if err != nil {
		return nil, fmt.Errorf("configure %s: %w", providerType, err)
	}

	if err := challenger.Present(ctx, domain, req.Dns.Token, req.Dns.KeyAuth); err != nil {
		return nil, fmt.Errorf("create TXT record with %s: %w", providerType, err)
	}

	s.challengers[req.ExecutionID] = challenger
	return &plugin.Result{Dns: &plugin.DnsResult{}}, nil
}

func (s *server) PostProcess(ctx context.Context, req *plugin.Request, logger *slog.Logger) error {
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer s.unlock()

	challenger, exists := s.challengers[req.ExecutionID]
	if !exists {
		return nil
	}
	cfg, err := parseDNSConfig(req.ExtendedConfigJSON)
	if err != nil {
		return err
	}

	domain, restore, err := configureLego(cfg.dnsSettings, strings.TrimPrefix(req.Dns.Domain, "*."), logger)
	if err != nil {
		return err
	}
	defer restore()
	if err := challenger.CleanUp(ctx, domain, req.Dns.Token, req.Dns.KeyAuth); err != nil {
		return fmt.Errorf("remove TXT record with %s: %w", providerType, err)
	}
	delete(s.challengers, req.ExecutionID)
	return nil
}

func parseDNSConfig(raw string) (providerConfig, error) {
	var cfg providerConfig
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, fmt.Errorf("invalid DNS challenge configuration: %w", err)
	}
	if cfg.Name == "" || cfg.Value == "" {
		return cfg, errors.New("DNS challenge requires recordName and recordValue")
	}
	return cfg, nil
}
