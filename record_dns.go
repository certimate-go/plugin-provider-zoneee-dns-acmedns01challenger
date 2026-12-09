package main

import (
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/go-acme/lego/v5/challenge/dns01"
	legolog "github.com/go-acme/lego/v5/log"
	"github.com/miekg/dns"
)

func configureLego(cfg dnsSettings, domain string, logger *slog.Logger) (string, func(), error) {
	name := dns.Fqdn("_acme-challenge." + domain)
	target := dns.Fqdn(cfg.Name)

	opts := &dns01.Options{RecursiveNameservers: cfg.Nameservers}
	client := dns01.NewClient(opts)
	delegated := !strings.EqualFold(name, target)
	stop := func() {}
	if delegated {
		addr, shutdown, err := serveDelegation(name, target)
		if err != nil {
			return "", nil, fmt.Errorf("prepare delegated DNS challenge: %w", err)
		}
		stop = shutdown
		opts.RecursiveNameservers = append([]string{addr}, opts.RecursiveNameservers...)
		client = dns01.NewClient(opts)
	}
	const disableCNAME = "LEGO_DISABLE_CNAME_SUPPORT"
	previousCNAME, hasCNAME := os.LookupEnv(disableCNAME)
	if err := os.Setenv(disableCNAME, strconv.FormatBool(!delegated)); err != nil {
		stop()
		return "", nil, err
	}
	previousClient, previousLogger := dns01.DefaultClient(), legolog.Default()
	dns01.SetDefaultClient(client)
	legolog.SetDefault(logger)
	return domain, func() {
		dns01.SetDefaultClient(previousClient)
		legolog.SetDefault(previousLogger)
		if hasCNAME {
			_ = os.Setenv(disableCNAME, previousCNAME)
		} else {
			_ = os.Unsetenv(disableCNAME)
		}
		stop()
	}, nil
}

// lego follows CNAMEs itself. Answer only the challenge's CNAME queries so it
// uses the target Core selected, including when the public CNAME changes before
// cleanup. Zone discovery still uses the configured resolvers.
func serveDelegation(name, target string) (string, func(), error) {
	conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	ready := make(chan struct{})
	server := &dns.Server{
		PacketConn:        conn,
		NotifyStartedFunc: func() { close(ready) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			msg := new(dns.Msg).SetRcode(req, dns.RcodeRefused)
			if len(req.Question) == 1 && req.Question[0].Qtype == dns.TypeCNAME {
				q := req.Question[0]
				if strings.EqualFold(q.Name, name) || strings.EqualFold(q.Name, target) {
					msg.Rcode = dns.RcodeSuccess
					// A target pointing to itself ends lego's CNAME lookup.
					msg.Answer = []dns.RR{&dns.CNAME{
						Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET},
						Target: target,
					}}
				}
			}
			_ = w.WriteMsg(msg)
		}),
	}
	done := make(chan error, 1)
	go func() { done <- server.ActivateAndServe() }()
	select {
	case <-ready:
		return conn.LocalAddr().String(), func() { _ = server.Shutdown() }, nil
	case err := <-done:
		_ = conn.Close()
		return "", nil, err
	}
}
