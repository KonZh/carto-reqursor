package recursive

import (
	"context"
	"fmt"
	"net"
	"time"

	"doqrecursor/pkg/state"
	"github.com/miekg/dns"
)

func (e *Engine) Resolve(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	if len(req.Question) == 0 {
		return nil, fmt.Errorf("missing question")
	}
	question := req.Question[0]
	return e.iterativeResolve(ctx, dns.Fqdn(question.Name), question.Qtype, 0)
}

func (e *Engine) iterativeResolve(ctx context.Context, qname string, qtype uint16, depth int) (*dns.Msg, error) {
	if depth > 10 {
		return nil, fmt.Errorf("maximum recursion depth reached for %s", qname)
	}
	servers := append([]net.IP(nil), e.rootHints...)
	for iteration := 0; iteration < 16; iteration++ {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		servers = e.prioritizeServers(servers)
		for _, server := range servers {
			resp, err := e.queryAuthoritative(ctx, server, qname, qtype)
			if err != nil {
				continue
			}
			if len(resp.Answer) > 0 {
				return resp, nil
			}
			if resp.Rcode != dns.RcodeSuccess || len(resp.Ns) == 0 {
				continue
			}
			next := e.buildNextServers(ctx, resp, depth)
			if len(next) == 0 {
				continue
			}
			servers = next
			goto nextRound
		}
		return nil, fmt.Errorf("no authoritative path for %s", qname)
	nextRound:
		continue
	}
	return nil, fmt.Errorf("resolution limit reached for %s", qname)
}

func (e *Engine) queryAuthoritative(ctx context.Context, server net.IP, qname string, qtype uint16) (*dns.Msg, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(qname, qtype)
	handle := state.NewQueryHandle(msg)
	handle.TargetIP = server
	decision := e.manager.OnNeedAuthoritativeLookup(server, handle)
	e.logTransportDecision(server, decision)
	e.maybeProbeDoQ(server, decision)

	queryCtx, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()

	if decision.CanUseDoQ {
		go e.sendDoQQuery(server, handle)
	}
	if decision.EarlyData {
		go e.sendDoQQuery(server, handle)
	}
	if decision.SendDo53 {
		go e.sendDo53Query(queryCtx, server, handle)
	}

	select {
	case res := <-handle.ResponseChan:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Msg, nil
	case <-queryCtx.Done():
		return nil, queryCtx.Err()
	}
}

func (e *Engine) buildNextServers(ctx context.Context, resp *dns.Msg, depth int) []net.IP {
	select {
	case <-ctx.Done():
		return nil
	default:
	}
	seen := make(map[string]struct{})
	var list []net.IP
	for _, extra := range resp.Extra {
		switch rr := extra.(type) {
		case *dns.A:
			ip := rr.A
			if _, ok := seen[ip.String()]; !ok {
				seen[ip.String()] = struct{}{}
				list = append(list, ip)
			}
		case *dns.AAAA:
			ip := rr.AAAA
			if _, ok := seen[ip.String()]; !ok {
				seen[ip.String()] = struct{}{}
				list = append(list, ip)
			}
		}
	}
	if len(list) > 0 {
		return list
	}
	if depth >= 8 {
		return nil
	}
	for _, nsRR := range resp.Ns {
		ns, ok := nsRR.(*dns.NS)
		if !ok {
			continue
		}
		ips := e.resolveNameToIPs(ctx, ns.Ns, depth+1)
		for _, ip := range ips {
			if _, ok := seen[ip.String()]; !ok {
				seen[ip.String()] = struct{}{}
				list = append(list, ip)
			}
		}
	}
	return list
}

func (e *Engine) resolveNameToIPs(ctx context.Context, name string, depth int) []net.IP {
	var collected []net.IP
	if depth > 10 {
		return nil
	}
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		resp, err := e.iterativeResolve(ctx, dns.Fqdn(name), qt, depth)
		if err != nil {
			continue
		}
		for _, rr := range resp.Answer {
			switch record := rr.(type) {
			case *dns.A:
				collected = append(collected, record.A)
			case *dns.AAAA:
				collected = append(collected, record.AAAA)
			}
		}
	}
	return collected
}

func defaultRootHints() []net.IP {
	strings := []string{
		"198.41.0.4",
		"199.9.14.201",
		"192.33.4.12",
		"199.7.91.13",
		"192.203.230.10",
	}
	var hints []net.IP
	for _, s := range strings {
		if ip := net.ParseIP(s); ip != nil {
			hints = append(hints, ip)
		}
	}
	return hints
}
