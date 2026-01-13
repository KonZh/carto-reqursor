package state

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func newTestMessage() *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion("example.org.", dns.TypeA)
	return msg
}

func TestOnNeedSuppressesDo53AfterSuccess(t *testing.T) {
	mgr := NewManager()
	ip := net.ParseIP("192.0.2.1")

	first := NewQueryHandle(newTestMessage())
	decision := mgr.OnNeedAuthoritativeLookup(ip, first)
	if !decision.InitiateDoQ {
		t.Fatalf("expected initial DoQ initiation")
	}

	ready := mgr.OnEncryptedHandshakeCompleteSuccess(ip, nil, time.Now())
	if len(ready) != 1 {
		t.Fatalf("expected queued query to be returned, got %d", len(ready))
	}

	second := NewQueryHandle(newTestMessage())
	decision2 := mgr.OnNeedAuthoritativeLookup(ip, second)
	if !decision2.CanUseDoQ {
		t.Fatal("expected DoQ to be available after success")
	}
	if decision2.SendDo53 {
		t.Fatal("expected Do53 suppressed after recent DoQ success")
	}
}

func TestHandshakeFailureAddsDo53Fallback(t *testing.T) {
	mgr := NewManager()
	ip := net.ParseIP("198.51.100.5")

	initial := NewQueryHandle(newTestMessage())
	first := mgr.OnNeedAuthoritativeLookup(ip, initial)
	if !first.InitiateDoQ {
		t.Fatalf("expected DoQ attempt before success")
	}
	mgr.OnEncryptedHandshakeCompleteSuccess(ip, nil, time.Now())

	qh := NewQueryHandle(newTestMessage())
	decision := mgr.OnNeedAuthoritativeLookup(ip, qh)
	if decision.SendDo53 {
		t.Fatal("expected Do53 suppressed after DoQ success")
	}

	fallback := mgr.OnEncryptedHandshakeCompleteFail(ip, time.Now())
	if len(fallback) != 2 {
		t.Fatalf("expected fallback for two outstanding queries, got %d", len(fallback))
	}
}
