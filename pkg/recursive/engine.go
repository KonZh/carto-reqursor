package recursive

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync/atomic"
	"time"

	"doqrecursor/pkg/state"
	"doqrecursor/pkg/transport"
	"doqrecursor/pkg/util"
	"github.com/miekg/dns"
)

type Engine struct {
	manager           *state.Manager
	do53              *transport.Do53Client
	doq               *transport.DoQClient
	stats             transportStats
	rootHints         []net.IP
	stopCh            chan struct{}
	keepaliveEnabled  bool
	keepaliveInterval time.Duration
	keepaliveIdle     time.Duration
}

type transportStats struct {
	doq  uint64
	do53 uint64
}

func (s *transportStats) addDoQ() {
	atomic.AddUint64(&s.doq, 1)
}

func (s *transportStats) addDo53() {
	atomic.AddUint64(&s.do53, 1)
}

func (s *transportStats) snapshot() (uint64, uint64) {
	return atomic.LoadUint64(&s.doq), atomic.LoadUint64(&s.do53)
}

func NewEngine() *Engine {
	manager := state.NewManager()
	manager.EnablePersistence("state.json")
	if err := manager.LoadPersisted(); err != nil {
		util.Error("state load error: %v", err)
	}
	engine := &Engine{
		manager:           manager,
		do53:              transport.NewDo53Client(6 * time.Second),
		rootHints:         defaultRootHints(),
		stopCh:            make(chan struct{}),
		keepaliveEnabled:  false,
		keepaliveInterval: 45 * time.Second,
		keepaliveIdle:     60 * time.Second,
	}
	engine.doq = transport.NewDoQClient(manager, engine.handleDoQFallback)
	engine.doq.Enable0RTT(false)
	engine.doq.SetPaddingBlock(128)
	engine.doq.SetMaxSessions(64)
	if engine.keepaliveEnabled {
		go engine.keepaliveLoop()
	}
	return engine
}

func (e *Engine) handleDoQFallback(handles []*state.QueryHandle) {
	for _, qh := range handles {
		target := "<unknown>"
		if qh.TargetIP != nil {
			target = qh.TargetIP.String()
		}
		util.Info("DoQ fallback enqueued for %s/%s -> %s", qh.QName, qtypeLabel(qh.QType), target)
		go e.sendDo53Fallback(qh)
	}
}

func (e *Engine) sendDo53Fallback(qh *state.QueryHandle) {
	if qh.TargetIP == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	util.Info("Do53 fallback trigger for %s/%s -> %s", qh.QName, qtypeLabel(qh.QType), qh.TargetIP.String())
	e.sendDo53Query(ctx, qh.TargetIP, qh)
}

func (e *Engine) sendDo53Query(ctx context.Context, ip net.IP, qh *state.QueryHandle) {
	if !e.manager.MarkDo53Outstanding(ip, qh) {
		return
	}
	util.Info("Do53 send %s/%s (ID=%d) -> %s", qh.QName, qtypeLabel(qh.QType), qh.ID, ip.String())
	qh.Do53SentAt = time.Now()
	res := state.QueryResult{Source: "Do53"}
	resp, err := e.do53.Query(ctx, ip, qh.Msg)
	if err != nil {
		res.Err = err
		e.manager.OnDo53Response(ip, qh, false, time.Now())
		if qh.DoQOutstanding {
			return
		}
	} else {
		res.Msg = resp
		e.manager.OnDo53Response(ip, qh, true, time.Now())
	}
	e.stats.addDo53()
	e.deliverResult(qh, res)
}

func (e *Engine) sendDoQQuery(ip net.IP, qh *state.QueryHandle) {
	doqCtx, cancel := context.WithTimeout(context.Background(), state.TimeoutDuration)
	defer cancel()
	res := e.doq.Query(doqCtx, ip, qh)
	if res.Err == nil && res.Msg != nil {
		e.stats.addDoQ()
		e.deliverResult(qh, res)
		return
	}
	if res.Err != nil && !qh.Do53Outstanding {
		e.deliverResult(qh, res)
	}
}

func qtypeLabel(q uint16) string {
	if label, ok := dns.TypeToString[q]; ok {
		return label
	}
	return fmt.Sprintf("TYPE%d", q)
}

func (e *Engine) maybeProbeDoQ(ip net.IP, decision state.TransportDecision) {
	if !decision.InitiateDoQ {
		return
	}
	go e.doq.Probe(context.Background(), ip)
}

func (e *Engine) deliverResult(qh *state.QueryHandle, res state.QueryResult) {
	select {
	case qh.ResponseChan <- res:
	default:
	}
}

func (e *Engine) SnapshotStats() (uint64, uint64) {
	return e.stats.snapshot()
}

func (e *Engine) Shutdown() {
	close(e.stopCh)
	if err := e.manager.SavePersisted(); err != nil {
		util.Error("state save error: %v", err)
	}
}

func (e *Engine) prioritizeServers(servers []net.IP) []net.IP {
	if len(servers) < 2 {
		return servers
	}
	ordered := append([]net.IP(nil), servers...)
	now := time.Now()
	sort.SliceStable(ordered, func(i, j int) bool {
		scoreI, _ := e.doqPreferenceScore(ordered[i], now)
		scoreJ, _ := e.doqPreferenceScore(ordered[j], now)
		if scoreI == scoreJ {
			return ordered[i].String() < ordered[j].String()
		}
		return scoreI > scoreJ
	})
	return ordered
}

func (e *Engine) doqPreferenceScore(ip net.IP, now time.Time) (int, string) {
	info := e.manager.GetDoQInfo(ip)
	if info.SessionState == state.SessionEstablished {
		return 3, "session"
	}
	if info.Status == state.StatusSuccess && !info.LastResponse.IsZero() && now.Sub(info.LastResponse) < state.PersistenceDuration {
		return 2, "recent-success"
	}
	if (info.Status == state.StatusFail || info.Status == state.StatusTimeout) && !info.Completed.IsZero() && now.Sub(info.Completed) < state.DampingDuration {
		return -2, "damping"
	}
	return 0, "unknown"
}

func sessionStateLabel(s state.SessionState) string {
	switch s {
	case state.SessionPending:
		return "pending"
	case state.SessionEstablished:
		return "established"
	default:
		return "nil"
	}
}

func (e *Engine) logTransportDecision(ip net.IP, decision state.TransportDecision) {
	info := e.manager.GetDoQInfo(ip)
	score, reason := e.doqPreferenceScore(ip, time.Now())
	initiated := ageLabel(info.Initiated)
	completed := ageLabel(info.Completed)
	lastResp := ageLabel(info.LastResponse)
	util.Info(
		"transport decision ip=%s doq=%t do53=%t status=%s session=%s score=%d reason=%s initiated=%s completed=%s last_response=%s",
		ip.String(),
		decision.CanUseDoQ || decision.InitiateDoQ,
		decision.SendDo53,
		string(info.Status),
		sessionStateLabel(info.SessionState),
		score,
		reason,
		initiated,
		completed,
		lastResp,
	)
}

func ageLabel(ts time.Time) string {
	if ts.IsZero() {
		return "na"
	}
	age := time.Since(ts)
	if age < 0 {
		age = 0
	}
	return age.Truncate(time.Second).String()
}

func (e *Engine) keepaliveLoop() {
	ticker := time.NewTicker(e.keepaliveInterval)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			e.sendKeepalives()
		}
	}
}

func (e *Engine) sendKeepalives() {
	now := time.Now()
	sessions := e.manager.SnapshotDoQSessions()
	for _, s := range sessions {
		if s.SessionState != state.SessionEstablished {
			continue
		}
		if now.Sub(s.LastActivity) < e.keepaliveIdle {
			continue
		}
		qname, qtype, ok := e.manager.LastQueryForIP(s.IP)
		if !ok {
			continue
		}
		msg := new(dns.Msg)
		msg.SetQuestion(qname, qtype)
		qh := state.NewQueryHandle(msg)
		decision := e.manager.OnNeedAuthoritativeLookup(s.IP, qh)
		if decision.CanUseDoQ {
			go e.sendDoQQuery(s.IP, qh)
		}
	}
}
