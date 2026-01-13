package transport

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sort"
	"sync"
	"time"

	"doqrecursor/pkg/state"
	"doqrecursor/pkg/util"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

type DoQClient struct {
	manager          *state.Manager
	sessions         map[string]*doqSession
	mu               sync.Mutex
	tlsConfig        *tls.Config
	quicConfig       *quic.Config
	handshakeTimeout time.Duration
	onFallback       func([]*state.QueryHandle)
	allow0RTT        bool
	paddingBlock     int
	maxSessions      int
}

func NewDoQClient(manager *state.Manager, fallback func([]*state.QueryHandle)) *DoQClient {
	return &DoQClient{
		manager:          manager,
		sessions:         make(map[string]*doqSession),
		tlsConfig:        &tls.Config{InsecureSkipVerify: true, ServerName: "", NextProtos: []string{"doq"}},
		quicConfig:       &quic.Config{HandshakeIdleTimeout: state.TimeoutDuration, MaxIdleTimeout: 60 * time.Second, KeepAlivePeriod: 15 * time.Second},
		handshakeTimeout: state.TimeoutDuration,
		onFallback:       fallback,
		allow0RTT:        false,
		paddingBlock:     128,
		maxSessions:      64,
	}
}

func (c *DoQClient) Probe(ctx context.Context, ip net.IP) {
	session := c.getSession(ip)
	go func() {
		_ = session.ensureHandshake(ctx)
	}()
}

func (c *DoQClient) Enable0RTT(enabled bool) {
	c.mu.Lock()
	c.allow0RTT = enabled
	c.quicConfig.Allow0RTT = enabled
	c.mu.Unlock()
	c.manager.SetEarlyDataEnabled(enabled)
}

func (c *DoQClient) SetPaddingBlock(block int) {
	c.mu.Lock()
	c.paddingBlock = block
	c.mu.Unlock()
}

func (c *DoQClient) SetMaxSessions(limit int) {
	c.mu.Lock()
	c.maxSessions = limit
	c.mu.Unlock()
}

func (c *DoQClient) Query(ctx context.Context, ip net.IP, qh *state.QueryHandle) state.QueryResult {
	session := c.getSession(ip)
	return session.send(ctx, qh)
}

func (c *DoQClient) getSession(ip net.IP) *doqSession {
	key := ip.String()
	c.mu.Lock()
	defer c.mu.Unlock()
	if session, ok := c.sessions[key]; ok {
		return session
	}
	cache := &resumptionCache{
		ip:      ip,
		manager: c.manager,
	}
	tlsConf := c.tlsConfig.Clone()
	tlsConf.ClientSessionCache = cache
	session := &doqSession{
		ip:     ip,
		addr:   net.JoinHostPort(ip.String(), "853"),
		client: c,
		tls:    tlsConf,
	}
	c.sessions[key] = session
	return session
}

func (c *DoQClient) invokeFallback(handles []*state.QueryHandle) {
	if len(handles) == 0 || c.onFallback == nil {
		return
	}
	go c.onFallback(handles)
}

func (c *DoQClient) sendQueued(session *doqSession, handles []*state.QueryHandle) {
	for _, qh := range handles {
		if qh.Stage != state.QueryStageUnsent || qh.AlreadyProcessed {
			continue
		}
		go session.send(context.Background(), qh)
	}
}

func (c *DoQClient) trimSessions() {
	c.mu.Lock()
	limit := c.maxSessions
	if limit <= 0 || len(c.sessions) <= limit {
		c.mu.Unlock()
		return
	}
	snapshot := c.manager.SnapshotDoQSessions()
	lookup := make(map[string]state.DoQSessionSnapshot, len(snapshot))
	for _, entry := range snapshot {
		lookup[entry.IP.String()] = entry
	}
	var list []sessionInfo
	for key, sess := range c.sessions {
		info, ok := lookup[key]
		if !ok || info.SessionState != state.SessionEstablished {
			continue
		}
		list = append(list, sessionInfo{session: sess, lastActivity: info.LastActivity})
	}
	c.mu.Unlock()
	if len(list) <= limit {
		return
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].lastActivity.Before(list[j].lastActivity)
	})
	toClose := len(list) - limit
	for i := 0; i < toClose; i++ {
		list[i].session.close("resource exhaustion")
	}
}

type sessionInfo struct {
	session      *doqSession
	lastActivity time.Time
}

type resumptionCache struct {
	ip      net.IP
	manager *state.Manager
}

func (c *resumptionCache) Get(key string) (*tls.ClientSessionState, bool) {
	state := c.manager.PopResumption(c.ip)
	if state == nil {
		return nil, false
	}
	return state, true
}

func (c *resumptionCache) Put(key string, cs *tls.ClientSessionState) {
	c.manager.PushResumption(c.ip, cs)
}

type doqSession struct {
	ip                  net.IP
	addr                string
	client              *DoQClient
	tls                 *tls.Config
	mu                  sync.Mutex
	conn                quic.Connection
	earlyConn           quic.EarlyConnection
	handshakeInProgress bool
	handshakeReady      chan struct{}
	earlyReady          chan struct{}
	lastHandshakeErr    error
}

func (s *doqSession) ensureHandshake(ctx context.Context) error {
	_, err := s.ensureConnection(ctx, false)
	return err
}

func (s *doqSession) ensureConnection(ctx context.Context, allowEarly bool) (quic.Connection, error) {
	var needsCleanup bool
	s.mu.Lock()
	if s.conn != nil {
		if err := s.conn.Context().Err(); err == nil {
			conn := s.conn
			s.mu.Unlock()
			return conn, nil
		}
		s.conn = nil
		s.earlyConn = nil
		s.lastHandshakeErr = nil
		s.handshakeInProgress = false
		needsCleanup = true
	}
	if s.handshakeInProgress {
		done := s.handshakeReady
		early := s.earlyReady
		if allowEarly && s.earlyConn != nil {
			conn := s.conn
			s.mu.Unlock()
			return conn, nil
		}
		s.mu.Unlock()
		if allowEarly && early != nil {
			<-early
			s.mu.Lock()
			conn := s.conn
			err := s.lastHandshakeErr
			s.mu.Unlock()
			if conn != nil {
				return conn, err
			}
		}
		<-done
		s.mu.Lock()
		conn := s.conn
		err := s.lastHandshakeErr
		s.mu.Unlock()
		return conn, err
	}
	s.handshakeInProgress = true
	s.handshakeReady = make(chan struct{})
	if allowEarly {
		s.earlyReady = make(chan struct{})
	} else {
		s.earlyReady = nil
	}
	done := s.handshakeReady
	early := s.earlyReady
	s.mu.Unlock()
	if needsCleanup {
		fallback := s.client.manager.OnEncryptedCleanShutdown(s.ip, time.Now())
		s.client.invokeFallback(fallback)
	}

	ctxTimeout, cancel := context.WithTimeout(ctx, s.client.handshakeTimeout)
	defer cancel()
	go s.performHandshake(ctxTimeout, allowEarly, done, early)

	if allowEarly && early != nil {
		<-early
		s.mu.Lock()
		conn := s.conn
		err := s.lastHandshakeErr
		s.mu.Unlock()
		if conn != nil {
			return conn, err
		}
	}
	<-done
	s.mu.Lock()
	conn := s.conn
	err := s.lastHandshakeErr
	s.mu.Unlock()
	return conn, err
}

func (s *doqSession) performHandshake(ctx context.Context, allowEarly bool, ready chan struct{}, earlyReady chan struct{}) {
	util.Info("DoQ handshake start -> %s", s.addr)
	s.client.trimSessions()
	dialCtx, cancel := context.WithTimeout(ctx, s.client.handshakeTimeout)
	defer cancel()

	if allowEarly && s.client.allow0RTT && s.client.manager.HasResumption(s.ip) {
		s.client.manager.MarkEarlyDataAttempt(s.ip)
		earlyConn, err := quic.DialAddrEarly(dialCtx, s.addr, s.tls, s.client.quicConfig)
		if err == nil {
			s.mu.Lock()
			s.conn = earlyConn
			s.earlyConn = earlyConn
			s.lastHandshakeErr = nil
			s.mu.Unlock()
			if earlyReady != nil {
				close(earlyReady)
			}
			<-earlyConn.HandshakeComplete()
			if err := earlyConn.Context().Err(); err != nil {
				util.Error("DoQ handshake fail %s: %v", s.addr, err)
				s.mu.Lock()
				s.conn = nil
				s.earlyConn = nil
				s.lastHandshakeErr = err
				s.handshakeInProgress = false
				s.mu.Unlock()
				when := time.Now()
				fallback := s.client.manager.OnEncryptedHandshakeCompleteFail(s.ip, when)
				s.client.invokeFallback(fallback)
				close(ready)
				return
			}
			conn := earlyConn.NextConnection()
			s.mu.Lock()
			s.conn = conn
			s.earlyConn = nil
			s.lastHandshakeErr = nil
			s.handshakeInProgress = false
			s.mu.Unlock()
			when := time.Now()
			queued := s.client.manager.OnEncryptedHandshakeCompleteSuccess(s.ip, conn, when)
			s.client.sendQueued(s, queued)
			close(ready)
			return
		}
		if earlyReady != nil {
			close(earlyReady)
		}
	}

	conn, err := quic.DialAddr(dialCtx, s.addr, s.tls, s.client.quicConfig)
	if err != nil {
		util.Error("DoQ handshake fail %s: %v", s.addr, err)
		s.mu.Lock()
		s.conn = nil
		s.earlyConn = nil
		s.lastHandshakeErr = err
		s.handshakeInProgress = false
		s.mu.Unlock()
		when := time.Now()
		fallback := s.client.manager.OnEncryptedHandshakeCompleteFail(s.ip, when)
		s.client.invokeFallback(fallback)
		if earlyReady != nil {
			close(earlyReady)
		}
		close(ready)
		return
	}

	util.Info("DoQ handshake success %s", s.addr)
	s.mu.Lock()
	s.conn = conn
	s.earlyConn = nil
	s.lastHandshakeErr = nil
	s.handshakeInProgress = false
	s.mu.Unlock()
	if earlyReady != nil {
		close(earlyReady)
	}
	when := time.Now()
	queued := s.client.manager.OnEncryptedHandshakeCompleteSuccess(s.ip, conn, when)
	s.client.sendQueued(s, queued)
	close(ready)
}

func (s *doqSession) send(ctx context.Context, qh *state.QueryHandle) state.QueryResult {
	allowEarly := s.client.allow0RTT && qh.Stage == state.QueryStageEarly
	conn, err := s.ensureConnection(ctx, allowEarly)
	if err != nil {
		return state.QueryResult{Err: err, Source: "DoQ"}
	}
	if conn == nil {
		util.Error("DoQ send aborted: no connection for %s", s.ip)
		err := fmt.Errorf("no DoQ connection")
		fallback := s.client.manager.OnEncryptedTransportFailure(s.ip, time.Now())
		s.client.invokeFallback(fallback)
		return state.QueryResult{Err: err, Source: "DoQ"}
	}
	if err := conn.Context().Err(); err != nil {
		s.mu.Lock()
		s.conn = nil
		s.earlyConn = nil
		s.mu.Unlock()
		util.Error("DoQ connection closed for %s: %v", s.ip, err)
		fallback := s.client.manager.OnEncryptedCleanShutdown(s.ip, time.Now())
		s.client.invokeFallback(fallback)
		return state.QueryResult{Err: err, Source: "DoQ"}
	}

	if allowEarly {
		res, earlyRejected := s.sendOnce(ctx, conn, qh)
		if earlyRejected {
			s.client.manager.MarkEarlyDataResult(s.ip, false)
			qh.Stage = state.QueryStageUnsent
			qh.DoQSentAt = time.Time{}
			if earlyConn, ok := conn.(quic.EarlyConnection); ok {
				<-earlyConn.HandshakeComplete()
				if err := earlyConn.Context().Err(); err != nil {
					return state.QueryResult{Err: err, Source: "DoQ"}
				}
				conn = earlyConn.NextConnection()
				res, _ := s.sendOnce(ctx, conn, qh)
				return res
			}
		}
		return res
	}
	res, _ := s.sendOnce(ctx, conn, qh)
	return res
}

func (s *doqSession) sendOnce(ctx context.Context, conn quic.Connection, qh *state.QueryHandle) (state.QueryResult, bool) {
	wasEarly := qh.Stage == state.QueryStageEarly
	util.Info("DoQ send query %d %s %s", qh.ID, qh.QName, s.ip)
	qh.Stage = state.QueryStageSent
	qh.DoQSentAt = time.Now()
	s.client.manager.OnEncryptedQuerySent(s.ip, qh.DoQSentAt)

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		util.Error("DoQ stream open error %v", err)
		if is0RTTRejected(err) {
			return state.QueryResult{Err: err, Source: "DoQ"}, true
		}
		if isTimeout(err) {
			s.client.manager.OnEncryptedQueryTimeout(s.ip, qh, time.Now())
		}
		fallback := s.client.manager.OnEncryptedQueryFailure(s.ip, qh, time.Now())
		s.client.invokeFallback(fallback)
		return state.QueryResult{Err: err, Source: "DoQ"}, false
	}
	defer stream.Close()

	applyPadding(qh.Msg, s.client.paddingBlock)
	buf, err := qh.Msg.Pack()
	if err != nil {
		util.Error("DoQ pack error %v", err)
		fallback := s.client.manager.OnEncryptedQueryFailure(s.ip, qh, time.Now())
		s.client.invokeFallback(fallback)
		return state.QueryResult{Err: err, Source: "DoQ"}, false
	}

	// RFC9539 §4.6.8 - encode each DNS query with the required length prefix.
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(buf)))
	if _, err := stream.Write(length[:]); err != nil {
		util.Error("DoQ length write error %v", err)
		if is0RTTRejected(err) {
			return state.QueryResult{Err: err, Source: "DoQ"}, true
		}
		if isTimeout(err) {
			s.client.manager.OnEncryptedQueryTimeout(s.ip, qh, time.Now())
		}
		fallback := s.client.manager.OnEncryptedQueryFailure(s.ip, qh, time.Now())
		s.client.invokeFallback(fallback)
		return state.QueryResult{Err: err, Source: "DoQ"}, false
	}
	if _, err := stream.Write(buf); err != nil {
		util.Error("DoQ payload write error %v", err)
		if is0RTTRejected(err) {
			return state.QueryResult{Err: err, Source: "DoQ"}, true
		}
		if isTimeout(err) {
			s.client.manager.OnEncryptedQueryTimeout(s.ip, qh, time.Now())
		}
		fallback := s.client.manager.OnEncryptedQueryFailure(s.ip, qh, time.Now())
		s.client.invokeFallback(fallback)
		return state.QueryResult{Err: err, Source: "DoQ"}, false
	}
	if err := stream.Close(); err != nil {
		util.Error("DoQ stream close error %v", err)
	}

	respLenBuf := make([]byte, 2)
	if _, err := io.ReadFull(stream, respLenBuf); err != nil {
		util.Error("DoQ response length read error %v", err)
		if is0RTTRejected(err) {
			return state.QueryResult{Err: err, Source: "DoQ"}, true
		}
		if isTimeout(err) {
			s.client.manager.OnEncryptedQueryTimeout(s.ip, qh, time.Now())
		}
		fallback := s.client.manager.OnEncryptedQueryFailure(s.ip, qh, time.Now())
		s.client.invokeFallback(fallback)
		return state.QueryResult{Err: err, Source: "DoQ"}, false
	}

	respLen := binary.BigEndian.Uint16(respLenBuf)
	respBuf := make([]byte, respLen)
	if _, err := io.ReadFull(stream, respBuf); err != nil {
		util.Error("DoQ response read error %v", err)
		if is0RTTRejected(err) {
			return state.QueryResult{Err: err, Source: "DoQ"}, true
		}
		if isTimeout(err) {
			s.client.manager.OnEncryptedQueryTimeout(s.ip, qh, time.Now())
		}
		fallback := s.client.manager.OnEncryptedQueryFailure(s.ip, qh, time.Now())
		s.client.invokeFallback(fallback)
		return state.QueryResult{Err: err, Source: "DoQ"}, false
	}

	resp := new(dns.Msg)
	if err := resp.Unpack(respBuf); err != nil {
		util.Error("DoQ response unmarshal error %v", err)
		fallback := s.client.manager.OnEncryptedQueryFailure(s.ip, qh, time.Now())
		s.client.invokeFallback(fallback)
		return state.QueryResult{Err: err, Source: "DoQ"}, false
	}

	if s.client.manager.OnEncryptedQueryResponse(s.ip, qh, true, time.Now()) {
		if wasEarly {
			s.client.manager.MarkEarlyDataResult(s.ip, true)
		}
		return state.QueryResult{Msg: resp, Source: "DoQ"}, false
	}
	return state.QueryResult{Err: fmt.Errorf("duplicate DoQ response"), Source: "DoQ"}, false
}

func (s *doqSession) close(reason string) {
	s.mu.Lock()
	conn := s.conn
	s.conn = nil
	s.earlyConn = nil
	s.mu.Unlock()
	if conn != nil {
		_ = conn.CloseWithError(0, reason)
	}
	fallback := s.client.manager.OnEncryptedCleanShutdown(s.ip, time.Now())
	s.client.invokeFallback(fallback)
}

func applyPadding(msg *dns.Msg, block int) {
	if block <= 0 || msg == nil {
		return
	}
	opt := msg.IsEdns0()
	if opt == nil {
		opt = &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		opt.SetUDPSize(1232)
		msg.Extra = append(msg.Extra, opt)
	}
	var filtered []dns.EDNS0
	for _, o := range opt.Option {
		if o.Option() != dns.EDNS0PADDING {
			filtered = append(filtered, o)
		}
	}
	opt.Option = filtered
	raw, err := msg.Pack()
	if err != nil {
		return
	}
	padLen := block - (len(raw) % block)
	if padLen == block {
		padLen = 0
	}
	if padLen > 0 {
		opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, padLen)})
	}
}

func is0RTTRejected(err error) bool {
	return err == quic.Err0RTTRejected
}

func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	if netErr, ok := err.(net.Error); ok {
		return netErr.Timeout()
	}
	return false
}
