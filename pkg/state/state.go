package state

import (
	"crypto/tls"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

const (
	PersistenceDuration = 259200 * time.Second // RFC9539 persistence default §4.3
	DampingDuration     = 86400 * time.Second  // RFC9539 damping default §4.3
	TimeoutDuration     = 4 * time.Second      // RFC9539 timeout default §4.3
)

type SessionState int

const (
	SessionNil SessionState = iota
	SessionPending
	SessionEstablished
)

type TransportStatus string

const (
	StatusNil     TransportStatus = ""
	StatusSuccess TransportStatus = "success"
	StatusFail    TransportStatus = "fail"
	StatusTimeout TransportStatus = "timeout"
)

type QueryStage int

const (
	QueryStageEarly QueryStage = iota
	QueryStageUnsent
	QueryStageSent
)

type QueryResult struct {
	Msg    *dns.Msg
	Err    error
	Source string
}

type QueryHandle struct {
	ID               uint64
	Msg              *dns.Msg
	QName            string
	QType            uint16
	AlreadyProcessed bool
	Do53Outstanding  bool
	DoQOutstanding   bool
	Stage            QueryStage
	CreatedAt        time.Time
	DoQSentAt        time.Time
	Do53SentAt       time.Time
	ResponseChan     chan QueryResult
	TargetIP         net.IP
}

type DoQState struct {
	SessionState SessionState
	Session      quic.Connection
	Initiated    time.Time
	Completed    time.Time
	Status       TransportStatus
	LastResponse time.Time
	LastActivity time.Time
	Resumptions  []*tls.ClientSessionState
	EarlyDataOK  bool
	EarlyTried   bool
	NoResponse   uint64
	LastRTT      time.Duration
	Timeouts     uint64
	Successes    uint64
	Queries      map[uint64]*QueryHandle
}

type AuthoritativeState struct {
	IP          net.IP
	DoQ         *DoQState
	Do53Queries map[uint64]*QueryHandle
	LastQName   string
	LastQType   uint16
}

type TransportDecision struct {
	SendDo53       bool
	CanUseDoQ      bool
	InitiateDoQ    bool
	UseExistingDoQ bool
	EarlyData      bool
}

type Manager struct {
	mu             sync.Mutex
	states         map[string]*AuthoritativeState
	allowEarlyData bool
	persistPath    string
}

func NewManager() *Manager {
	return &Manager{
		states: make(map[string]*AuthoritativeState),
	}
}

func (m *Manager) SetEarlyDataEnabled(enabled bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.allowEarlyData = enabled
}

func (m *Manager) EnablePersistence(path string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.persistPath = path
}

func (m *Manager) getOrCreateStateLocked(ip net.IP) *AuthoritativeState {
	key := ip.String()
	st := m.states[key]
	if st == nil {
		st = &AuthoritativeState{
			IP:          ip,
			Do53Queries: make(map[uint64]*QueryHandle),
		}
		m.states[key] = st
	}
	if st.Do53Queries == nil {
		st.Do53Queries = make(map[uint64]*QueryHandle)
	}
	return st
}

func (m *Manager) MarkDo53Outstanding(ip net.IP, qh *QueryHandle) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.getOrCreateStateLocked(ip)
	if qh.Do53Outstanding {
		return false
	}
	st.Do53Queries[qh.ID] = qh
	qh.Do53Outstanding = true
	return true
}

func NewQueryHandle(msg *dns.Msg) *QueryHandle {
	var qname string
	if len(msg.Question) > 0 {
		qname = msg.Question[0].Name
	}
	id := atomic.AddUint64(&nextQueryID, 1)
	copyMsg := msg.Copy()
	qtype := uint16(0)
	if len(msg.Question) > 0 {
		qtype = msg.Question[0].Qtype
	}
	return &QueryHandle{
		ID:           id,
		Msg:          copyMsg,
		QName:        qname,
		QType:        qtype,
		CreatedAt:    time.Now(),
		ResponseChan: make(chan QueryResult, 1),
	}
}

var nextQueryID uint64

func (m *Manager) OnNeedAuthoritativeLookup(ip net.IP, qh *QueryHandle) TransportDecision {
	m.mu.Lock()
	defer m.mu.Unlock()

	qh.TargetIP = ip

	st := m.getOrCreateStateLocked(ip)
	st.LastQName = qh.QName
	st.LastQType = qh.QType
	if st.DoQ == nil {
		st.DoQ = &DoQState{
			Queries: make(map[uint64]*QueryHandle),
		}
	}

	now := time.Now()
	doq := st.DoQ
	decision := TransportDecision{
		SendDo53: true,
	}

	// RFC9539 §4.6.1
	if doq.SessionState == SessionEstablished {
		decision.SendDo53 = false
	} else if doq.Status == StatusSuccess && now.Sub(doq.LastResponse) < PersistenceDuration {
		decision.SendDo53 = false
	}

	if doq.SessionState == SessionPending && !doq.Initiated.IsZero() && now.Sub(doq.Initiated) > TimeoutDuration {
		doq.SessionState = SessionNil
		doq.Status = StatusTimeout
	}
	if doq.SessionState == SessionNil && doq.Status == StatusNil && !doq.Initiated.IsZero() && now.Sub(doq.Initiated) > TimeoutDuration {
		doq.Initiated = time.Time{}
	}

	if doq.SessionState == SessionEstablished {
		decision.CanUseDoQ = true
		decision.UseExistingDoQ = true
	} else {
		qh.Stage = QueryStageUnsent
	}

	shouldInitiate := doq.SessionState != SessionEstablished && doq.SessionState != SessionPending
	if shouldInitiate {
		if doq.Status == StatusNil && doq.Initiated.IsZero() {
			decision.InitiateDoQ = true
			doq.SessionState = SessionPending
			doq.Initiated = now
		} else if (doq.Status == StatusFail || doq.Status == StatusTimeout) && now.Sub(doq.Completed) > DampingDuration {
			decision.InitiateDoQ = true
			doq.SessionState = SessionPending
			doq.Initiated = now
		} else if doq.Status == StatusSuccess {
			decision.InitiateDoQ = true
			doq.SessionState = SessionPending
			doq.Initiated = now
		}
	}
	if decision.CanUseDoQ || decision.InitiateDoQ {
		if m.allowEarlyData && len(doq.Resumptions) > 0 && decision.InitiateDoQ && !decision.CanUseDoQ && (!doq.EarlyTried || doq.EarlyDataOK) {
			qh.Stage = QueryStageEarly
			decision.EarlyData = true
		}
		doq.Queries[qh.ID] = qh
		qh.DoQOutstanding = true
	}
	return decision
}

// RFC9539 §4.6.2
func (m *Manager) OnDo53Response(ip net.IP, qh *QueryHandle, success bool, when time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ip.String()
	st := m.states[key]
	if st == nil {
		return
	}
	delete(st.Do53Queries, qh.ID)
	qh.Do53Outstanding = false
	if qh.AlreadyProcessed || !success {
		return
	}
	qh.AlreadyProcessed = true
	if st.DoQ != nil {
		if other, ok := st.DoQ.Queries[qh.ID]; ok {
			other.AlreadyProcessed = true
		}
	}
}

// RFC9539 §4.6.4
func (m *Manager) OnEncryptedHandshakeCompleteSuccess(ip net.IP, conn quic.Connection, when time.Time) []*QueryHandle {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ip.String()
	st := m.states[key]
	if st == nil {
		return nil
	}
	if st.DoQ == nil {
		st.DoQ = &DoQState{
			Queries: make(map[uint64]*QueryHandle),
		}
	}
	doq := st.DoQ
	doq.Session = conn
	doq.SessionState = SessionEstablished
	doq.Status = StatusSuccess
	doq.Completed = when
	doq.LastResponse = when
	doq.LastActivity = when

	var ready []*QueryHandle
	for _, q := range doq.Queries {
		if q.Stage != QueryStageSent && !q.AlreadyProcessed {
			ready = append(ready, q)
		}
	}
	return ready
}

// RFC9539 §4.6.5
func (m *Manager) OnEncryptedHandshakeCompleteFail(ip net.IP, when time.Time) []*QueryHandle {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ip.String()
	st := m.states[key]
	if st == nil || st.DoQ == nil {
		return nil
	}
	doq := st.DoQ
	doq.SessionState = SessionNil
	doq.Session = nil
	doq.Status = StatusFail
	doq.Completed = when
	doq.LastActivity = when

	var fallback []*QueryHandle
	for id, q := range doq.Queries {
		if !q.AlreadyProcessed && !q.Do53Outstanding {
			fallback = append(fallback, q)
		}
		q.DoQOutstanding = false
		delete(doq.Queries, id)
	}
	return fallback
}

// RFC9539 §4.6.6
func (m *Manager) OnEncryptedTransportFailure(ip net.IP, when time.Time) []*QueryHandle {
	return m.OnEncryptedHandshakeCompleteFail(ip, when)
}

// RFC9539 §4.6.7
func (m *Manager) OnEncryptedCleanShutdown(ip net.IP, when time.Time) []*QueryHandle {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ip.String()
	st := m.states[key]
	if st == nil || st.DoQ == nil {
		return nil
	}
	doq := st.DoQ
	doq.SessionState = SessionNil
	doq.Session = nil
	doq.Status = StatusNil
	doq.Completed = when
	doq.Initiated = time.Time{}
	doq.LastActivity = when

	var fallback []*QueryHandle
	for id, q := range doq.Queries {
		if !q.AlreadyProcessed && !q.Do53Outstanding {
			fallback = append(fallback, q)
		}
		q.DoQOutstanding = false
		delete(doq.Queries, id)
	}
	return fallback
}

// RFC9539 §4.6.9
func (m *Manager) OnEncryptedQueryResponse(ip net.IP, qh *QueryHandle, success bool, when time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ip.String()
	st := m.states[key]
	if st == nil || st.DoQ == nil {
		return false
	}
	delete(st.DoQ.Queries, qh.ID)
	qh.DoQOutstanding = false
	if success {
		if !qh.DoQSentAt.IsZero() {
			st.DoQ.LastRTT = when.Sub(qh.DoQSentAt)
		}
		st.DoQ.Successes++
		st.DoQ.LastResponse = when
		st.DoQ.LastActivity = when
	}
	if qh.AlreadyProcessed {
		return false
	}
	if success {
		qh.AlreadyProcessed = true
		if qh.Do53Outstanding {
			qh.Do53Outstanding = false
			delete(st.Do53Queries, qh.ID)
		}
	}
	return success
}

// RFC9539 §4.6.9 (failure path)
func (m *Manager) OnEncryptedQueryFailure(ip net.IP, qh *QueryHandle, when time.Time) []*QueryHandle {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ip.String()
	st := m.states[key]
	if st == nil || st.DoQ == nil {
		return nil
	}
	delete(st.DoQ.Queries, qh.ID)
	qh.DoQOutstanding = false
	st.DoQ.LastActivity = when
	if st.DoQ.SessionState == SessionEstablished {
		st.DoQ.NoResponse++
	}
	if qh.AlreadyProcessed || qh.Do53Outstanding {
		return nil
	}
	return []*QueryHandle{qh}
}

func (m *Manager) OnEncryptedQueryTimeout(ip net.IP, qh *QueryHandle, when time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ip.String()
	st := m.states[key]
	if st == nil || st.DoQ == nil {
		return
	}
	st.DoQ.Timeouts++
	st.DoQ.LastActivity = when
}

func (m *Manager) OnEncryptedQuerySent(ip net.IP, when time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ip.String()
	st := m.states[key]
	if st == nil || st.DoQ == nil {
		return
	}
	st.DoQ.LastActivity = when
}

func (m *Manager) HasResumption(ip net.IP) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[ip.String()]
	if st == nil || st.DoQ == nil {
		return false
	}
	return len(st.DoQ.Resumptions) > 0
}

func (m *Manager) PopResumption(ip net.IP) *tls.ClientSessionState {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[ip.String()]
	if st == nil || st.DoQ == nil {
		return nil
	}
	n := len(st.DoQ.Resumptions)
	if n == 0 {
		return nil
	}
	state := st.DoQ.Resumptions[n-1]
	st.DoQ.Resumptions = st.DoQ.Resumptions[:n-1]
	return state
}

func (m *Manager) PushResumption(ip net.IP, state *tls.ClientSessionState) {
	if state == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.getOrCreateStateLocked(ip)
	if st.DoQ == nil {
		st.DoQ = &DoQState{
			Queries: make(map[uint64]*QueryHandle),
		}
	}
	st.DoQ.Resumptions = append(st.DoQ.Resumptions, state)
	if !st.DoQ.EarlyTried {
		st.DoQ.EarlyDataOK = true
	}
}

func (m *Manager) MarkEarlyDataResult(ip net.IP, accepted bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.getOrCreateStateLocked(ip)
	if st.DoQ == nil {
		st.DoQ = &DoQState{
			Queries: make(map[uint64]*QueryHandle),
		}
	}
	st.DoQ.EarlyDataOK = accepted
	st.DoQ.EarlyTried = true
}

func (m *Manager) MarkEarlyDataAttempt(ip net.IP) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.getOrCreateStateLocked(ip)
	if st.DoQ == nil {
		st.DoQ = &DoQState{
			Queries: make(map[uint64]*QueryHandle),
		}
	}
	st.DoQ.EarlyTried = true
}

func (m *Manager) LastQueryForIP(ip net.IP) (string, uint16, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[ip.String()]
	if st == nil || st.LastQName == "" {
		return "", 0, false
	}
	return st.LastQName, st.LastQType, true
}

type DoQSessionSnapshot struct {
	IP           net.IP
	LastActivity time.Time
	SessionState SessionState
}

func (m *Manager) SnapshotDoQSessions() []DoQSessionSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []DoQSessionSnapshot
	for _, st := range m.states {
		if st == nil || st.DoQ == nil {
			continue
		}
		out = append(out, DoQSessionSnapshot{
			IP:           st.IP,
			LastActivity: st.DoQ.LastActivity,
			SessionState: st.DoQ.SessionState,
		})
	}
	return out
}

type DoQInfo struct {
	SessionState SessionState
	Status       TransportStatus
	Initiated    time.Time
	Completed    time.Time
	LastResponse time.Time
}

func (m *Manager) GetDoQInfo(ip net.IP) DoQInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := m.states[ip.String()]
	if st == nil || st.DoQ == nil {
		return DoQInfo{}
	}
	doq := st.DoQ
	return DoQInfo{
		SessionState: doq.SessionState,
		Status:       doq.Status,
		Initiated:    doq.Initiated,
		Completed:    doq.Completed,
		LastResponse: doq.LastResponse,
	}
}
