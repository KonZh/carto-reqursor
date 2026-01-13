package state

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"time"
)

type persistedDoQ struct {
	Initiated    int64
	Completed    int64
	Status       TransportStatus
	LastResponse int64
	EarlyDataOK  bool
	EarlyTried   bool
	NoResponse   uint64
	LastRTT      int64
	Timeouts     uint64
	Successes    uint64
}

type persistedState struct {
	IP        string
	LastQName string
	LastQType uint16
	DoQ       persistedDoQ
}

func (m *Manager) LoadPersisted() error {
	m.mu.Lock()
	path := m.persistPath
	m.mu.Unlock()
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var list []persistedState
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, entry := range list {
		ip := netParseIP(entry.IP)
		if ip == nil {
			continue
		}
		st := m.getOrCreateStateLocked(ip)
		st.LastQName = entry.LastQName
		st.LastQType = entry.LastQType
		if st.DoQ == nil {
			st.DoQ = &DoQState{
				Queries: make(map[uint64]*QueryHandle),
			}
		}
		doq := st.DoQ
		doq.Initiated = time.Unix(0, entry.DoQ.Initiated)
		doq.Completed = time.Unix(0, entry.DoQ.Completed)
		doq.Status = entry.DoQ.Status
		doq.LastResponse = time.Unix(0, entry.DoQ.LastResponse)
		doq.EarlyDataOK = entry.DoQ.EarlyDataOK
		doq.EarlyTried = entry.DoQ.EarlyTried
		doq.NoResponse = entry.DoQ.NoResponse
		doq.LastRTT = time.Duration(entry.DoQ.LastRTT)
		doq.Timeouts = entry.DoQ.Timeouts
		doq.Successes = entry.DoQ.Successes
	}
	return nil
}

func (m *Manager) SavePersisted() error {
	m.mu.Lock()
	path := m.persistPath
	if path == "" {
		m.mu.Unlock()
		return nil
	}
	var list []persistedState
	for _, st := range m.states {
		if st == nil || st.DoQ == nil {
			continue
		}
		doq := st.DoQ
		list = append(list, persistedState{
			IP:        st.IP.String(),
			LastQName: st.LastQName,
			LastQType: st.LastQType,
			DoQ: persistedDoQ{
				Initiated:    doq.Initiated.UnixNano(),
				Completed:    doq.Completed.UnixNano(),
				Status:       doq.Status,
				LastResponse: doq.LastResponse.UnixNano(),
				EarlyDataOK:  doq.EarlyDataOK,
				EarlyTried:   doq.EarlyTried,
				NoResponse:   doq.NoResponse,
				LastRTT:      int64(doq.LastRTT),
				Timeouts:     doq.Timeouts,
				Successes:    doq.Successes,
			},
		})
	}
	m.mu.Unlock()
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func netParseIP(v string) net.IP {
	if v == "" {
		return nil
	}
	return net.ParseIP(v)
}
