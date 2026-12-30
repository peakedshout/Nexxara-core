package control

import (
	"context"
	"net"
	"time"

	"github.com/peakedshout/Nexxara-core/pkg/controlplane/editor"
	"github.com/peakedshout/Nexxara-core/pkg/misc/ctxtool"
	"github.com/peakedshout/Nexxara-core/pkg/misc/idgen"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto"
	"github.com/peakedshout/Nexxara-core/pkg/misc/pcrypto/aesgcm"
	"github.com/peakedshout/Nexxara-core/pkg/model"
	netutil "github.com/peakedshout/Nexxara-core/pkg/network/nxcore"
	rpcutil "github.com/peakedshout/Nexxara-core/pkg/network/nxrpc"
)

// Serve starts the manager RPC service and loads local service configs.
func (m *Manager) Serve() error {
	m.linkMux.Lock()
	if m.inMonitor == nil {
		mon, err := netutil.NewMonitor()
		if err != nil {
			m.linkMux.Unlock()
			return err
		}
		m.inMonitor = mon
	}
	if m.outMonitor == nil {
		mon, err := netutil.NewMonitor()
		if err != nil {
			m.linkMux.Unlock()
			return err
		}
		m.outMonitor = mon
	}
	m.linkMux.Unlock()

	if m.status.CompareAndSwap(false, true) {
		defer m.status.Store(false)
		defer m.linkWg.Wait()

		defer func() {
			m.inMonitor.Dead()
			m.outMonitor.Dead()
		}()
	} else {
		return model.ErrManagerRunning
	}

	if m.linkMode == linkTypeProcess {
		ln, err := new(net.ListenConfig).Listen(m.ctx, m.getXAddr().Network(), m.getXAddr().String())
		if err != nil {
			_ = m.close(err)
			return err
		}
		defer func() { _ = ln.Close() }()
		m.setXAddr(ln.Addr())
		m.l.Info("starting server on", m.getXAddr().Network(), m.getXAddr().String(), m.localDir)
		go func() {
			if sErr := m.rpcServer.Serve(ln); sErr != nil {
				_ = m.close(sErr)
			}
		}()
	} else {
		m.l.Info("starting in-process manager", m.localDir)
	}
	err := m.load()
	if err != nil {
		_ = m.close(err)
		return err
	}
	go func() {
		tick := func() {
			m.linkMux.Lock()
			m.sessionCount = map[string]uint64{}
			m.linkCount = map[string]uint64{}
			for _, unit := range m.linkList {
				m.linkCount[unit.status(true).String()]++

				m.inMonitor.AddCount(unit.inMonitorR.Swap(0), unit.inMonitorW.Swap(0))
				m.outMonitor.AddCount(unit.outMonitorR.Swap(0), unit.outMonitorW.Swap(0))

				unit.sessionViewMap.Range(func(_ uint64, sess *model.SessionView) bool {
					m.sessionCount[sess.Status]++
					return true
				})
			}
			m.linkMux.Unlock()
		}
		tick()
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-m.ctx.Done():
				return
			case <-ticker.C:
				tick()
			}
		}
	}()
	return ctxtool.Wait(m.ctx)
}

// Close stops the manager.
func (m *Manager) Close() error {
	return m.close(model.ErrManagerClosed)
}

func (m *Manager) getXAddr() net.Addr {
	m.xAddrMu.RLock()
	defer m.xAddrMu.RUnlock()
	return m.xAddr
}

func (m *Manager) setXAddr(addr net.Addr) {
	m.xAddrMu.Lock()
	m.xAddr = addr
	m.xAddrMu.Unlock()
}

// Reload reloads local service configs.
func (m *Manager) Reload() error {
	if !m.status.Load() {
		return model.ErrManagerClosed
	}
	return m.load()
}

// close closes the manager context once.
func (m *Manager) close(err error) error {
	e := context.Cause(m.ctx)
	m.closer.Do(func() {
		m.status.Store(false)
		m.cl(err)
		if m.events != nil {
			m.events.close()
		}
	})
	return e
}

// init initializes the editor, crypto state, and RPC server.
func (m *Manager) init() error {
	m.Editor = editor.Init(m.localDir)
	err := m.Editor.Reload()
	if err != nil {
		return err
	}
	if m.xKey == "" {
		m.xKey = idgen.NewId(1)
	}
	if m.linkMode != linkTypeProcess {
		return nil
	}
	pc, err := pcrypto.NewPCrypto(aesgcm.PCryptoAes256Gcm, []byte(m.xKey))
	if err != nil {
		return err
	}
	rpcSrv, err := rpcutil.NewServer(&rpcutil.ServerConfig{
		Ctx: m.ctx,
		SessionAuthCallback: func(info rpcutil.AuthInfo) (rpcutil.AuthInfo, error) {
			id := info.Get(linkIdKey)
			m.linkMux.Lock()
			defer m.linkMux.Unlock()
			_, ok := m.getLink(id)
			if !ok {
				return nil, model.ErrManagerInvalidRequest
			}
			return nil, nil
		},
		CryptoList: []*rpcutil.CryptoConfig{{Crypto: pc}},
	})
	if err != nil {
		return err
	}
	m.rpcServer = rpcSrv
	return m.initRPCHandlers()
}
