//go:build integration

package oauthpostgres_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
)

// This disposable transport seam follows the native identity registration
// integration fixture's PostgreSQL framing. It never replaces SQL/authority:
// it can withhold the COMMIT acknowledgement after an actual OAuth effect or
// schedule a bounded actual PostgreSQL row-lock wait before a named statement.
type oauthCommitFault struct {
	armed, hit                 atomic.Bool
	before                     bool
	signup, capabilityIssuance bool
	accountSet                 bool
	beforeWrite                func([]byte)
}

func (f *oauthCommitFault) dial(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &oauthFaultConn{Conn: c, fault: f}, nil
}

type oauthFaultConn struct {
	net.Conn
	fault    *oauthCommitFault
	mutation atomic.Bool
	pending  []byte // Sole pgx reader owns the bounded backend frame.
	// The pgx writer owns selected prepared-statement/portal names only. Bind
	// parameters and SQL text are never retained by the fault scheduler.
	effectStatements map[string]bool
	effectPortals    map[string]bool
}

func (c *oauthFaultConn) Write(p []byte) (int, error) {
	if c.fault.beforeWrite != nil {
		c.fault.beforeWrite(p)
	}
	c.observeEffectExecution(p)
	if c.fault.before && c.fault.armed.Load() && c.mutation.Load() && len(p) >= 5 && p[0] == 'Q' && bytes.EqualFold(p[5:], []byte("commit\x00")) && c.fault.hit.CompareAndSwap(false, true) {
		_ = c.Conn.Close()
		return 0, io.ErrUnexpectedEOF
	}
	return c.Conn.Write(p)
}

func (c *oauthFaultConn) isEffectQuery(query []byte) bool {
	return bytes.Contains(query, []byte(`INSERT INTO "oauth_store".effects(`)) ||
		bytes.Contains(query, []byte(`INSERT INTO "oauth_store".device_effects(`)) ||
		c.fault.accountSet && bytes.Contains(query, []byte(`.session_account_set_effects(`)) ||
		c.fault.signup && bytes.Contains(query, []byte(`INSERT INTO identity.registration_bindings(`)) ||
		c.fault.capabilityIssuance && bytes.Contains(query, []byte(`INSERT INTO public.capability_identity_one_use(`))
}

func (c *oauthFaultConn) observeEffectExecution(wire []byte) {
	for len(wire) >= 5 && wire[0] != 0 {
		size := uint64(binary.BigEndian.Uint32(wire[1:5]))
		if size < 4 || size+1 > uint64(len(wire)) {
			return
		}
		end := int(size) + 1
		first, rest, ok := bytes.Cut(wire[5:end], []byte{0})
		if !ok {
			wire = wire[end:]
			continue
		}
		switch wire[0] {
		case 'Q':
			if c.fault.armed.Load() && c.isEffectQuery(first) {
				c.mutation.Store(true)
			}
		case 'P':
			query, _, _ := bytes.Cut(rest, []byte{0})
			if c.effectStatements == nil {
				c.effectStatements = map[string]bool{}
			}
			if c.isEffectQuery(query) {
				c.effectStatements[string(first)] = true
			} else {
				delete(c.effectStatements, string(first))
			}
		case 'B':
			statement, _, _ := bytes.Cut(rest, []byte{0})
			if c.effectPortals == nil {
				c.effectPortals = map[string]bool{}
			}
			if c.effectStatements[string(statement)] {
				c.effectPortals[string(first)] = true
			} else {
				delete(c.effectPortals, string(first))
			}
		case 'E':
			if c.fault.armed.Load() && c.effectPortals[string(first)] {
				c.mutation.Store(true)
			}
		case 'C':
			if len(first) > 0 && first[0] == 'S' {
				delete(c.effectStatements, string(first[1:]))
			} else if len(first) > 0 && first[0] == 'P' {
				delete(c.effectPortals, string(first[1:]))
			}
		}
		wire = wire[end:]
	}
}

func (c *oauthFaultConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if len(c.pending) == 0 {
		var header [5]byte
		if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
			return 0, err
		}
		size := binary.BigEndian.Uint32(header[1:])
		if size < 4 || size > 16<<20 {
			return 0, io.ErrUnexpectedEOF
		}
		message := make([]byte, int(size)+1)
		copy(message, header[:])
		if _, err := io.ReadFull(c.Conn, message[5:]); err != nil {
			return 0, err
		}
		commit := header[0] == 'C' && bytes.Equal(message[5:], []byte("COMMIT\x00"))
		rollback := header[0] == 'C' && bytes.Equal(message[5:], []byte("ROLLBACK\x00"))
		ended := commit || rollback || header[0] == 'Z' && bytes.Equal(message[5:], []byte{'I'})
		mutated := false
		if ended {
			// A later request-key-only transaction on this pooled connection
			// must not inherit the previous OAuth effect's fault eligibility.
			mutated = c.mutation.Swap(false)
		}
		if !c.fault.before && c.fault.armed.Load() && mutated && commit && c.fault.hit.CompareAndSwap(false, true) {
			_ = c.Conn.Close()
			return 0, io.ErrUnexpectedEOF
		}
		c.pending = message
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}
