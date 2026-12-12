//go:build integration

package oauthpostgres_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
)

type bufferedOAuthFaultConn struct {
	net.Conn
	backend bytes.Buffer
	closed  bool
}

func (c *bufferedOAuthFaultConn) Read(p []byte) (int, error)  { return c.backend.Read(p) }
func (c *bufferedOAuthFaultConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *bufferedOAuthFaultConn) Close() error {
	c.closed = true
	return nil
}

func oauthFaultFrame(kind byte, payload string) []byte {
	frame := []byte{kind}
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(payload)+4))
	return append(frame, payload...)
}

func oauthFaultCommandComplete(t *testing.T, c *oauthFaultConn, wire *bufferedOAuthFaultConn, tag string) error {
	t.Helper()
	frame := oauthFaultFrame('C', tag+"\x00")
	_, _ = wire.backend.Write(frame)
	_, err := io.ReadFull(c, make([]byte, len(frame)))
	return err
}

func TestOAuthCommitFaultDoesNotCarryAnEffectIntoCorrelationOnlyCommit(t *testing.T) {
	for _, before := range []bool{false, true} {
		for _, outcome := range []string{"COMMIT", "ROLLBACK"} {
			t.Run(outcome+map[bool]string{false: "-after", true: "-before"}[before], func(t *testing.T) {
				fault := &oauthCommitFault{before: before}
				fault.armed.Store(true)
				fault.hit.Store(true)
				wire := &bufferedOAuthFaultConn{}
				c := &oauthFaultConn{Conn: wire, fault: fault}
				if _, err := c.Write(oauthFaultFrame('Q', `INSERT INTO "oauth_store".effects(command_id) VALUES('fixture')`+"\x00")); err != nil {
					t.Fatal(err)
				}
				if err := oauthFaultCommandComplete(t, c, wire, outcome); err != nil {
					t.Fatal("completed earlier effect transaction was intercepted twice", err)
				}
				fault.hit.Store(false)
				if _, err := c.Write(oauthFaultFrame('Q', "commit\x00")); err != nil {
					t.Fatal("correlation-only COMMIT was mistaken for a previous effect", err)
				}
				if err := oauthFaultCommandComplete(t, c, wire, "COMMIT"); err != nil || fault.hit.Load() || wire.closed {
					t.Fatal("correlation-only acknowledgement was mistaken for a previous effect", err)
				}
			})
		}
	}
}

func TestOAuthCommitFaultTargetsPreparedEffectExecutionOncePerArm(t *testing.T) {
	fault := &oauthCommitFault{}
	wire := &bufferedOAuthFaultConn{}
	c := &oauthFaultConn{Conn: wire, fault: fault}
	parse := oauthFaultFrame('P', "prepared-effect\x00"+`INSERT INTO "oauth_store".effects(command_id) VALUES($1)`+"\x00\x00\x00")
	if _, err := c.Write(parse); err != nil {
		t.Fatal(err)
	}
	fault.armed.Store(true)
	// PostgreSQL retains the statement; later execution carries only its name.
	execute := append(oauthFaultFrame('B', "\x00prepared-effect\x00\x00\x00\x00\x00\x00\x00"), oauthFaultFrame('E', "\x00\x00\x00\x00\x00")...)
	if _, err := c.Write(execute); err != nil {
		t.Fatal(err)
	}
	if err := oauthFaultCommandComplete(t, c, wire, "COMMIT"); !errors.Is(err, io.ErrUnexpectedEOF) || !fault.hit.Load() || !wire.closed {
		t.Fatal("cached native effect execution did not lose exactly its own commit acknowledgement", err)
	}
	secondWire := &bufferedOAuthFaultConn{}
	second := &oauthFaultConn{Conn: secondWire, fault: fault}
	if _, err := second.Write(oauthFaultFrame('Q', `INSERT INTO "oauth_store".effects(command_id) VALUES('fixture')`+"\x00")); err != nil {
		t.Fatal(err)
	}
	if err := oauthFaultCommandComplete(t, second, secondWire, "COMMIT"); err != nil || secondWire.closed {
		t.Fatal("one arm intercepted more than one effect commit", err)
	}
	fault.hit.Store(false)
	if _, err := second.Write(oauthFaultFrame('Q', "commit\x00")); err != nil {
		t.Fatal(err)
	}
	if err := oauthFaultCommandComplete(t, second, secondWire, "COMMIT"); err != nil || fault.hit.Load() {
		t.Fatal("rearming retained an earlier completed effect", err)
	}
	if _, err := second.Write(oauthFaultFrame('Q', `INSERT INTO "oauth_store".effects(command_id) VALUES('fixture')`+"\x00")); err != nil {
		t.Fatal(err)
	}
	if err := oauthFaultCommandComplete(t, second, secondWire, "COMMIT"); !errors.Is(err, io.ErrUnexpectedEOF) || !fault.hit.Load() || !secondWire.closed {
		t.Fatal("new arm did not intercept its own later effect commit", err)
	}
}

func TestOAuthCommitFaultDoesNotTreatStatementPreparationAsEffectExecution(t *testing.T) {
	fault := &oauthCommitFault{}
	fault.armed.Store(true)
	wire := &bufferedOAuthFaultConn{}
	c := &oauthFaultConn{Conn: wire, fault: fault}
	if _, err := c.Write(oauthFaultFrame('P', "prepared-effect\x00"+`INSERT INTO "oauth_store".effects(command_id) VALUES($1)`+"\x00\x00\x00")); err != nil {
		t.Fatal(err)
	}
	if err := oauthFaultCommandComplete(t, c, wire, "COMMIT"); err != nil || fault.hit.Load() || wire.closed {
		t.Fatal("preparing a statement without executing it intercepted unrelated commit", err)
	}
}
