package device

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	auth "github.com/faustbrian/go-authentication/v2"
	identity "github.com/faustbrian/go-identity"
	"github.com/faustbrian/go-identity/session"
	oauth "github.com/faustbrian/go-oauth-server"
)

var deviceCode = strings.Repeat("A", 43)

// Enabled construction needs a core, a non-nil store whose policy equals the
// configuration and a valid policy; the composed service advertises exactly
// its endpoints and polling bounds.
func TestEnabledDeviceServiceConstruction(t *testing.T) {
	f := newDeviceFixture(t)
	var typedNil *fixtureStore
	for name, build := range map[string]func() (*Service, error){
		"nil core":        func() (*Service, error) { return NewService(nil, f.config, f.store) },
		"nil store":       func() (*Service, error) { return NewService(f.core, f.config, nil) },
		"typed nil store": func() (*Service, error) { return NewService(f.core, f.config, typedNil) },
		"policy mismatch": func() (*Service, error) {
			return NewService(f.core, f.config, &fixtureStore{policy: Config{Enabled: true}})
		},
		"invalid policy": func() (*Service, error) {
			c := f.config
			c.TTL = time.Second
			return NewService(f.core, c, &fixtureStore{policy: c})
		},
	} {
		if s, err := build(); !errors.Is(err, ErrInvalidRequest) || s != nil {
			t.Errorf("%s: composed an enabled device service", name)
		}
	}
	s := f.service(t, f.store)
	if !s.Enabled() || s.Metadata() != (Metadata{f.config.AuthorizationEndpoint, f.config.TokenEndpoint, GrantType}) || s.PollPolicy() != (PollPolicy{5 * time.Second, 5 * time.Second, 60 * time.Second}) {
		t.Fatal("enabled service advertised other endpoints or bounds")
	}
}

// Core failures and store errors map onto the fixed device classifications.
func TestSafeErrorClassification(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct{ in, want error }{
		{nil, nil},
		{ErrSlowDown, ErrSlowDown},
		{oauth.ErrInvalidClient, oauth.ErrInvalidClient},
		{oauth.ErrAccessDenied, ErrAccessDenied},
		{oauth.ErrInvalidGrant, ErrAccessDenied},
		{oauth.ErrInvalidRequest, ErrInvalidRequest},
		{errors.New("provider diagnostic"), ErrUnavailable},
	} {
		if got := safeError(ctx, c.in); got != c.want {
			t.Errorf("safeError(%v) = %v, want %v", c.in, got, c.want)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got := safeError(cancelled, ErrSlowDown); !errors.Is(got, context.Canceled) {
		t.Fatal("cancellation hidden behind a store error", got)
	}
}

// Authorize, AuthorizeForSession and AuthorizeForConsent issue codes only on
// a known commit through the matching store, and refuse a nil or cancelled
// context, untrusted network text, an unknown client and a session failure.
func TestAuthorizeIssuanceProfiles(t *testing.T) {
	f := newDeviceFixture(t)
	f.store.execute = f.issued
	request := DeviceRequest{ClientID: "screen", Scopes: []string{"identity:read"}, Network: "192.0.2.1"}
	sessionService, consentService := f.service(t, fixtureSessionStore{f.store}), f.service(t, fixtureConsentStore{f.store})
	profiles := []struct {
		name      string
		authorize func(context.Context, DeviceRequest) (Authorization, error)
	}{
		{"unbound", f.service(t, f.store).Authorize},
		{"session", func(ctx context.Context, r DeviceRequest) (Authorization, error) {
			return sessionService.AuthorizeForSession(ctx, r, f.browser)
		}},
		{"consent", func(ctx context.Context, r DeviceRequest) (Authorization, error) {
			return consentService.AuthorizeForConsent(ctx, r, f.browser)
		}},
	}
	for _, profile := range profiles {
		name, authorize := profile.name, profile.authorize
		out, err := authorize(context.Background(), request)
		if err != nil || out.Completion.Outcome != identity.CommitOutcomeCommitted || out.VerificationURIComplete != f.config.VerificationURI+"?user_code="+out.UserCode || out.Interval != f.config.PollInterval {
			t.Fatalf("%s issuance did not deliver its committed codes: %v", name, err)
		}
		//glippy:ignore nil-context -- this test proves a nil context is rejected.
		if _, err := authorize(nil, request); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s: nil context admitted", name)
		}
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := authorize(cancelled, request); !errors.Is(err, context.Canceled) {
			t.Fatalf("%s: cancelled context admitted", name)
		}
		bad := request
		bad.Network = "192.0.2.1 forged"
		if _, err := authorize(context.Background(), bad); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("%s: untrusted network text admitted", name)
		}
		bad = request
		bad.ClientID = "unknown"
		if _, err := authorize(context.Background(), bad); err == nil {
			t.Fatalf("%s: unknown client issued codes", name)
		}
	}
	plain := f.service(t, f.store)
	if _, err := plain.AuthorizeForSession(context.Background(), request, f.browser); !errors.Is(err, ErrAccessDenied) {
		t.Fatal("store without the session extension issued unbound codes", err)
	}
	if _, err := plain.AuthorizeForConsent(context.Background(), request, f.browser); !errors.Is(err, ErrAccessDenied) {
		t.Fatal("store without the consent extension issued unbound codes", err)
	}
	if _, err := f.service(t, fixtureSessionStore{f.store}).AuthorizeForSession(context.Background(), request, auth.NewBearerCredential("forged")); err == nil {
		t.Fatal("forged browser session bound an issuance")
	}
}

// Issuance refuses a result for another user code, an expired result or a
// different interval, and a store panic becomes an unknown outcome.
func TestAuthorizeRefusesInconsistentOrPanickingStores(t *testing.T) {
	f := newDeviceFixture(t)
	request := DeviceRequest{ClientID: "screen", Network: "192.0.2.1"}
	for name, change := range map[string]func(*oauth.DeviceResult){
		"other user code": func(r *oauth.DeviceResult) { r.UserCode = "BCDF-GHJK" },
		"expired":         func(r *oauth.DeviceResult) { r.ExpiresAt = f.now },
		"other interval":  func(r *oauth.DeviceResult) { r.Interval = time.Minute },
	} {
		f.store.execute = func(ctx context.Context, e oauth.DeviceExecution) (oauth.DeviceResult, error) {
			r, err := f.issued(ctx, e)
			change(&r)
			return r, err
		}
		if out, err := f.service(t, f.store).Authorize(context.Background(), request); !errors.Is(err, ErrUnavailable) || out.UserCode != "" {
			t.Errorf("%s: inconsistent issuance delivered codes", name)
		}
	}
	f.store.execute = func(context.Context, oauth.DeviceExecution) (oauth.DeviceResult, error) { panic("store diagnostic") }
	out, err := f.service(t, f.store).Authorize(context.Background(), request)
	if !errors.Is(err, ErrUnavailable) || out.Completion.Outcome != identity.CommitOutcomeUnknown || out.UserCode != "" {
		t.Fatal("store panic not reported as an unknown outcome", err)
	}
}

// Replayed results never deliver custody; a replayed non-success poll or
// denial returns its completion only, and an uncommitted success is unknown.
func TestExecuteWithReplayAndUncommittedResults(t *testing.T) {
	s := &Service{}
	run := func(action oauth.DeviceAction, r oauth.DeviceResult) (oauth.DeviceResult, error) {
		return s.executeWith(context.Background(), oauth.DeviceExecution{Action: action}, func(context.Context, oauth.DeviceExecution) (oauth.DeviceResult, error) { return r, nil })
	}
	replayed := oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeCommitted, Replayed: true}, Condition: oauth.DevicePending, UserCode: "BCDF-GHJK"}
	if out, err := run(oauth.DevicePoll, replayed); err != nil || out.UserCode != "" || out.Condition != oauth.DevicePending {
		t.Fatal("replayed pending poll lost its completion or kept custody", err)
	}
	for _, action := range []oauth.DeviceAction{oauth.DeviceIssue, oauth.DeviceApprove} {
		if _, err := run(action, replayed); !errors.Is(err, ErrUnavailable) {
			t.Fatal("replayed issue or approve treated as fresh", action, err)
		}
	}
	succeeded := replayed
	succeeded.Condition = oauth.DeviceSucceeded
	if _, err := run(oauth.DevicePoll, succeeded); !errors.Is(err, ErrUnavailable) {
		t.Fatal("replayed success redelivered tokens", err)
	}
	if _, err := run(oauth.DevicePoll, oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeUnknown}}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("uncommitted result accepted", err)
	}
}

// Inspect returns the native prompt only when it matches the reviewed code,
// registration bounds, resource and expiry, and refuses malformed input.
func TestInspectPrompt(t *testing.T) {
	f := newDeviceFixture(t)
	prompt := oauth.DevicePrompt{ClientID: "screen", ClientDisplay: "Screen", UserCode: "BCDF-GHJK", Resource: "https://resource.example", Scopes: []string{"identity:read"}, ExpiresAt: f.now.Add(time.Minute)}
	f.store.inspect = func(_ context.Context, i oauth.DeviceInspection) (oauth.DevicePrompt, error) {
		if i.UserCode != "BCDF-GHJK" || i.Network != "192.0.2.1" || i.Policy != f.config {
			t.Fatal("inspection lost the canonical code, network or policy")
		}
		return prompt, nil
	}
	s := f.service(t, f.store)
	verification := Verification{Session: f.browser, UserCode: "bcdfghjk", Network: "192.0.2.1"}
	out, err := s.Inspect(context.Background(), verification)
	if err != nil || out.UserCode != "BCDF-GHJK" || len(out.Scopes) != 1 {
		t.Fatal("valid prompt refused", err)
	}
	out.Scopes[0] = "changed"
	if prompt.Scopes[0] != "identity:read" {
		t.Fatal("prompt scopes alias the store's value")
	}
	for name, change := range map[string]func(*oauth.DevicePrompt){
		"other code":     func(p *oauth.DevicePrompt) { p.UserCode = "BCDF-GHJL" },
		"other resource": func(p *oauth.DevicePrompt) { p.Resource = "https://other.example" },
		"no scopes":      func(p *oauth.DevicePrompt) { p.Scopes = nil },
		"expired":        func(p *oauth.DevicePrompt) { p.ExpiresAt = f.now },
		"long display":   func(p *oauth.DevicePrompt) { p.ClientDisplay = strings.Repeat("d", 129) },
	} {
		changed := prompt
		changed.Scopes = []string{"identity:read"}
		change(&changed)
		f.store.inspect = func(context.Context, oauth.DeviceInspection) (oauth.DevicePrompt, error) { return changed, nil }
		if out, err := s.Inspect(context.Background(), verification); !errors.Is(err, ErrAccessDenied) || out.UserCode != "" {
			t.Errorf("%s: inconsistent prompt shown", name)
		}
	}
	f.store.inspect = func(context.Context, oauth.DeviceInspection) (oauth.DevicePrompt, error) {
		return oauth.DevicePrompt{}, errors.New("store diagnostic")
	}
	if _, err := s.Inspect(context.Background(), verification); !errors.Is(err, ErrUnavailable) {
		t.Fatal("store failure not redacted", err)
	}
	f.store.inspect = func(context.Context, oauth.DeviceInspection) (oauth.DevicePrompt, error) { panic("store diagnostic") }
	if out, err := s.Inspect(context.Background(), verification); !errors.Is(err, ErrUnavailable) || out.UserCode != "" {
		t.Fatal("store panic not redacted", err)
	}
	for name, v := range map[string]Verification{
		"bad network": {Session: f.browser, UserCode: "BCDF-GHJK", Network: ""},
		"bad code":    {Session: f.browser, UserCode: "AAAA-AAAA", Network: "192.0.2.1"},
	} {
		if _, err := s.Inspect(context.Background(), v); err == nil {
			t.Errorf("%s: inspected", name)
		}
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := s.Inspect(nil, verification); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("nil context inspected", err)
	}
}

// Approve and Deny execute only after the canonical confirmation, exact
// issuer origin and a present CSRF token, carrying the reviewed session.
func TestApproveAndDenyAdmission(t *testing.T) {
	f := newDeviceFixture(t)
	committed := oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeCommitted, CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}}
	f.store.execute = func(_ context.Context, e oauth.DeviceExecution) (oauth.DeviceResult, error) {
		if e.UserCode != "BCDF-GHJK" || e.Origin != fixtureIssuer || e.CSRF == (session.CSRFToken{}) {
			t.Fatal("review execution lost its admission evidence")
		}
		return committed, nil
	}
	s := f.service(t, f.store)
	csrf, err := session.NewCSRFToken()
	if err != nil {
		t.Fatal(err)
	}
	verification := Verification{Session: f.browser, UserCode: "BCDF-GHJK", Network: "192.0.2.1"}
	approval := Approval{Verification: verification, CSRF: csrf, Origin: fixtureIssuer, ConfirmedUserCode: "bcdf-ghjk"}
	if out, err := s.Approve(context.Background(), approval); err != nil || out != committed.Completion || f.store.executions[len(f.store.executions)-1].Action != oauth.DeviceApprove {
		t.Fatal("explicit approval not executed", err)
	}
	for name, change := range map[string]func(*Approval){
		"other confirmation": func(a *Approval) { a.ConfirmedUserCode = "BCDF-GHJL" },
		"bad confirmation":   func(a *Approval) { a.ConfirmedUserCode = "x" },
		"foreign origin":     func(a *Approval) { a.Origin = "https://evil.example" },
		"no csrf":            func(a *Approval) { a.CSRF = session.CSRFToken{} },
	} {
		changed := approval
		change(&changed)
		if _, err := s.Approve(context.Background(), changed); !errors.Is(err, ErrAccessDenied) {
			t.Errorf("%s: approval executed", name)
		}
	}
	bad := approval
	bad.Network = ""
	if _, err := s.Approve(context.Background(), bad); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("approval with untrusted network executed", err)
	}
	denial := Denial{Verification: verification, CSRF: csrf, Origin: fixtureIssuer}
	if out, err := s.Deny(context.Background(), denial); err != nil || out != committed.Completion || f.store.executions[len(f.store.executions)-1].Action != oauth.DeviceDeny {
		t.Fatal("explicit denial not executed", err)
	}
	for name, change := range map[string]func(*Denial){
		"foreign origin": func(d *Denial) { d.Origin = "https://evil.example" },
		"no csrf":        func(d *Denial) { d.CSRF = session.CSRFToken{} },
	} {
		changed := denial
		change(&changed)
		if _, err := s.Deny(context.Background(), changed); !errors.Is(err, ErrAccessDenied) {
			t.Errorf("%s: denial executed", name)
		}
	}
	badDenial := denial
	badDenial.UserCode = "x"
	if _, err := s.Deny(context.Background(), badDenial); !errors.Is(err, ErrAccessDenied) {
		t.Fatal("denial with malformed code executed", err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := s.Approve(nil, approval); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("nil context approved", err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := s.Deny(nil, denial); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("nil context denied", err)
	}
}

// Poll maps each native condition to its RFC 8628 result, releases tokens
// only for the fresh committed winner within the client's grant, and Cancel
// treats a denied request as success.
func TestPollConditionsAndCancel(t *testing.T) {
	f := newDeviceFixture(t)
	tokens := oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, CommandID: "AQEBAQEBAQEBAQEBAQEBAQ", ExpiresAt: f.now.Add(time.Minute), Resource: "https://resource.example", Scopes: []string{"identity:read"}}
	var result oauth.DeviceResult
	f.store.execute = func(context.Context, oauth.DeviceExecution) (oauth.DeviceResult, error) { return result, nil }
	s := f.service(t, f.store)
	exchange := TokenExchange{ClientID: "screen", DeviceCode: deviceCode, Network: "192.0.2.1"}
	committed := oauth.Completion{Outcome: identity.CommitOutcomeCommitted}
	for _, c := range []struct {
		condition oauth.DeviceCondition
		want      error
	}{
		{oauth.DevicePending, ErrAuthorizationPending}, {oauth.DeviceSlowDown, ErrSlowDown}, {oauth.DeviceDenied, ErrAccessDenied},
		{oauth.DeviceExpired, ErrExpiredToken}, {"unknown", ErrUnavailable},
	} {
		condition, want := c.condition, c.want
		result = oauth.DeviceResult{Completion: committed, Condition: condition, Interval: 10 * time.Second}
		out, err := s.Poll(context.Background(), exchange)
		if !errors.Is(err, want) || out.Interval != 10*time.Second || out.Tokens.CommandID != "" {
			t.Errorf("%s: got %v, want %v", condition, err, want)
		}
	}
	result = oauth.DeviceResult{Completion: committed, Condition: oauth.DeviceSucceeded, Tokens: tokens}
	if out, err := s.Poll(context.Background(), exchange); err != nil || out.Tokens.CommandID != tokens.CommandID {
		t.Fatal("fresh winner did not receive tokens", err)
	}
	for name, change := range map[string]func(*oauth.TokenResult){
		"replayed":        func(r *oauth.TokenResult) { r.Replayed = true },
		"other resource":  func(r *oauth.TokenResult) { r.Resource = "https://other.example" },
		"expired":         func(r *oauth.TokenResult) { r.ExpiresAt = f.now },
		"beyond ttl":      func(r *oauth.TokenResult) { r.ExpiresAt = f.now.Add(time.Hour) },
		"scope not grant": func(r *oauth.TokenResult) { r.Scopes = []string{"identity:write"} },
	} {
		changed := tokens
		changed.Scopes = []string{"identity:read"}
		change(&changed)
		result = oauth.DeviceResult{Completion: committed, Condition: oauth.DeviceSucceeded, Tokens: changed}
		if out, err := s.Poll(context.Background(), exchange); !errors.Is(err, ErrUnavailable) || out.Tokens.CommandID != "" {
			t.Errorf("%s: tokens released", name)
		}
	}
	result = oauth.DeviceResult{Completion: committed, Condition: oauth.DeviceDenied}
	if out, err := s.Cancel(context.Background(), exchange); err != nil || out != committed {
		t.Fatal("cancelled request not reported as withdrawn", err)
	}
	f.store.execute = func(context.Context, oauth.DeviceExecution) (oauth.DeviceResult, error) {
		return oauth.DeviceResult{Completion: oauth.Completion{Outcome: identity.CommitOutcomeNotCommitted}}, oauth.ErrAccessDenied
	}
	if _, err := s.Poll(context.Background(), exchange); !errors.Is(err, ErrAccessDenied) {
		t.Fatal("store denial not classified", err)
	}
	for name, ex := range map[string]TokenExchange{
		"short device code": {ClientID: "screen", DeviceCode: "AAAA", Network: "192.0.2.1"},
		"bad network":       {ClientID: "screen", DeviceCode: deviceCode},
	} {
		if _, err := s.Poll(context.Background(), ex); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: polled", name)
		}
	}
	if _, err := s.Poll(context.Background(), TokenExchange{ClientID: "unknown", DeviceCode: deviceCode, Network: "192.0.2.1"}); err == nil {
		t.Fatal("unknown client polled")
	}
	f.store.execute = func(context.Context, oauth.DeviceExecution) (oauth.DeviceResult, error) { panic("store diagnostic") }
	out, err := s.Poll(context.Background(), exchange)
	if !errors.Is(err, ErrUnavailable) || out.Completion.Outcome != identity.CommitOutcomeUnknown {
		t.Fatal("store panic during poll not reported as unknown", err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := s.Poll(nil, exchange); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("nil context polled", err)
	}
}

// Recover delegates each original operation family with its custody and
// refuses a malformed command identity, an unknown operation and a failed
// custody source.
func TestRecoverOperationFamilies(t *testing.T) {
	f := newDeviceFixture(t)
	completion := oauth.Completion{Outcome: identity.CommitOutcomeCommitted, CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}
	var seen oauth.DeviceRecovery
	f.store.recover = func(_ context.Context, r oauth.DeviceRecovery) (oauth.Completion, error) {
		seen = r
		return completion, nil
	}
	s := f.service(t, f.store)
	for _, op := range []string{"identity.oauth-server.device-authorize", "identity.oauth-server.device-token"} {
		out, err := s.Recover(context.Background(), Recovery{OperationID: op, CommandID: completion.CommandID, ClientID: "screen", DeviceCode: deviceCode})
		if err != nil || out != completion || seen.Client.Client.ID != "screen" || seen.OperationID != op {
			t.Fatalf("%s: client recovery not delegated: %v", op, err)
		}
	}
	for _, op := range []string{"identity.oauth-server.device-approve", "identity.oauth-server.device-deny"} {
		out, err := s.Recover(context.Background(), Recovery{OperationID: op, CommandID: completion.CommandID, Session: f.browser, UserCode: "BCDF-GHJK"})
		if err != nil || out != completion || seen.Session.Request.TenantID != "tenant" {
			t.Fatalf("%s: session recovery not delegated: %v", op, err)
		}
	}
	if _, err := s.Recover(context.Background(), Recovery{OperationID: "identity.oauth-server.device-token", CommandID: "bad"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("malformed command recovered", err)
	}
	if _, err := s.Recover(context.Background(), Recovery{OperationID: "other", CommandID: completion.CommandID}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("unknown operation recovered", err)
	}
	if _, err := s.Recover(context.Background(), Recovery{OperationID: "identity.oauth-server.device-token", CommandID: completion.CommandID, ClientID: "unknown"}); err == nil {
		t.Fatal("unknown client recovered")
	}
	f.store.recover = func(context.Context, oauth.DeviceRecovery) (oauth.Completion, error) {
		return oauth.Completion{}, errors.New("store diagnostic")
	}
	if _, err := s.Recover(context.Background(), Recovery{OperationID: "identity.oauth-server.device-token", CommandID: completion.CommandID, ClientID: "screen"}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("store failure not redacted", err)
	}
	//glippy:ignore nil-context -- this test proves a nil context is rejected.
	if _, err := s.Recover(nil, Recovery{}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatal("nil context recovered", err)
	}
}

// Issuance checks cancellation before generating codes or reaching the store.
func TestIssueWithCodesChecksCancellation(t *testing.T) {
	called := false
	execute := func(context.Context, oauth.DeviceExecution) (oauth.DeviceResult, error) {
		called = true
		return oauth.DeviceResult{}, nil
	}
	s := &Service{config: Config{VerificationURI: fixtureIssuer + "/device", VerificationURICompleteBytes: 512}}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if out, err := s.issueWithCodes(cancelled, oauth.DeviceExecution{Action: oauth.DeviceIssue}, execute); !errors.Is(err, context.Canceled) || out.UserCode != "" || called {
		t.Fatal("cancelled issuance generated codes or reached the store", err)
	}
}

// A caller clock that panics after the store committed makes Authorize and
// Poll report an unknown outcome with no codes or tokens; Poll keeps the
// committed completion's command identity for reconciliation.
func TestClockPanicAfterCommitIsUnknown(t *testing.T) {
	f := newDeviceFixture(t)
	committed := oauth.Completion{Outcome: identity.CommitOutcomeCommitted, CommandID: "AQEBAQEBAQEBAQEBAQEBAQ"}
	f.store.execute = func(ctx context.Context, e oauth.DeviceExecution) (oauth.DeviceResult, error) {
		r, err := f.issued(ctx, e)
		r.Completion = committed
		f.clockPanics.Store(true)
		return r, err
	}
	s := f.service(t, f.store)
	out, err := s.Authorize(context.Background(), DeviceRequest{ClientID: "screen", Network: "192.0.2.1"})
	f.clockPanics.Store(false)
	if !errors.Is(err, ErrUnavailable) || out.Completion.Outcome != identity.CommitOutcomeUnknown || out.Completion.CommandID != committed.CommandID || out.UserCode != "" || out.VerificationURIComplete != "" {
		t.Fatal("clock panic after issuance delivered codes, a known outcome or lost the command identity", err)
	}
	f.store.recover = func(_ context.Context, r oauth.DeviceRecovery) (oauth.Completion, error) {
		if r.CommandID != committed.CommandID || r.OperationID != "identity.oauth-server.device-authorize" || r.Client.Client.ID != "screen" {
			t.Fatal("recovery lost the original issuance command or client custody")
		}
		return committed, nil
	}
	if recovered, err := s.Recover(context.Background(), Recovery{OperationID: "identity.oauth-server.device-authorize", CommandID: out.Completion.CommandID, ClientID: "screen"}); err != nil || recovered != committed {
		t.Fatal("committed issuance not recoverable after the clock panic", err)
	}
	tokens := oauth.TokenResult{Outcome: identity.CommitOutcomeCommitted, CommandID: "AgICAgICAgICAgICAgICAg", ExpiresAt: f.now.Add(time.Minute), Resource: "https://resource.example", Scopes: []string{"identity:read"}}
	f.store.execute = func(context.Context, oauth.DeviceExecution) (oauth.DeviceResult, error) {
		f.clockPanics.Store(true)
		return oauth.DeviceResult{Completion: committed, Condition: oauth.DeviceSucceeded, Tokens: tokens}, nil
	}
	polled, err := s.Poll(context.Background(), TokenExchange{ClientID: "screen", DeviceCode: deviceCode, Network: "192.0.2.1"})
	f.clockPanics.Store(false)
	if !errors.Is(err, ErrUnavailable) || polled.Completion.Outcome != identity.CommitOutcomeUnknown || polled.Completion.CommandID != committed.CommandID || polled.Tokens.CommandID != "" {
		t.Fatal("clock panic after a winning poll released tokens or lost the command identity", err)
	}
}
