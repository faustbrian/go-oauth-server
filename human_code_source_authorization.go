package oauthserver

import "context"

// AuthorizeHumanCodeSource selects pure OAuth code/S256 authorization for an
// explicitly configured HumanCodeExchange Basic client. Managed registrations,
// other client profiles and OIDC scopes, nonce, prompt or max_age are not
// selected and return ErrInvalidRequest without session or storage work.
//
// Authorization uses Authorize unchanged, including current session authority,
// registered redirect/resource/scope validation and native consent. Complete an
// interaction through the ordinary protected Continue operation; this selector
// does not grant consent, authenticate a client or issue a replacement session.
func (s *Service) AuthorizeHumanCodeSource(ctx context.Context, request AuthorizeRequest) (AuthorizeResult, error) {
	if !s.HumanCodeExchangeEnabled() {
		return AuthorizeResult{}, ErrInvalidRequest
	}
	// Only immutable configured registrations select this source profile; a
	// managed registry lookup must not silently expand the explicit selection.
	client, err := s.client(request.Request.ClientID)
	if err != nil || !client.HumanCodeExchange || client.Public || client.AuthenticationMethod != "client_secret_basic" || client.Workload != nil || client.APIKeyExchange {
		return AuthorizeResult{}, ErrInvalidRequest
	}
	input := request.Request
	if hasExtensionScope(input.Scopes) || input.Nonce != "" || input.Prompt != "" || input.MaxAge != nil {
		return AuthorizeResult{}, ErrInvalidRequest
	}
	return s.Authorize(ctx, request)
}
