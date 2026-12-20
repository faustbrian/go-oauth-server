package oauthserver

// OIDCLoginConsentPrompt reports the selected login and consent prompt set in
// either original ordering. It never normalizes bytes or admits other prompt
// combinations. Fresh authentication and explicit consent remain the composed
// child and native owners' responsibility; this predicate grants no authority.
func OIDCLoginConsentPrompt(prompt string) bool {
	return prompt == "login consent" || prompt == "consent login"
}
