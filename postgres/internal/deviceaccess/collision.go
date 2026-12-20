package deviceaccess

// CodeCollisionError reports only an actual retained-key duplicate found under
// the current Work's uniqueness locks. Generic conflicts are not this signal.
// The native owner must still establish acknowledged rollback before retry.
type CodeCollisionError struct{}

func (CodeCollisionError) Error() string { return "device code already owned" }
