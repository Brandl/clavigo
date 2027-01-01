package grant

// Offer contains only public identity material and a signed ticket. A borrower
// additionally gets the server contribution after transactional accounting.
type Offer struct {
	Identity Identity
	Ticket   Ticket
}

type Release struct {
	Identity Identity
	Delivery Delivery
}

type Dispatch struct {
	Operation   Operation
	Inner, Body []byte
}

func (t Ticket) Operation(attempt string) Operation {
	p := t.Policy()
	q := p.Request
	return Operation{ID: attempt, Grant: p.ID, Entry: t.Entry(), Action: q.Action, Origin: q.Origin, Method: q.Method, Path: q.Path}
}
