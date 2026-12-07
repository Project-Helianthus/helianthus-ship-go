package hub

import "testing"

func TestIneligiblePairedServiceDoesNotReannounce(t *testing.T) {
	hub, discovery, remote := newAttemptTestHub(t, nil, nil)
	entry := attemptTestEntry()
	prepareAttemptTestService(hub, remote, entry)
	hub.outboundShutdown = true

	hub.prepareConnectionInitation(remote.SKI(), 0, entry)
	announced, requested := discovery.counts()
	if announced != 0 || requested != 0 {
		t.Errorf("discovery announcements/requests = %d/%d, want 0/0", announced, requested)
	}

	success, err := hub.initateConnectionWithError(remote, entry)
	if success || !isOutgoingAttemptDenied(err) {
		t.Errorf("ineligible attempt = (%t, %v), want unsuccessful with a typed denial", success, err)
	}
}
