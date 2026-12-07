package hub

import (
	"errors"
	"testing"

	"github.com/Project-Helianthus/helianthus-ship-go/api"
)

func TestPairingCandidateReselectAfterTerminalClose(t *testing.T) {
	for _, test := range []struct {
		name               string
		handshakeCompleted bool
		trusted            bool
	}{
		{name: "before trust"},
		{name: "completed handshake", handshakeCompleted: true},
		{name: "trusted before handshake completed", trusted: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			hub, gate, _ := newPairingCandidateHub(t, newScriptedAttemptGate(gatePrepareError))
			launches := 0
			hub.testHooks.launchPairingCandidate = func(func()) { launches++ }
			reportPairingCandidate(hub, pairingCandidateTestRef, pairingCandidateTestSKI, "peer.invalid", "192.0.2.48")

			first, err := hub.SelectPairingCandidate(pairingCandidateTestRef, pairingCandidateTestSKI)
			if err != nil {
				t.Fatalf("select first candidate: %v", err)
			}
			if err := hub.ConnectPairingCandidate(first); err != nil {
				t.Fatalf("connect first candidate: %v", err)
			}
			if launches != 1 {
				t.Fatalf("launches after first explicit connect = %d, want 1", launches)
			}

			candidate := hub.activePairingCandidates[pairingCandidateTestSKI]
			metadata := api.OutgoingAttemptMetadata{AttemptID: "first-attempt", Scope: "pairing", ControlEpoch: 1}
			connection := &attemptCallbackConnection{ski: pairingCandidateTestSKI}
			if !hub.registerConnection(connection) {
				t.Fatal("register first connection")
			}
			registration := installPairingCandidateAttempt(t, hub, pairingCandidateTestSKI, connection, metadata)
			if test.trusted {
				candidate.service.SetTrusted(true)
			}

			mdns := hub.mdns.(*attemptTestMdns)
			beforeAnnounce, beforeRequest := mdns.counts()
			hub.HandleConnectionClosedWithAttempt(connection, test.handshakeCompleted, metadata)
			if registration.context.Err() == nil {
				t.Fatal("closed attempt registration was not canceled")
			}
			if launches != 1 {
				t.Fatalf("launches after close = %d, want 1 before another explicit connect", launches)
			}
			afterAnnounce, afterRequest := mdns.counts()
			if test.trusted {
				if afterAnnounce != beforeAnnounce+1 || afterRequest != beforeRequest+1 {
					t.Fatal("trusted close did not request rediscovery")
				}
			} else if afterAnnounce != beforeAnnounce || afterRequest != beforeRequest {
				t.Fatal("untrusted close requested rediscovery")
			}

			second, err := hub.SelectPairingCandidate(pairingCandidateTestRef, pairingCandidateTestSKI)
			if test.handshakeCompleted || test.trusted {
				if !errors.Is(err, api.ErrPairingCandidateConsumed) {
					t.Fatalf("reselect error = %v, want consumed", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("reselect still-visible candidate: %v", err)
			}
			if !second.Valid() || first.Matches(second) {
				t.Fatal("reselection did not issue a distinct reservation")
			}
			secondAuthority := hub.activePairingCandidates[pairingCandidateTestSKI].authority
			if secondAuthority == candidate.authority || secondAuthority.epoch == candidate.authority.epoch {
				t.Fatal("reselection reused the retired authority")
			}
			if err := hub.ConnectPairingCandidate(first); !errors.Is(err, api.ErrPairingCandidateReservationStale) {
				t.Fatalf("old reservation error = %v, want stale", err)
			}
			if err := hub.connectFoundPairingCandidate(candidate.service, candidate.host, candidate.port, candidate.path,
				pairingCandidateTestSKI, candidate.authority); !isOutgoingAttemptDenied(err) {
				t.Fatalf("old authority error = %v, want outgoing attempt denial", err)
			}
			requests, _, _, _ := gate.snapshot()
			if len(requests) != 0 || launches != 1 {
				t.Fatalf("before second explicit connect got %d gate requests and %d launches, want 0 and 1", len(requests), launches)
			}
			if err := hub.ConnectPairingCandidate(second); err != nil {
				t.Fatalf("connect newly selected candidate: %v", err)
			}
			if launches != 2 {
				t.Fatalf("launches after second explicit connect = %d, want 2", launches)
			}
		})
	}
}
