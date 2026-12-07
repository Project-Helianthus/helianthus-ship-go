package hub

import (
	"errors"
	"net"
	"testing"

	"github.com/Project-Helianthus/helianthus-ship-go/api"
)

func TestPairingCandidateReselectWithoutConnect(t *testing.T) {
	const otherSKI = "0000000000000000000000000000000000000001"
	for _, scenario := range []string{"unrelated discovery change", "selected address removed", "selection cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			hub, gate, _ := newPairingCandidateHub(t, newScriptedAttemptGate(gatePrepareError))
			launches := 0
			hub.testHooks.launchPairingCandidate = func(func()) { launches++ }
			partner := api.PairingCandidateObservation{
				CandidateRef: pairingCandidateTestRef,
				SKI:          pairingCandidateTestSKI,
				Path:         "/ship/",
				Port:         12480,
				Addresses:    []net.IP{net.IPv4(192, 0, 2, 48)},
			}
			other := api.PairingCandidateObservation{
				CandidateRef: "shipc_other",
				SKI:          otherSKI,
				Path:         "/ship/",
				Port:         12480,
				Addresses:    []net.IP{net.IPv4(192, 0, 2, 49)},
			}
			report := func(revision uint64) {
				entries := make(map[string]*api.MdnsEntry)
				for _, candidate := range []api.PairingCandidateObservation{partner, other} {
					entries[candidate.CandidateRef] = &api.MdnsEntry{
						Ski: candidate.SKI, Path: candidate.Path, Port: candidate.Port, Addresses: candidate.Addresses,
					}
				}
				hub.ReportMdnsEntriesWithCandidates(entries, true, []api.PairingCandidateObservation{partner, other}, revision)
			}
			report(17)
			first, err := hub.SelectPairingCandidate(partner.CandidateRef, partner.SKI)
			if err != nil {
				t.Fatalf("first selection: %v", err)
			}
			firstCandidate := hub.activePairingCandidates[partner.SKI]

			switch scenario {
			case "unrelated discovery change":
				other.Addresses = []net.IP{net.IPv4(192, 0, 2, 50)}
				report(18)
				if hub.activePairingCandidates[partner.SKI] != firstCandidate {
					t.Fatal("unrelated discovery change retired the partner selection")
				}
			case "selected address removed":
				partner.Addresses = []net.IP{net.IPv4(192, 0, 2, 51)}
				report(18)
				if hub.activePairingCandidates[partner.SKI] != nil {
					t.Fatal("discovery retained the selection after its address disappeared")
				}
			case "selection cancelled":
				hub.CancelPairingWithSKI(partner.SKI)
				if hub.activePairingCandidates[partner.SKI] != nil {
					t.Fatal("cancel left the selection active")
				}
			}

			second, err := hub.SelectPairingCandidate(partner.CandidateRef, partner.SKI)
			if err != nil {
				t.Fatalf("select still-announced candidate again: %v", err)
			}
			if !second.Valid() || first.Matches(second) {
				t.Fatal("reselection did not issue a distinct reservation")
			}
			secondAuthority := hub.activePairingCandidates[partner.SKI].authority
			if secondAuthority == firstCandidate.authority || secondAuthority.epoch == firstCandidate.authority.epoch {
				t.Fatal("reselection reused the first authority")
			}
			if err := hub.ConnectPairingCandidate(first); !errors.Is(err, api.ErrPairingCandidateReservationStale) {
				t.Fatalf("connect with old reservation = %v, want stale reservation", err)
			}
			requests, _, _, _ := gate.snapshot()
			if launches != 0 || len(requests) != 0 {
				t.Fatalf("before explicit connect got %d launches and %d gate requests, want zero", launches, len(requests))
			}
			if err := hub.ConnectPairingCandidate(second); err != nil {
				t.Fatalf("connect with new reservation: %v", err)
			}
			if err := hub.ConnectPairingCandidate(second); !errors.Is(err, api.ErrPairingCandidateAlreadyConnecting) {
				t.Fatalf("second connect = %v, want already connecting", err)
			}
			if _, err := hub.SelectPairingCandidate(partner.CandidateRef, partner.SKI); !errors.Is(err, api.ErrPairingCandidateConsumed) {
				t.Fatalf("selection after connect = %v, want consumed", err)
			}
			if launches != 1 {
				t.Fatalf("launches after explicit connect = %d, want 1", launches)
			}
		})
	}
}
