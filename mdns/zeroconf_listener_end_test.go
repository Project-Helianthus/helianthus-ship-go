package mdns

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/enbility/zeroconf/v2"
)

func TestZeroconfListenerDrainsCanceledBrowse(t *testing.T) {
	for _, event := range []string{"entry", "removal"} {
		t.Run(event, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			provider := NewZeroconfProvider(nil)
			iface := net.Interface{Index: 1, Name: "test"}
			service := &zeroconf.ServiceEntry{Text: []string{"id=test"}}
			if event == "removal" {
				provider.processScopedServiceForInterface(iface, service, false, func(map[string]string, string, string, []netip.Addr, int, bool) {})
			}
			sending := make(chan struct{})
			release := make(chan struct{})
			defer close(release)
			sent := make(chan struct{})
			provider.browse = func(ctx context.Context, _, _ string, entries, removals chan<- *zeroconf.ServiceEntry, _ ...zeroconf.ClientOption) error {
				defer close(entries)
				defer close(removals)
				<-ctx.Done()
				target := entries
				if event == "removal" {
					target = removals
				}
				close(sending)
				select {
				case target <- service:
					close(sent)
				case <-release:
				}
				return ctx.Err()
			}

			callbacks := 0
			done := make(chan struct{})
			go func() {
				defer close(done)
				provider.chanListenerForInterface(ctx, iface, func(map[string]string, string, string, []netip.Addr, int, bool) {
					callbacks++
				})
			}()
			cancel()
			timer := time.NewTimer(time.Second)
			defer timer.Stop()
			select {
			case <-sending:
			case <-timer.C:
				t.Fatal("canceled browse did not reach its send")
			}
			select {
			case <-done:
			case <-timer.C:
				t.Fatal("listener did not return after cancellation while browse was sending")
			}
			select {
			case <-sent:
			default:
				t.Fatal("listener returned before receiving the browse send")
			}
			if callbacks != 0 {
				t.Fatalf("callbacks after cancellation = %d, want 0", callbacks)
			}
		})
	}
}
