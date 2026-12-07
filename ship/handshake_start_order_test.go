package ship

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/Project-Helianthus/helianthus-ship-go/api"
	"github.com/Project-Helianthus/helianthus-ship-go/model"
	"github.com/stretchr/testify/require"
)

type handshakeStartWriter struct {
	issue22ActivationWriter
	init   func(api.WebsocketDataReaderInterface)
	reply  func()
	mu     sync.Mutex
	frames [][]byte
}

func (w *handshakeStartWriter) InitDataProcessing(reader api.WebsocketDataReaderInterface) {
	w.init(reader)
}

func (w *handshakeStartWriter) WriteMessageToWebsocketConnection(message []byte) error {
	w.mu.Lock()
	w.frames = append(w.frames, bytes.Clone(message))
	w.mu.Unlock()
	if w.reply != nil && bytes.Equal(message, model.ShipInit) {
		w.reply()
	}
	return nil
}

type handshakeStartProvider struct {
	attemptCallbackProvider
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	states  []model.ShipMessageExchangeState
}

func (p *handshakeStartProvider) IsRemoteServiceForSKIPaired(string) bool {
	p.once.Do(func() { close(p.entered) })
	<-p.release
	return true
}

func (p *handshakeStartProvider) HandleShipHandshakeStateUpdate(_ string, state model.ShipState) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.states = append(p.states, state.State)
}

func TestHandshakeStartOrderAcceptingConcurrent(t *testing.T) {
	testHandshakeStartOrder(t, ShipRoleServer, true)
}

func TestHandshakeStartOrderAcceptingInline(t *testing.T) {
	testHandshakeStartOrder(t, ShipRoleServer, false)
}

func TestHandshakeStartOrderDiallingFastReply(t *testing.T) {
	testHandshakeStartOrder(t, ShipRoleClient, false)
}

func testHandshakeStartOrder(t *testing.T, role shipRole, concurrentInit bool) {
	t.Helper()
	provider := &handshakeStartProvider{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	writer := &handshakeStartWriter{}
	connection := NewConnectionHandler(provider, writer, role, "local-ship", "remote-ski", "remote-ship")
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(provider.release) }) }
	t.Cleanup(func() {
		release()
		connection.CloseConnection(false, 0, "test finished")
		connection.stopHandshakeTimerAndWait()
	})

	hello, err := connection.shipMessage(model.MsgTypeControl, model.ConnectionHello{
		ConnectionHello: model.ConnectionHelloType{Phase: model.ConnectionHelloPhaseTypeReady},
	})
	require.NoError(t, err)

	var stateAtInitDelivery model.ShipMessageExchangeState
	writer.init = func(reader api.WebsocketDataReaderInterface) {
		if role == ShipRoleClient {
			writer.reply = func() {
				stateAtInitDelivery = connection.getState()
				reader.HandleIncomingWebsocketMessage(model.ShipInit)
			}
			return
		}
		if concurrentInit {
			done := make(chan struct{})
			go func() {
				defer close(done)
				reader.HandleIncomingWebsocketMessage(model.ShipInit)
			}()
			<-done
		} else {
			reader.HandleIncomingWebsocketMessage(model.ShipInit)
		}
		stateAtInitDelivery = connection.getState()
	}

	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		connection.Run()
	}()

	if role == ShipRoleClient {
		// In the old ordering the reply is discarded in ClientSend, so Run
		// returns without reaching the trust callback.
		select {
		case <-runDone:
			t.Fatal("init reply did not reach the trust callback")
		case <-provider.entered:
		case <-time.After(time.Second):
			t.Fatal("timed out waiting for the dialling trust callback")
		}
	} else {
		waitForConnectionSignal(t, provider.entered, "trust callback")
	}

	helloAttempted := make(chan struct{})
	helloDone := make(chan struct{})
	go func() {
		defer close(helloDone)
		close(helloAttempted)
		connection.HandleIncomingWebsocketMessage(hello)
	}()
	waitForConnectionSignal(t, helloAttempted, "remote hello delivery")
	release()
	waitForConnectionSignal(t, runDone, "Run")
	waitForConnectionSignal(t, helloDone, "remote hello dispatch")

	state, err := connection.ShipHandshakeState()
	require.NoError(t, err)
	wantInitState, wantWait := model.CmiStateInitStart, model.CmiStateServerWait
	wantEvaluate, wantListen := model.CmiStateServerEvaluate, model.SmeProtHStateServerListenProposal
	if role == ShipRoleClient {
		wantInitState, wantWait = model.CmiStateClientSend, model.CmiStateClientWait
		wantEvaluate, wantListen = model.CmiStateClientEvaluate, model.SmeProtHStateClientListenChoice
	}
	require.Equal(t, wantInitState, stateAtInitDelivery, "receiving init must leave the startup transition to Run")
	require.Equal(t, wantListen, state, "remote hello advanced protocol negotiation")

	provider.mu.Lock()
	states := append([]model.ShipMessageExchangeState(nil), provider.states...)
	provider.mu.Unlock()
	if role == ShipRoleClient {
		require.GreaterOrEqual(t, len(states), 3)
		states = states[1:] // ClientSend precedes ClientWait.
	}
	require.GreaterOrEqual(t, len(states), 2)
	require.Equal(t, []model.ShipMessageExchangeState{wantWait, wantEvaluate}, states[:2])
	readyInits := 0
	for _, transition := range states {
		if transition == model.SmeHelloStateReadyInit {
			readyInits++
		}
	}
	require.Equal(t, 1, readyInits)

	writer.mu.Lock()
	frames := append([][]byte(nil), writer.frames...)
	writer.mu.Unlock()
	readyFrames := 0
	for _, frame := range frames {
		var sent model.ConnectionHello
		if connection.processShipJsonMessage(frame, &sent) == nil &&
			sent.ConnectionHello.Phase == model.ConnectionHelloPhaseTypeReady {
			readyFrames++
		}
	}
	require.Equal(t, 1, readyFrames)
}
