package hub

import (
	"errors"
	"time"

	"github.com/Project-Helianthus/helianthus-ship-go/api"
	"github.com/Project-Helianthus/helianthus-ship-go/model"
	"github.com/Project-Helianthus/helianthus-ship-go/util"
)

var _ api.ShipConnectionInfoProviderInterface = (*Hub)(nil)
var _ api.OutgoingAttemptShipConnectionInfoProviderInterface = (*Hub)(nil)

// check if the SKI is paired
func (h *Hub) IsRemoteServiceForSKIPaired(ski string) bool {
	service := h.ServiceForSKI(ski)

	return service.Trusted()
}

// report closing of a connection and if handshake did complete
func (h *Hub) HandleConnectionClosed(connection api.ShipConnectionInterface, handshakeCompleted bool) {
	remoteSki := connection.RemoteSKI()

	removed, superseded, inboundPairingReservation := h.claimClosedConnectionState(connection)
	if superseded || !removed {
		return
	}
	h.DiscardTransientPIN(remoteSki)
	// connection close was after a completed handshake, so we can reset the attetmpt counter
	if handshakeCompleted {
		h.removeConnectionAttemptCounter(remoteSki)
	}

	h.hubReader.RemoteSKIDisconnected(remoteSki)

	// Do not automatically reconnect if handshake failed and not already paired
	remoteService := h.ServiceForSKI(remoteSki)
	if inboundPairingReservation != nil && !remoteService.Trusted() {
		if inboundPairingReservation.candidate != nil &&
			inboundPairingReservation.authority != nil {
			h.retirePairingCandidate(
				remoteSki,
				inboundPairingReservation.candidate,
				inboundPairingReservation.authority,
			)
		}
		return
	}
	if !handshakeCompleted && !remoteService.Trusted() {
		return
	}

	h.checkAutoReannounce()
}

func (h *Hub) HandleConnectionClosedWithAttempt(
	connection api.ShipConnectionInterface,
	handshakeCompleted bool,
	metadata api.OutgoingAttemptMetadata,
) {
	remoteSKI := connection.RemoteSKI()
	retirement, superseded := h.claimClosedOutboundAttemptWithReselection(remoteSKI, connection, metadata, !handshakeCompleted)
	if superseded {
		return
	}
	if retirement != nil {
		h.finishPairingCandidateRetirements([]pairingCandidateRetirement{*retirement})
	}
	if metadata.Scope == internalOutgoingAttemptScope {
		if handshakeCompleted {
			h.removeConnectionAttemptCounter(remoteSKI)
		}
		h.hubReader.RemoteSKIDisconnected(remoteSKI)
		if handshakeCompleted || h.IsRemoteServiceForSKIPaired(remoteSKI) {
			h.checkAutoReannounce()
		}
		return
	}
	if reader, ok := h.hubReader.(api.OutgoingAttemptHubReaderInterface); ok {
		reader.OutgoingAttemptConnectionClosed(remoteSKI, handshakeCompleted, metadata)
		if handshakeCompleted || h.IsRemoteServiceForSKIPaired(remoteSKI) {
			h.checkAutoReannounce()
		}
		return
	}
	h.HandleConnectionClosed(connection, handshakeCompleted)
}

func (h *Hub) claimClosedOutboundAttempt(
	remoteSKI string,
	connection api.ShipConnectionInterface,
	metadata api.OutgoingAttemptMetadata,
) (*pairingCandidateRetirement, bool) {
	return h.claimClosedOutboundAttemptWithReselection(remoteSKI, connection, metadata, false)
}

func (h *Hub) claimClosedOutboundAttemptWithReselection(
	remoteSKI string,
	connection api.ShipConnectionInterface,
	metadata api.OutgoingAttemptMetadata,
	allowReselection bool,
) (*pairingCandidateRetirement, bool) {
	h.muxReg.Lock()
	h.muxAttemptGate.Lock()
	_, superseded := h.claimClosedConnection(connection)
	if h.testHooks != nil && h.testHooks.beforeOutboundAttemptRelease != nil {
		h.testHooks.beforeOutboundAttemptRelease()
	}
	removed, releasedAuthority := h.releaseOutboundAttemptForConnectionLocked(remoteSKI, connection, metadata)
	var retirement *pairingCandidateRetirement
	var pinProvider api.TransientPINProvider
	if !superseded && releasedAuthority != nil {
		pinProvider = h.takeTransientPINProviderForAuthorityLocked(remoteSKI, releasedAuthority)
		retirement = h.retireClosedPairingCandidateLocked(remoteSKI, releasedAuthority, allowReselection)
	}
	h.muxAttemptGate.Unlock()
	h.muxReg.Unlock()

	discardTransientPINProvider(remoteSKI, pinProvider)
	cancelOutboundAttemptRegistrations(removed)
	return retirement, superseded
}

func (h *Hub) claimClosedConnection(
	connection api.ShipConnectionInterface,
) (removed bool, superseded bool) {
	removed, superseded, _ = h.claimClosedConnectionState(connection)
	return removed, superseded
}

func (h *Hub) claimClosedConnectionState(
	connection api.ShipConnectionInterface,
) (removed bool, superseded bool, inboundPairingReservation *inboundPairingReservation) {
	if connection == nil {
		return false, false, nil
	}
	remoteSKI := connection.RemoteSKI()
	h.muxCon.Lock()
	defer h.muxCon.Unlock()
	_, superseded = h.supersededConnections[connection]
	if superseded {
		delete(h.supersededConnections, connection)
		return false, true, nil
	}
	if h.connections[remoteSKI] != connection {
		return false, false, nil
	}
	reservation := h.inboundPairingReservations[remoteSKI]
	if reservation != nil && reservation.winner == connection {
		inboundPairingReservation = reservation
		delete(h.inboundPairingReservations, remoteSKI)
	}
	delete(h.connections, remoteSKI)
	return true, false, inboundPairingReservation
}

func (h *Hub) removeExactConnection(connection api.ShipConnectionInterface) bool {
	remoteSKI := connection.RemoteSKI()

	h.muxCon.Lock()
	existing := h.connections[remoteSKI]
	if existing != connection {
		h.muxCon.Unlock()
		return false
	}
	delete(h.connections, remoteSKI)
	h.muxCon.Unlock()
	return true
}

// report the ship ID provided during the handshake
func (h *Hub) ReportServiceShipID(ski string, shipdID string) {
	h.hubReader.RemoteSKIConnected(ski)

	h.hubReader.ServiceShipIDUpdate(ski, shipdID)
}

// check if the user is still able to trust the connection
func (h *Hub) AllowWaitingForTrust(ski string) bool {
	if service := h.ServiceForSKI(ski); service != nil {
		if service.Trusted() {
			return true
		}
	}

	return h.hubReader.AllowWaitingForTrust(ski)
}

// report the updated SHIP handshake state and optional error message for a SKI
func (h *Hub) HandleShipHandshakeStateUpdate(ski string, state model.ShipState) {
	// overwrite service Paired value
	if state.State == model.SmeHelloStateOk {
		service := h.ServiceForSKI(ski)
		h.muxReg.Lock()
		service.SetTrusted(true)
		delete(h.activePairingCandidates, ski)
		h.muxReg.Unlock()
	}

	pairingState := h.mapShipMessageExchangeState(state.State, ski)
	if state.Error != nil && !errors.Is(state.Error, api.ErrConnectionNotFound) {
		pairingState = api.ConnectionStateError
	}

	service := h.ServiceForSKI(ski)
	existingDetails := service.ConnectionStateDetail()
	pairingDetail := api.NewConnectionStateDetail(pairingState, state.Error)
	pairingDetail.SetPINHandshakeDetail(pinDetailForShipState(state, existingDetails))
	existingState := existingDetails.State()
	if existingState != pairingState || !errors.Is(existingDetails.Error(), state.Error) ||
		!existingDetails.PINHandshakeDetail().Equal(pairingDetail.PINHandshakeDetail()) {
		service.SetConnectionStateDetail(pairingDetail)

		// always send a delayed update, as the processing of the new state has to be done
		// and the SHIP message has to be received by the other service before
		// acting upon the new state is safe
		go h.publishCurrentPairingDetailAfterDelay(ski, pairingDetail, api.OutgoingAttemptMetadata{}, false)
	}
}

func (h *Hub) HandleShipHandshakeStateUpdateWithAttempt(
	ski string,
	state model.ShipState,
	metadata api.OutgoingAttemptMetadata,
) {
	if metadata.Scope == internalOutgoingAttemptScope {
		h.handleInternalShipHandshakeStateUpdate(ski, state, metadata)
		return
	}
	if reader, ok := h.hubReader.(api.OutgoingAttemptHubReaderInterface); ok {
		reader.OutgoingAttemptHandshakeStateUpdate(ski, state, metadata)
		return
	}
	h.HandleShipHandshakeStateUpdate(ski, state)
}

func (h *Hub) handleInternalShipHandshakeStateUpdate(
	ski string,
	state model.ShipState,
	metadata api.OutgoingAttemptMetadata,
) {
	ski = util.NormalizeSKI(ski)
	pairingState := h.mapShipMessageExchangeState(state.State, ski)
	if state.Error != nil && !errors.Is(state.Error, api.ErrConnectionNotFound) {
		pairingState = api.ConnectionStateError
	}
	h.muxReg.Lock()
	h.muxAttemptGate.RLock()
	if !h.internalOutboundAttemptActiveLocked(ski, metadata) {
		h.muxAttemptGate.RUnlock()
		h.muxReg.Unlock()
		return
	}
	service := h.remoteServices[ski]
	existingDetails := service.ConnectionStateDetail()
	pairingDetail := api.NewConnectionStateDetail(pairingState, state.Error)
	pairingDetail.SetPINHandshakeDetail(pinDetailForShipState(state, existingDetails))
	changed := existingDetails.State() != pairingState || !errors.Is(existingDetails.Error(), state.Error) ||
		!existingDetails.PINHandshakeDetail().Equal(pairingDetail.PINHandshakeDetail())
	if changed {
		service.SetConnectionStateDetail(pairingDetail)
	}
	h.muxAttemptGate.RUnlock()
	h.muxReg.Unlock()

	if changed {
		go h.publishCurrentPairingDetailAfterDelay(ski, pairingDetail, metadata, true)
	}
}

// pinDetailForShipState preserves a typed PIN outcome only when SHIP emits a
// duplicate terminal state without repeating immutable detail. Any nonterminal
// state without PIN detail is a new/in-progress handshake observation and
// clears prior detail so it cannot cross into a later connection attempt.
func pinDetailForShipState(state model.ShipState, existing *api.ConnectionStateDetail) *model.PINHandshakeDetail {
	if state.PIN != nil {
		return state.PIN.Clone()
	}
	if existing == nil || (state.State != model.SmeStateComplete && state.State != model.SmeStateError) {
		return nil
	}
	return existing.PINHandshakeDetail()
}

func (h *Hub) publishCurrentPairingDetailAfterDelay(
	ski string,
	detail *api.ConnectionStateDetail,
	metadata api.OutgoingAttemptMetadata,
	requireInternalAttempt bool,
) {
	<-time.After(time.Millisecond * 500)

	h.muxReg.Lock()
	if requireInternalAttempt {
		h.muxAttemptGate.RLock()
		if !h.internalOutboundAttemptActiveLocked(ski, metadata) {
			h.muxAttemptGate.RUnlock()
			h.muxReg.Unlock()
			return
		}
	}
	service := h.remoteServices[ski]
	current := service != nil && pairingDetailsEqual(service.ConnectionStateDetail(), detail)
	if !current {
		if requireInternalAttempt {
			h.muxAttemptGate.RUnlock()
		}
		h.muxReg.Unlock()
		return
	}
	shouldDrain := h.enqueuePairingDetailLocked(ski, detail)
	if requireInternalAttempt {
		h.muxAttemptGate.RUnlock()
	}
	h.muxReg.Unlock()
	if shouldDrain {
		h.drainPairingNotifications()
	}
}

func pairingDetailsEqual(left, right *api.ConnectionStateDetail) bool {
	if left == nil || right == nil {
		return left == right
	}
	return left.State() == right.State() && errors.Is(left.Error(), right.Error()) &&
		left.PINHandshakeDetail().Equal(right.PINHandshakeDetail())
}

func snapshotPairingDetail(detail *api.ConnectionStateDetail) *api.ConnectionStateDetail {
	if detail == nil {
		return nil
	}
	copy := api.NewConnectionStateDetail(detail.State(), detail.Error())
	copy.SetPINHandshakeDetail(detail.PINHandshakeDetail())
	return copy
}

func (h *Hub) publishPairingDetail(ski string, detail *api.ConnectionStateDetail) {
	if h.hubReader == nil {
		return
	}
	h.pairingNotificationMux.Lock()
	shouldDrain := h.enqueuePairingDetailLockedWithoutMutex(ski, snapshotPairingDetail(detail))
	h.pairingNotificationMux.Unlock()
	if shouldDrain {
		h.drainPairingNotifications()
	}
}

// enqueuePairingDetailLocked is called while the state locks establishing the
// notification order are held.
func (h *Hub) enqueuePairingDetailLocked(ski string, detail *api.ConnectionStateDetail) bool {
	h.pairingNotificationMux.Lock()
	defer h.pairingNotificationMux.Unlock()
	return h.enqueuePairingDetailLockedWithoutMutex(ski, snapshotPairingDetail(detail))
}

func (h *Hub) enqueuePairingDetailLockedWithoutMutex(
	ski string,
	detail *api.ConnectionStateDetail,
) bool {
	h.pairingNotificationQueue = append(h.pairingNotificationQueue, func() {
		h.hubReader.ServicePairingDetailUpdate(ski, detail)
	})
	if h.pairingNotificationDraining {
		return false
	}
	h.pairingNotificationDraining = true
	return true
}

func (h *Hub) drainPairingNotifications() {
	for {
		h.pairingNotificationMux.Lock()
		if len(h.pairingNotificationQueue) == 0 {
			h.pairingNotificationDraining = false
			h.pairingNotificationMux.Unlock()
			return
		}
		task := h.pairingNotificationQueue[0]
		h.pairingNotificationQueue[0] = nil
		h.pairingNotificationQueue = h.pairingNotificationQueue[1:]
		h.pairingNotificationMux.Unlock()
		task()
	}
}

type publicShipDataWriter struct {
	writer api.ShipConnectionDataWriterInterface
}

func (w publicShipDataWriter) WriteShipMessageWithPayload(message []byte) {
	w.writer.WriteShipMessageWithPayload(message)
}

// report an approved handshake by a remote device
func (h *Hub) SetupRemoteDevice(ski string, writeI api.ShipConnectionDataWriterInterface) api.ShipConnectionDataReaderInterface {
	if attempt, ok := writeI.(api.OutgoingAttemptConnectionInterface); ok {
		if metadata, hasMetadata := attempt.OutgoingAttemptMetadata(); hasMetadata &&
			metadata.Scope == internalOutgoingAttemptScope {
			writeI = publicShipDataWriter{writer: writeI}
		}
	}
	return h.hubReader.SetupRemoteDevice(ski, writeI)
}
