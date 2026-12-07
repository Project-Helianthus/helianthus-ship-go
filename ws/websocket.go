package ws

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/Project-Helianthus/helianthus-ship-go/api"
	"github.com/Project-Helianthus/helianthus-ship-go/logging"
	"github.com/Project-Helianthus/helianthus-ship-go/model"
	"github.com/gorilla/websocket"
)

const connIsClosedError string = "connection is closed"

// Handling of the actual websocket connection to a remote device
type WebsocketConnection struct {
	// The actual websocket connection
	conn *websocket.Conn

	// The implementation handling message processing
	dataProcessing api.WebsocketDataReaderInterface

	// The connection was closed
	closeChannel chan struct{}

	// The ship write channel for outgoing SHIP messages
	shipWriteChannel chan []byte

	// internal handling of closed connections
	connectionClosed bool

	// the error message received for the closed connection
	connectionClosedError error

	remoteSki string

	muxConnClosed sync.Mutex
	muxShipWrite  sync.Mutex
	muxConWrite   sync.Mutex
	muxLifecycle  sync.Mutex
	runOnce       sync.Once
	shutdownOnce  sync.Once
}

// create a new websocket based shipDataProcessing implementation
func NewWebsocketConnection(conn *websocket.Conn, remoteSki string) *WebsocketConnection {
	return &WebsocketConnection{
		conn:                  conn,
		remoteSki:             remoteSki,
		connectionClosedError: nil,
		shipWriteChannel:      make(chan []byte, 1),
		closeChannel:          make(chan struct{}, 1),
	}
}

// sets the error message for the closed connection
func (w *WebsocketConnection) setConnClosedError(err error) {
	w.muxConnClosed.Lock()
	defer w.muxConnClosed.Unlock()

	w.connectionClosed = true

	if err != nil {
		w.connectionClosedError = err
	}
}

func (w *WebsocketConnection) connClosedError() error {
	w.muxConnClosed.Lock()
	defer w.muxConnClosed.Unlock()

	return w.connectionClosedError
}

// check if the websocket connection is closed
func (w *WebsocketConnection) isConnClosed() bool {
	w.muxConnClosed.Lock()
	defer w.muxConnClosed.Unlock()

	return w.connectionClosed
}

func (w *WebsocketConnection) run() {
	w.runOnce.Do(func() {
		w.muxLifecycle.Lock()
		defer w.muxLifecycle.Unlock()
		if w.isConnClosed() {
			return
		}
		go w.readShipPump()
		go w.writeShipPump()
	})
}

// writePump pumps messages from the SPINE and SHIP writeChannels to the websocket connection
func (w *WebsocketConnection) writeShipPump() {
	ticker := time.NewTicker(pingPeriod)
	defer ticker.Stop()

	for {
		select {
		case <-w.closeChannel:
			return

		case message, ok := <-w.shipWriteChannel:
			if w.isConnClosed() {
				return
			}

			if !ok {
				logging.Log().Debug(w.remoteSki, "ship write channel closed")
				// The write channel has been closed
				_ = w.writeMessage(websocket.CloseMessage, []byte{})
				return
			}

			w.muxConWrite.Lock()
			_ = w.conn.SetWriteDeadline(time.Now().Add(writeWait))
			w.muxConWrite.Unlock()

			if !w.writeMessage(websocket.BinaryMessage, message) {
				return
			}

			text := w.textFromMessage(message)
			logging.Log().Trace("Send:", w.remoteSki, text)

		case <-ticker.C:
			w.handlePing()
		}
	}
}

func (w *WebsocketConnection) handlePing() {
	if w.isConnClosed() {
		return
	}

	w.muxConWrite.Lock()
	_ = w.conn.SetWriteDeadline(time.Now().Add(writeWait))
	w.muxConWrite.Unlock()
	_ = w.writeMessage(websocket.PingMessage, nil)
}

func (w *WebsocketConnection) closeWithError(err error, reason string) {
	logging.Log().Debug(w.remoteSki, reason, err)
	w.close()
	w.setConnClosedError(err)
	w.dataProcessing.ReportConnectionError(err)
}

// readShipPump checks for messages from the websocket connection
func (w *WebsocketConnection) readShipPump() {
	// SHIP passes its startup gate alongside the existing reader interface.
	// Readers that do not coordinate startup can use the interface directly.
	if startup, ok := w.dataProcessing.(struct {
		api.WebsocketDataReaderInterface
		Started, Shutdown <-chan struct{}
	}); ok {
		select {
		case <-startup.Shutdown:
			return
		case <-w.closeChannel:
			return
		case <-startup.Started:
		}
		select {
		case <-startup.Shutdown:
			return
		default:
		}
	}

	_ = w.conn.SetReadDeadline(time.Now().Add(pongWait))
	w.conn.SetPongHandler(func(string) error { _ = w.conn.SetReadDeadline(time.Now().Add(pongWait)); return nil })

	for {
		select {
		case <-w.closeChannel:
			return

		default:
			if w.isConnClosed() {
				return
			}

			message, err := w.readWebsocketMessage()
			// ignore read errors if the connection got closed
			if w.isConnClosed() {
				return
			}

			if err != nil {
				logging.Log().Debug(w.remoteSki, "websocket read error: ", err)
				w.close()
				w.setConnClosedError(err)
				w.dataProcessing.ReportConnectionError(err)
				return
			}

			text := w.textFromMessage(message)
			logging.Log().Trace("Recv:", w.remoteSki, text)

			w.dataProcessing.HandleIncomingWebsocketMessage(message)
		}
	}
}

func (w *WebsocketConnection) textFromMessage(msg []byte) string {
	text := "unknown single byte"
	if len(msg) > 2 {
		if msg[0] == model.MsgTypeControl && containsJSONToken(msg[1:], []byte("connectionPinInput")) {
			return "ship control: connectionPinInput [redacted]"
		}
		text = string(msg[1:])
	} else if bytes.Equal(msg, model.ShipInit) {
		text = "ship init"
	}

	return text
}

// read a message from the websocket connection
func (w *WebsocketConnection) readWebsocketMessage() ([]byte, error) {
	if w.conn == nil {
		return nil, errors.New("connection is not initialized")
	}

	msgType, b, err := w.conn.ReadMessage()
	if err != nil {
		return nil, err
	}

	if err := w.checkWebsocketMessage(msgType, b); err != nil {
		return nil, err
	}

	return b, nil
}

func (w *WebsocketConnection) checkWebsocketMessage(msgType int, data []byte) error {
	if msgType != websocket.BinaryMessage {
		return errors.New("message is not a binary message")
	}

	if len(data) < 2 {
		return fmt.Errorf("invalid ship message length")
	}

	return nil
}

// close the current websocket connection
func (w *WebsocketConnection) close() {
	w.shutdownOnce.Do(func() {
		w.muxLifecycle.Lock()
		defer w.muxLifecycle.Unlock()
		if w.isConnClosed() {
			return
		}

		w.setConnClosedError(nil)

		close(w.closeChannel)

		if w.conn != nil {
			_ = w.conn.Close()
		}
	})
}

var _ api.WebsocketDataWriterInterface = (*WebsocketConnection)(nil)
var _ api.SensitiveWebsocketDataWriterInterface = (*WebsocketConnection)(nil)

func (w *WebsocketConnection) InitDataProcessing(dataProcessing api.WebsocketDataReaderInterface) {
	w.dataProcessing = dataProcessing

	w.run()
}

// write a message to the websocket connection
func (w *WebsocketConnection) WriteMessageToWebsocketConnection(message []byte) error {
	w.muxShipWrite.Lock()
	defer w.muxShipWrite.Unlock()

	if w.isConnClosed() || w.shipWriteChannel == nil {
		return errors.New(connIsClosedError)
	}

	select {
	case <-w.closeChannel:
		return errors.New(connIsClosedError)
	case w.shipWriteChannel <- message:
	}

	// A concurrent close may win immediately after the queue admission. In that
	// case the pump discards the message and the caller must not observe success.
	if w.isConnClosed() {
		return errors.New(connIsClosedError)
	}
	select {
	case <-w.closeChannel:
		return errors.New(connIsClosedError)
	default:
		return nil
	}
}

// WriteSensitiveMessageToWebsocketConnection writes synchronously so the
// caller can clear its transient buffer immediately after return. The payload
// bypasses the ordinary queue and its trace logging.
func (w *WebsocketConnection) WriteSensitiveMessageToWebsocketConnection(message []byte) error {
	if w.isConnClosed() {
		return errors.New(connIsClosedError)
	}
	if !w.writeSensitiveMessage(message) {
		return errors.New(connIsClosedError)
	}
	return nil
}

func (w *WebsocketConnection) writeSensitiveMessage(data []byte) bool {
	if w.isConnClosed() {
		return false
	}
	err := w.writeMessageWithFreshDeadline(websocket.BinaryMessage, data)
	if err != nil {
		w.closeWithError(err, "error writing sensitive websocket control frame: ")
		logging.Log().Debug("SENSITIVE WRITE ERROR: ", err)
		return false
	}
	return true
}

func (w *WebsocketConnection) writeMessageWithFreshDeadline(messageType int, data []byte) error {
	if w.isConnClosed() {
		return errors.New(connIsClosedError)
	}
	w.muxConWrite.Lock()
	defer w.muxConWrite.Unlock()
	if w.conn == nil {
		return errors.New(connIsClosedError)
	}
	if err := w.conn.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return err
	}
	return w.conn.WriteMessage(messageType, data)
}

func containsJSONToken(data, target []byte) bool {
	if len(target) == 0 {
		return false
	}
	for start := range data {
		index := start
		matched := 0
		for matched < len(target) {
			value, next, ok := nextJSONTokenByte(data, index)
			if !ok || value != target[matched] {
				break
			}
			index = next
			matched++
		}
		if matched == len(target) {
			return true
		}
	}
	return false
}

func nextJSONTokenByte(data []byte, index int) (byte, int, bool) {
	if index >= len(data) {
		return 0, index, false
	}
	if data[index] != '\\' {
		return data[index], index + 1, true
	}
	if index+5 >= len(data) || data[index+1] != 'u' {
		return 0, index, false
	}
	var value byte
	for offset := 2; offset < 6; offset++ {
		nibble, ok := jsonHexNibble(data[index+offset])
		if !ok {
			return 0, index, false
		}
		if offset < 4 && nibble != 0 {
			return 0, index, false
		}
		value = value<<4 | nibble
	}
	return value, index + 6, true
}

func jsonHexNibble(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	case value >= 'A' && value <= 'F':
		return value - 'A' + 10, true
	default:
		return 0, false
	}
}

// make sure websocket Write is only called once at a time
func (w *WebsocketConnection) writeMessage(messageType int, data []byte) bool {
	if w.isConnClosed() {
		return false
	}

	err := w.writeMessageWithoutErrorHandling(messageType, data)
	if err != nil {
		// ignore write errors if the connection got closed
		w.closeWithError(err, "error writing to websocket: ")
		logging.Log().Debug("WRITE ERROR: ", err)
		return false
	}

	return true
}

// make sure websocket Write is only called once at a time
func (w *WebsocketConnection) writeMessageWithoutErrorHandling(messageType int, data []byte) error {
	if w.isConnClosed() {
		return errors.New(connIsClosedError)
	}

	w.muxConWrite.Lock()
	defer w.muxConWrite.Unlock()

	return w.conn.WriteMessage(messageType, data)
}

// shutdown the connection and all internals
func (w *WebsocketConnection) CloseDataConnection(closeCode int, reason string) {
	// send a close message to the remote side if we have a reason
	if reason != "" {
		_ = w.writeMessageWithoutErrorHandling(websocket.CloseMessage, websocket.FormatCloseMessage(closeCode, reason))
	}

	w.close()
}

// return if the connection is closed
func (w *WebsocketConnection) IsDataConnectionClosed() (bool, error) {
	isClosed := w.isConnClosed()
	err := w.connClosedError()

	if isClosed && err == nil {
		err = errors.New("connection is closed")
	}

	return isClosed, err
}
