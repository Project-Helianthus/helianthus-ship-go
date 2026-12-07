# Pairing candidate reservation replacement

[Issue #51](https://github.com/Project-Helianthus/helianthus-ship-go/issues/51)
records a downstream change to the hub's two-step pairing API.

The hub consumes a candidate reference when it issues a connect. Before
connect, an explicit selection of the same reference retires the previous
reservation and creates a new reservation and outbound authority. Discovery
retirement and cancellation leave a reference available for selection while
it remains announced. Selection alone does not start a dial.

The existing close handling still allows reselection after an untrusted
outbound attempt ends before handshake completion. The issue adds no
requirement to the SHIP wire protocol.
