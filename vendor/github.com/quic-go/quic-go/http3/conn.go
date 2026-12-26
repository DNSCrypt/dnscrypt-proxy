package http3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/quic-go/qpack"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/quic-go/quic-go/quicvarint"
)

const maxQuarterStreamID = 1<<60 - 1

// invalidStreamID is a stream ID that is invalid. The first valid stream ID in QUIC is 0.
const invalidStreamID = quic.StreamID(-1)

// rawConn is an HTTP/3 connection.
// It provides HTTP/3 specific functionality by wrapping a quic.Conn,
// in particular handling of unidirectional HTTP/3 streams, SETTINGS and datagrams.
type rawConn struct {
	conn *quic.Conn

	logger *slog.Logger

	enableDatagrams bool

	decoder             *qpack.Decoder
	maxFieldSectionSize int // the SETTINGS_MAX_FIELD_SECTION_SIZE we send

	streamMx sync.Mutex
	streams  map[quic.StreamID]*stateTrackingStream

	rcvdControlStr      atomic.Bool
	rcvdQPACKEncoderStr atomic.Bool
	rcvdQPACKDecoderStr atomic.Bool
	controlStrHandler   func(*quic.ReceiveStream, *frameParser) // is called *after* the SETTINGS frame was parsed

	onStreamsEmpty func()

	settings         *Settings
	receivedSettings chan struct{}

	qlogger          qlogwriter.Recorder
	qloggerMx        sync.Mutex
	qloggerProducers int // the open connection, and goroutines and calls that may produce qlog events
}

func newRawConn(
	quicConn *quic.Conn,
	enableDatagrams bool,
	maxFieldSectionSize int,
	onStreamsEmpty func(),
	controlStrHandler func(*quic.ReceiveStream, *frameParser),
	qlogger qlogwriter.Recorder,
	logger *slog.Logger,
) *rawConn {
	c := &rawConn{
		conn:                quicConn,
		logger:              logger,
		enableDatagrams:     enableDatagrams,
		decoder:             qpack.NewDecoder(),
		maxFieldSectionSize: maxFieldSectionSize,
		receivedSettings:    make(chan struct{}),
		streams:             make(map[quic.StreamID]*stateTrackingStream),
		qlogger:             qlogger,
		qloggerProducers:    1,
		onStreamsEmpty:      onStreamsEmpty,
		controlStrHandler:   controlStrHandler,
	}
	if qlogger != nil {
		context.AfterFunc(quicConn.Context(), c.RemoveQlogProducer)
	}
	return c
}

// ReadRequestHeader reads and decodes the request header section of hf from r.
// A non-nil fields collects the decoded fields.
func (c *rawConn) ReadRequestHeader(r io.Reader, hf *headersFrame, fields *[]qpack.HeaderField) (*http.Request, error) {
	b, err := c.readFieldSection(r, hf)
	if err != nil {
		return nil, err
	}
	return requestFromHeaders(c.decoder.Decode(b), c.maxFieldSectionSize, fields)
}

// ReadResponseHeader reads and decodes the response header section of hf from r.
// A non-nil fields collects the decoded fields.
func (c *rawConn) ReadResponseHeader(r io.Reader, hf *headersFrame, fields *[]qpack.HeaderField) (*http.Response, error) {
	b, err := c.readFieldSection(r, hf)
	if err != nil {
		return nil, err
	}
	rsp := &http.Response{}
	if err := updateResponseFromHeaders(rsp, c.decoder.Decode(b), c.maxFieldSectionSize, fields); err != nil {
		return nil, err
	}
	return rsp, nil
}

// ReadTrailer reads and decodes the trailer section of hf from r.
// A non-nil fields collects the decoded fields.
func (c *rawConn) ReadTrailer(r io.Reader, hf *headersFrame, fields *[]qpack.HeaderField) (http.Header, error) {
	b, err := c.readFieldSection(r, hf)
	if err != nil {
		return nil, err
	}
	return parseTrailers(c.decoder.Decode(b), c.maxFieldSectionSize, fields)
}

func (c *rawConn) readFieldSection(r io.Reader, hf *headersFrame) ([]byte, error) {
	if hf.Length > uint64(c.maxFieldSectionSize) {
		return nil, &fieldSectionReadError{fmt.Errorf("%w: %d bytes (max: %d)", errHeadersFrameTooLarge, hf.Length, c.maxFieldSectionSize)}
	}
	b, err := readHeaderBlock(r, hf.Length)
	if err != nil {
		return nil, &fieldSectionReadError{err}
	}
	return b, nil
}

func (c *rawConn) OpenUniStream() (*quic.SendStream, error) {
	return c.conn.OpenUniStream()
}

// openControlStream opens the control stream and sends the SETTINGS frame.
// It returns the control stream (needed by the server for sending GOAWAY later).
func (c *rawConn) openControlStream(settings *settingsFrame) (*quic.SendStream, error) {
	c.AddQlogProducer()
	defer c.RemoveQlogProducer()

	str, err := c.conn.OpenUniStream()
	if err != nil {
		return nil, err
	}
	b := make([]byte, 0, 64)
	b = quicvarint.Append(b, streamTypeControlStream)
	typeLen := len(b)
	b = settings.Append(b)
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.StreamTypeSet{
			Initiator:  qlog.InitiatorLocal,
			StreamID:   str.StreamID(),
			StreamType: qlog.StreamTypeControl,
		})
		sf := qlog.SettingsFrame{
			MaxFieldSectionSize: settings.MaxFieldSectionSize,
			Datagram:            -1,
			ExtendedConnect:     -1,
			Other:               maps.Clone(settings.Other),
		}
		if settings.Datagram {
			sf.Datagram = 1
		}
		if settings.ExtendedConnect {
			sf.ExtendedConnect = 1
		}
		c.qlogger.RecordEvent(qlog.FrameCreated{
			StreamID: str.StreamID(),
			Raw:      qlog.RawInfo{Length: len(b) - typeLen, PayloadLength: qlog.OmitLength},
			Frame:    qlog.Frame{Frame: sf},
		})
	}
	if _, err := str.Write(b); err != nil {
		return nil, err
	}
	return str, nil
}

func (c *rawConn) TrackStream(str *quic.Stream) *stateTrackingStream {
	hstr := newStateTrackingStream(str, c, func(b []byte) error { return c.sendDatagram(str.StreamID(), b) })

	c.streamMx.Lock()
	c.streams[str.StreamID()] = hstr
	c.streamMx.Unlock()
	return hstr
}

func (c *rawConn) UpdateStreamPriority(id quic.StreamID, urgency int8, incremental bool) {
	c.streamMx.Lock()
	str := c.streams[id]
	c.streamMx.Unlock()
	// A PRIORITY_UPDATE can arrive before its request stream. We deliberately ignore such reordered frames.
	if str != nil {
		str.SetPriority(urgency, incremental)
	}
}

// RejectDatagrams makes HTTP Datagrams received for the stream abort it.
func (c *rawConn) RejectDatagrams(id quic.StreamID) {
	c.streamMx.Lock()
	str := c.streams[id]
	c.streamMx.Unlock()
	if str != nil {
		str.RejectDatagrams()
	}
}

func (c *rawConn) RemoteAddr() net.Addr {
	return c.conn.RemoteAddr()
}

func (c *rawConn) ConnectionState() quic.ConnectionState {
	return c.conn.ConnectionState()
}

func (c *rawConn) clearStream(id quic.StreamID) {
	c.streamMx.Lock()
	defer c.streamMx.Unlock()

	delete(c.streams, id)
	if len(c.streams) == 0 {
		c.onStreamsEmpty()
	}
}

func (c *rawConn) HasActiveStreams() bool {
	c.streamMx.Lock()
	defer c.streamMx.Unlock()

	return len(c.streams) > 0
}

func (c *rawConn) CloseWithError(code quic.ApplicationErrorCode, msg string) error {
	return c.conn.CloseWithError(code, msg)
}

func (c *rawConn) handleUnidirectionalStream(str *quic.ReceiveStream, isServer bool) {
	// HTTP/3 handles this stream, so the peer can replace it as soon as it completes.
	str.ReleaseStreamCredit()
	c.AddQlogProducer()
	defer c.RemoveQlogProducer()

	streamType, err := quicvarint.Read(quicvarint.NewReader(str))
	if err != nil {
		if c.logger != nil {
			c.logger.Debug("reading stream type on stream failed", "stream ID", str.StreamID(), "error", err)
		}
		return
	}
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.StreamTypeSet{
			Initiator:       qlog.InitiatorRemote,
			StreamID:        str.StreamID(),
			StreamType:      qlogStreamType(streamType),
			StreamTypeBytes: streamType,
		})
	}
	// We're only interested in the control stream here.
	switch streamType {
	case streamTypeControlStream:
	case streamTypeQPACKEncoderStream:
		if isFirst := c.rcvdQPACKEncoderStr.CompareAndSwap(false, true); !isFirst {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeStreamCreationError), "duplicate QPACK encoder stream")
		}
		// Our QPACK implementation doesn't use the dynamic table yet.
		return
	case streamTypeQPACKDecoderStream:
		if isFirst := c.rcvdQPACKDecoderStr.CompareAndSwap(false, true); !isFirst {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeStreamCreationError), "duplicate QPACK decoder stream")
		}
		// Our QPACK implementation doesn't use the dynamic table yet.
		return
	case streamTypePushStream:
		if isServer {
			// only the server can push
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeStreamCreationError), "")
		} else {
			// we never increased the Push ID, so we don't expect any push streams
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeIDError), "")
		}
		return
	default:
		str.CancelRead(quic.StreamErrorCode(ErrCodeStreamCreationError))
		return
	}
	// Only a single control stream is allowed.
	if isFirstControlStr := c.rcvdControlStr.CompareAndSwap(false, true); !isFirstControlStr {
		c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeStreamCreationError), "duplicate control stream")
		return
	}
	c.handleControlStream(str)
}

func (c *rawConn) handleControlStream(str *quic.ReceiveStream) {
	fp := &frameParser{closeConn: c.conn.CloseWithError, r: str, streamID: str.StreamID()}
	f, err := fp.ParseNext(c.qlogger)
	if err != nil {
		if errors.Is(err, errPriorityUpdateForPush) {
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeMissingSettings), "")
			return
		}
		_, isStreamError := errors.AsType[*quic.StreamError](err)
		if err == io.EOF || isStreamError {
			c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeClosedCriticalStream), "")
			return
		}
		c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeFrameError), "")
		return
	}
	sf, ok := f.(*settingsFrame)
	if !ok {
		c.conn.CloseWithError(quic.ApplicationErrorCode(ErrCodeMissingSettings), "")
		return
	}
	c.settings = &Settings{
		EnableDatagrams:       sf.Datagram,
		EnableExtendedConnect: sf.ExtendedConnect,
		Other:                 sf.Other,
	}
	close(c.receivedSettings)
	if sf.Datagram {
		// If datagram support was enabled on our side as well as on the server side,
		// we can expect it to have been negotiated both on the transport and on the HTTP/3 layer.
		// Note: ConnectionState() will block until the handshake is complete (relevant when using 0-RTT).
		if c.enableDatagrams && !c.ConnectionState().SupportsDatagrams.Remote {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeSettingsError), "missing QUIC Datagram support")
			return
		}
		c.AddQlogProducer()
		go func() {
			defer c.RemoveQlogProducer()
			err := c.receiveDatagrams()
			if c.logger != nil {
				c.logger.Debug("receiving datagrams failed", "error", err)
			}
		}()
	}

	c.controlStrHandler(str, fp)
}

func (c *rawConn) sendDatagram(streamID quic.StreamID, b []byte) error {
	// TODO: this creates a lot of garbage and an additional copy
	data := make([]byte, 0, len(b)+8)
	quarterStreamID := uint64(streamID / 4)
	data = quicvarint.Append(data, uint64(streamID/4))
	data = append(data, b...)
	if c.qlogger != nil {
		c.qlogger.RecordEvent(qlog.DatagramCreated{
			QuarterStreamID: quarterStreamID,
			Raw: qlog.RawInfo{
				Length:        len(data),
				PayloadLength: len(b),
			},
		})
	}
	return c.conn.SendDatagram(data)
}

func (c *rawConn) receiveDatagrams() error {
	for {
		b, err := c.conn.ReceiveDatagram(context.Background())
		if err != nil {
			return err
		}
		quarterStreamID, n, err := quicvarint.Parse(b)
		if err != nil {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeDatagramError), "")
			return fmt.Errorf("could not read quarter stream id: %w", err)
		}
		if c.qlogger != nil {
			c.qlogger.RecordEvent(qlog.DatagramParsed{
				QuarterStreamID: quarterStreamID,
				Raw: qlog.RawInfo{
					Length:        len(b),
					PayloadLength: len(b) - n,
				},
			})
		}
		if quarterStreamID > maxQuarterStreamID {
			c.CloseWithError(quic.ApplicationErrorCode(ErrCodeDatagramError), "")
			return fmt.Errorf("invalid quarter stream id: %w", err)
		}
		streamID := quic.StreamID(4 * quarterStreamID)
		c.streamMx.Lock()
		dg, ok := c.streams[streamID]
		c.streamMx.Unlock()
		if !ok {
			continue
		}
		dg.enqueueDatagram(b[n:])
	}
}

// ReceivedSettings returns a channel that is closed once the peer's SETTINGS frame was received.
// Settings can be optained from the Settings method after the channel was closed.
func (c *rawConn) ReceivedSettings() <-chan struct{} { return c.receivedSettings }

// Settings returns the settings received on this connection.
// It is only valid to call this function after the channel returned by ReceivedSettings was closed.
func (c *rawConn) Settings() *Settings { return c.settings }

// WaitForExtendedConnect blocks until the peer's SETTINGS were received.
// It returns an error if the peer didn't enable Extended CONNECT.
func (c *rawConn) WaitForExtendedConnect(ctx context.Context) error {
	connCtx := c.conn.Context()
	select {
	case <-c.receivedSettings:
	case <-connCtx.Done():
		return context.Cause(connCtx)
	case <-ctx.Done():
		return context.Cause(ctx)
	}
	if !c.settings.EnableExtendedConnect {
		return errors.New("http3: server didn't enable Extended CONNECT")
	}
	return nil
}

// AddQlogProducer registers a goroutine or call that may produce qlog events.
// It returns false once the qlogger has been closed.
func (c *rawConn) AddQlogProducer() bool {
	c.qloggerMx.Lock()
	defer c.qloggerMx.Unlock()

	if c.qloggerProducers == 0 {
		return false
	}
	c.qloggerProducers++
	return true
}

// RemoveQlogProducer closes the qlogger when the last producer is removed.
func (c *rawConn) RemoveQlogProducer() {
	c.qloggerMx.Lock()
	defer c.qloggerMx.Unlock()

	if c.qloggerProducers == 0 {
		return
	}
	c.qloggerProducers--
	if c.qloggerProducers == 0 {
		// Closing might block until the trace was written. No producer can be added anymore.
		go c.qlogger.Close()
	}
}
