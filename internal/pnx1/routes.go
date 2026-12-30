//go:build unix

package pnx1

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"strconv"
	"strings"
	"time"

	"github.com/ndx-au/agent-live/internal/hub"
)

type dispatchLogInfo struct {
	room         string
	seq          uint64
	deduplicated bool
	waitStatus   string
	errorCode    string
}

type errorJSONResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

type originJSON struct {
	Type     hub.OriginType `json:"type"`
	UID      *uint32        `json:"uid,omitempty"`
	PID      *uint32        `json:"pid,omitempty"`
	KeyID    string         `json:"key_id,omitempty"`
	DeviceID string         `json:"device_id,omitempty"`
}

type messageJSON struct {
	Seq     uint64          `json:"seq"`
	Room    string          `json:"room"`
	From    string          `json:"from"`
	To      string          `json:"to,omitempty"`
	TS      string          `json:"ts"`
	Text    string          `json:"text"`
	Kind    hub.MessageKind `json:"kind"`
	ReplyTo uint64          `json:"reply_to,omitempty"`
	OpID    string          `json:"op_id,omitempty"`
	Origin  originJSON      `json:"origin"`
}

type peerJSON struct {
	Room      string            `json:"room"`
	From      string            `json:"from"`
	Origin    originJSON        `json:"origin"`
	State     hub.PresenceState `json:"state"`
	Note      string            `json:"note,omitempty"`
	UpdatedTS string            `json:"updated_ts"`
}

type roomCursorStateJSON struct {
	Room        string     `json:"room"`
	OldestSeq   uint64     `json:"oldest_seq"`
	LatestSeq   uint64     `json:"latest_seq"`
	NextSeq     uint64     `json:"next_seq"`
	Evicted     bool       `json:"evicted"`
	CursorReset bool       `json:"cursor_reset"`
	HasMore     bool       `json:"has_more"`
	Peers       []peerJSON `json:"peers"`
}

type whoJSONResponse struct {
	EpochID string     `json:"epoch_id"`
	Room    string     `json:"room"`
	Peers   []peerJSON `json:"peers"`
}

type readJSONResponse struct {
	Status      hub.ResponseStatus `json:"status"`
	EpochID     string             `json:"epoch_id"`
	Room        string             `json:"room"`
	OldestSeq   uint64             `json:"oldest_seq"`
	LatestSeq   uint64             `json:"latest_seq"`
	NextSeq     uint64             `json:"next_seq"`
	Evicted     bool               `json:"evicted"`
	CursorReset bool               `json:"cursor_reset"`
	HasMore     bool               `json:"has_more"`
	Messages    []messageJSON      `json:"messages"`
	Peers       []peerJSON         `json:"peers"`
}

type waitJSONResponse struct {
	Status      hub.ResponseStatus             `json:"status"`
	EpochID     string                         `json:"epoch_id"`
	Room        string                         `json:"room"`
	OldestSeq   uint64                         `json:"oldest_seq"`
	LatestSeq   uint64                         `json:"latest_seq"`
	NextSeq     uint64                         `json:"next_seq"`
	Evicted     bool                           `json:"evicted"`
	CursorReset bool                           `json:"cursor_reset"`
	HasMore     bool                           `json:"has_more"`
	Messages    []messageJSON                  `json:"messages"`
	Peers       []peerJSON                     `json:"peers"`
	Cursors     map[string]roomCursorStateJSON `json:"cursors,omitempty"`
}

type postBodyRequest struct {
	From    string          `json:"from"`
	To      string          `json:"to,omitempty"`
	Text    string          `json:"text"`
	Kind    hub.MessageKind `json:"kind,omitempty"`
	ReplyTo uint64          `json:"reply_to,omitempty"`
	OpID    string          `json:"op_id,omitempty"`
	Note    string          `json:"note,omitempty"`
	Leave   bool            `json:"leave,omitempty"`
}

type postJSONResponse struct {
	Message      messageJSON `json:"message"`
	EpochID      string      `json:"epoch_id"`
	Deduplicated bool        `json:"deduplicated"`
	DeliveredTo  int         `json:"delivered_to"`
	Peers        []peerJSON  `json:"peers"`
}

func toOriginJSON(o hub.Origin) originJSON {
	switch o.Type {
	case hub.OriginLocal:
		uid := o.UID
		out := originJSON{
			Type:  hub.OriginLocal,
			UID:   &uid,
			KeyID: o.KeyID,
		}
		if o.PID != nil {
			pid := *o.PID
			out.PID = &pid
		}
		return out
	case hub.OriginLoopback:
		return originJSON{
			Type:  hub.OriginLoopback,
			KeyID: o.KeyID,
		}
	case hub.OriginNdxIP:
		return originJSON{
			Type:     hub.OriginNdxIP,
			DeviceID: o.DeviceID,
		}
	default:
		return originJSON{Type: o.Type}
	}
}

func toMessageJSON(m hub.Message) messageJSON {
	return messageJSON{
		Seq:     m.Seq,
		Room:    m.Room,
		From:    m.From,
		To:      m.To,
		TS:      m.TS,
		Text:    m.Text,
		Kind:    m.Kind,
		ReplyTo: m.ReplyTo,
		OpID:    m.OpID,
		Origin:  toOriginJSON(m.Origin),
	}
}

func toMessagesJSON(msgs []hub.Message) []messageJSON {
	out := make([]messageJSON, len(msgs))
	for i := range msgs {
		out[i] = toMessageJSON(msgs[i])
	}
	return out
}

func toPeersJSON(peers []hub.PeerPresence) []peerJSON {
	out := make([]peerJSON, len(peers))
	for i := range peers {
		out[i] = peerJSON{
			Room:      peers[i].Room,
			From:      peers[i].From,
			Origin:    toOriginJSON(peers[i].Origin),
			State:     peers[i].State,
			Note:      peers[i].Note,
			UpdatedTS: peers[i].UpdatedTS,
		}
	}
	return out
}

func toCursorsJSON(in map[string]hub.RoomCursorState) map[string]roomCursorStateJSON {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]roomCursorStateJSON, len(in))
	for k, v := range in {
		out[k] = roomCursorStateJSON{
			Room:        v.Room,
			OldestSeq:   v.OldestSeq,
			LatestSeq:   v.LatestSeq,
			NextSeq:     v.NextSeq,
			Evicted:     v.Evicted,
			CursorReset: v.CursorReset,
			HasMore:     v.HasMore,
			Peers:       toPeersJSON(v.Peers),
		}
	}
	return out
}

func (s *Server) baseResponseHeaders(meta RequestMeta) Headers {
	h := Headers{
		"content-type":  {"application/json"},
		"cache-control": {"no-store"},
	}
	if vals := meta.Request.Headers["x-request-id"]; len(vals) == 1 && len(vals[0]) > 0 && len(vals[0]) <= maxEchoRequestID {
		candidate := Headers{"x-request-id": {vals[0]}}
		if candidate.valid(ResponseHeader) {
			h["x-request-id"] = []string{vals[0]}
		}
	}
	if meta.Service.Consequence == 2 && meta.Request.OperationID != "" && operationRe.MatchString(meta.Request.OperationID) {
		h["x-ndx-operation-id"] = []string{meta.Request.OperationID}
	}
	return h
}

func (s *Server) buildJSONResponse(meta RequestMeta, status int, payload any) (ResponseMeta, []byte) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return s.buildErrorResponse(meta, 500, "internal_error", "failed to encode JSON response")
	}
	return ResponseMeta{
		Status:  status,
		Headers: s.baseResponseHeaders(meta),
	}, raw
}

func (s *Server) buildErrorResponse(meta RequestMeta, status int, code, msg string) (ResponseMeta, []byte) {
	raw, err := json.Marshal(errorJSONResponse{
		Error:   code,
		Message: msg,
	})
	if err != nil {
		raw = []byte(`{"error":"internal_error","message":"failed to encode error"}`)
	}
	return ResponseMeta{
		Status:  status,
		Headers: s.baseResponseHeaders(meta),
	}, raw
}

func isC1Read(meta RequestMeta) bool {
	return meta.Request.Method == "GET" &&
		meta.Service.Consequence == 1 &&
		meta.Service.Action == "read" &&
		meta.Request.OperationID == ""
}

func isC2Write(meta RequestMeta) bool {
	return meta.Request.Method == "POST" &&
		meta.Service.Consequence == 2 &&
		meta.Service.Action != "read" &&
		meta.Request.OperationID != ""
}

func (s *Server) dispatch(ctx context.Context, meta RequestMeta, body []byte) (ResponseMeta, []byte, dispatchLogInfo, bool) {
	// Defense in depth: PNX1 forbids any query string (already enforced by ReadRequest).
	if meta.Request.Query != "" {
		rm, rb := s.buildErrorResponse(meta, 400, "invalid_request", "query strings are forbidden on PNX1 ingress")
		return rm, rb, dispatchLogInfo{errorCode: "query_forbidden"}, false
	}

	if !strings.HasPrefix(meta.Request.Path, "/") {
		rm, rb := s.buildErrorResponse(meta, 404, "not_found", "route not found")
		return rm, rb, dispatchLogInfo{errorCode: "not_found"}, false
	}
	segs := strings.Split(strings.TrimPrefix(meta.Request.Path, "/"), "/")
	if len(segs) < 2 || segs[0] != "v1" {
		rm, rb := s.buildErrorResponse(meta, 404, "not_found", "route not found")
		return rm, rb, dispatchLogInfo{errorCode: "not_found"}, false
	}

	// Explicitly refuse any clear path on ingress without ever touching Hub.Clear (FR-29).
	if segs[1] == "clear" || (len(segs) >= 4 && segs[1] == "rooms" && segs[3] == "clear") {
		rm, rb := s.buildErrorResponse(meta, 404, "not_found", "clear is not permitted on ndx-ip ingress")
		return rm, rb, dispatchLogInfo{errorCode: "clear_refused"}, false
	}

	if segs[1] != "rooms" {
		rm, rb := s.buildErrorResponse(meta, 404, "not_found", "route not found")
		return rm, rb, dispatchLogInfo{errorCode: "not_found"}, false
	}

	switch len(segs) {
	case 2:
		// GET /v1/rooms (C1)
		if !isC1Read(meta) {
			rm, rb := s.buildErrorResponse(meta, 405, "method_not_allowed", "GET /v1/rooms requires C1 read capability")
			return rm, rb, dispatchLogInfo{errorCode: "method_not_allowed"}, false
		}
		resp := s.hub.ListRooms()
		if resp.Rooms == nil {
			resp.Rooms = []hub.RoomSummary{}
		}
		rm, rb := s.buildJSONResponse(meta, 200, resp)
		return rm, rb, dispatchLogInfo{}, false

	case 4:
		room := segs[2]
		switch segs[3] {
		case "who":
			// GET /v1/rooms/{room}/who (C1)
			if !isC1Read(meta) {
				rm, rb := s.buildErrorResponse(meta, 405, "method_not_allowed", "GET /v1/rooms/{room}/who requires C1 read capability")
				return rm, rb, dispatchLogInfo{room: room, errorCode: "method_not_allowed"}, false
			}
			return s.handleWho(meta, room)

		case "messages":
			// POST /v1/rooms/{room}/messages (C2)
			if !isC2Write(meta) {
				rm, rb := s.buildErrorResponse(meta, 405, "method_not_allowed", "POST /v1/rooms/{room}/messages requires C2 write capability")
				return rm, rb, dispatchLogInfo{room: room, errorCode: "method_not_allowed"}, false
			}
			return s.handlePost(meta, room, body)
		}

	case 5:
		// GET /v1/rooms/{room}/tail/{limit} (C1)
		if segs[3] == "tail" {
			room := segs[2]
			if !isC1Read(meta) {
				rm, rb := s.buildErrorResponse(meta, 405, "method_not_allowed", "GET /v1/rooms/{room}/tail/{limit} requires C1 read capability")
				return rm, rb, dispatchLogInfo{room: room, errorCode: "method_not_allowed"}, false
			}
			return s.handleTail(meta, room, segs[4])
		}

	case 6:
		room := segs[2]
		switch segs[3] {
		case "messages":
			// GET /v1/rooms/{room}/messages/{since}/{limit} (C1)
			if !isC1Read(meta) {
				rm, rb := s.buildErrorResponse(meta, 405, "method_not_allowed", "GET /v1/rooms/{room}/messages/{since}/{limit} requires C1 read capability")
				return rm, rb, dispatchLogInfo{room: room, errorCode: "method_not_allowed"}, false
			}
			return s.handleRead(meta, room, segs[4], segs[5])

		case "wait":
			// GET /v1/rooms/{room}/wait/{since}/{timeout_ms} (C1)
			if !isC1Read(meta) {
				rm, rb := s.buildErrorResponse(meta, 405, "method_not_allowed", "GET /v1/rooms/{room}/wait/{since}/{timeout_ms} requires C1 read capability")
				return rm, rb, dispatchLogInfo{room: room, errorCode: "method_not_allowed"}, false
			}
			return s.handleWait(ctx, meta, room, segs[4], segs[5])
		}
	}

	rm, rb := s.buildErrorResponse(meta, 404, "not_found", "route not found")
	return rm, rb, dispatchLogInfo{errorCode: "not_found"}, false
}

func (s *Server) handleWho(meta RequestMeta, room string) (ResponseMeta, []byte, dispatchLogInfo, bool) {
	resp, err := s.hub.Who(room)
	if err != nil {
		return s.mapHubError(meta, room, err)
	}
	out := whoJSONResponse{
		EpochID: resp.EpochID,
		Room:    resp.Room,
		Peers:   toPeersJSON(resp.Peers),
	}
	rm, rb := s.buildJSONResponse(meta, 200, out)
	return rm, rb, dispatchLogInfo{room: room}, false
}

func (s *Server) handleTail(meta RequestMeta, room, limitSeg string) (ResponseMeta, []byte, dispatchLogInfo, bool) {
	if err := hub.ValidateRoom(room); err != nil {
		return s.mapHubError(meta, room, err)
	}
	limit, err := parseNonNegativeIntSegment(limitSeg)
	if err != nil {
		rm, rb := s.buildErrorResponse(meta, 400, "invalid_argument", "limit must be a canonical non-negative integer")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "invalid_limit"}, false
	}

	resp, err := s.hub.Tail(hub.TailRequest{
		Room:  room,
		Limit: limit,
	})
	if err != nil {
		return s.mapHubError(meta, room, err)
	}

	out := readJSONResponse{
		Status:      resp.Status,
		EpochID:     resp.EpochID,
		Room:        resp.Room,
		OldestSeq:   resp.OldestSeq,
		LatestSeq:   resp.LatestSeq,
		NextSeq:     resp.NextSeq,
		Evicted:     resp.Evicted,
		CursorReset: resp.CursorReset,
		HasMore:     resp.HasMore,
		Messages:    toMessagesJSON(resp.Messages),
		Peers:       toPeersJSON(resp.Peers),
	}
	raw, err := marshalBudgetedTail(out, s.cfg.ResponseMaxBytes)
	if err != nil {
		rm, rb := s.buildErrorResponse(meta, 500, "internal_error", "failed to encode tail response")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "encode_failed"}, false
	}
	return ResponseMeta{
		Status:  200,
		Headers: s.baseResponseHeaders(meta),
	}, raw, dispatchLogInfo{room: room}, false
}

func (s *Server) handleRead(meta RequestMeta, room, sinceSeg, limitSeg string) (ResponseMeta, []byte, dispatchLogInfo, bool) {
	if err := hub.ValidateRoom(room); err != nil {
		return s.mapHubError(meta, room, err)
	}
	since, err := parseUint64Segment(sinceSeg)
	if err != nil {
		rm, rb := s.buildErrorResponse(meta, 400, "invalid_argument", "since must be a canonical unsigned 64-bit integer")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "invalid_since"}, false
	}
	limit, err := parseNonNegativeIntSegment(limitSeg)
	if err != nil {
		rm, rb := s.buildErrorResponse(meta, 400, "invalid_argument", "limit must be a canonical non-negative integer")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "invalid_limit"}, false
	}

	resp, err := s.hub.Read(hub.ReadRequest{
		Room:  room,
		Since: since,
		Limit: limit,
	})
	if err != nil {
		return s.mapHubError(meta, room, err)
	}

	out := readJSONResponse{
		Status:      resp.Status,
		EpochID:     resp.EpochID,
		Room:        resp.Room,
		OldestSeq:   resp.OldestSeq,
		LatestSeq:   resp.LatestSeq,
		NextSeq:     resp.NextSeq,
		Evicted:     resp.Evicted,
		CursorReset: resp.CursorReset,
		HasMore:     resp.HasMore,
		Messages:    toMessagesJSON(resp.Messages),
		Peers:       toPeersJSON(resp.Peers),
	}
	raw, err := marshalBudgetedRead(out, s.cfg.ResponseMaxBytes)
	if err != nil {
		rm, rb := s.buildErrorResponse(meta, 500, "internal_error", "failed to encode read response")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "encode_failed"}, false
	}
	return ResponseMeta{
		Status:  200,
		Headers: s.baseResponseHeaders(meta),
	}, raw, dispatchLogInfo{room: room}, false
}

func (s *Server) handleWait(ctx context.Context, meta RequestMeta, room, sinceSeg, timeoutSeg string) (ResponseMeta, []byte, dispatchLogInfo, bool) {
	if err := hub.ValidateRoom(room); err != nil {
		return s.mapHubError(meta, room, err)
	}
	since, err := parseUint64Segment(sinceSeg)
	if err != nil {
		rm, rb := s.buildErrorResponse(meta, 400, "invalid_argument", "since must be a canonical unsigned 64-bit integer")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "invalid_since"}, false
	}
	timeoutMS, err := parseUint64Segment(timeoutSeg)
	if err != nil {
		rm, rb := s.buildErrorResponse(meta, 400, "invalid_argument", "timeout_ms must be a canonical unsigned 64-bit integer")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "invalid_timeout"}, false
	}

	waitMS := ClampWaitMS(timeoutMS, meta.RemainingMS)
	resp, err := s.hub.Wait(ctx, hub.WaitRequest{
		Rooms: []hub.RoomCursor{{
			Room:  room,
			Since: since,
		}},
		// FR-14: Empty From instructs Hub to attribute presence to verified
		// peer.device_id paired with its most recent posted From handle in room.
		From:    "",
		Timeout: time.Duration(waitMS) * time.Millisecond,
		Origin: hub.Origin{
			Type:     hub.OriginNdxIP,
			DeviceID: meta.Peer.DeviceID,
		},
	})
	if err != nil {
		if ctx.Err() != nil {
			return ResponseMeta{}, nil, dispatchLogInfo{room: room, errorCode: "canceled"}, true
		}
		return s.mapHubError(meta, room, err)
	}

	out := waitJSONResponse{
		Status:      resp.Status,
		EpochID:     resp.EpochID,
		Room:        resp.Room,
		OldestSeq:   resp.OldestSeq,
		LatestSeq:   resp.LatestSeq,
		NextSeq:     resp.NextSeq,
		Evicted:     resp.Evicted,
		CursorReset: resp.CursorReset,
		HasMore:     resp.HasMore,
		Messages:    toMessagesJSON(resp.Messages),
		Peers:       toPeersJSON(resp.Peers),
		Cursors:     toCursorsJSON(resp.Cursors),
	}
	raw, err := marshalBudgetedWait(out, s.cfg.ResponseMaxBytes)
	if err != nil {
		rm, rb := s.buildErrorResponse(meta, 500, "internal_error", "failed to encode wait response")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "encode_failed"}, false
	}
	// FR-29: Wait ALWAYS returns HTTP 200 on ok, clean timeout, reset, or shutting_down (never 504).
	return ResponseMeta{
		Status:  200,
		Headers: s.baseResponseHeaders(meta),
	}, raw, dispatchLogInfo{room: room, waitStatus: string(resp.Status)}, false
}

func (s *Server) handlePost(meta RequestMeta, room string, body []byte) (ResponseMeta, []byte, dispatchLogInfo, bool) {
	if err := hub.ValidateRoom(room); err != nil {
		return s.mapHubError(meta, room, err)
	}
	if err := validatePostContentType(meta.Request.Headers); err != nil {
		rm, rb := s.buildErrorResponse(meta, 415, "unsupported_media_type", "content-type must be application/json")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "unsupported_media_type"}, false
	}

	reqBody, err := decodeStrictPostBody(body)
	if err != nil {
		rm, rb := s.buildErrorResponse(meta, 400, "invalid_argument", "invalid JSON message body")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "invalid_json_body"}, false
	}
	if reqBody.OpID != "" && reqBody.OpID != meta.Request.OperationID {
		rm, rb := s.buildErrorResponse(meta, 400, "invalid_argument", "body op_id must match request operation_id")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "op_id_mismatch"}, false
	}

	resp, err := s.hub.Post(hub.PostRequest{
		Room:    room,
		From:    reqBody.From,
		To:      reqBody.To,
		Text:    reqBody.Text,
		Kind:    reqBody.Kind,
		ReplyTo: reqBody.ReplyTo,
		OpID:    meta.Request.OperationID,
		Note:    reqBody.Note,
		Leave:   reqBody.Leave,
		Origin: hub.Origin{
			Type:     hub.OriginNdxIP,
			DeviceID: meta.Peer.DeviceID,
		},
	})
	if err != nil {
		return s.mapHubError(meta, room, err)
	}

	status := 201
	if resp.Deduplicated {
		status = 200
	}
	out := postJSONResponse{
		Message:      toMessageJSON(resp.Message),
		EpochID:      resp.EpochID,
		Deduplicated: resp.Deduplicated,
		DeliveredTo:  resp.DeliveredTo,
		Peers:        toPeersJSON(resp.Peers),
	}
	rm, rb := s.buildJSONResponse(meta, status, out)
	return rm, rb, dispatchLogInfo{
		room:         room,
		seq:          resp.Message.Seq,
		deduplicated: resp.Deduplicated,
	}, false
}

func validatePostContentType(headers Headers) error {
	vals := headers["content-type"]
	if len(vals) == 0 {
		return nil
	}
	if len(vals) > 1 {
		return errors.New("multiple content-type headers")
	}
	mediaType, _, err := mime.ParseMediaType(vals[0])
	if err != nil || mediaType != "application/json" {
		return errors.New("unsupported content-type")
	}
	return nil
}

func decodeStrictPostBody(body []byte) (postBodyRequest, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return postBodyRequest{}, errors.New("request body must be a JSON object")
	}
	var req postBodyRequest
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return postBodyRequest{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return postBodyRequest{}, errors.New("unexpected trailing content after JSON object")
	}
	return req, nil
}

func (s *Server) mapHubError(meta RequestMeta, room string, err error) (ResponseMeta, []byte, dispatchLogInfo, bool) {
	switch {
	case errors.Is(err, hub.ErrInvalidArgument):
		rm, rb := s.buildErrorResponse(meta, 400, "invalid_argument", err.Error())
		return rm, rb, dispatchLogInfo{room: room, errorCode: "invalid_argument"}, false
	case errors.Is(err, hub.ErrHandleInUse):
		rm, rb := s.buildErrorResponse(meta, 403, "handle_in_use", err.Error())
		return rm, rb, dispatchLogInfo{room: room, errorCode: "handle_in_use"}, false
	case errors.Is(err, hub.ErrMessageTooLarge):
		rm, rb := s.buildErrorResponse(meta, 413, "message_too_large", err.Error())
		return rm, rb, dispatchLogInfo{room: room, errorCode: "message_too_large"}, false
	case errors.Is(err, hub.ErrResourceExhausted):
		rm, rb := s.buildErrorResponse(meta, 429, "resource_exhausted", err.Error())
		return rm, rb, dispatchLogInfo{room: room, errorCode: "resource_exhausted"}, false
	case errors.Is(err, hub.ErrShuttingDown):
		rm, rb := s.buildErrorResponse(meta, 503, "shutting_down", "daemon is shutting down")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "shutting_down"}, false
	default:
		rm, rb := s.buildErrorResponse(meta, 500, "internal_error", "internal hub error")
		return rm, rb, dispatchLogInfo{room: room, errorCode: "internal_error"}, false
	}
}

func parseUint64Segment(s string) (uint64, error) {
	if s == "" {
		return 0, errors.New("empty numeric segment")
	}
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(v, 10) != s {
		return 0, errors.New("non-canonical uint64 segment")
	}
	return v, nil
}

func parseNonNegativeIntSegment(s string) (int, error) {
	v, err := parseUint64Segment(s)
	if err != nil || v > math.MaxInt32 {
		return 0, errors.New("non-canonical non-negative int segment")
	}
	return int(v), nil
}

func marshalBudgetedRead(resp readJSONResponse, budget int) ([]byte, error) {
	raw, err := json.Marshal(resp)
	if err != nil || len(raw) <= budget || len(resp.Messages) <= 1 {
		return raw, err
	}
	orig := resp.Messages
	resp.HasMore = true
	lo, hi := 1, len(orig)-1
	best := 1
	for lo <= hi {
		mid := lo + (hi-lo)/2
		resp.Messages = orig[:mid]
		resp.NextSeq = orig[mid-1].Seq
		cand, mErr := json.Marshal(resp)
		if mErr != nil {
			return nil, mErr
		}
		if len(cand) <= budget {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	resp.Messages = orig[:best]
	resp.NextSeq = orig[best-1].Seq
	return json.Marshal(resp)
}

func marshalBudgetedTail(resp readJSONResponse, budget int) ([]byte, error) {
	raw, err := json.Marshal(resp)
	if err != nil || len(raw) <= budget || len(resp.Messages) <= 1 {
		return raw, err
	}
	orig := resp.Messages
	resp.HasMore = true
	lo, hi := 1, len(orig)-1
	best := 1
	for lo <= hi {
		mid := lo + (hi-lo)/2
		resp.Messages = orig[len(orig)-mid:]
		cand, mErr := json.Marshal(resp)
		if mErr != nil {
			return nil, mErr
		}
		if len(cand) <= budget {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	resp.Messages = orig[len(orig)-best:]
	return json.Marshal(resp)
}

func marshalBudgetedWait(resp waitJSONResponse, budget int) ([]byte, error) {
	raw, err := json.Marshal(resp)
	if err != nil || len(raw) <= budget || len(resp.Messages) <= 1 {
		return raw, err
	}
	orig := resp.Messages
	resp.HasMore = true
	lo, hi := 1, len(orig)-1
	best := 1
	for lo <= hi {
		mid := lo + (hi-lo)/2
		resp.Messages = orig[:mid]
		nextSeq := orig[mid-1].Seq
		resp.NextSeq = nextSeq
		if cs, ok := resp.Cursors[resp.Room]; ok {
			cs.NextSeq = nextSeq
			cs.HasMore = true
			resp.Cursors[resp.Room] = cs
		}
		cand, mErr := json.Marshal(resp)
		if mErr != nil {
			return nil, mErr
		}
		if len(cand) <= budget {
			best = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	resp.Messages = orig[:best]
	nextSeq := orig[best-1].Seq
	resp.NextSeq = nextSeq
	if cs, ok := resp.Cursors[resp.Room]; ok {
		cs.NextSeq = nextSeq
		cs.HasMore = true
		resp.Cursors[resp.Room] = cs
	}
	return json.Marshal(resp)
}
