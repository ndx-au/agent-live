package grpcserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/brokerclient"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/metrics"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	defaultBrokerReadService  = "agent-live-read"
	defaultBrokerWriteService = "agent-live-write"
	maxRemoteWaitHopMS        = 20000
	defaultRemoteReadLimit    = 100
	defaultRemoteTailLimit    = 50
)

// BrokerProxyConfig configures outbound ndx-netd broker proxying for --peer
// requests in grpcserver and daemonless --direct-broker CLI calls (FR-30, FR-31).
type BrokerProxyConfig struct {
	Client       *brokerclient.Client
	ReadService  string
	WriteService string
	Peers        map[string]string
	Metrics      *metrics.Registry
}

// BrokerProxy translates agentlive.v1.ChatService operations into C1/C2
// PNX1-over-brokerclient calls against a local ndx-netd socket.
type BrokerProxy struct {
	client       *brokerclient.Client
	readService  string
	writeService string
	peers        map[string]string
	metrics      *metrics.Registry
}

// NewBrokerProxy constructs a BrokerProxy from cfg.
func NewBrokerProxy(cfg BrokerProxyConfig) (*BrokerProxy, error) {
	if cfg.Client == nil {
		return nil, errors.New("grpcserver: broker client is required")
	}
	readSvc := strings.TrimSpace(cfg.ReadService)
	if readSvc == "" {
		readSvc = defaultBrokerReadService
	}
	writeSvc := strings.TrimSpace(cfg.WriteService)
	if writeSvc == "" {
		writeSvc = defaultBrokerWriteService
	}
	peers := make(map[string]string, len(cfg.Peers))
	for k, v := range cfg.Peers {
		peers[k] = v
	}
	return &BrokerProxy{
		client:       cfg.Client,
		readService:  readSvc,
		writeService: writeSvc,
		peers:        peers,
		metrics:      cfg.Metrics,
	}, nil
}

func (p *BrokerProxy) resolvePeer(peer string) (targetDeviceID, targetName string, err error) {
	trimmed := strings.TrimSpace(peer)
	if trimmed == "" {
		return "", "", status.Error(codes.InvalidArgument, "peer target is required")
	}
	if mapped, ok := p.peers[trimmed]; ok {
		trimmed = strings.TrimSpace(mapped)
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "ndi:") {
		if _, err := brokerclient.ParseDeviceID(trimmed); err != nil {
			return "", "", status.Error(codes.InvalidArgument, "invalid remote peer ndi device_id")
		}
		return trimmed, "", nil
	}
	if hasControlOrSpace(trimmed) || strings.ContainsAny(trimmed, "/?#") || len(trimmed) > 253 {
		return "", "", status.Error(codes.InvalidArgument, "invalid remote peer target")
	}
	return "", trimmed, nil
}

func hasControlOrSpace(s string) bool {
	for i := range len(s) {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func (p *BrokerProxy) recordMetric(op string, err error, dur time.Duration) {
	if p.metrics == nil {
		return
	}
	outcome := metrics.BrokerOutcomeOK
	if err != nil {
		outcome = classifyBrokerOutcome(err)
	}
	p.metrics.RecordBrokerCall(op, outcome, dur)
}

func classifyBrokerOutcome(err error) string {
	if errors.Is(err, context.Canceled) {
		return metrics.BrokerOutcomeCanceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return metrics.BrokerOutcomeTimeout
	}
	var be *brokerclient.BrokerError
	if errors.As(err, &be) {
		switch {
		case be.IsPolicy():
			return metrics.BrokerOutcomeForbidden
		case be.IsStale():
			return metrics.BrokerOutcomeStaleView
		case be.IsUnavailable():
			return metrics.BrokerOutcomeUpstreamUnavailable
		case be.HTTPStatus == http.StatusRequestEntityTooLarge:
			return metrics.BrokerOutcomeTooLarge
		case be.HTTPStatus == http.StatusTooManyRequests:
			return metrics.BrokerOutcomeRateLimited
		}
	}
	return metrics.BrokerOutcomeError
}

func mapBrokerErrToGRPC(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return status.Error(codes.Canceled, "remote broker request canceled")
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return status.Error(codes.DeadlineExceeded, "remote broker request timed out")
	}
	var be *brokerclient.BrokerError
	if errors.As(err, &be) {
		switch be.HTTPStatus {
		case http.StatusForbidden:
			return status.Error(codes.PermissionDenied, be.Error())
		case http.StatusRequestEntityTooLarge, http.StatusTooManyRequests:
			return status.Error(codes.ResourceExhausted, be.Error())
		case http.StatusBadGateway, http.StatusServiceUnavailable:
			return status.Error(codes.Unavailable, be.Error())
		default:
			return status.Error(codes.Internal, be.Error())
		}
	}
	if errors.Is(err, brokerclient.ErrInvalidCall) || errors.Is(err, brokerclient.ErrInvalidRequest) {
		return status.Error(codes.InvalidArgument, err.Error())
	}
	if errors.Is(err, brokerclient.ErrClosed) {
		return status.Error(codes.Unavailable, err.Error())
	}
	return status.Error(codes.Unavailable, err.Error())
}

type pnx1ErrorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func mapUpstreamHTTPErrToGRPC(httpStatus int, body []byte) error {
	var eb pnx1ErrorBody
	_ = json.Unmarshal(body, &eb)
	msg := eb.Message
	if msg == "" {
		msg = fmt.Sprintf("remote daemon returned HTTP %d", httpStatus)
	}
	switch httpStatus {
	case http.StatusBadRequest, http.StatusUnsupportedMediaType:
		return status.Error(codes.InvalidArgument, msg)
	case http.StatusForbidden:
		return status.Error(codes.PermissionDenied, msg)
	case http.StatusNotFound:
		return status.Error(codes.NotFound, msg)
	case http.StatusMethodNotAllowed:
		return status.Error(codes.Unimplemented, msg)
	case http.StatusRequestEntityTooLarge, http.StatusTooManyRequests:
		return status.Error(codes.ResourceExhausted, msg)
	case http.StatusServiceUnavailable:
		return status.Error(codes.Unavailable, msg)
	default:
		return status.Error(codes.Internal, msg)
	}
}

func (p *BrokerProxy) callC1(ctx context.Context, opName, peer, path string, out any) error {
	devID, name, err := p.resolvePeer(peer)
	if err != nil {
		return err
	}
	start := time.Now()
	resp, err := p.client.Call(ctx, brokerclient.Call{
		TargetDeviceID: devID,
		Name:           name,
		ServiceName:    p.readService,
		Action:         "read",
		Consequence:    brokerclient.ConsequenceRead,
		Method:         http.MethodGet,
		Path:           path,
	})
	p.recordMetric(opName, err, time.Since(start))
	if err != nil {
		return mapBrokerErrToGRPC(err)
	}
	if resp.Status >= 400 {
		return mapUpstreamHTTPErrToGRPC(resp.Status, resp.Body)
	}
	if resp.Status != http.StatusOK {
		return status.Errorf(codes.Internal, "unexpected remote C1 status %d", resp.Status)
	}
	if out != nil {
		if err := json.Unmarshal(resp.Body, out); err != nil {
			return status.Errorf(codes.Internal, "invalid remote JSON response: %v", err)
		}
	}
	return nil
}

func (p *BrokerProxy) callC2(ctx context.Context, opName, peer, path, opID string, reqBody, out any) (int, error) {
	devID, name, err := p.resolvePeer(peer)
	if err != nil {
		return 0, err
	}
	if opID == "" {
		opID, err = generateOperationID()
		if err != nil {
			return 0, status.Errorf(codes.Internal, "failed to generate operation_id: %v", err)
		}
	}
	rawBody, err := json.Marshal(reqBody)
	if err != nil {
		return 0, status.Errorf(codes.InvalidArgument, "failed to encode remote request: %v", err)
	}
	start := time.Now()
	resp, err := p.client.Call(ctx, brokerclient.Call{
		TargetDeviceID: devID,
		Name:           name,
		ServiceName:    p.writeService,
		Action:         "post",
		Consequence:    brokerclient.ConsequenceWrite,
		Method:         http.MethodPost,
		Path:           path,
		OperationID:    opID,
		ContentType:    "application/json",
		Body:           rawBody,
	})
	p.recordMetric(opName, err, time.Since(start))
	if err != nil {
		return 0, mapBrokerErrToGRPC(err)
	}
	if resp.Status >= 400 {
		return resp.Status, mapUpstreamHTTPErrToGRPC(resp.Status, resp.Body)
	}
	if resp.Status != http.StatusOK && resp.Status != http.StatusCreated {
		return resp.Status, status.Errorf(codes.Internal, "unexpected remote C2 status %d", resp.Status)
	}
	if out != nil {
		if err := json.Unmarshal(resp.Body, out); err != nil {
			return resp.Status, status.Errorf(codes.DataLoss, "incomplete remote post acknowledgement: invalid JSON response: %v", err)
		}
	}
	return resp.Status, nil
}

func generateOperationID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "op_" + hex.EncodeToString(b[:]), nil
}

// JSON wire types matching internal/pnx1/routes.go.
type pnx1OriginJSON struct {
	Type     hub.OriginType `json:"type"`
	UID      *uint32        `json:"uid,omitempty"`
	PID      *uint32        `json:"pid,omitempty"`
	KeyID    string         `json:"key_id,omitempty"`
	DeviceID string         `json:"device_id,omitempty"`
}

type pnx1MessageJSON struct {
	Seq     uint64          `json:"seq"`
	Room    string          `json:"room"`
	From    string          `json:"from"`
	To      string          `json:"to,omitempty"`
	TS      string          `json:"ts"`
	Text    string          `json:"text"`
	Kind    hub.MessageKind `json:"kind"`
	ReplyTo uint64          `json:"reply_to,omitempty"`
	OpID    string          `json:"op_id,omitempty"`
	Origin  pnx1OriginJSON  `json:"origin"`
}

type pnx1PeerJSON struct {
	Room      string            `json:"room"`
	From      string            `json:"from"`
	Origin    pnx1OriginJSON    `json:"origin"`
	State     hub.PresenceState `json:"state"`
	Note      string            `json:"note,omitempty"`
	UpdatedTS string            `json:"updated_ts"`
}

type pnx1RoomCursorStateJSON struct {
	Room        string         `json:"room"`
	OldestSeq   uint64         `json:"oldest_seq"`
	LatestSeq   uint64         `json:"latest_seq"`
	NextSeq     uint64         `json:"next_seq"`
	Evicted     bool           `json:"evicted"`
	CursorReset bool           `json:"cursor_reset"`
	HasMore     bool           `json:"has_more"`
	Peers       []pnx1PeerJSON `json:"peers"`
}

type pnx1WhoJSON struct {
	EpochID string         `json:"epoch_id"`
	Room    string         `json:"room"`
	Peers   []pnx1PeerJSON `json:"peers"`
}

type pnx1ReadJSON struct {
	Status      hub.ResponseStatus `json:"status"`
	EpochID     string             `json:"epoch_id"`
	Room        string             `json:"room"`
	OldestSeq   uint64             `json:"oldest_seq"`
	LatestSeq   uint64             `json:"latest_seq"`
	NextSeq     uint64             `json:"next_seq"`
	Evicted     bool               `json:"evicted"`
	CursorReset bool               `json:"cursor_reset"`
	HasMore     bool               `json:"has_more"`
	Messages    []pnx1MessageJSON  `json:"messages"`
	Peers       []pnx1PeerJSON     `json:"peers"`
}

type pnx1WaitJSON struct {
	Status      hub.ResponseStatus                 `json:"status"`
	EpochID     string                             `json:"epoch_id"`
	Room        string                             `json:"room"`
	OldestSeq   uint64                             `json:"oldest_seq"`
	LatestSeq   uint64                             `json:"latest_seq"`
	NextSeq     uint64                             `json:"next_seq"`
	Evicted     bool                               `json:"evicted"`
	CursorReset bool                               `json:"cursor_reset"`
	HasMore     bool                               `json:"has_more"`
	Messages    []pnx1MessageJSON                  `json:"messages"`
	Peers       []pnx1PeerJSON                     `json:"peers"`
	Cursors     map[string]pnx1RoomCursorStateJSON `json:"cursors,omitempty"`
}

type pnx1PostRequestJSON struct {
	From    string          `json:"from"`
	To      string          `json:"to,omitempty"`
	Text    string          `json:"text"`
	Kind    hub.MessageKind `json:"kind,omitempty"`
	ReplyTo uint64          `json:"reply_to,omitempty"`
	OpID    string          `json:"op_id,omitempty"`
	Note    string          `json:"note,omitempty"`
	Leave   bool            `json:"leave,omitempty"`
}

type pnx1PostResponseJSON struct {
	Message      pnx1MessageJSON `json:"message"`
	EpochID      string          `json:"epoch_id"`
	Deduplicated bool            `json:"deduplicated"`
	DeliveredTo  int             `json:"delivered_to"`
	Peers        []pnx1PeerJSON  `json:"peers"`
}

func (o pnx1OriginJSON) toHub() hub.Origin {
	out := hub.Origin{
		Type:     o.Type,
		KeyID:    o.KeyID,
		DeviceID: o.DeviceID,
	}
	if o.UID != nil {
		out.UID = *o.UID
	}
	if o.PID != nil {
		pid := *o.PID
		out.PID = &pid
	}
	return out
}

func (m pnx1MessageJSON) toHub() hub.Message {
	return hub.Message{
		Seq:     m.Seq,
		Room:    m.Room,
		From:    m.From,
		To:      m.To,
		TS:      m.TS,
		Text:    m.Text,
		Kind:    m.Kind,
		ReplyTo: m.ReplyTo,
		OpID:    m.OpID,
		Origin:  m.Origin.toHub(),
	}
}

func (p pnx1PeerJSON) toHub() hub.PeerPresence {
	return hub.PeerPresence{
		Room:      p.Room,
		From:      p.From,
		Origin:    p.Origin.toHub(),
		State:     p.State,
		Note:      p.Note,
		UpdatedTS: p.UpdatedTS,
	}
}

func pnx1MessagesToProto(in []pnx1MessageJSON) []*agentlivev1.Message {
	out := make([]*agentlivev1.Message, len(in))
	for i := range in {
		out[i] = hubMessageToProto(in[i].toHub())
	}
	return out
}

func pnx1PeersToProto(in []pnx1PeerJSON) []*agentlivev1.PeerPresence {
	out := make([]*agentlivev1.PeerPresence, len(in))
	for i := range in {
		out[i] = hubPeerToProto(p_toHub(in[i]))
	}
	return out
}

func p_toHub(p pnx1PeerJSON) hub.PeerPresence {
	return p.toHub()
}

func pnx1MatchesFilter(m pnx1MessageJSON, excludeFrom, onlyTo string, includeBroadcast bool) bool {
	if excludeFrom != "" && m.From == excludeFrom {
		return false
	}
	if onlyTo != "" {
		if m.To == onlyTo {
			return true
		}
		return includeBroadcast && m.To == ""
	}
	return true
}

func (p *BrokerProxy) ListRooms(ctx context.Context, req *agentlivev1.ListRoomsRequest) (*agentlivev1.ListRoomsResponse, error) {
	var resp hub.ListRoomsResponse
	if err := p.callC1(ctx, metrics.BrokerOpRooms, req.GetPeer(), "/v1/rooms", &resp); err != nil {
		return nil, err
	}
	rooms := make([]*agentlivev1.RoomSummary, len(resp.Rooms))
	for i, r := range resp.Rooms {
		rooms[i] = &agentlivev1.RoomSummary{
			Room:          r.Room,
			Count:         uint32(r.Count),
			OldestSeq:     r.OldestSeq,
			LatestSeq:     r.LatestSeq,
			PeerCount:     uint32(r.PeerCount),
			IdleMs:        uint64(r.IdleMS),
			BufferedBytes: uint64(r.BufferedBytes),
		}
	}
	return &agentlivev1.ListRoomsResponse{
		EpochId: resp.EpochID,
		Rooms:   rooms,
	}, nil
}

func (p *BrokerProxy) Who(ctx context.Context, req *agentlivev1.WhoRequest) (*agentlivev1.WhoResponse, error) {
	if err := hub.ValidateRoom(req.GetRoom()); err != nil {
		return nil, hubErrToStatus(err)
	}
	var resp pnx1WhoJSON
	if err := p.callC1(ctx, metrics.BrokerOpWho, req.GetPeer(), "/v1/rooms/"+req.GetRoom()+"/who", &resp); err != nil {
		return nil, err
	}
	return &agentlivev1.WhoResponse{
		EpochId: resp.EpochID,
		Room:    resp.Room,
		Peers:   pnx1PeersToProto(resp.Peers),
	}, nil
}

func (p *BrokerProxy) Tail(ctx context.Context, req *agentlivev1.TailRequest) (*agentlivev1.TailResponse, error) {
	if err := hub.ValidateRoom(req.GetRoom()); err != nil {
		return nil, hubErrToStatus(err)
	}
	limit := req.GetLimit()
	if limit == 0 {
		limit = defaultRemoteTailLimit
	}
	var resp pnx1ReadJSON
	path := fmt.Sprintf("/v1/rooms/%s/tail/%d", req.GetRoom(), limit)
	if err := p.callC1(ctx, metrics.BrokerOpTail, req.GetPeer(), path, &resp); err != nil {
		return nil, err
	}
	return &agentlivev1.TailResponse{
		Status:      hubStatusToProto(resp.Status),
		EpochId:     resp.EpochID,
		Room:        resp.Room,
		OldestSeq:   resp.OldestSeq,
		LatestSeq:   resp.LatestSeq,
		NextSeq:     resp.NextSeq,
		Evicted:     resp.Evicted,
		CursorReset: resp.CursorReset,
		HasMore:     resp.HasMore,
		Messages:    pnx1MessagesToProto(resp.Messages),
		Peers:       pnx1PeersToProto(resp.Peers),
	}, nil
}

func (p *BrokerProxy) Read(ctx context.Context, req *agentlivev1.ReadRequest) (*agentlivev1.ReadResponse, error) {
	if err := hub.ValidateRoom(req.GetRoom()); err != nil {
		return nil, hubErrToStatus(err)
	}
	if req.GetFromLatest() {
		var tail pnx1ReadJSON
		path := fmt.Sprintf("/v1/rooms/%s/tail/0", req.GetRoom())
		if err := p.callC1(ctx, metrics.BrokerOpRead, req.GetPeer(), path, &tail); err != nil {
			return nil, err
		}
		if exp := req.GetExpectedEpoch(); exp != "" && tail.EpochID != exp {
			return &agentlivev1.ReadResponse{
				Status:      agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET,
				EpochId:     tail.EpochID,
				Room:        tail.Room,
				OldestSeq:   tail.OldestSeq,
				LatestSeq:   tail.LatestSeq,
				NextSeq:     tail.LatestSeq,
				CursorReset: true,
				Peers:       pnx1PeersToProto(tail.Peers),
			}, nil
		}
		return &agentlivev1.ReadResponse{
			Status:    agentlivev1.ResponseStatus_RESPONSE_STATUS_OK,
			EpochId:   tail.EpochID,
			Room:      tail.Room,
			OldestSeq: tail.OldestSeq,
			LatestSeq: tail.LatestSeq,
			NextSeq:   tail.LatestSeq,
			Peers:     pnx1PeersToProto(tail.Peers),
		}, nil
	}

	limit := req.GetLimit()
	if limit == 0 {
		limit = defaultRemoteReadLimit
	}
	var resp pnx1ReadJSON
	path := fmt.Sprintf("/v1/rooms/%s/messages/%d/%d", req.GetRoom(), req.GetSince(), limit)
	if err := p.callC1(ctx, metrics.BrokerOpRead, req.GetPeer(), path, &resp); err != nil {
		return nil, err
	}
	if exp := req.GetExpectedEpoch(); exp != "" && resp.EpochID != exp {
		return &agentlivev1.ReadResponse{
			Status:      agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET,
			EpochId:     resp.EpochID,
			Room:        resp.Room,
			OldestSeq:   resp.OldestSeq,
			LatestSeq:   resp.LatestSeq,
			NextSeq:     resp.LatestSeq,
			CursorReset: true,
			Peers:       pnx1PeersToProto(resp.Peers),
		}, nil
	}
	return &agentlivev1.ReadResponse{
		Status:      hubStatusToProto(resp.Status),
		EpochId:     resp.EpochID,
		Room:        resp.Room,
		OldestSeq:   resp.OldestSeq,
		LatestSeq:   resp.LatestSeq,
		NextSeq:     resp.NextSeq,
		Evicted:     resp.Evicted,
		CursorReset: resp.CursorReset,
		HasMore:     resp.HasMore,
		Messages:    pnx1MessagesToProto(resp.Messages),
		Peers:       pnx1PeersToProto(resp.Peers),
	}, nil
}

func (p *BrokerProxy) Post(ctx context.Context, req *agentlivev1.PostRequest) (*agentlivev1.PostResponse, error) {
	if err := hub.ValidateRoom(req.GetRoom()); err != nil {
		return nil, hubErrToStatus(err)
	}
	kind, err := protoKindToHub(req.GetKind())
	if err != nil {
		return nil, hubErrToStatus(err)
	}
	opID := req.GetOpId()
	if opID == "" {
		opID, err = generateOperationID()
		if err != nil {
			return nil, status.Errorf(codes.Internal, "failed to generate operation_id: %v", err)
		}
	}
	body := pnx1PostRequestJSON{
		From:    req.GetFrom(),
		To:      req.GetTo(),
		Text:    req.GetText(),
		Kind:    kind,
		ReplyTo: req.GetReplyTo(),
		OpID:    opID,
		Note:    req.GetNote(),
		Leave:   req.GetLeave(),
	}
	var resp pnx1PostResponseJSON
	path := fmt.Sprintf("/v1/rooms/%s/messages", req.GetRoom())
	if _, err := p.callC2(ctx, metrics.BrokerOpPost, req.GetPeer(), path, opID, body, &resp); err != nil {
		return nil, err
	}
	if err := validateRemotePostAck(req.GetRoom(), opID, &resp); err != nil {
		return nil, err
	}
	msg := resp.Message.toHub()
	if strings.TrimSpace(msg.OpID) == "" {
		msg.OpID = opID
	}
	return &agentlivev1.PostResponse{
		Message:      hubMessageToProto(msg),
		EpochId:      strings.TrimSpace(resp.EpochID),
		Deduplicated: resp.Deduplicated,
		DeliveredTo:  uint32(resp.DeliveredTo),
		Peers:        pnx1PeersToProto(resp.Peers),
	}, nil
}

// validateRemotePostAck enforces strict post-acknowledgement integrity on remote
// C2 HTTP 200/201 responses (FR-37 / F04). Returning codes.DataLoss distinguishes
// an uncertain post-write acknowledgement from a pre-write failure so callers
// fail closed without entering Wait on --since 0 or auto-reposting.
func validateRemotePostAck(expectedRoom, submittedOpID string, resp *pnx1PostResponseJSON) error {
	if resp == nil {
		return status.Error(codes.DataLoss, "incomplete remote post acknowledgement: empty response")
	}
	seq := resp.Message.Seq
	epoch := strings.TrimSpace(resp.EpochID)
	if seq < 1 && epoch == "" {
		return status.Error(codes.DataLoss, "incomplete remote post acknowledgement: missing message seq and epoch_id")
	}
	if seq < 1 {
		return status.Error(codes.DataLoss, "incomplete remote post acknowledgement: missing or zero message seq")
	}
	if epoch == "" {
		return status.Error(codes.DataLoss, "incomplete remote post acknowledgement: missing epoch_id")
	}
	if msgRoom := strings.TrimSpace(resp.Message.Room); msgRoom != "" && msgRoom != expectedRoom {
		return status.Errorf(codes.DataLoss, "inconsistent remote post acknowledgement: returned room %q does not match requested room %q", msgRoom, expectedRoom)
	}
	if respOpID := strings.TrimSpace(resp.Message.OpID); respOpID != "" && respOpID != submittedOpID {
		return status.Error(codes.DataLoss, "inconsistent remote post acknowledgement: returned op_id does not match submitted op_id")
	}
	if resp.DeliveredTo < 0 {
		return status.Error(codes.DataLoss, "inconsistent remote post acknowledgement: negative delivered_to count")
	}
	return nil
}

type proxyWaitRoomState struct {
	room        string
	since       uint64
	oldestSeq   uint64
	latestSeq   uint64
	evicted     bool
	cursorReset bool
	hasMore     bool
	peers       []pnx1PeerJSON
}

func buildWaitCursors(states []proxyWaitRoomState) map[string]*agentlivev1.RoomCursorState {
	cursors := make(map[string]*agentlivev1.RoomCursorState, len(states))
	for _, st := range states {
		cursors[st.room] = &agentlivev1.RoomCursorState{
			Room:        st.room,
			OldestSeq:   st.oldestSeq,
			LatestSeq:   st.latestSeq,
			NextSeq:     st.since,
			Evicted:     st.evicted,
			CursorReset: st.cursorReset,
			HasMore:     st.hasMore,
			Peers:       pnx1PeersToProto(st.peers),
		}
	}
	return cursors
}

func collectWaitAggregates(states []proxyWaitRoomState) (anyEvicted, anyReset, anyHasMore bool, allPeers []*agentlivev1.PeerPresence) {
	for _, st := range states {
		if st.evicted {
			anyEvicted = true
		}
		if st.cursorReset {
			anyReset = true
		}
		if st.hasMore {
			anyHasMore = true
		}
		allPeers = append(allPeers, pnx1PeersToProto(st.peers)...)
	}
	return anyEvicted, anyReset, anyHasMore, allPeers
}

func buildWaitOKResponse(states []proxyWaitRoomState, resp pnx1WaitJSON, filtered []pnx1MessageJSON) *agentlivev1.WaitResponse {
	anyEvicted, anyReset, anyHasMore, allPeers := collectWaitAggregates(states)
	out := &agentlivev1.WaitResponse{
		Status:      agentlivev1.ResponseStatus_RESPONSE_STATUS_OK,
		EpochId:     resp.EpochID,
		Evicted:     anyEvicted,
		CursorReset: anyReset,
		HasMore:     anyHasMore,
		Messages:    pnx1MessagesToProto(filtered),
		Peers:       allPeers,
		Cursors:     buildWaitCursors(states),
	}
	if len(states) == 1 {
		out.Room = states[0].room
		out.OldestSeq = states[0].oldestSeq
		out.LatestSeq = states[0].latestSeq
		out.NextSeq = states[0].since
	}
	return out
}

func buildWaitResetResponse(states []proxyWaitRoomState, resp pnx1WaitJSON) *agentlivev1.WaitResponse {
	anyEvicted, _, _, allPeers := collectWaitAggregates(states)
	out := &agentlivev1.WaitResponse{
		Status:      agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET,
		EpochId:     resp.EpochID,
		Evicted:     anyEvicted,
		CursorReset: true,
		Peers:       allPeers,
		Cursors:     buildWaitCursors(states),
	}
	if len(states) == 1 {
		out.Room = states[0].room
		out.OldestSeq = states[0].oldestSeq
		out.LatestSeq = states[0].latestSeq
		out.NextSeq = states[0].since
	}
	return out
}

func buildWaitShuttingDownResponse(states []proxyWaitRoomState, resp pnx1WaitJSON) *agentlivev1.WaitResponse {
	anyEvicted, _, _, allPeers := collectWaitAggregates(states)
	out := &agentlivev1.WaitResponse{
		Status:  agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN,
		EpochId: resp.EpochID,
		Evicted: anyEvicted,
		Peers:   allPeers,
		Cursors: buildWaitCursors(states),
	}
	if len(states) == 1 {
		out.Room = states[0].room
		out.OldestSeq = states[0].oldestSeq
		out.LatestSeq = states[0].latestSeq
		out.NextSeq = states[0].since
	}
	return out
}

func buildWaitTimeoutResponse(states []proxyWaitRoomState, last pnx1WaitJSON) *agentlivev1.WaitResponse {
	anyEvicted, anyReset, anyHasMore, allPeers := collectWaitAggregates(states)
	out := &agentlivev1.WaitResponse{
		Status:      agentlivev1.ResponseStatus_RESPONSE_STATUS_TIMEOUT,
		EpochId:     last.EpochID,
		Evicted:     anyEvicted,
		CursorReset: anyReset,
		HasMore:     anyHasMore,
		Peers:       allPeers,
		Cursors:     buildWaitCursors(states),
	}
	if len(states) == 1 {
		out.Room = states[0].room
		out.OldestSeq = states[0].oldestSeq
		out.LatestSeq = states[0].latestSeq
		out.NextSeq = states[0].since
	}
	return out
}

func (p *BrokerProxy) Wait(ctx context.Context, req *agentlivev1.WaitRequest) (*agentlivev1.WaitResponse, error) {
	if len(req.GetRooms()) == 0 {
		return nil, status.Error(codes.InvalidArgument, "at least one room is required")
	}
	states := make([]proxyWaitRoomState, len(req.GetRooms()))
	for i, rc := range req.GetRooms() {
		if rc == nil {
			return nil, status.Error(codes.InvalidArgument, "nil room cursor")
		}
		if err := hub.ValidateRoom(rc.GetRoom()); err != nil {
			return nil, hubErrToStatus(err)
		}
		states[i] = proxyWaitRoomState{
			room:  rc.GetRoom(),
			since: rc.GetSince(),
		}
	}

	expectedEpoch := req.GetExpectedEpoch()
	for i, rc := range req.GetRooms() {
		if !rc.GetFromLatest() {
			continue
		}
		var tail pnx1ReadJSON
		path := fmt.Sprintf("/v1/rooms/%s/tail/0", rc.GetRoom())
		if err := p.callC1(ctx, metrics.BrokerOpWait, req.GetPeer(), path, &tail); err != nil {
			return nil, err
		}
		states[i].oldestSeq = tail.OldestSeq
		states[i].latestSeq = tail.LatestSeq
		states[i].since = tail.LatestSeq
		states[i].peers = tail.Peers
		if expectedEpoch != "" && tail.EpochID != expectedEpoch {
			states[i].cursorReset = true
			return buildWaitResetResponse(states, pnx1WaitJSON{
				EpochID:   tail.EpochID,
				Room:      tail.Room,
				OldestSeq: tail.OldestSeq,
				LatestSeq: tail.LatestSeq,
				NextSeq:   tail.LatestSeq,
				Peers:     tail.Peers,
			}), nil
		}
		if expectedEpoch == "" && tail.EpochID != "" {
			expectedEpoch = tail.EpochID
		}
	}

	totalTimeout := time.Duration(req.GetTimeoutMs()) * time.Millisecond
	deadline := time.Now().Add(totalTimeout)
	limit := int(req.GetLimit())

	var lastResp pnx1WaitJSON
	for pass := 0; ; pass++ {
		if err := ctx.Err(); err != nil {
			return nil, status.FromContextError(err).Err()
		}
		nonBlockingSweep := totalTimeout == 0 || (len(states) > 1 && pass == 0)
		for idx := range states {
			if err := ctx.Err(); err != nil {
				return nil, status.FromContextError(err).Err()
			}
			var hopMS int64
			if !nonBlockingSweep {
				rem := time.Until(deadline)
				if rem <= 0 {
					return buildWaitTimeoutResponse(states, lastResp), nil
				}
				remMS := rem.Milliseconds()
				if len(states) == 1 {
					hopMS = remMS
					if hopMS > maxRemoteWaitHopMS {
						hopMS = maxRemoteWaitHopMS
					}
				} else {
					hopMS = remMS / int64(len(states))
					if hopMS > 2000 {
						hopMS = 2000
					}
					if hopMS < 50 {
						hopMS = remMS / int64(len(states)-idx)
					}
				}
				if hopMS < 1 {
					hopMS = 1
				}
			}

			curHopMS := hopMS
			for {
				if err := ctx.Err(); err != nil {
					return nil, status.FromContextError(err).Err()
				}
				var resp pnx1WaitJSON
				path := fmt.Sprintf("/v1/rooms/%s/wait/%d/%d", states[idx].room, states[idx].since, curHopMS)
				if err := p.callC1(ctx, metrics.BrokerOpWait, req.GetPeer(), path, &resp); err != nil {
					return nil, err
				}
				lastResp = resp

				states[idx].oldestSeq = resp.OldestSeq
				states[idx].latestSeq = resp.LatestSeq
				states[idx].peers = resp.Peers
				if resp.Evicted {
					states[idx].evicted = true
				}

				if resp.Status == hub.StatusReset || resp.CursorReset || (expectedEpoch != "" && resp.EpochID != expectedEpoch) {
					states[idx].cursorReset = true
					states[idx].since = resp.NextSeq
					return buildWaitResetResponse(states, resp), nil
				}
				if resp.Status == hub.StatusShuttingDown {
					return buildWaitShuttingDownResponse(states, resp), nil
				}

				if expectedEpoch == "" && resp.EpochID != "" {
					expectedEpoch = resp.EpochID
				}

				filtered := make([]pnx1MessageJSON, 0, len(resp.Messages))
				truncatedByLimit := false
				var lastMatchedSeq uint64
				for _, m := range resp.Messages {
					if pnx1MatchesFilter(m, req.GetExcludeFrom(), req.GetOnlyTo(), req.GetIncludeBroadcast()) {
						if limit > 0 && len(filtered) >= limit {
							truncatedByLimit = true
							break
						}
						filtered = append(filtered, m)
						lastMatchedSeq = m.Seq
					}
				}

				if truncatedByLimit {
					if lastMatchedSeq > states[idx].since {
						states[idx].since = lastMatchedSeq
					}
					states[idx].hasMore = true
				} else {
					if resp.NextSeq > states[idx].since {
						states[idx].since = resp.NextSeq
					}
					states[idx].hasMore = resp.HasMore
				}

				if len(filtered) > 0 || resp.Evicted {
					return buildWaitOKResponse(states, resp, filtered), nil
				}
				if !resp.HasMore {
					break
				}
				curHopMS = 0
			}
		}

		if totalTimeout == 0 || !time.Now().Before(deadline) {
			return buildWaitTimeoutResponse(states, lastResp), nil
		}
	}
}

func (p *BrokerProxy) Watch(ctx context.Context, req *agentlivev1.WatchRequest, emit func(*agentlivev1.WatchEvent) error) error {
	if len(req.GetRooms()) == 0 {
		return status.Error(codes.InvalidArgument, "at least one room is required")
	}
	type roomState struct {
		room  string
		since uint64
	}
	states := make([]roomState, len(req.GetRooms()))
	for i, rc := range req.GetRooms() {
		if rc == nil {
			return status.Error(codes.InvalidArgument, "nil room cursor")
		}
		if err := hub.ValidateRoom(rc.GetRoom()); err != nil {
			return hubErrToStatus(err)
		}
		since := rc.GetSince()
		if rc.GetFromLatest() {
			var tail pnx1ReadJSON
			path := fmt.Sprintf("/v1/rooms/%s/tail/0", rc.GetRoom())
			if err := p.callC1(ctx, metrics.BrokerOpWait, req.GetPeer(), path, &tail); err != nil {
				return err
			}
			if exp := req.GetExpectedEpoch(); exp != "" && tail.EpochID != exp {
				return emit(&agentlivev1.WatchEvent{
					Status:      agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET,
					EpochId:     tail.EpochID,
					CursorReset: true,
					Cursor: &agentlivev1.RoomCursorState{
						Room:        tail.Room,
						OldestSeq:   tail.OldestSeq,
						LatestSeq:   tail.LatestSeq,
						NextSeq:     tail.LatestSeq,
						CursorReset: true,
						Peers:       pnx1PeersToProto(tail.Peers),
					},
				})
			}
			since = tail.LatestSeq
		}
		states[i] = roomState{room: rc.GetRoom(), since: since}
	}

	expectedEpoch := req.GetExpectedEpoch()
	const multiRoomWatchHopMS = 500

	for pass := 0; ; pass++ {
		if err := ctx.Err(); err != nil {
			return status.FromContextError(err).Err()
		}
		nonBlockingSweep := len(states) > 1 && pass == 0
		for idx := range states {
			hopMS := int64(maxRemoteWaitHopMS)
			if nonBlockingSweep {
				hopMS = 0
			} else if len(states) > 1 {
				hopMS = multiRoomWatchHopMS
			}

			curHopMS := hopMS
			for {
				if err := ctx.Err(); err != nil {
					return status.FromContextError(err).Err()
				}
				var resp pnx1WaitJSON
				path := fmt.Sprintf("/v1/rooms/%s/wait/%d/%d", states[idx].room, states[idx].since, curHopMS)
				if err := p.callC1(ctx, metrics.BrokerOpWait, req.GetPeer(), path, &resp); err != nil {
					return err
				}

				roomName := resp.Room
				if roomName == "" {
					roomName = states[idx].room
				}
				cursorProto := &agentlivev1.RoomCursorState{
					Room:        roomName,
					OldestSeq:   resp.OldestSeq,
					LatestSeq:   resp.LatestSeq,
					NextSeq:     resp.NextSeq,
					Evicted:     resp.Evicted,
					CursorReset: resp.CursorReset,
					HasMore:     resp.HasMore,
					Peers:       pnx1PeersToProto(resp.Peers),
				}

				if resp.Status == hub.StatusReset || resp.CursorReset || (expectedEpoch != "" && resp.EpochID != expectedEpoch) {
					cursorProto.CursorReset = true
					return emit(&agentlivev1.WatchEvent{
						Status:      agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET,
						EpochId:     resp.EpochID,
						Cursor:      cursorProto,
						CursorReset: true,
					})
				}
				if resp.Status == hub.StatusShuttingDown {
					return emit(&agentlivev1.WatchEvent{
						Status:  agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN,
						EpochId: resp.EpochID,
						Cursor:  cursorProto,
					})
				}

				if resp.NextSeq > states[idx].since {
					states[idx].since = resp.NextSeq
				}
				if expectedEpoch == "" && resp.EpochID != "" {
					expectedEpoch = resp.EpochID
				}

				for _, m := range resp.Messages {
					if pnx1MatchesFilter(m, req.GetExcludeFrom(), req.GetOnlyTo(), req.GetIncludeBroadcast()) {
						if err := emit(&agentlivev1.WatchEvent{
							Status:  agentlivev1.ResponseStatus_RESPONSE_STATUS_OK,
							EpochId: resp.EpochID,
							Message: hubMessageToProto(m.toHub()),
							Cursor:  cursorProto,
							Evicted: resp.Evicted,
						}); err != nil {
							return err
						}
					}
				}
				if !resp.HasMore {
					break
				}
				curHopMS = 0
			}
		}
	}
}
