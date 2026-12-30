package grpcserver

import (
	"context"
	"errors"
	"fmt"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/hub"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func protoKindToHub(k agentlivev1.MessageKind) (hub.MessageKind, error) {
	switch k {
	case agentlivev1.MessageKind_MESSAGE_KIND_UNSPECIFIED, agentlivev1.MessageKind_MESSAGE_KIND_CHAT:
		return hub.KindChat, nil
	case agentlivev1.MessageKind_MESSAGE_KIND_QUESTION:
		return hub.KindQuestion, nil
	case agentlivev1.MessageKind_MESSAGE_KIND_DECISION:
		return hub.KindDecision, nil
	case agentlivev1.MessageKind_MESSAGE_KIND_STATUS:
		return hub.KindStatus, nil
	case agentlivev1.MessageKind_MESSAGE_KIND_HANDOFF:
		return hub.KindHandoff, nil
	default:
		return "", fmt.Errorf("%w: unsupported message kind %d", hub.ErrInvalidArgument, k)
	}
}

func hubKindToProto(k hub.MessageKind) agentlivev1.MessageKind {
	switch k {
	case hub.KindChat:
		return agentlivev1.MessageKind_MESSAGE_KIND_CHAT
	case hub.KindQuestion:
		return agentlivev1.MessageKind_MESSAGE_KIND_QUESTION
	case hub.KindDecision:
		return agentlivev1.MessageKind_MESSAGE_KIND_DECISION
	case hub.KindStatus:
		return agentlivev1.MessageKind_MESSAGE_KIND_STATUS
	case hub.KindHandoff:
		return agentlivev1.MessageKind_MESSAGE_KIND_HANDOFF
	default:
		return agentlivev1.MessageKind_MESSAGE_KIND_UNSPECIFIED
	}
}

func hubStatusToProto(s hub.ResponseStatus) agentlivev1.ResponseStatus {
	switch s {
	case hub.StatusOK:
		return agentlivev1.ResponseStatus_RESPONSE_STATUS_OK
	case hub.StatusTimeout:
		return agentlivev1.ResponseStatus_RESPONSE_STATUS_TIMEOUT
	case hub.StatusReset:
		return agentlivev1.ResponseStatus_RESPONSE_STATUS_RESET
	case hub.StatusShuttingDown:
		return agentlivev1.ResponseStatus_RESPONSE_STATUS_SHUTTING_DOWN
	default:
		return agentlivev1.ResponseStatus_RESPONSE_STATUS_UNSPECIFIED
	}
}

func hubPresenceStateToProto(s hub.PresenceState) agentlivev1.PresenceState {
	switch s {
	case hub.PresenceListening:
		return agentlivev1.PresenceState_PRESENCE_STATE_LISTENING
	case hub.PresenceWorking:
		return agentlivev1.PresenceState_PRESENCE_STATE_WORKING
	case hub.PresenceReconnecting:
		return agentlivev1.PresenceState_PRESENCE_STATE_RECONNECTING
	default:
		return agentlivev1.PresenceState_PRESENCE_STATE_UNSPECIFIED
	}
}

func hubOriginToProto(o hub.Origin) *agentlivev1.Origin {
	switch o.Type {
	case hub.OriginLocal:
		local := &agentlivev1.LocalOrigin{
			Uid:   o.UID,
			KeyId: o.KeyID,
		}
		if o.PID != nil {
			pid := *o.PID
			local.Pid = &pid
		}
		return &agentlivev1.Origin{
			Source: &agentlivev1.Origin_Local{Local: local},
		}
	case hub.OriginLoopback:
		return &agentlivev1.Origin{
			Source: &agentlivev1.Origin_Loopback{
				Loopback: &agentlivev1.LoopbackOrigin{KeyId: o.KeyID},
			},
		}
	case hub.OriginNdxIP:
		return &agentlivev1.Origin{
			Source: &agentlivev1.Origin_NdxIp{
				NdxIp: &agentlivev1.NdxIpOrigin{DeviceId: o.DeviceID},
			},
		}
	default:
		return nil
	}
}

func hubMessageToProto(m hub.Message) *agentlivev1.Message {
	return &agentlivev1.Message{
		Seq:     m.Seq,
		Room:    m.Room,
		From:    m.From,
		To:      m.To,
		Ts:      m.TS,
		Text:    m.Text,
		Kind:    hubKindToProto(m.Kind),
		ReplyTo: m.ReplyTo,
		OpId:    m.OpID,
		Origin:  hubOriginToProto(m.Origin),
	}
}

func hubMessagesToProto(msgs []hub.Message) []*agentlivev1.Message {
	out := make([]*agentlivev1.Message, len(msgs))
	for i := range msgs {
		out[i] = hubMessageToProto(msgs[i])
	}
	return out
}

func hubPeerToProto(p hub.PeerPresence) *agentlivev1.PeerPresence {
	return &agentlivev1.PeerPresence{
		Room:      p.Room,
		From:      p.From,
		Origin:    hubOriginToProto(p.Origin),
		State:     hubPresenceStateToProto(p.State),
		Note:      p.Note,
		UpdatedTs: p.UpdatedTS,
	}
}

func hubPeersToProto(peers []hub.PeerPresence) []*agentlivev1.PeerPresence {
	out := make([]*agentlivev1.PeerPresence, len(peers))
	for i := range peers {
		out[i] = hubPeerToProto(peers[i])
	}
	return out
}

func hubCursorStateToProto(cs hub.RoomCursorState) *agentlivev1.RoomCursorState {
	return &agentlivev1.RoomCursorState{
		Room:        cs.Room,
		OldestSeq:   cs.OldestSeq,
		LatestSeq:   cs.LatestSeq,
		NextSeq:     cs.NextSeq,
		Evicted:     cs.Evicted,
		CursorReset: cs.CursorReset,
		HasMore:     cs.HasMore,
		Peers:       hubPeersToProto(cs.Peers),
	}
}

func hubWatchEventToProto(ev hub.WatchEvent) *agentlivev1.WatchEvent {
	out := &agentlivev1.WatchEvent{
		Status:      hubStatusToProto(ev.Status),
		EpochId:     ev.EpochID,
		Evicted:     ev.Evicted,
		CursorReset: ev.CursorReset,
	}
	if ev.Message != nil {
		out.Message = hubMessageToProto(*ev.Message)
	}
	if ev.Cursor != nil {
		out.Cursor = hubCursorStateToProto(*ev.Cursor)
	}
	return out
}

func protoCursorsToHub(in []*agentlivev1.RoomCursor) []hub.RoomCursor {
	out := make([]hub.RoomCursor, len(in))
	for i, rc := range in {
		if rc == nil {
			continue
		}
		out[i] = hub.RoomCursor{
			Room:       rc.GetRoom(),
			Since:      rc.GetSince(),
			FromLatest: rc.GetFromLatest(),
		}
	}
	return out
}

func hubErrToStatus(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	switch {
	case errors.Is(err, hub.ErrInvalidArgument), errors.Is(err, hub.ErrMessageTooLarge):
		return status.Error(codes.InvalidArgument, err.Error())
	case errors.Is(err, hub.ErrHandleInUse):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, hub.ErrResourceExhausted):
		return status.Error(codes.ResourceExhausted, err.Error())
	case errors.Is(err, hub.ErrShuttingDown):
		return status.Error(codes.Unavailable, err.Error())
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "request canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "request deadline exceeded")
	default:
		return status.Error(codes.Internal, "internal hub error")
	}
}

func authErrToStatus(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, auth.ErrPermissionDenied) {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	return status.Error(codes.Unauthenticated, err.Error())
}
