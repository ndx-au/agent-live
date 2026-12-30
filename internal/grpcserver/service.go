package grpcserver

import (
	"context"
	"runtime"
	"strings"
	"time"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"github.com/ndx-au/agent-live/internal/auth"
	"github.com/ndx-au/agent-live/internal/hub"
	"github.com/ndx-au/agent-live/internal/uds"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type chatService struct {
	agentlivev1.UnimplementedChatServiceServer
	server *Server
}

func (c *chatService) requireBrokerProxy() (*BrokerProxy, error) {
	if c.server.brokerProxy == nil {
		return nil, status.Error(codes.FailedPrecondition, "remote --peer requires --ndx-broker-socket")
	}
	return c.server.brokerProxy, nil
}

func (c *chatService) originFromContext(ctx context.Context) (hub.Origin, error) {
	var keyID string
	if p, ok := principalFromContext(ctx); ok {
		keyID = p.KeyID
	}
	if c.server.cfg.Transport == TransportLoopbackTCP {
		if _, ok := loopbackInfoFromContext(ctx); !ok {
			return hub.Origin{}, status.Error(codes.Unauthenticated, "missing verified loopback TCP peer")
		}
		return hub.Origin{
			Type:  hub.OriginLoopback,
			KeyID: keyID,
		}, nil
	}

	cred, ok := uds.PeerCredFromContext(ctx)
	if !ok {
		return hub.Origin{}, status.Error(codes.Unauthenticated, "missing kernel peer credentials")
	}
	return hub.Origin{
		Type:  hub.OriginLocal,
		UID:   cred.UID,
		PID:   cred.PID,
		KeyID: keyID,
	}, nil
}

func (c *chatService) Post(ctx context.Context, req *agentlivev1.PostRequest) (*agentlivev1.PostResponse, error) {
	if strings.TrimSpace(req.GetPeer()) != "" {
		proxy, err := c.requireBrokerProxy()
		if err != nil {
			return nil, err
		}
		return proxy.Post(ctx, req)
	}
	origin, err := c.originFromContext(ctx)
	if err != nil {
		return nil, err
	}
	kind, err := protoKindToHub(req.GetKind())
	if err != nil {
		return nil, hubErrToStatus(err)
	}
	resp, err := c.server.hub.Post(hub.PostRequest{
		Room:    req.GetRoom(),
		From:    req.GetFrom(),
		To:      req.GetTo(),
		Text:    req.GetText(),
		Kind:    kind,
		ReplyTo: req.GetReplyTo(),
		OpID:    req.GetOpId(),
		Note:    req.GetNote(),
		Leave:   req.GetLeave(),
		Origin:  origin,
	})
	if err != nil {
		return nil, hubErrToStatus(err)
	}
	return &agentlivev1.PostResponse{
		Message:      hubMessageToProto(resp.Message),
		EpochId:      resp.EpochID,
		Deduplicated: resp.Deduplicated,
		DeliveredTo:  uint32(resp.DeliveredTo),
		Peers:        hubPeersToProto(resp.Peers),
	}, nil
}

func (c *chatService) Read(ctx context.Context, req *agentlivev1.ReadRequest) (*agentlivev1.ReadResponse, error) {
	if strings.TrimSpace(req.GetPeer()) != "" {
		proxy, err := c.requireBrokerProxy()
		if err != nil {
			return nil, err
		}
		return proxy.Read(ctx, req)
	}
	resp, err := c.server.hub.Read(hub.ReadRequest{
		Room:          req.GetRoom(),
		Since:         req.GetSince(),
		FromLatest:    req.GetFromLatest(),
		Limit:         int(req.GetLimit()),
		ExpectedEpoch: req.GetExpectedEpoch(),
	})
	if err != nil {
		return nil, hubErrToStatus(err)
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
		Messages:    hubMessagesToProto(resp.Messages),
		Peers:       hubPeersToProto(resp.Peers),
	}, nil
}

func (c *chatService) Tail(ctx context.Context, req *agentlivev1.TailRequest) (*agentlivev1.TailResponse, error) {
	if strings.TrimSpace(req.GetPeer()) != "" {
		proxy, err := c.requireBrokerProxy()
		if err != nil {
			return nil, err
		}
		return proxy.Tail(ctx, req)
	}
	resp, err := c.server.hub.Tail(hub.TailRequest{
		Room:  req.GetRoom(),
		Limit: int(req.GetLimit()),
	})
	if err != nil {
		return nil, hubErrToStatus(err)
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
		Messages:    hubMessagesToProto(resp.Messages),
		Peers:       hubPeersToProto(resp.Peers),
	}, nil
}

func (c *chatService) Wait(ctx context.Context, req *agentlivev1.WaitRequest) (*agentlivev1.WaitResponse, error) {
	rooms := extractCursorRooms(req.GetRooms())
	if strings.TrimSpace(req.GetPeer()) != "" {
		proxy, err := c.requireBrokerProxy()
		if err != nil {
			return nil, err
		}
		subCtx, stopAuth, authErr := c.server.watchSubscriptionAuth(ctx, rooms)
		resp, err := proxy.Wait(subCtx, req)
		stopAuth()
		if revErr := authErr(); revErr != nil {
			c.server.logSubscriptionRevoked(ctx, "/agentlive.v1.ChatService/Wait", rooms, revErr)
			return nil, authErrToStatus(revErr)
		}
		return resp, err
	}
	origin, err := c.originFromContext(ctx)
	if err != nil {
		return nil, err
	}
	subCtx, stopAuth, authErr := c.server.watchSubscriptionAuth(ctx, rooms)
	resp, err := c.server.hub.Wait(subCtx, hub.WaitRequest{
		Rooms:            protoCursorsToHub(req.GetRooms()),
		From:             req.GetFrom(),
		ExpectedEpoch:    req.GetExpectedEpoch(),
		Timeout:          time.Duration(req.GetTimeoutMs()) * time.Millisecond,
		Limit:            int(req.GetLimit()),
		ExcludeFrom:      req.GetExcludeFrom(),
		OnlyTo:           req.GetOnlyTo(),
		IncludeBroadcast: req.GetIncludeBroadcast(),
		Note:             req.GetNote(),
		Origin:           origin,
	})
	stopAuth()
	if revErr := authErr(); revErr != nil {
		if err == nil && req.GetFrom() != "" {
			for _, room := range rooms {
				_, _ = c.server.hub.Leave(hub.LeaveRequest{
					Room:   room,
					From:   req.GetFrom(),
					Origin: origin,
				})
			}
		}
		c.server.logSubscriptionRevoked(ctx, "/agentlive.v1.ChatService/Wait", rooms, revErr)
		return nil, authErrToStatus(revErr)
	}
	if err != nil {
		return nil, hubErrToStatus(err)
	}
	cursors := make(map[string]*agentlivev1.RoomCursorState, len(resp.Cursors))
	for name, cs := range resp.Cursors {
		cursors[name] = hubCursorStateToProto(cs)
	}
	return &agentlivev1.WaitResponse{
		Status:      hubStatusToProto(resp.Status),
		EpochId:     resp.EpochID,
		Room:        resp.Room,
		OldestSeq:   resp.OldestSeq,
		LatestSeq:   resp.LatestSeq,
		NextSeq:     resp.NextSeq,
		Evicted:     resp.Evicted,
		CursorReset: resp.CursorReset,
		HasMore:     resp.HasMore,
		Messages:    hubMessagesToProto(resp.Messages),
		Peers:       hubPeersToProto(resp.Peers),
		Cursors:     cursors,
	}, nil
}

func (c *chatService) Watch(req *agentlivev1.WatchRequest, stream grpc.ServerStreamingServer[agentlivev1.WatchEvent]) error {
	ctx := stream.Context()
	rooms := extractCursorRooms(req.GetRooms())
	if strings.TrimSpace(req.GetPeer()) != "" {
		proxy, err := c.requireBrokerProxy()
		if err != nil {
			return err
		}
		subCtx, stopAuth, authErr := c.server.watchSubscriptionAuth(ctx, rooms)
		err = proxy.Watch(subCtx, req, func(ev *agentlivev1.WatchEvent) error {
			if revErr := authErr(); revErr != nil {
				return revErr
			}
			return stream.Send(ev)
		})
		stopAuth()
		if revErr := authErr(); revErr != nil {
			c.server.logSubscriptionRevoked(ctx, "/agentlive.v1.ChatService/Watch", rooms, revErr)
			return authErrToStatus(revErr)
		}
		return err
	}
	origin, err := c.originFromContext(ctx)
	if err != nil {
		return err
	}
	subCtx, stopAuth, authErr := c.server.watchSubscriptionAuth(ctx, rooms)
	err = c.server.hub.Watch(subCtx, hub.WatchRequest{
		Rooms:            protoCursorsToHub(req.GetRooms()),
		From:             req.GetFrom(),
		ExpectedEpoch:    req.GetExpectedEpoch(),
		ExcludeFrom:      req.GetExcludeFrom(),
		OnlyTo:           req.GetOnlyTo(),
		IncludeBroadcast: req.GetIncludeBroadcast(),
		Note:             req.GetNote(),
		Origin:           origin,
	}, func(ev hub.WatchEvent) error {
		if revErr := authErr(); revErr != nil {
			return revErr
		}
		return stream.Send(hubWatchEventToProto(ev))
	})
	stopAuth()
	if revErr := authErr(); revErr != nil {
		c.server.logSubscriptionRevoked(ctx, "/agentlive.v1.ChatService/Watch", rooms, revErr)
		return authErrToStatus(revErr)
	}
	return hubErrToStatus(err)
}

func (c *chatService) ListRooms(ctx context.Context, req *agentlivev1.ListRoomsRequest) (*agentlivev1.ListRoomsResponse, error) {
	if strings.TrimSpace(req.GetPeer()) != "" {
		proxy, err := c.requireBrokerProxy()
		if err != nil {
			return nil, err
		}
		resp, err := proxy.ListRooms(ctx, req)
		if err != nil {
			return nil, err
		}
		filtered, err := c.server.filterProtoRoomSummaries(ctx, resp.GetRooms())
		if err != nil {
			return nil, err
		}
		resp.Rooms = filtered
		return resp, nil
	}
	resp := c.server.hub.ListRooms()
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
	filtered, err := c.server.filterProtoRoomSummaries(ctx, rooms)
	if err != nil {
		return nil, err
	}
	return &agentlivev1.ListRoomsResponse{
		EpochId: resp.EpochID,
		Rooms:   filtered,
	}, nil
}

func (c *chatService) Who(ctx context.Context, req *agentlivev1.WhoRequest) (*agentlivev1.WhoResponse, error) {
	if strings.TrimSpace(req.GetPeer()) != "" {
		proxy, err := c.requireBrokerProxy()
		if err != nil {
			return nil, err
		}
		return proxy.Who(ctx, req)
	}
	resp, err := c.server.hub.Who(req.GetRoom())
	if err != nil {
		return nil, hubErrToStatus(err)
	}
	return &agentlivev1.WhoResponse{
		EpochId: resp.EpochID,
		Room:    resp.Room,
		Peers:   hubPeersToProto(resp.Peers),
	}, nil
}

func (c *chatService) Leave(ctx context.Context, req *agentlivev1.LeaveRequest) (*agentlivev1.LeaveResponse, error) {
	origin, err := c.originFromContext(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := c.server.hub.Leave(hub.LeaveRequest{
		Room:   req.GetRoom(),
		From:   req.GetFrom(),
		Origin: origin,
	})
	if err != nil {
		return nil, hubErrToStatus(err)
	}
	return &agentlivev1.LeaveResponse{
		Removed: resp.Removed,
		EpochId: resp.EpochID,
	}, nil
}

func (c *chatService) Clear(ctx context.Context, req *agentlivev1.ClearRequest) (*agentlivev1.ClearResponse, error) {
	resp, err := c.server.hub.Clear(hub.ClearRequest{
		Room: req.GetRoom(),
		All:  req.GetAll(),
	})
	if err != nil {
		return nil, hubErrToStatus(err)
	}
	return &agentlivev1.ClearResponse{
		ClearedRooms:    uint32(resp.ClearedRooms),
		ClearedMessages: resp.ClearedMessages,
		EpochId:         resp.EpochID,
	}, nil
}

func (c *chatService) Status(ctx context.Context, req *agentlivev1.StatusRequest) (*agentlivev1.StatusResponse, error) {
	if strings.TrimSpace(req.GetPeer()) != "" {
		return nil, status.Error(codes.Unimplemented, "status is strictly local-only")
	}
	snap := c.server.hub.Health()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	authReq := c.server.AuthRequired()
	authMode := "ed25519"
	var (
		registryGeneration uint64
		registryHash       string
		registryLoadedAt   string
	)
	if !authReq {
		authMode = "insecure-no-auth"
	} else if c.server.verifier != nil {
		st := c.server.verifier.RegistryState()
		registryGeneration = st.Generation
		registryHash = st.Hash
		if !st.LoadedAt.IsZero() {
			registryLoadedAt = st.LoadedAt.UTC().Format(auth.KeyTimestampFormat)
		}
	}
	endpoints := append([]string(nil), c.server.cfg.Endpoints...)
	return &agentlivev1.StatusResponse{
		Version:            c.server.cfg.Version,
		EpochId:            snap.EpochID,
		AuthRequired:       authReq,
		AuthMode:           authMode,
		Endpoints:          endpoints,
		ActiveRooms:        uint32(snap.ActiveRooms),
		BufferedMessages:   snap.BufferedMessages,
		BufferedBytes:      uint64(snap.BufferedBytes),
		ActiveWaiters:      uint32(snap.ActiveWaiters),
		ActivePeers:        uint32(snap.ActivePeers),
		EvictionsTotal:     snap.EvictionsTotal,
		DedupHitsTotal:     snap.DedupHitsTotal,
		UptimeMs:           uint64(snap.UptimeMS),
		HeapAllocBytes:     ms.HeapAlloc,
		RegistryGeneration: registryGeneration,
		RegistryHash:       registryHash,
		RegistryLoadedAt:   registryLoadedAt,
	}, nil
}
