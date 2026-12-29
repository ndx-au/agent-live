package agentlivev1_test

import (
	"testing"

	agentlivev1 "github.com/ndx-au/agent-live/gen/agentlive/v1"
	"google.golang.org/protobuf/proto"
)

func TestMessageEnvelopeContract(t *testing.T) {
	// Verify fixed lean v1 envelope (FR-07): exact fields, zero freeform meta map.
	desc := (&agentlivev1.Message{}).ProtoReflect().Descriptor()
	wantFields := map[string]bool{
		"seq":      true,
		"room":     true,
		"from":     true,
		"to":       true,
		"ts":       true,
		"text":     true,
		"kind":     true,
		"reply_to": true,
		"op_id":    true,
		"origin":   true,
	}
	fields := desc.Fields()
	if fields.Len() != len(wantFields) {
		t.Fatalf("Message field count = %d, want %d", fields.Len(), len(wantFields))
	}
	for i := 0; i < fields.Len(); i++ {
		f := fields.Get(i)
		name := string(f.Name())
		if !wantFields[name] {
			t.Errorf("unexpected field %q on agentlive.v1.Message", name)
		}
		if f.IsMap() {
			t.Errorf("field %q on agentlive.v1.Message must not be a map", name)
		}
	}
	if desc.Fields().ByName("meta") != nil {
		t.Fatalf("agentlive.v1.Message must not expose a freeform meta field")
	}

	// Verify ClearRequest cannot target remote peers.
	clearDesc := (&agentlivev1.ClearRequest{}).ProtoReflect().Descriptor()
	if clearDesc.Fields().ByName("peer") != nil {
		t.Fatalf("ClearRequest must not expose a remote peer field")
	}
}

func TestChatServiceDescriptor(t *testing.T) {
	wantUnary := map[string]bool{
		"Post":      true,
		"Read":      true,
		"Tail":      true,
		"Wait":      true,
		"ListRooms": true,
		"Who":       true,
		"Leave":     true,
		"Clear":     true,
		"Status":    true,
	}
	if len(agentlivev1.ChatService_ServiceDesc.Methods) != len(wantUnary) {
		t.Fatalf("unary method count = %d, want %d", len(agentlivev1.ChatService_ServiceDesc.Methods), len(wantUnary))
	}
	for _, m := range agentlivev1.ChatService_ServiceDesc.Methods {
		if !wantUnary[m.MethodName] {
			t.Errorf("unexpected unary method %q", m.MethodName)
		}
	}
	if len(agentlivev1.ChatService_ServiceDesc.Streams) != 1 ||
		agentlivev1.ChatService_ServiceDesc.Streams[0].StreamName != "Watch" ||
		!agentlivev1.ChatService_ServiceDesc.Streams[0].ServerStreams ||
		agentlivev1.ChatService_ServiceDesc.Streams[0].ClientStreams {
		t.Fatalf("unexpected Watch stream descriptor: %+v", agentlivev1.ChatService_ServiceDesc.Streams)
	}
}

func TestProtoRoundTripAllOriginsAndMultiRoomWait(t *testing.T) {
	pid := uint32(4242)
	msgs := []*agentlivev1.Message{
		{
			Seq:     1,
			Room:    "alpha",
			From:    "liaison-a",
			To:      "liaison-b",
			Ts:      "2026-12-30T00:00:00.123Z",
			Text:    "hello local",
			Kind:    agentlivev1.MessageKind_MESSAGE_KIND_QUESTION,
			ReplyTo: 0,
			OpId:    "op-1",
			Origin: &agentlivev1.Origin{
				Source: &agentlivev1.Origin_Local{
					Local: &agentlivev1.LocalOrigin{
						Uid:   1000,
						Pid:   &pid,
						KeyId: "codex",
					},
				},
			},
		},
		{
			Seq:  2,
			Room: "alpha",
			From: "liaison-b",
			Ts:   "2026-12-30T00:00:01.456Z",
			Text: "hello loopback",
			Kind: agentlivev1.MessageKind_MESSAGE_KIND_DECISION,
			Origin: &agentlivev1.Origin{
				Source: &agentlivev1.Origin_Loopback{
					Loopback: &agentlivev1.LoopbackOrigin{KeyId: "claude-code"},
				},
			},
		},
		{
			Seq:  1,
			Room: "beta",
			From: "remote-a",
			Ts:   "2026-12-30T00:00:02.789Z",
			Text: "hello overlay",
			Kind: agentlivev1.MessageKind_MESSAGE_KIND_HANDOFF,
			Origin: &agentlivev1.Origin{
				Source: &agentlivev1.Origin_NdxIp{
					NdxIp: &agentlivev1.NdxIpOrigin{
						DeviceId: "ndi:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
					},
				},
			},
		},
	}

	origResp := &agentlivev1.WaitResponse{
		Status:      agentlivev1.ResponseStatus_RESPONSE_STATUS_OK,
		EpochId:     "0123456789abcdef0123456789abcdef",
		Room:        "alpha",
		OldestSeq:   1,
		LatestSeq:   2,
		NextSeq:     2,
		Evicted:     false,
		CursorReset: false,
		HasMore:     true,
		Messages:    msgs,
		Peers: []*agentlivev1.PeerPresence{
			{
				Room:      "alpha",
				From:      "liaison-a",
				Origin:    msgs[0].Origin,
				State:     agentlivev1.PresenceState_PRESENCE_STATE_LISTENING,
				Note:      "waiting for review",
				UpdatedTs: "2026-12-30T00:00:00.123Z",
			},
		},
		Cursors: map[string]*agentlivev1.RoomCursorState{
			"alpha": {
				Room:        "alpha",
				OldestSeq:   1,
				LatestSeq:   2,
				NextSeq:     2,
				Evicted:     false,
				CursorReset: false,
				HasMore:     true,
			},
			"beta": {
				Room:      "beta",
				OldestSeq: 1,
				LatestSeq: 1,
				NextSeq:   1,
			},
		},
	}

	raw, err := proto.Marshal(origResp)
	if err != nil {
		t.Fatalf("proto.Marshal failed: %v", err)
	}
	var got agentlivev1.WaitResponse
	if err := proto.Unmarshal(raw, &got); err != nil {
		t.Fatalf("proto.Unmarshal failed: %v", err)
	}
	if !proto.Equal(origResp, &got) {
		t.Fatalf("round-trip mismatch:\ngot:  %v\nwant: %v", &got, origResp)
	}
	if got.Messages[0].GetOrigin().GetLocal().GetPid() != pid {
		t.Fatalf("local pid lost on round-trip")
	}
	if got.Cursors["beta"].GetLatestSeq() != 1 {
		t.Fatalf("beta cursor lost on round-trip")
	}
}
