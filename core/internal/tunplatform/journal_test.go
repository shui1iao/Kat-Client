package tunplatform

import (
	"context"
	"errors"
	"testing"
)

func TestJournalUncertainACKRequiresExactReadReceipt(t *testing.T) {
	for _, matched := range []bool{true, false} {
		calls := 0
		client := JournalClient{Launch: Launch{Schema: JournalSchema, Engine: Engine, Epoch: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
		client.Exchange = func(_ context.Context, r JournalRequest) (JournalState, error) {
			calls++
			if calls == 1 {
				if r.Op != "write_ahead" {
					t.Fatal(r.Op)
				}
				return JournalState{}, errors.New("lost ACK")
			}
			if r.Op != "read" || r.Adapter != nil || len(r.Desired) != 0 {
				t.Fatal("read must be typed read-only")
			}
			seq := r.ExpectedSeq + 1
			if !matched {
				seq++
			}
			j := &Journal{Schema: JournalSchema, Engine: Engine, Launch: client.Launch, Phase: "active", Seq: seq, LastRequest: r.RequestID}
			return JournalState{Schema: JournalSchema, Engine: Engine, Epoch: r.Epoch, Seq: seq, LastRequest: r.RequestID, Phase: j.Phase, Journal: j}, nil
		}
		_, err := client.WriteAhead(context.Background(), 7, Adapter{}, nil)
		if (err == nil) != matched || calls != 2 {
			t.Fatalf("matched=%v calls=%d err=%v", matched, calls, err)
		}
	}
}
func TestJournalRejectsWrongEpochACK(t *testing.T) {
	c := JournalClient{Launch: Launch{Schema: JournalSchema, Engine: Engine, Epoch: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, Exchange: func(_ context.Context, r JournalRequest) (JournalState, error) {
		return JournalState{Schema: JournalSchema, Engine: Engine, Epoch: "wrong", Seq: 1, LastRequest: r.RequestID}, nil
	}}
	if _, e := c.Begin(context.Background()); e == nil {
		t.Fatal("wrong epoch accepted")
	}
}

func TestBeginPrewriteRejectionDoesNotFenceNextLaunch(t *testing.T) {
	for _, stage := range []string{"service_identity", "service_connect", "service_encode", "journal_alias", "journal_guid", "journal_legacy", "journal_save", "service_read"} {
		t.Run(stage, func(t *testing.T) {
			attempts := 0
			c := JournalClient{Launch: Launch{Schema: JournalSchema, Engine: Engine, Epoch: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}
			c.Exchange = func(_ context.Context, r JournalRequest) (JournalState, error) {
				if r.Op == "read" {
					return JournalState{}, At("journal_validate", "JOURNAL_IDENTITY", errors.New("previous launch"))
				}
				attempts++
				return JournalState{}, At(stage, "TUN_OPERATION_FAILED", errors.New("reject"))
			}
			mayHaveWritten := stage == "journal_save" || stage == "service_read"
			if _, err := c.Begin(t.Context()); err == nil || errors.Is(err, errJournalUncertain) != mayHaveWritten {
				t.Fatalf("unexpected first result: %v", err)
			}
			_, _ = c.Begin(t.Context())
			if (attempts == 1) != mayHaveWritten {
				t.Fatalf("incorrect fence: %d attempts", attempts)
			}
		})
	}
}
