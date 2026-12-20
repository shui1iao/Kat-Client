package kernel

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestAnonymousSwitchDetailsAtClientBoundary(t *testing.T) {
	var got []ClientLogEvent
	c := Config{}
	c.SetClientLogSink(func(e ClientLogEvent) { got = append(got, e) })
	s := &Server{cfg: c, core: &core{events: &eventLog{write: func(line []byte) error {
		if strings.Contains(string(line), "private") {
			t.Fatal("raw label reached client logger")
		}
		e, ok := safeClientLog(time.Now(), levelInfo, line)
		if !ok {
			t.Fatal("rejected switch")
		}
		c.clientLog(e)
		return nil
	}}}}
	prefix := strings.Repeat("private", 20)
	s.event("group_switch", "group", "private group", "from", "", "to", prefix+"a", "policy", "smart", "trigger", "initial", "after_ms", "32")
	s.event("group_switch", "group", "private group", "from", prefix+"a", "to", prefix+"b", "policy", "smart", "trigger", "probe", "before_ms", "32", "after_ms", "15")
	if len(got) != 2 || got[0].Detail == nil || got[1].Detail == nil {
		t.Fatal("missing switch details")
	}
	a, b := got[0].Detail.Switch, got[1].Detail.Switch
	if a.FromID != 0 || a.ToID != b.FromID || b.FromID == b.ToID || a.GroupID != b.GroupID || b.BeforeMS == nil || *b.BeforeMS != 32 || b.AfterMS == nil || *b.AfterMS != 15 {
		t.Fatal("invalid switch correlation")
	}
	raw, _ := json.Marshal(a)
	if strings.Contains(string(raw), "from_id") {
		t.Fatal("invented cold-start member")
	}
}

func TestPrivateEvidenceProjection(t *testing.T) {
	parse := func(line string) (ClientLogEvent, bool) {
		return safeClientLog(time.Now(), levelWarn, []byte("kat event="+line))
	}
	stream := "failure stage=relay reason=stream_io protocol=other inbound=-1 suppressed=4 in_kind=http out_kind=direct direction=download io_op=read category=os_error native=10060 drain=true"
	e, ok := parse(stream)
	if !ok || e.Detail == nil || e.Detail.Stream == nil || e.Detail.Stream.Native == nil || *e.Detail.Stream.Native != 10060 || !e.Detail.Stream.Drain || e.Suppressed != 4 {
		t.Fatal("missing stream detail")
	}
	for _, bad := range []string{stream + " native=9", strings.Replace(stream, "direct ", "secret.example ", 1), strings.Replace(stream, "10060", "4294967296", 1)} {
		if e, ok := parse(bad); ok && e.Detail != nil {
			t.Fatal("accepted unsafe stream extension")
		}
	}
	line := "process_rule_skipped reason=denied rule=7 cause=local_denied elapsed_ms=3 win32=5 network=tcp stage=open_process method=windows_local suppressed=1"
	e, ok = parse(line)
	if !ok || e.Detail == nil || e.Detail.Attribution == nil || e.Detail.Attribution.Stage != "open_process" || e.Win32 != 5 {
		t.Fatal("lost process detail")
	}
	if _, ok := parse(strings.Replace(line, "windows_local", "private.exe", 1)); ok {
		t.Fatal("free-form method accepted")
	}
}
