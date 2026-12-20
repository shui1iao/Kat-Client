package procattr

import "runtime"

// Space-delimited allowlists shared with the diagnostic log validator.
const (
	DiagnosticStages  = "unknown canceled tuple_busy tuple_timeout owner_table owner_match owner_ambiguous open_process process_time process_alive read_image process_session recheck_table recheck http_origin query service"
	DiagnosticMethods = "unknown windows_local linux_local tun_tuple http_origin service"
)

// Keep failures comparable and bounded even while cached. Neither labels nor
// native error text are accepted from a caller or from a service response.
type failureStage uint8

const (
	stageUnknown failureStage = iota
	stageCanceled
	stageTupleBusy
	stageTupleTimeout
	stageOwnerTable
	stageOwnerMatch
	stageOwnerAmbiguous
	stageOpenProcess
	stageProcessTime
	stageProcessAlive
	stageReadImage
	stageProcessSession
	stageRecheckTable
	stageRecheck
	stageHTTPOrigin
)

var stageNames = [...]string{
	stageUnknown:        "unknown",
	stageCanceled:       "canceled",
	stageTupleBusy:      "tuple_busy",
	stageTupleTimeout:   "tuple_timeout",
	stageOwnerTable:     "owner_table",
	stageOwnerMatch:     "owner_match",
	stageOwnerAmbiguous: "owner_ambiguous",
	stageOpenProcess:    "open_process",
	stageProcessTime:    "process_time",
	stageProcessAlive:   "process_alive",
	stageReadImage:      "read_image",
	stageProcessSession: "process_session",
	stageRecheckTable:   "recheck_table",
	stageRecheck:        "recheck",
	stageHTTPOrigin:     "http_origin",
}

func (id Identity) at(stage failureStage) Identity {
	id.stage = stage
	return id
}

func CanceledIdentity() Identity {
	return unavailableIdentity("unknown").at(stageCanceled)
}

func ownerFailure(status string) Identity {
	if status == "ambiguous" {
		return unavailableIdentity(status).at(stageOwnerAmbiguous)
	}
	return unavailableIdentity(status).at(stageOwnerMatch)
}

// FailureDetails describes only the last proof. The kernel supplies which
// lookup it selected; an HTTP origin can also be found inside ordinary Lookup.
func (id Identity) FailureDetails(tun bool) (stage, method string) {
	if id.Status == "" || id.Status == "known" {
		return "unknown", "unknown"
	}
	// The legacy service path is retired. Only recognize its existing closed
	// causes if supplied; a local denial is not evidence of a service attempt.
	switch id.Cause {
	case "not_bridged", "pin", "scm", "pipe_open", "pipe_identity", "session_hello", "session_timeout", "session_closed", "session_backoff",
		"service:FLOW_NOT_ACTIVE", "service:FLOW_QUERY", "service:FLOW_UNAVAILABLE", "service:LEASE_CHANGED", "service:CALLER_DENIED", "service:INSTALL_RELAUNCH_REQUIRED":
		return "service", "service"
	}
	stage, method = "unknown", "unknown"
	if int(id.stage) < len(stageNames) {
		stage = stageNames[id.stage]
	}
	if id.stage == stageUnknown {
		switch id.Status {
		case "ambiguous":
			stage = "owner_ambiguous"
		case "unsupported":
			stage = "query"
		}
	}
	switch {
	case id.httpOrigin:
		method = "http_origin"
	case tun:
		method = "tun_tuple"
	case stage == "query": // Missing metadata or an unsupported platform.
	case runtime.GOOS == "windows":
		method = "windows_local"
	case runtime.GOOS == "linux":
		method = "linux_local"
	}
	return stage, method
}
