package schema

// Process exit codes for the deeprel CLI contract.
const (
	ExitPass         = 0 // Pass, refuted, or clean.
	ExitConfirmed    = 1 // Confirmed reliability failure proved by the deterministic oracle.
	ExitError        = 2 // Usage, input, path-safety, sandbox, pre-oracle crash, malformed output, or I/O error.
	ExitInconclusive = 3 // Target ran cleanly with well-formed observation, but evidence was insufficient.
)

// VerdictStatus classifies a deterministic Stage 2 evaluation.
type VerdictStatus string

const (
	StatusConfirmed    VerdictStatus = "confirmed"
	StatusRefuted      VerdictStatus = "refuted"
	StatusInconclusive VerdictStatus = "inconclusive"
	StatusError        VerdictStatus = "error"
)

// ExitCodeForStatus maps a VerdictStatus to its strict CLI exit code.
func ExitCodeForStatus(s VerdictStatus) int {
	switch s {
	case StatusRefuted:
		return ExitPass
	case StatusConfirmed:
		return ExitConfirmed
	case StatusInconclusive:
		return ExitInconclusive
	default:
		return ExitError
	}
}
