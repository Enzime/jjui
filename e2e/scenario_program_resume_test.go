//go:build e2e

package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
)

const resumeToken = "e2e-token"

var resumeReport = regexp.MustCompile(`\x1b\]7577;(pid=\d+:time=\d+:([^\x1b]*)):mac=([0-9a-f]*)`)

func newResumeHarness(t *testing.T) *Harness {
	t.Helper()
	h := NewHarness(t)
	h.repo.env = append(h.repo.env, "OSC7577_TOKEN="+resumeToken)
	h.WriteConfigLua(`function setup() assert(os.execute('test -z "$OSC7577_TOKEN"') == 0, "a child got the token") end`)
	return h
}

// resumeReports returns the commands and clears that jjui reported.
func resumeReports(t *testing.T, h *Harness) []string {
	t.Helper()
	var reports []string
	for _, match := range resumeReport.FindAllStringSubmatch(h.session.RawOutput(), -1) {
		if mac := sha256.Sum256([]byte(match[1] + ":" + resumeToken)); match[3] != hex.EncodeToString(mac[:]) {
			t.Fatalf("report %q is not signed with the token", match[0])
		}
		reports = append(reports, match[2])
	}
	return reports
}

func resumeCommand(dir string, args ...string) string {
	for i, arg := range args {
		args[i] = base64.StdEncoding.EncodeToString([]byte(arg))
	}
	return "argv=" + strings.Join(args, ",") + ":cwd=" + base64.StdEncoding.EncodeToString([]byte(dir))
}

func Test_ProgramResume_SignalsKeepTheCommand(t *testing.T) {
	t.Parallel()
	for signal, exitCode := range map[syscall.Signal]int{syscall.SIGTERM: 0, syscall.SIGHUP: -1} {
		t.Run(signal.String(), func(t *testing.T) {
			t.Parallel()
			h := newResumeHarness(t)
			h.Start("initial")

			_ = h.session.cmd.Process.Signal(signal)
			if err := h.session.ExpectExit(h.ctx, exitCode); err != nil {
				t.Fatal(err)
			}
			want := []string{resumeCommand(h.Repo(), h.bin, h.Repo())}
			if got := resumeReports(t, h); !slices.Equal(got, want) {
				t.Fatalf("reported %q, want %q", got, want)
			}
		})
	}
}

func Test_ProgramResume_ReportsAgainAfterSuspendAndClearsOnQuit(t *testing.T) {
	t.Parallel()
	h := newResumeHarness(t)
	// Suspending needs a shell with job control above jjui.
	h.session, h.ctx = startJJUIProcessAt(t, []string{"sh", "-mc", `cd "${0%/*}"; "./${0##*/}" -n 5 "$1"; fg`, h.bin, h.Repo()}, h.Repo(), h.Env())
	h.WaitText("initial")

	h.Key("ctrl+z")
	command := resumeCommand(filepath.Dir(h.bin), h.bin, "-n", "5", h.Repo())
	waitFor(t, h.ctx, func() (bool, error) {
		return slices.Equal(resumeReports(t, h), []string{command, command}), nil
	})
	h.Quit()
	if got := resumeReports(t, h); !slices.Equal(got, []string{command, command, "clear=1"}) {
		t.Fatalf("quitting did not clear the command: %q", got)
	}
}
