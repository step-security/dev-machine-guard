//go:build windows

// Command standin stands in for the on-device firewall exe in the MSI smoke
// test; it is not a firewall. Run by SCM as the StepSecurityOnDeviceFirewall
// service, it runs until it is stopped. `uninstall` records that it was
// called (%ProgramData%\dmg-fw-standin-uninstall.marker), so the test can
// tell the agent's uninstall ran it; `version --json` prints a version.
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/svc"
)

const serviceName = "StepSecurityOnDeviceFirewall"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version":
			fmt.Println(`{"version":"0.0.0-standin"}`)
			return
		case "uninstall":
			marker := filepath.Join(os.Getenv("ProgramData"), "dmg-fw-standin-uninstall.marker")
			if err := os.WriteFile(marker, []byte("uninstall ran\n"), 0o644); err != nil { // #nosec G306 -- test marker
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		}
	}
	if err := svc.Run(serviceName, handler{}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type handler struct{}

func (handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for c := range req {
		switch c.Cmd {
		case svc.Interrogate:
			status <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			status <- svc.Status{State: svc.StopPending}
			return false, 0
		}
	}
	return false, 0
}
