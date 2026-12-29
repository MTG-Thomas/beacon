package main

import (
	"context"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

const serviceName = "BeaconAgent"

type service struct{ dir string }

// runService reports whether Windows started this process as a service.
func runService(dir string) (bool, error) {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false, nil
	}
	return true, svc.Run(serviceName, service{dir})
}

func (s service) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	log := func(string) {}
	if events, err := eventlog.Open(serviceName); err == nil {
		defer events.Close()
		log = func(line string) { _ = events.Info(1, line) }
	}
	// Report running first: a slow start must never hold up the machine's boot.
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	a, err := loadAgent(s.dir, log)
	if err != nil {
		log("cannot start: " + err.Error())
		status <- svc.Status{State: svc.StopPending}
		return true, 1
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { a.run(ctx); close(done) }()
	for {
		select {
		case <-done:
			return true, 2 // unexpected: let the recovery action restart it
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}
