// Package contracts is the frozen wire-compatibility oracle for Beacon.
//
// Every vector here is rebuilt from observed shapes described in
// the package documentation and the independent
// codec behavior already qualified in go-probe/envelope.go, control.go and
// netconf.go. Bodies, keys and certificates are synthetic. Never commit
// network captures, configuration files, secrets or vendor installers.
//
// Implementations must reproduce these fixtures byte for byte.
//
//	go test ./contracts/...
//	go test -race ./contracts/...
//	go vet ./contracts/...
package contracts
