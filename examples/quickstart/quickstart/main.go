// Command quickstart drives the Nebartva quick start. It is a development
// tool only: it generates throwaway secrets and runs a TLS gateway that
// injects a fixed operator identity. Never use it in front of a real
// deployment.
//
//	quickstart setup    write keys, certificates and configuration once
//	quickstart gateway  serve the dev-only TLS gateway
//	quickstart approve  approve the pending Canary request from a terminal
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: quickstart setup|gateway|approve")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "setup":
		err = setup(os.Stdout)
	case "gateway":
		err = gateway()
	case "approve":
		err = approve(os.Stdout)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "quickstart:", err)
		os.Exit(1)
	}
}

// Fixed names shared by every subcommand and docker-compose.yaml.
const (
	stateDir     = "/run/quickstart"
	authorityDNS = "nebartva.quickstart.test"
	canaryDNS    = "canary.quickstart.test"
	listenPort   = "8443"
	agentID      = "quickstart-agent"
	runtimeID    = "quickstart-runtime"
	signerID     = "quickstart-signer"
	operatorIss  = "https://id.quickstart.test"
	operatorSub  = "quickstart-operator"
	operatorGrp  = "quickstart-operators"
)

// browserPort is the host port the browser uses; the operator UI checks the
// browser's Origin against https://localhost:<port>.
func browserPort() string {
	if port := os.Getenv("QS_PORT"); port != "" {
		return port
	}
	return listenPort
}

func publicOrigin() string { return "https://" + authorityDNS + ":" + listenPort }
