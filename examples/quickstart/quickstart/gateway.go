package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"
)

// gateway is the quick start's TLS front door. DEVELOPMENT ONLY: on the
// browser host it gives every /operator/ request one fixed operator
// identity, standing in for a real authenticating gateway. It removes any
// X-Auth-* header a client sends, so only the gateway can assert identity.
//
//	https://localhost:<port>/operator/   operator UI (identity injected)
//	https://nebartva.quickstart.test     authority public listener (MCP)
//	https://nebartva.quickstart.test/v1/ authority service listener
//	https://canary.quickstart.test       Canary resource service
func gateway() error {
	certificate, err := tls.LoadX509KeyPair(stateDir+"/gateway/tls.pem", stateDir+"/gateway/tls-key.pem")
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr:              ":" + listenPort,
		Handler:           newGatewayHandler("http://nebartva:8680", "http://nebartva:8681", "http://canary:8780"),
		ReadHeaderTimeout: 10 * time.Second,
		// A relayed ML-DSA-65 attestation is about 20 KB; leave room.
		MaxHeaderBytes: 64 * 1024,
		TLSConfig:      &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS13},
	}
	return server.ListenAndServeTLS("", "")
}

// routeAll sends every route to one upstream; tests use it.
func routeAll(target string) http.Handler { return newGatewayHandler(target, target, target) }

func newGatewayHandler(publicURL, serviceURL, canaryURL string) http.Handler {
	public := proxyTo(publicURL)
	service := proxyTo(serviceURL)
	canary := proxyTo(canaryURL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for name := range r.Header {
			if strings.HasPrefix(strings.ToLower(name), "x-auth-") {
				r.Header.Del(name)
			}
		}
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		switch {
		case host == canaryDNS:
			canary.ServeHTTP(w, r)
		case host == authorityDNS && strings.HasPrefix(r.URL.Path, "/v1/"):
			service.ServeHTTP(w, r)
		case host == authorityDNS:
			public.ServeHTTP(w, r)
		case host == "localhost" && (r.URL.Path == "/" || r.URL.Path == "/operator"):
			http.Redirect(w, r, "/operator/", http.StatusFound)
		case host == "localhost" && strings.HasPrefix(r.URL.Path, "/operator/"):
			injectOperator(r.Header)
			public.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

// injectOperator adds the fixed development operator identity.
func injectOperator(header http.Header) {
	header.Set("X-Auth-Kind", "human")
	header.Set("X-Auth-Issuer", operatorIss)
	header.Set("X-Auth-Subject", operatorSub)
	header.Set("X-Auth-Session", "quickstart-browser-session")
	header.Set("X-Auth-Groups", operatorGrp)
	header.Set("X-Auth-Name", "Quick%20Start%20Operator")
}

func proxyTo(target string) *httputil.ReverseProxy {
	upstream, err := url.Parse(target)
	if err != nil {
		panic(err)
	}
	return &httputil.ReverseProxy{
		// Keep the client's Host: the authority builds the operator Origin
		// check and request bindings from what the client sent.
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(upstream)
			request.Out.Host = request.In.Host
		},
		FlushInterval: -1,
	}
}
