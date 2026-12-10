package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersionDispatchDoesNotConsumeTransferOrLegacyArguments(t *testing.T) {
	for _, args := range [][]string{{"--version"}, {"version"}} {
		var output bytes.Buffer
		if !printVersion(args, &output) || output.String() != "nebartva-http v"+strings.TrimSpace(releaseVersion)+"\n" {
			t.Fatalf("version dispatch: %q", output.String())
		}
	}
	for _, args := range [][]string{nil, {"upload", "--metadata", "file.json"}, {"download"}, {"--service", "almanac", "--body-file", "file"}, {"--version", "--service", "almanac"}} {
		var output bytes.Buffer
		if printVersion(args, &output) || output.Len() != 0 {
			t.Fatalf("version consumed ordinary arguments: %q", args)
		}
	}
}
