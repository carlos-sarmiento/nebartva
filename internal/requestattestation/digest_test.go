package requestattestation

import "testing"

func TestStreamedBodyDigest(t *testing.T) {
	request := SignerRequest{Version: SignerProtocolVersion, Assertion: "assertion", ServiceID: "almanac", Method: "POST", PathQuery: "/upload", Headers: map[string]string{}, BodySHA256: BodyDigest([]byte("large file"))}
	digest, err := request.Digest(1)
	if err != nil || digest != request.BodySHA256 {
		t.Fatal("valid prehashed body rejected")
	}
	for _, mutate := range []func(*SignerRequest){
		func(r *SignerRequest) { r.BodyBase64 = "YQ" },
		func(r *SignerRequest) { r.BodySHA256 = "invalid" },
		func(r *SignerRequest) { r.BodySHA256 += "=" },
		func(r *SignerRequest) { r.PathQuery = "https://wrong.example/upload" },
		func(r *SignerRequest) { r.Assertion = "" },
	} {
		bad := request
		mutate(&bad)
		if _, err := bad.Digest(1); err == nil {
			t.Fatal("invalid streamed request accepted")
		}
	}
	request.BodySHA256 = ""
	request.BodyBase64 = "YQ"
	digest, err = request.Digest(1)
	if err != nil || digest != BodyDigest([]byte("a")) {
		t.Fatal("legacy body changed")
	}
}

func TestDestinationServiceIDCompatibility(t *testing.T) {
	for _, digestOnly := range []bool{false, true} {
		for _, item := range []struct {
			name, id, alias string
			valid           bool
		}{
			{"canonical", "almanac", "", true},
			{"legacy", "", "almanac", true},
			{"missing", "", "", false},
			{"conflicting", "almanac", "other", false},
			{"duplicated", "almanac", "almanac", false},
			{"invalid", "https://almanac.example", "", false},
		} {
			t.Run(item.name+map[bool]string{true: "/digest", false: "/body"}[digestOnly], func(t *testing.T) {
				r := SignerRequest{Version: SignerProtocolVersion, Assertion: "assertion", ServiceID: item.id, ServiceAlias: item.alias, Method: "POST", PathQuery: "/mcp", Headers: map[string]string{}}
				if digestOnly {
					r.BodySHA256 = BodyDigest(nil)
				}
				_, err := r.Digest(1)
				if (err == nil) != item.valid {
					t.Fatalf("valid=%v, error=%v", item.valid, err)
				}
				if item.valid && r.DestinationServiceID() != "almanac" {
					t.Fatal("destination changed")
				}
			})
		}
	}
}
