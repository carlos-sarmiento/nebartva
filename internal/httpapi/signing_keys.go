package httpapi

import (
	"net/http"
	"strings"

	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
)

func (s *Server) signingKeys(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	if len(request.Header.Values("Authorization")) != 1 {
		writeError(response, http.StatusUnauthorized, "signer_proof_invalid")
		return
	}
	header := request.Header.Get("Authorization")
	if request.Method != http.MethodGet || !strings.HasPrefix(header, requestattestation.SigningKeysProofScheme) || s.authority.AuthenticateSigningKeysProof(strings.TrimPrefix(header, requestattestation.SigningKeysProofScheme), request.URL.RequestURI()) != nil {
		writeError(response, http.StatusUnauthorized, "signer_proof_invalid")
		return
	}
	writeJSON(response, http.StatusOK, s.authority.SigningKeys(request.PathValue("agent_id")))
}
