package scim

import (
	"errors"
	"net/http"

	"github.com/Bpoe/scim-apiserver/internal/authn"
	"github.com/Bpoe/scim-apiserver/internal/directory"
	"github.com/Bpoe/scim-apiserver/internal/httpapi"
)

type problem struct {
	status       int
	kind, detail string
}

func (p problem) Error() string { return p.detail }

func invalidValue(detail string) error  { return problem{400, "invalidValue", detail} }
func invalidSyntax(detail string) error { return problem{400, "invalidSyntax", detail} }
func invalidPath() error                { return problem{400, "invalidPath", "Invalid attribute path."} }
func noTarget() error                   { return problem{400, "noTarget", "The target attribute value does not exist."} }
func mutability() error                 { return problem{400, "mutability", "The attribute cannot be changed."} }

func writeError(w http.ResponseWriter, err error) {
	var p problem
	switch {
	case errors.As(err, &p):
	case errors.Is(err, badFilter):
		p = problem{400, "invalidFilter", "Invalid or unsupported filter."}
	case errors.Is(err, httpapi.ErrBody):
		p = problem{400, "invalidSyntax", "Invalid JSON request."}
	case errors.Is(err, httpapi.ErrMedia):
		p = problem{415, "", "Unsupported request content type."}
	case errors.Is(err, httpapi.ErrBodyLimit):
		p = problem{413, "", "Request body is too large."}
	case errors.Is(err, authn.ErrPassword):
		p = problem{400, "invalidValue", "Password does not meet the password policy."}
	case errors.Is(err, authn.ErrBusy):
		w.Header().Set("Retry-After", "1")
		p = problem{429, "", "Credential processing capacity reached."}
	case errors.Is(err, directory.ErrInvalid):
		p = problem{400, "invalidValue", "Invalid or unavailable directory value."}
	case errors.Is(err, directory.ErrForbidden):
		p = problem{403, "", "Operation is forbidden."}
	case errors.Is(err, directory.ErrNotFound):
		p = problem{404, "", "Resource does not exist."}
	case errors.Is(err, directory.ErrConflict):
		p = problem{409, "uniqueness", "The requested value is unavailable."}
	case errors.Is(err, directory.ErrState):
		p = problem{409, "", "Operation conflicts with the current directory state."}
	default:
		p = problem{503, "", "Operation is unavailable."}
	}
	httpapi.SCIMError(w, p.status, p.kind, p.detail)
}
