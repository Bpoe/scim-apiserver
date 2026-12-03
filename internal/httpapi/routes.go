package httpapi

import "net/http"

// RoutingErrors renders ServeMux's routing errors in the API's error format.
func RoutingErrors(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(&routingResponse{ResponseWriter: w, request: r}, r)
	})
}

type routingResponse struct {
	http.ResponseWriter
	request    *http.Request
	wroteError bool
}

func (w *routingResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *routingResponse) WriteHeader(status int) {
	if w.Header().Get("Content-Type") == "text/plain; charset=utf-8" {
		switch status {
		case http.StatusNotFound:
			w.wroteError = true
			Error(w.ResponseWriter, w.request, status, "Resource does not exist.")
			return
		case http.StatusMethodNotAllowed:
			w.wroteError = true
			Error(w.ResponseWriter, w.request, status, "Method not allowed.")
			return
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *routingResponse) Write(body []byte) (int, error) {
	if w.wroteError {
		return len(body), nil
	}
	return w.ResponseWriter.Write(body)
}
