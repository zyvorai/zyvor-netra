package metricexport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A destination URL may carry basic-auth userinfo (the HTTP client honours
// it). The error from a refused push lands in logs and the exporter status
// endpoint, so it must not repeat the password.
func TestHTTPPostErrorDoesNotLeakURLPassword(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusUnauthorized)
	}))
	defer srv.Close()
	u := strings.Replace(srv.URL, "http://", "http://bob:s3cr3tpw@", 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := httpPost(ctx, srv.Client(), u, []byte("x"), nil)
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), "s3cr3tpw") {
		t.Fatalf("error leaks URL password: %v", err)
	}
}
