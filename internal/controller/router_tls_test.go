// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package controller

import (
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRouterServerName(t *testing.T) {
	router := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.TLS.ServerName))
	}))
	defer router.Close()
	roots := x509.NewCertPool()
	roots.AddCert(router.Certificate())

	for _, tt := range []struct {
		name       string
		override   string
		wantName   string
		wantReject bool
	}{
		{"stock", "", "atenet-router.ate-system.svc", true},
		{"custom", "example.com", "example.com", false}, // httptest certificate SAN
		{"wrong", "other.test", "other.test", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("AX_ROUTER_SERVER_NAME", tt.override)
			for role, client := range map[string]*http.Client{
				"task":      NewTaskManager(nil).httpClient,
				"workspace": NewHTTPSetupRunner(router.URL).client,
			} {
				t.Run(role, func(t *testing.T) {
					defer client.CloseIdleConnections()
					client.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
					code, sni, err := actorRequest(t.Context(), client, router.URL, "default", "actor", http.MethodGet, "/", nil)
					if tt.wantReject {
						var mismatch x509.HostnameError
						if !errors.As(err, &mismatch) || mismatch.Host != tt.wantName {
							t.Fatalf("got %v, want hostname mismatch for %q", err, tt.wantName)
						}
						return
					}
					if err != nil || code != http.StatusOK || sni != tt.wantName {
						t.Fatalf("got HTTP %d, SNI %q, error %v; want 200 and SNI %q", code, sni, err, tt.wantName)
					}
				})
			}
		})
	}
}
