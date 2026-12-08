package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestControllerUploadFailureStopsActivationThenRetryCompletes(t *testing.T) {
	payload := fixture(t)
	var failKey atomic.Bool
	failKey.Store(true)
	var replaced, rebooted atomic.Int32
	const prefix = "/admin"
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Location", prefix+"/login.jsp")
			w.WriteHeader(http.StatusFound)
			return
		case prefix + "/login.jsp":
			if r.Method != http.MethodPost || r.FormValue("username") != "fixture-admin" || r.FormValue("password") != "fixture-password" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "token", Secure: true})
			w.Header().Set("Http_X_Csrf_Token", "fixture-csrf")
			w.WriteHeader(http.StatusFound)
			return
		}
		session, err := r.Cookie("session")
		if err != nil || session.Value != "token" || r.Header.Get("X-CSRF-Token") != "fixture-csrf" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case prefix + "/_upload.jsp":
			if r.URL.Query().Get("request_type") != "xhr" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			file, _, err := r.FormFile("u")
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			defer file.Close()
			material, err := io.ReadAll(file)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch r.FormValue("action") {
			case "uploadcert":
				if string(material) != payload.CertificatePEM {
					t.Error("certificate upload body differed")
				}
			case "uploadprivatekey":
				if string(material) != payload.PrivateKeyPEM {
					t.Error("key upload body differed")
				}
				if failKey.Load() {
					w.WriteHeader(http.StatusConflict)
					return
				}
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		case prefix + "/_cmdstat.jsp":
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch {
			case strings.Contains(string(data), `cmd="replace-cert"`):
				replaced.Add(1)
			case strings.Contains(string(data), `cmd="cert-reboot"`):
				rebooted.Add(1)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	req := fixtureRequest(t, &payload, map[string]any{"serverUrl": server.URL, "username": "fixture-admin", "password": "fixture-password"}, "{}")
	_, err := (&deployer{}).Process(t.Context(), req, nil)
	if err == nil || !strings.Contains(err.Error(), "409") || replaced.Load() != 0 || rebooted.Load() != 0 {
		t.Fatalf("failed key upload should leave activation untouched: %v", err)
	}
	failKey.Store(false)
	res, err := (&deployer{}).Process(t.Context(), req, nil)
	if err != nil || res == nil || res.Deploy == nil || replaced.Load() != 1 || rebooted.Load() != 1 {
		t.Fatalf("successful retry should activate the certificate and reboot: %v", err)
	}
}
