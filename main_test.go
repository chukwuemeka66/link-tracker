package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDashboardHandlerRequiresBearerToken(t *testing.T) {
	handler := dashboardHandler(SuiteConfig{
		DashboardAuthToken: "dashboard-token-that-is-at-least-32",
		SnapshotDir:        t.TempDir(),
	})

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthorized status = %d, want %d", response.Code, http.StatusUnauthorized)
	}

	request = httptest.NewRequest(http.MethodGet, "/", nil)
	request.Header.Set("Authorization", "Bearer dashboard-token-that-is-at-least-32")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("authorized status = %d, want %d", response.Code, http.StatusOK)
	}
}

func TestDashboardHandlerLeavesHealthEndpointsPublic(t *testing.T) {
	handler := dashboardHandler(SuiteConfig{
		DashboardAuthToken: "dashboard-token-that-is-at-least-32",
	})

	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("health status = %d, want %d", response.Code, http.StatusOK)
	}
}
