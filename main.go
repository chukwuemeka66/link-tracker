package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "check the dashboard health endpoint")
	flag.Parse()

	if *healthcheck {
		if err := runHealthcheck(); err != nil {
			log.Printf("healthcheck failed: %v", err)
			os.Exit(1)
		}
		return
	}

	if err := runServer(); err != nil {
		log.Printf("server stopped: %v", err)
		os.Exit(1)
	}
}

func runServer() error {
	config, err := LoadSuiteConfig()
	if err != nil {
		return fmt.Errorf("load suite config: %w", err)
	}

	for _, dir := range []string{
		config.SnapshotDir,
		config.CarvedArtifactDir,
		config.SQLiteOutputDir,
		config.ArchiveOutputDir,
	} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}

	server := &http.Server{
		Addr:              config.DashboardAddr,
		Handler:           dashboardHandler(config),
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("dashboard listening on %s", config.DashboardAddr)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("listen on %s: %w", config.DashboardAddr, err)
	}
	return nil
}

func dashboardHandler(config SuiteConfig) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		for _, dir := range []string{
			config.SnapshotDir,
			config.CarvedArtifactDir,
			config.SQLiteOutputDir,
			config.ArchiveOutputDir,
		} {
			if info, err := os.Stat(dir); err != nil || !info.IsDir() {
				http.Error(w, "output directory unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ready\n"))
	})
	mux.Handle("/", requireBearerToken(config.DashboardAuthToken, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><body><h1>Link Tracker</h1><img src="/snapshots/latest.jpg" alt="Latest snapshot"></body></html>`))
	})))

	snapshotHandler := http.FileServer(http.Dir(config.SnapshotDir))
	mux.Handle("/snapshots/", requireBearerToken(config.DashboardAuthToken, http.StripPrefix("/snapshots/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		snapshotHandler.ServeHTTP(w, r)
	}))))
	return mux
}

func requireBearerToken(expected string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		const prefix = "Bearer "
		value := r.Header.Get("Authorization")
		if len(value) <= len(prefix) || !strings.HasPrefix(value, prefix) ||
			subtle.ConstantTimeCompare([]byte(value[len(prefix):]), []byte(expected)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func runHealthcheck() error {
	config, err := LoadSuiteConfig()
	if err != nil {
		return fmt.Errorf("load suite config: %w", err)
	}
	_, port, err := net.SplitHostPort(config.DashboardAddr)
	if err != nil {
		return fmt.Errorf("parse dashboard address: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:"+port+"/healthz", nil)
	if err != nil {
		return err
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("health endpoint returned %s", response.Status)
	}
	return nil
}
