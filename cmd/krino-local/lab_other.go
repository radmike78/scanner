//go:build !linux

package main

import "net/http"

func reviewLab(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "Lab evidence review requires the Linux evaluation image", http.StatusNotImplemented)
}

func (s *localService) buildGate() http.HandlerFunc { return http.NotFound }
