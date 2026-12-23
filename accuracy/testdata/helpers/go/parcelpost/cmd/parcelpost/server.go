package main

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/go-chi/chi/v5"

	"example.com/parcelpost/internal/digest"
	"example.com/parcelpost/internal/keys"
	"example.com/parcelpost/internal/label"
	"example.com/parcelpost/internal/webhook"
)

type server struct {
	signers map[string]*label.Signer
	hooks   map[string]*webhook.Verifier
}

type scan struct {
	Label     label.Label `json:"label"`
	Partner   string      `json:"partner"`
	Signature []byte      `json:"signature"`
}

func (s *server) routes() http.Handler {
	r := chi.NewRouter()
	r.Post("/depots/{depot}/labels", s.print)
	r.Post("/depots/{depot}/scans", s.scan)
	r.Post("/hooks/{carrier}", s.hook)
	r.Get("/manifests/{day}", s.manifest)
	return r
}

func (s *server) print(w http.ResponseWriter, r *http.Request) {
	var l label.Label
	signer, ok := s.signers[chi.URLParam(r, "depot")]
	if !ok || json.NewDecoder(r.Body).Decode(&l) != nil {
		http.Error(w, "bad label", http.StatusBadRequest)
		return
	}
	code, err := signer.Sign(l)
	json.NewEncoder(w).Encode(map[string]any{"code": code, "failed": err != nil})
}

func (s *server) scan(w http.ResponseWriter, r *http.Request) {
	var in scan
	signer, ok := s.signers[chi.URLParam(r, "depot")]
	if !ok || json.NewDecoder(r.Body).Decode(&in) != nil {
		http.Error(w, "bad scan", http.StatusBadRequest)
		return
	}
	valid := signer.Check(in.Label, in.Signature)
	if in.Partner != "" {
		pub, err := keys.LoadPartner(filepath.Join("partners", filepath.Base(in.Partner)+".pub"))
		valid = err == nil && label.CheckPartner(pub, in.Label, in.Signature) == nil
	}
	json.NewEncoder(w).Encode(map[string]bool{"valid": valid})
}

func (s *server) hook(w http.ResponseWriter, r *http.Request) {
	verifier, ok := s.hooks[chi.URLParam(r, "carrier")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	if event, err := verifier.Read(r); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
	} else {
		log.Printf("event %s", digest.Bytes(event))
	}
}

func (s *server) manifest(w http.ResponseWriter, r *http.Request) {
	body, err := os.ReadFile(filepath.Join("manifests", filepath.Base(chi.URLParam(r, "day"))+".csv"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if sum, err := digest.Named("md5", body); err == nil {
		w.Header().Set("Content-MD5", base64.StdEncoding.EncodeToString(sum))
	}
	w.Header().Set("ETag", `"`+digest.Bytes(body)+`"`)
	w.Write(body)
}
