package main

import (
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"

	"example.com/schoolgate/internal/accounts"
	"example.com/schoolgate/internal/reports"
	"example.com/schoolgate/internal/seal"
	"example.com/schoolgate/internal/store"
	"example.com/schoolgate/internal/transport"
)

func main() {
	office, err := reports.OpenOffice(os.Getenv("OFFICE_SEED_FILE"))
	if err != nil {
		log.Fatal(err)
	}
	documents := openFolder("documents", seal.AESGCM, "DOCUMENT_KEY")
	backup := openFolder("/mnt/backup", seal.XChaCha, "BACKUP_KEY")

	portal := http.NewServeMux()
	portal.HandleFunc("PUT /documents/{name}", func(w http.ResponseWriter, r *http.Request) {
		name := r.PathValue("name")
		body, err := io.ReadAll(r.Body)
		if err == nil {
			err = errors.Join(documents.Put(name, body), backup.Put(name, body))
		}
		answer(w, "kept", err)
	})
	portal.HandleFunc("GET /documents/{name}", func(w http.ResponseWriter, r *http.Request) {
		body, err := documents.Get(r.PathValue("name"))
		if err != nil {
			body, err = backup.Get(r.PathValue("name"))
		}
		answer(w, body, err)
	})
	portal.HandleFunc("POST /cards", func(w http.ResponseWriter, r *http.Request) {
		var card reports.Card
		if err := json.NewDecoder(r.Body).Decode(&card); err != nil {
			http.Error(w, "bad card", http.StatusBadRequest)
			return
		}
		signed, err := office.Issue(card)
		answer(w, signed, err)
	})

	clocks := http.NewServeMux()
	clocks.HandleFunc("POST /in", func(w http.ResponseWriter, r *http.Request) {
		salt, want := pupil(r.FormValue("card"))
		if !accounts.CheckPIN(r.FormValue("pin"), salt, want) {
			http.Error(w, "wrong PIN", http.StatusForbidden)
		}
	})

	go func() {
		doors := transport.Server(":8443", clocks, tls.VersionTLS12)
		log.Fatal(doors.ListenAndServeTLS("doors.crt", "doors.key"))
	}()
	web := transport.Server(":443", portal, tls.VersionTLS13)
	log.Fatal(web.ListenAndServeTLS("portal.crt", "portal.key"))
}

func openFolder(folder string, alg seal.Algorithm, variable string) *store.Documents {
	key, _ := hex.DecodeString(os.Getenv(variable))
	sealer, err := seal.New(alg, key)
	if err != nil {
		log.Fatalf("%s: %v", variable, err)
	}
	return store.NewDocuments(folder, sealer)
}

func pupil(card string) (salt, want []byte) {
	record, _ := os.ReadFile("pupils/" + hex.EncodeToString([]byte(card)))
	return record[:min(16, len(record))], record[min(16, len(record)):]
}

func answer(w http.ResponseWriter, value any, err error) {
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	json.NewEncoder(w).Encode(value)
}
