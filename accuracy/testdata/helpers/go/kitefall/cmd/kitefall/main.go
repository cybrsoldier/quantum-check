package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/gorilla/websocket"

	"example.com/kitefall/internal/match"
	"example.com/kitefall/internal/players"
	"example.com/kitefall/internal/secure"
)

const servers = 8

var upgrader = websocket.Upgrader{ReadBufferSize: 1024, WriteBufferSize: 4096}

func main() {
	addr := flag.String("addr", ":7070", "address to listen on")
	states := flag.String("states", "states", "folder for saved matches")
	flag.Parse()

	master, err := base64.StdEncoding.DecodeString(os.Getenv("KITEFALL_MASTER"))
	if err != nil {
		log.Fatal("KITEFALL_MASTER: ", err)
	}
	saves, err := secure.NewBox(master, secure.Options{Purpose: "saves"})
	if err != nil {
		log.Fatal(err)
	}
	chat, err := secure.NewBox(master, secure.Options{
		Purpose: "chat",
		KeySize: 16,
	})
	if err != nil {
		log.Fatal(err)
	}
	_, tickets, err := ed25519.GenerateKey(nil)
	if err != nil {
		log.Fatal(err)
	}

	accounts := map[string]*players.Account{}
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		name, password := r.FormValue("name"), r.FormValue("password")
		if accounts[name] == nil {
			accounts[name], _ = players.New(name, password)
		}
		token, _ := accounts[name].Login(password, master)
		w.Write([]byte(token))
	})
	http.HandleFunc("/play", func(w http.ResponseWriter, r *http.Request) {
		player, err := secure.SessionPlayer(r.FormValue("session"), master)
		if err != nil {
			http.Error(w, "please log in", http.StatusUnauthorized)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		lobby := &match.Lobby{ID: r.FormValue("match"), Wind: 3.5}
		if err := lobby.Join(player); err != nil {
			return
		}
		lobby.Seal()
		ticket, err := lobby.Ticket(player, "eu-west", tickets)
		if err != nil {
			return
		}
		hello, _ := chat.Seal([]byte("the kites are up"))
		conn.WriteJSON(map[string]any{
			"ticket": ticket,
			"server": match.Shard(lobby.ID, servers),
			"wind":   match.Sign(lobby.Wind),
			"chat":   hello,
		})
		if state, err := lobby.Save(saves); err == nil {
			os.WriteFile(filepath.Join(*states, filepath.Base(lobby.ID)), state, 0o600)
		}
	})
	log.Fatal(http.ListenAndServe(*addr, nil))
}
