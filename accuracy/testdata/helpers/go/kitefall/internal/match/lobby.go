// Package match runs the matches: who is in, which way the wind blows and who
// has won.
package match

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"hash/fnv"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"example.com/kitefall/internal/secure"
)

// ErrSealed is returned when a player comes too late.
var ErrSealed = errors.New("the match has begun")

// Lobby is a match before and while it is played.
type Lobby struct {
	ID      string   `json:"id"`
	Players []string `json:"players"`
	Wind    float64  `json:"wind"`
	Begun   bool     `json:"begun"`
}

// Join adds a player.
func (l *Lobby) Join(player string) error {
	if l.Begun {
		return ErrSealed
	}
	l.Players = append(l.Players, player)
	return nil
}

// Seal closes the lobby. Nobody can join after this.
func (l *Lobby) Seal() {
	l.Begun = true
}

// Save returns the state of the match for the disk.
func (l *Lobby) Save(box *secure.Box) ([]byte, error) {
	state, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	return box.Seal(state)
}

// Restore reads a state that Save has made.
func Restore(box *secure.Box, sealed []byte) (*Lobby, error) {
	state, err := box.Open(sealed)
	if err != nil {
		return nil, err
	}
	var l Lobby
	return &l, json.Unmarshal(state, &l)
}

// Ticket lets a player into the server of a region.
func (l *Lobby) Ticket(player, region string, key ed25519.PrivateKey) (string, error) {
	return secure.NewToken(jwt.SigningMethodEdDSA, key, player, region, time.Minute)
}

// Shard picks the server for a match.
func Shard(id string, servers uint32) uint32 {
	h := fnv.New32a()
	h.Write([]byte(id))
	return h.Sum32() % servers
}

// Sign is the direction of the wind: -1 for left, 1 for right.
func Sign(wind float64) int {
	if wind < 0 {
		return -1
	}
	return 1
}
