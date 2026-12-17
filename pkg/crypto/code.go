package crypto

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// wordlist is a compact, unambiguous set of 128 English words (~7 bits/word).
// 3 words + 6-char room ID gives clean UX while keeping RoomID completely
// independent of the secret passphrase (zero offline dictionary oracle on relays).
var wordlist = []string{
	"alpha", "amber", "anchor", "apple", "arctic", "arrow", "aspen", "atlas",
	"badge", "bamboo", "beacon", "berry", "birch", "blade", "blaze", "bloom",
	"breeze", "bridge", "brook", "cabin", "cactus", "canyon", "cargo", "cedar",
	"chalk", "cider", "cliff", "cloud", "clover", "cobalt", "comet", "copper",
	"coral", "crane", "crest", "crown", "crystal", "cypress", "delta", "desert",
	"dolphin", "dragon", "drift", "dune", "eagle", "echo", "ember", "emerald",
	"falcon", "fern", "fjord", "flame", "flint", "forest", "frost", "galaxy",
	"garden", "glacier", "granite", "grove", "harbor", "hawk", "hazel", "horizon",
	"indigo", "island", "ivory", "jade", "jasper", "jungle", "kayak", "kelp",
	"kernel", "lagoon", "lantern", "larch", "laurel", "lemon", "lilac", "linden",
	"lotus", "lunar", "magnet", "maple", "marble", "meadow", "meteor", "mineral",
	"mirror", "mist", "monarch", "mosaic", "nebula", "nectar", "nickel", "north",
	"oasis", "obsidian", "ocean", "olive", "onyx", "opal", "orbit", "orchid",
	"otter", "palace", "panther", "pebble", "pelican", "pepper", "phoenix", "pine",
	"planet", "plaza", "polar", "prism", "quartz", "raven", "redwood", "reef",
	"ridge", "river", "robin", "ruby", "saffron", "sage", "salmon", "sapphire",
}

const roomAlphabet = "abcdefghjkmnpqrstuvwxyz23456789" // Crockford-like, no 0/o/1/l/i

// TransferCode separates the public RoomID (used for relay pairing) from the
// secret Passphrase (used strictly inside E2EE PAKE, never sent to relays).
type TransferCode struct {
	RoomID     string
	Passphrase string
}

// String formats the transfer code as "<roomID>-<passphrase>".
func (c TransferCode) String() string {
	return c.RoomID + "-" + c.Passphrase
}

// GenerateCode creates a random TransferCode with an independent 6-char public
// RoomID and a 3-word secret Passphrase (~21 bits + PAKE 4-attempt online cap).
func GenerateCode() (TransferCode, error) {
	roomBytes := make([]byte, 6)
	maxAlpha := big.NewInt(int64(len(roomAlphabet)))
	for i := range roomBytes {
		n, err := rand.Int(rand.Reader, maxAlpha)
		if err != nil {
			return TransferCode{}, fmt.Errorf("generate room id: %w", err)
		}
		roomBytes[i] = roomAlphabet[n.Int64()]
	}

	words := make([]string, 3)
	maxWord := big.NewInt(int64(len(wordlist)))
	for i := range words {
		n, err := rand.Int(rand.Reader, maxWord)
		if err != nil {
			return TransferCode{}, fmt.Errorf("generate passphrase: %w", err)
		}
		words[i] = wordlist[n.Int64()]
	}

	return TransferCode{
		RoomID:     string(roomBytes),
		Passphrase: strings.Join(words, "-"),
	}, nil
}

// ParseCode splits "<roomID>-<passphrase>" into its public and secret parts.
func ParseCode(raw string) (TransferCode, error) {
	raw = strings.TrimSpace(raw)
	idx := strings.IndexByte(raw, '-')
	if idx <= 0 || idx >= len(raw)-1 {
		return TransferCode{}, errors.New("invalid code format: expected <roomID>-<passphrase>")
	}
	roomID := strings.ToLower(strings.TrimSpace(raw[:idx]))
	pass := strings.TrimSpace(raw[idx+1:])
	if len(roomID) < 4 || len(roomID) > 32 {
		return TransferCode{}, errors.New("roomID must be 4..32 characters")
	}
	for i := 0; i < len(roomID); i++ {
		c := roomID[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return TransferCode{}, fmt.Errorf("invalid character %q in roomID", c)
		}
	}
	if len(pass) < 4 {
		return TransferCode{}, errors.New("passphrase must be at least 4 characters")
	}
	return TransferCode{RoomID: roomID, Passphrase: pass}, nil
}
