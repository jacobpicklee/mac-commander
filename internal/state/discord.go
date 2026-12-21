package state

import "sync"

// DiscordStatus is what GET /api/discord serves and the `discord` SSE event carries.
type DiscordStatus struct {
	State         string `json:"state"`                    // disabled | connecting | ready | backoff | fatal | bootstrap_failed
	Detail        string `json:"detail,omitempty"`         // one human sentence (why disabled, how to fix a fatal, latency)
	Fatal         string `json:"fatal,omitempty"`          // set only when State is fatal
	Channel       string `json:"channel,omitempty"`        // channel name, e.g. mac-commander
	ChannelID     string `json:"channel_id,omitempty"`     // snowflake as a string
	Owner         string `json:"owner,omitempty"`          // owner's username (not the id)
	LastReconnect string `json:"last_reconnect,omitempty"` // RFC 3339
	SentThisHour  int    `json:"sent_this_hour"`
	MaxPerHour    int    `json:"max_per_hour"`
}

// The status lives beside State rather than in it, so state.go stays untouched. There is one
// State per daemon, so the map holds one entry.
var (
	discordMu     sync.RWMutex
	discordStatus = map[*State]DiscordStatus{}
)

// SetDiscord stores the Discord bot's status and publishes the `discord` event.
func (s *State) SetDiscord(d DiscordStatus) {
	discordMu.Lock()
	discordStatus[s] = d
	discordMu.Unlock()
	s.bus.Publish("discord", d)
}

// Discord returns the latest Discord status (State "disabled" before the bot reports).
func (s *State) Discord() DiscordStatus {
	discordMu.RLock()
	d, ok := discordStatus[s]
	discordMu.RUnlock()
	if !ok || d.State == "" {
		return DiscordStatus{State: "disabled"}
	}
	return d
}
