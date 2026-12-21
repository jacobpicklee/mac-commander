package discord

import (
	"encoding/json"
	"strconv"
)

// Wire types. Only the fields we read are declared; everything else is dropped by the decoder.

const (
	snowflakeEpochMs = 1420070400000

	intentGuilds         = 1 << 0
	intentGuildMessages  = 1 << 9
	intentMessageContent = 1 << 15
	intents              = intentGuilds | intentGuildMessages | intentMessageContent // 33281

	permViewChannel          = 1 << 10
	permManageChannels       = 1 << 4
	permSendMessages         = 1 << 11
	permSendInThreads        = 1 << 38
	permCreatePublicThreads  = 1 << 35
	permCreatePrivateThreads = 1 << 36
	permManageThreads        = 1 << 34
	permReadHistory          = 1 << 16
	permEmbedLinks           = 1 << 14
	permAttachFiles          = 1 << 15
	permAddReactions         = 1 << 6

	// What the channel overwrites allow: every bit is one the bot itself holds (DC-16).
	allowBits = permViewChannel | permSendMessages | permReadHistory | permEmbedLinks |
		permAttachFiles | permAddReactions | permCreatePublicThreads | permSendInThreads
	// The invite's permission integer (discord.md §3.1). Manage Messages is deliberately absent.
	inviteBits = permViewChannel | permManageChannels | permSendMessages | permSendInThreads |
		permCreatePublicThreads | permCreatePrivateThreads | permManageThreads | permReadHistory |
		permEmbedLinks | permAttachFiles | permAddReactions

	flagEphemeral = 64

	colorCrit     = 0xE5484D
	colorWarn     = 0xF5A623
	colorResolved = 0x30A46C
	colorInfo     = 0x8B8D98
)

type User struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Bot      bool   `json:"bot"`
}

type Attachment struct {
	ID          string `json:"id"`
	Filename    string `json:"filename"`
	ContentType string `json:"content_type"`
	Size        int    `json:"size"`
	URL         string `json:"url"`
}

// Message is an inbound message.
type Message struct {
	ID          string       `json:"id"`
	ChannelID   string       `json:"channel_id"`
	GuildID     string       `json:"guild_id"`
	Author      User         `json:"author"`
	Content     string       `json:"content"`
	Type        int          `json:"type"`
	WebhookID   string       `json:"webhook_id"`
	Attachments []Attachment `json:"attachments"`
	Timestamp   string       `json:"timestamp"`
}

type Overwrite struct {
	ID    string `json:"id"`
	Type  int    `json:"type"` // 0 role, 1 member
	Allow string `json:"allow"`
	Deny  string `json:"deny"`
}

type Channel struct {
	ID            string      `json:"id"`
	Type          int         `json:"type"`
	GuildID       string      `json:"guild_id"`
	ParentID      string      `json:"parent_id"`
	Name          string      `json:"name"`
	Topic         string      `json:"topic"`
	LastMessageID string      `json:"last_message_id"`
	Overwrites    []Overwrite `json:"permission_overwrites"`
	Meta          *struct {
		Archived bool `json:"archived"`
	} `json:"thread_metadata"`
}

type NewChannel struct {
	Name       string      `json:"name"`
	Type       int         `json:"type"`
	Topic      string      `json:"topic,omitempty"`
	Overwrites []Overwrite `json:"permission_overwrites"`
}

type Embed struct {
	Title       string  `json:"title,omitempty"`
	Description string  `json:"description,omitempty"`
	Color       int     `json:"color,omitempty"`
	Fields      []Field `json:"fields,omitempty"`
	Footer      *struct {
		Text string `json:"text"`
	} `json:"footer,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
}

type Field struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline,omitempty"`
}

type AllowedMentions struct {
	Parse []string `json:"parse"` // never omitted: [] means no mention can fire (DC-25)
	Users []string `json:"users,omitempty"`
}

// OutMessage is a message we send or edit. AllowedMentions is always set by the senders.
type OutMessage struct {
	Content         *string          `json:"content,omitempty"`
	Embeds          []Embed          `json:"embeds,omitempty"`
	Components      any              `json:"components,omitempty"` // an empty slice clears them
	Flags           int              `json:"flags,omitempty"`
	AllowedMentions *AllowedMentions `json:"allowed_mentions,omitempty"`
}

func noMentions() *AllowedMentions { return &AllowedMentions{Parse: []string{}} }

func text(s string) OutMessage {
	return OutMessage{Content: &s, AllowedMentions: noMentions()}
}

// Interaction is INTERACTION_CREATE.
type Interaction struct {
	ID        string `json:"id"`
	Token     string `json:"token"`
	Type      int    `json:"type"` // 2 command, 3 component, 4 autocomplete, 5 modal submit
	GuildID   string `json:"guild_id"`
	ChannelID string `json:"channel_id"`
	Channel   struct {
		ID       string `json:"id"`
		ParentID string `json:"parent_id"`
	} `json:"channel"`
	Member *struct {
		User User `json:"user"`
	} `json:"member"`
	User    *User `json:"user"`
	Message *struct {
		ID string `json:"id"`
	} `json:"message"`
	Data struct {
		Name     string `json:"name"`
		CustomID string `json:"custom_id"`
		Options  []struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
		} `json:"options"`
		Values []string `json:"values"`
		// Components is a modal submit's rows of text inputs.
		Components []struct {
			Components []struct {
				CustomID string `json:"custom_id"`
				Value    string `json:"value"`
			} `json:"components"`
		} `json:"components"`
	} `json:"data"`
}

func (ix *Interaction) UserID() string {
	if ix.Member != nil {
		return ix.Member.User.ID
	}
	if ix.User != nil {
		return ix.User.ID
	}
	return ""
}

// modalText returns the value of the first text input of a modal submit.
func (ix *Interaction) modalText() string {
	for _, r := range ix.Data.Components {
		for _, c := range r.Components {
			if c.CustomID == "text" {
				return c.Value
			}
		}
	}
	return ""
}

// opt returns the option as a string (numbers rendered in decimal).
func (ix *Interaction) opt(name string) string {
	for _, o := range ix.Data.Options {
		if o.Name != name {
			continue
		}
		var s string
		if json.Unmarshal(o.Value, &s) == nil {
			return s
		}
		var n float64
		if json.Unmarshal(o.Value, &n) == nil {
			return strconv.FormatFloat(n, 'f', -1, 64)
		}
	}
	return ""
}

// snowflakeMs is the creation time of a snowflake in unix milliseconds (0 if malformed).
func snowflakeMs(id string) int64 {
	n, err := strconv.ParseUint(id, 10, 64)
	if err != nil {
		return 0
	}
	return int64(n>>22) + snowflakeEpochMs
}

// idLess compares two snowflakes numerically (they exceed 53 bits).
func idLess(a, b string) bool {
	x, _ := strconv.ParseUint(a, 10, 64)
	y, _ := strconv.ParseUint(b, 10, 64)
	return x < y
}

func idNum(a string) uint64 { n, _ := strconv.ParseUint(a, 10, 64); return n }
