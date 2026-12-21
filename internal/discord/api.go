package discord

import (
	"context"
	"net/url"
)

// The REST routes the bot uses (discord.md §1.2). Route templates are the rate-limit keys.

type appInfo struct {
	ID    string `json:"id"`
	Owner *User  `json:"owner"`
	Team  *struct {
		OwnerUserID string `json:"owner_user_id"`
	} `json:"team"`
}

type guildInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type member struct {
	User User `json:"user"`
}

func (r *REST) Me(ctx context.Context) (User, error) {
	var u User
	err := r.do(ctx, call{method: "GET", route: "/users/@me", major: "-", path: "/users/@me"}, &u)
	return u, err
}

func (r *REST) Application(ctx context.Context) (appInfo, error) {
	var a appInfo
	err := r.do(ctx, call{method: "GET", route: "/oauth2/applications/@me", major: "-", path: "/oauth2/applications/@me"}, &a)
	return a, err
}

func (r *REST) Guild(ctx context.Context, id string) (guildInfo, error) {
	var g guildInfo
	err := r.do(ctx, call{method: "GET", route: "/guilds/{guild}", major: id, path: "/guilds/" + id}, &g)
	return g, err
}

func (r *REST) GuildMember(ctx context.Context, guild, user string) (member, error) {
	var m member
	err := r.do(ctx, call{method: "GET", route: "/guilds/{guild}/members/{user}", major: guild, path: "/guilds/" + guild + "/members/" + user}, &m)
	return m, err
}

func (r *REST) GuildChannels(ctx context.Context, guild string) ([]Channel, error) {
	var cs []Channel
	err := r.do(ctx, call{method: "GET", route: "/guilds/{guild}/channels", major: guild, path: "/guilds/" + guild + "/channels"}, &cs)
	return cs, err
}

func (r *REST) ActiveThreads(ctx context.Context, guild string) ([]Channel, error) {
	var out struct {
		Threads []Channel `json:"threads"`
	}
	err := r.do(ctx, call{method: "GET", route: "/guilds/{guild}/threads/active", major: guild, path: "/guilds/" + guild + "/threads/active"}, &out)
	return out.Threads, err
}

func (r *REST) CreateChannel(ctx context.Context, guild string, c NewChannel) (Channel, error) {
	var ch Channel
	err := r.do(ctx, call{method: "POST", route: "/guilds/{guild}/channels", major: guild, path: "/guilds/" + guild + "/channels", body: c, create: true}, &ch)
	return ch, err
}

func (r *REST) Channel(ctx context.Context, id string) (Channel, error) {
	var ch Channel
	err := r.do(ctx, call{method: "GET", route: "/channels/{channel}", major: id, path: "/channels/" + id}, &ch)
	return ch, err
}

func (r *REST) EditChannel(ctx context.Context, id string, patch any) error {
	return r.do(ctx, call{method: "PATCH", route: "/channels/{channel}", major: id, path: "/channels/" + id, body: patch}, nil)
}

func (r *REST) DeleteChannel(ctx context.Context, id string) error {
	return r.do(ctx, call{method: "DELETE", route: "/channels/{channel}", major: id, path: "/channels/" + id}, nil)
}

func (r *REST) PostMessage(ctx context.Context, ch string, m OutMessage) (Message, error) {
	var out Message
	err := r.do(ctx, call{method: "POST", route: "/channels/{channel}/messages", major: ch, path: "/channels/" + ch + "/messages", body: m, create: true}, &out)
	return out, err
}

func (r *REST) EditMessage(ctx context.Context, ch, msg string, m OutMessage) error {
	return r.do(ctx, call{method: "PATCH", route: "/channels/{channel}/messages/{message}", major: ch, path: "/channels/" + ch + "/messages/" + msg, body: m}, nil)
}

func (r *REST) DeleteMessage(ctx context.Context, ch, msg string) error {
	return r.do(ctx, call{method: "DELETE", route: "/channels/{channel}/messages/{message}", major: ch, path: "/channels/" + ch + "/messages/" + msg}, nil)
}

func (r *REST) StartThread(ctx context.Context, ch, msg, name string, archiveMin int) (Channel, error) {
	var t Channel
	body := map[string]any{"name": name, "auto_archive_duration": archiveMin}
	err := r.do(ctx, call{method: "POST", route: "/channels/{channel}/messages/{message}/threads", major: ch, path: "/channels/" + ch + "/messages/" + msg + "/threads", body: body, create: true}, &t)
	return t, err
}

func (r *REST) AddThreadMember(ctx context.Context, thread, user string) error {
	return r.do(ctx, call{method: "PUT", route: "/channels/{channel}/thread-members/{user}", major: thread, path: "/channels/" + thread + "/thread-members/" + user}, nil)
}

// MessagesAfter returns up to 100 messages after id, ascending by id.
func (r *REST) MessagesAfter(ctx context.Context, ch, after string) ([]Message, error) {
	var ms []Message
	q := url.Values{"after": {after}, "limit": {"100"}}.Encode()
	err := r.do(ctx, call{method: "GET", route: "/channels/{channel}/messages", major: ch, path: "/channels/" + ch + "/messages", query: q}, &ms)
	if err != nil {
		return nil, err
	}
	// Discord's order for `after` is not guaranteed; sort ascending as integers.
	sortMessages(ms)
	return ms, nil
}

func sortMessages(ms []Message) {
	// insertion sort: pages are <= 100 and nearly sorted
	for i := 1; i < len(ms); i++ {
		for j := i; j > 0 && idLess(ms[j].ID, ms[j-1].ID); j-- {
			ms[j], ms[j-1] = ms[j-1], ms[j]
		}
	}
}

func (r *REST) PutGuildCommands(ctx context.Context, app, guild string, cmds []byte) error {
	return r.do(ctx, call{method: "PUT", route: "/applications/{app}/guilds/{guild}/commands", major: guild, path: "/applications/" + app + "/guilds/" + guild + "/commands", body: rawJSON(cmds)}, nil)
}

func (r *REST) Typing(ctx context.Context, ch string) error {
	return r.do(ctx, call{method: "POST", route: "/channels/{channel}/typing", major: ch, path: "/channels/" + ch + "/typing"}, nil)
}

// Interaction responses. The token is part of the path and never appears in a route or error.

type interactionResponse struct {
	Type int `json:"type"`
	Data any `json:"data,omitempty"`
}

func (r *REST) Respond(ctx context.Context, ix *Interaction, resp interactionResponse) error {
	return r.do(ctx, call{method: "POST", route: "/interactions/{id}/{token}/callback", major: "interaction",
		path: "/interactions/" + ix.ID + "/" + ix.Token + "/callback", body: resp, noAuth: true, create: true}, nil)
}

func (r *REST) EditOriginal(ctx context.Context, app string, ix *Interaction, m OutMessage) error {
	return r.do(ctx, call{method: "PATCH", route: "/webhooks/{app}/{token}/messages/@original", major: app,
		path: "/webhooks/" + app + "/" + ix.Token + "/messages/@original", body: m, noAuth: true}, nil)
}

func (r *REST) Followup(ctx context.Context, app string, ix *Interaction, m OutMessage) error {
	return r.do(ctx, call{method: "POST", route: "/webhooks/{app}/{token}", major: app,
		path: "/webhooks/" + app + "/" + ix.Token, body: m, noAuth: true, create: true}, nil)
}

// rawJSON marshals as-is.
type rawJSON []byte

func (j rawJSON) MarshalJSON() ([]byte, error) { return j, nil }
