package model

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
)

// maxAnswer bounds what is read back. An explanation is a few kilobytes.
const maxAnswer = 2 << 20

// openAI talks to anything that speaks the OpenAI chat-completions format.
//
// Private model servers differ in how much of that format they implement,
// most of all in how an answer can be constrained to JSON. The client asks
// for the strictest form first and steps down when a server rejects it:
// a JSON Schema, then "any JSON object", then nothing but the instruction in
// the prompt. What it settles on is remembered for the connection.
type openAI struct {
	cfg Config
	hc  *http.Client
	d   Description
	// mode is the JSON constraint in use: 0 schema, 1 object, 2 none.
	mode atomic.Int32
}

func (c *openAI) Describe() Description { return c.d }

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func (c *openAI) address() string {
	base := strings.TrimRight(c.cfg.Endpoint, "/")
	if c.cfg.Provider == Azure {
		v := c.cfg.APIVersion
		if v == "" {
			v = "2024-10-21"
		}
		return base + "/openai/deployments/" + url.PathEscape(c.cfg.Model) + "/chat/completions?api-version=" + url.QueryEscape(v)
	}
	return base + "/chat/completions"
}

func (c *openAI) Complete(ctx context.Context, req Request) (Response, error) {
	for {
		mode := c.mode.Load()
		if req.Schema == nil {
			mode = 2
		}
		resp, status, err := c.send(ctx, req, mode)
		// A server that does not implement the constraint says so with a
		// 400 or 422. Step down once per level; any other failure is real.
		if err != nil && (status == http.StatusBadRequest || status == http.StatusUnprocessableEntity) && req.Schema != nil && mode < 2 {
			c.mode.CompareAndSwap(mode, mode+1)
			continue
		}
		return resp, err
	}
}

func (c *openAI) send(ctx context.Context, req Request, mode int32) (Response, int, error) {
	body := map[string]any{
		"messages": []chatMessage{{"system", req.System}, {"user", req.User}},
	}
	if c.cfg.Provider != Azure {
		body["model"] = c.cfg.Model
	}
	switch {
	case req.Schema != nil && mode == 0:
		name := req.SchemaName
		if name == "" {
			name = "answer"
		}
		body["response_format"] = map[string]any{"type": "json_schema", "json_schema": map[string]any{
			"name": name, "strict": true, "schema": json.RawMessage(req.Schema),
		}}
	case req.Schema != nil && mode == 1:
		body["response_format"] = map[string]any{"type": "json_object"}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return Response{}, 0, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.address(), bytes.NewReader(raw))
	if err != nil {
		return Response{}, 0, err
	}
	hreq.Header.Set("Content-Type", "application/json")
	hreq.Header.Set("Accept", "application/json")
	hreq.Header.Set("User-Agent", "krino")
	if c.cfg.APIKey != "" {
		if c.cfg.Provider == Azure {
			hreq.Header.Set("api-key", c.cfg.APIKey)
		} else {
			hreq.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
		}
	}
	res, err := c.hc.Do(hreq)
	if err != nil {
		// Transport errors can quote the address; they never hold the key.
		return Response{}, 0, fmt.Errorf("could not reach the model at %s: %w", c.d.Host, err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return Response{}, res.StatusCode, err
	}
	if len(data) > maxAnswer {
		return Response{}, res.StatusCode, errors.New("the model's answer was larger than Krino accepts")
	}
	if res.StatusCode != http.StatusOK {
		return Response{}, res.StatusCode, statusError(res.StatusCode, data)
	}
	var out struct {
		Model   string `json:"model"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content *string `json:"content"`
				Refusal *string `json:"refusal"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return Response{}, res.StatusCode, errors.New("the model endpoint did not answer in the chat-completions format")
	}
	if len(out.Choices) == 0 {
		return Response{}, res.StatusCode, errors.New("the model returned no answer")
	}
	ch := out.Choices[0]
	if (ch.Message.Refusal != nil && *ch.Message.Refusal != "") || ch.FinishReason == "content_filter" {
		return Response{}, res.StatusCode, &DeclinedError{}
	}
	if ch.FinishReason == "length" {
		return Response{}, res.StatusCode, errors.New("the model's answer was cut off before it finished")
	}
	if ch.Message.Content == nil || strings.TrimSpace(*ch.Message.Content) == "" {
		return Response{}, res.StatusCode, errors.New("the model returned an empty answer")
	}
	model := out.Model
	if model == "" {
		model = c.cfg.Model
	}
	return Response{Text: *ch.Message.Content, Model: model}, res.StatusCode, nil
}

// statusError explains a failure without repeating the request. The
// provider's message is included, bounded and flattened, because it is
// usually the only thing that says what to fix.
func statusError(code int, body []byte) error {
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	msg := ""
	if json.Unmarshal(body, &e) == nil {
		msg = strings.Join(strings.Fields(e.Error.Message), " ")
	}
	if r := []rune(msg); len(r) > 300 {
		msg = string(r[:300]) + "…"
	}
	what := fmt.Sprintf("the model endpoint answered %d", code)
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden:
		what += ": the credential was not accepted"
	case http.StatusNotFound:
		what += ": no such model or address"
	case http.StatusTooManyRequests:
		what += ": rate limited"
	}
	if msg != "" {
		what += " (" + msg + ")"
	}
	return errors.New(what)
}
