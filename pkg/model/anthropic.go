package model

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
)

// claude talks to the Claude API through Anthropic's SDK.
type claude struct {
	cfg    Config
	client anthropic.Client
	d      Description
}

func newAnthropic(cfg Config, hc *http.Client, d Description) *claude {
	opts := []option.RequestOption{
		// Only this connection's own settings decide where requests go and
		// what they carry. Without this, variables in the environment such
		// as ANTHROPIC_BASE_URL would silently send findings to a different
		// host from the one the report names.
		option.WithoutEnvironmentDefaults(),
		option.WithAPIKey(cfg.APIKey),
		option.WithHTTPClient(hc),
		option.WithRequestTimeout(cfg.Timeout),
	}
	if cfg.Endpoint != "" {
		opts = append(opts, option.WithBaseURL(cfg.Endpoint))
	}
	return &claude{cfg: cfg, client: anthropic.NewClient(opts...), d: d}
}

func (c *claude) Describe() Description { return c.d }

func (c *claude) Complete(ctx context.Context, req Request) (Response, error) {
	effort := anthropic.BetaOutputConfigEffort(c.cfg.Effort)
	if effort == "" {
		effort = anthropic.BetaOutputConfigEffortMedium
	}
	params := anthropic.BetaMessageNewParams{
		Model:     c.cfg.Model,
		MaxTokens: 16000,
		// The instruction is the same for every vulnerability in a scan, so
		// it is cached and only the facts are paid for each time.
		System: []anthropic.BetaTextBlockParam{{
			Text:         req.System,
			CacheControl: anthropic.NewBetaCacheControlEphemeralParam(),
		}},
		Messages:     []anthropic.BetaMessageParam{anthropic.NewBetaUserMessage(anthropic.NewBetaTextBlock(req.User))},
		OutputConfig: anthropic.BetaOutputConfigParam{Effort: effort},
	}
	if req.Schema != nil {
		params.OutputConfig.Format = anthropic.BetaJSONOutputFormatParam{Schema: json.RawMessage(req.Schema)}
	}
	if !c.cfg.NoFallback {
		// Explaining how a flaw is attacked is material a safety classifier
		// can decline. With this set, a declined request is answered by
		// Anthropic's default substitute for the model instead of failing.
		// On a model without substitutes it has no effect.
		params.Betas = []anthropic.AnthropicBeta{anthropic.AnthropicBetaServerSideFallback2026_07_01}
		params.Fallbacks = anthropic.BetaFallbacksParamOfDefault()
	}

	// A structured answer can occasionally fail the schema on the server.
	// Resending can succeed, so try once more and then give up.
	var msg *anthropic.BetaMessage
	for attempt := 0; ; attempt++ {
		var err error
		msg, err = c.client.Beta.Messages.New(ctx, params)
		if err != nil {
			return Response{}, c.explain(err)
		}
		if msg.StopReason != anthropic.BetaStopReasonSchemaEnforcementFailed || attempt == 1 {
			break
		}
	}
	switch msg.StopReason {
	case anthropic.BetaStopReasonRefusal:
		return Response{}, &DeclinedError{Category: string(msg.StopDetails.Category)}
	case anthropic.BetaStopReasonMaxTokens:
		return Response{}, errors.New("the model's answer was cut off before it finished")
	case anthropic.BetaStopReasonSchemaEnforcementFailed:
		return Response{}, errors.New("the model's answer did not follow the required format")
	}
	var text strings.Builder
	for _, block := range msg.Content {
		if t, ok := block.AsAny().(anthropic.BetaTextBlock); ok {
			text.WriteString(t.Text)
		}
	}
	if strings.TrimSpace(text.String()) == "" {
		return Response{}, errors.New("the model returned an empty answer")
	}
	return Response{Text: text.String(), Model: string(msg.Model)}, nil
}

// explain turns an SDK error into something an operator can act on.
func (c *claude) explain(err error) error {
	var apierr *anthropic.Error
	if !errors.As(err, &apierr) {
		return fmt.Errorf("could not reach the model at %s: %w", c.d.Host, err)
	}
	switch apierr.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("the Claude API answered %d: the credential was not accepted", apierr.StatusCode)
	case http.StatusNotFound:
		return fmt.Errorf("the Claude API answered 404: no model named %q", c.cfg.Model)
	case http.StatusTooManyRequests:
		return errors.New("the Claude API answered 429: still rate limited after retrying")
	}
	// The API's own message is usually the only thing that says what to
	// fix, for example that the model needs a data-retention setting the
	// account does not have. It is bounded and flattened before use.
	msg := strings.Join(strings.Fields(apierr.Message), " ")
	if r := []rune(msg); len(r) > 300 {
		msg = string(r[:300]) + "…"
	}
	if msg != "" {
		return fmt.Errorf("the Claude API answered %d: %s (request %s)", apierr.StatusCode, msg, apierr.RequestID)
	}
	return fmt.Errorf("the Claude API answered %d (request %s)", apierr.StatusCode, apierr.RequestID)
}
