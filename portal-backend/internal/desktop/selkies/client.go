// Package selkies est le client HTTP de l'API opérateur du serveur Selkies
// (mode "secure" : en-tête Authorization: Bearer <master token>).
package selkies

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

type Token struct {
	Role string `json:"role"` // "controller" | "viewer"
	Slot []int  `json:"slot"` // nil : pas de gamepad dans le POC
}

type Client struct {
	Origin      string // https://<ip>:6901 (backend) ou https://127.0.0.1:6901 (agent)
	Subfolder   string // /api/v1/vdi-sessions/<name>/vnc
	MasterToken string
	HTTP        *http.Client
}

func (c *Client) url(path string) string {
	return strings.TrimSuffix(c.Origin, "/") + strings.TrimSuffix(c.Subfolder, "/") + path
}

func (c *Client) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url(path), rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.MasterToken)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := out
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return nil, fmt.Errorf("selkies %s %s: status %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return out, nil
}

// SetTokens remplace la table des jetons de session du serveur.
func (c *Client) SetTokens(ctx context.Context, tokens map[string]Token) error {
	b, err := json.Marshal(tokens)
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/api/tokens", b)
	return err
}

// Health vérifie que le serveur répond (route ouverte /api/health).
func (c *Client) Health(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodGet, "/api/health", nil)
	return err
}

// RecordingActive indique si un enregistrement est en cours.
func (c *Client) RecordingActive(ctx context.Context) (bool, error) {
	out, err := c.do(ctx, http.MethodGet, "/api/recording", nil)
	if err != nil {
		return false, err
	}
	var st struct {
		Active bool `json:"active"`
	}
	if err := json.Unmarshal(out, &st); err != nil {
		return false, fmt.Errorf("selkies recording status: %w", err)
	}
	return st.Active, nil
}

// StartRecording démarre un enregistrement vers name, chemin RELATIF au
// répertoire file-manager de Selkies (SELKIES_FILE_MANAGER_PATH=/var/lib/vdi/recordings).
// Selkies refuse (400) tout chemin absolu ou toute traversée hors de ce répertoire.
func (c *Client) StartRecording(ctx context.Context, name string) error {
	b, err := json.Marshal(map[string]string{"path": name})
	if err != nil {
		return err
	}
	_, err = c.do(ctx, http.MethodPost, "/api/recording", b)
	return err
}

// StopRecording arrête l'enregistrement courant (et finalise les fichiers).
func (c *Client) StopRecording(ctx context.Context) error {
	_, err := c.do(ctx, http.MethodDelete, "/api/recording", nil)
	return err
}
