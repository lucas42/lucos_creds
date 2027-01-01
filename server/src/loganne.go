package main

import (
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"

	loganneclient "github.com/lucas42/lucos_loganne_goclient"
)

type LoganneInterface interface {
	postCredentialUpdated(string, string, string)
	postCredentialDeleted(string, string, string)
	postLinkedCredentialUpdated(system, environment, key, scope string)
}

type Loganne struct {
	client    *loganneclient.Client
	ui_domain string // The domain the UI is exposed on - used for generating URLs
}

// newLoganne returns a sender which uses lucos_creds's own link to lucos_loganne,
// for the environment it's running in.
func newLoganne(datastore Datastore, environment string, uiDomain string) Loganne {
	return Loganne{
		client: loganneclient.NewWithKeyLookup(func() (string, error) {
			return datastore.getLoganneKey(environment)
		}),
		ui_domain: uiDomain,
	}
}

// getLoganneKey looks up the key for lucos_creds to send to lucos_loganne.
// Errors from here get logged, so must never include a stored value.
func (datastore Datastore) getLoganneKey(environment string) (string, error) {
	if environment == "" {
		return "", errors.New("ENVIRONMENT environment variable not set")
	}
	credential := LinkedCredential{}
	err := datastore.db.Get(&credential.EncryptedValue, "SELECT encryptedvalue FROM linked_credential WHERE clientsystem = 'lucos_creds' AND clientenvironment = $1 AND serversystem = 'lucos_loganne'", environment)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("lucos_creds has no link to lucos_loganne in %s", environment)
	}
	if err != nil {
		return "", fmt.Errorf("reading the link to lucos_loganne: %w", err)
	}
	if err := credential.decrypt(datastore.dataBlockCipher); err != nil {
		return "", fmt.Errorf("decrypting the link to lucos_loganne: %w", err)
	}
	return credential.PlainValue, nil
}

// loganneCredential is what an event says about a credential.  The Loganne library
// sends whatever it's given, so this deliberately has nowhere to put a value.
type loganneCredential struct {
	System      string `json:"system"`
	Environment string `json:"environment"`
	Key         string `json:"key"`
	Scope       string `json:"scope,omitempty"`
}

func (loganne Loganne) post(eventType string, humanReadable string, credential loganneCredential, url string) {
	slog.Debug("Posting to loganne", "eventType", eventType, "humanReadable", humanReadable, "credential", credential)

	// The client logs any failure, and a change isn't undone because Loganne missed it
	loganne.client.Send(loganneclient.Event{
		Type:          eventType,
		HumanReadable: humanReadable,
		URL:           url,
		Extra:         map[string]any{"credential": credential},
	})
}

func (loganne Loganne) postCredentialUpdated(system string, environment string, key string) {
	credential := loganneCredential{ System: system, Environment: environment, Key: key }
	loganneMessage := fmt.Sprintf("Credential %s updated in %s (%s)", credential.Key, credential.System, credential.Environment)
	credurl := ""
	if loganne.ui_domain != "" {
		credurl = loganne.ui_domain+"/system/"+url.QueryEscape(credential.System)+"/"+url.QueryEscape(credential.Environment)+"/"+url.QueryEscape(credential.Key)
	}
	loganne.post("credentialUpdated", loganneMessage, credential, credurl)
}

func (loganne Loganne) postCredentialDeleted(system string, environment string, key string) {
	credential := loganneCredential{ System: system, Environment: environment, Key: key }
	loganneMessage := fmt.Sprintf("Credential %s deleted from %s (%s)", credential.Key, credential.System, credential.Environment)
	loganne.post("credentialDeleted", loganneMessage, credential, "")
}

// postLinkedCredentialUpdated is used for the client-side credential event when a linked credential is
// created or updated. Scope is a per-client permission, so it belongs on the client credential event.
func (loganne Loganne) postLinkedCredentialUpdated(system string, environment string, key string, scope string) {
	credential := loganneCredential{ System: system, Environment: environment, Key: key, Scope: scope }
	scopePart := ""
	if scope != "" {
		scopePart = fmt.Sprintf(" with scope %q", scope)
	}
	loganneMessage := fmt.Sprintf("Credential %s updated in %s (%s)%s", key, system, environment, scopePart)
	credurl := ""
	if loganne.ui_domain != "" {
		credurl = loganne.ui_domain+"/system/"+url.QueryEscape(system)+"/"+url.QueryEscape(environment)+"/"+url.QueryEscape(key)
	}
	loganne.post("credentialUpdated", loganneMessage, credential, credurl)
}